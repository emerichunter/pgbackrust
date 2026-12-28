//! Oracle differential for resumable backups (`src/command/backup/resume.c.inc`, `file.c.inc`).
//!
//! Each binary takes a full backup of the fixture cluster, the partial state an interrupted run
//! leaves is reconstructed deterministically (remove `backup.manifest`, rewind `backup.info` to
//! its pre-backup form), and each binary resumes its own partial backup. The resume log lines are
//! then compared after normalising only the timestamp, process id, exec id, label, root path and
//! the percentage (`round 50`'s rule plus the two fields the live cluster makes variable).
//!
//! Resume is version-specific by design — upstream refuses to resume a backup written by another
//! pgBackRest version — so the two runs resume their own partial backups rather than a shared one.
//! Because the fixture cluster is written by the running server between the two runs, the exact
//! set of re-used files can differ by a handful; the comparison therefore checks every file both
//! runs have in common and requires the reason strings to match exactly.
//!
//! The end-to-end half proves the compatibility claim: the reference binary restores the backup
//! this binary resumed, and this binary restores the backup the reference binary resumed.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or the fixture cluster is
//! absent.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CipherSpec;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-resume-oracle-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp root");
    path
}

fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

fn pgport() -> u16 {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if !port.is_empty() {
            return port.parse().expect("pg port");
        }
    }
    std::fs::read_to_string(format!("{}/postmaster.pid", pgdata()))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse().ok())
        })
        .unwrap_or(5432)
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

fn write_conf(root: &Path, who: &str, repo: &Path) -> PathBuf {
    let log = root.join(who).join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let conf = root.join(format!("{who}.conf"));
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=detail\n\n\
             [{STANZA}]\npg1-path={}\npg1-port={}\npg1-socket-path=/var/run/postgresql\npg1-user={}\n",
            repo.display(),
            log.display(),
            pgdata(),
            pgport(),
            os_user(),
        ),
    )
    .expect("write config");
    conf
}

fn run_oracle(conf: &Path, extra: &[&str]) -> std::process::Output {
    let mut args = vec![
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    Command::new(ORACLE)
        .args(&args)
        .output()
        .expect("run oracle")
}

fn run_backup(conf: &Path, extra: &[&str]) {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    cmd_backup().expect("backup must succeed");
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join(format!("backup/{STANZA}/latest")))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

fn read_log(root: &Path, who: &str) -> String {
    std::fs::read_to_string(
        root.join(who)
            .join("log")
            .join(format!("{STANZA}-backup.log")),
    )
    .expect("backup log")
}

/// Reconstruct the partial state an interrupted run leaves: no `backup.manifest`, and `backup.info`
/// rewound to its pre-backup form.
fn make_partial(repo: &Path, label: &str, pre_info: &Path) {
    let backup = repo.join(format!("backup/{STANZA}/{label}"));
    std::fs::remove_file(backup.join("backup.manifest")).expect("remove manifest");
    assert!(backup.join("backup.manifest.copy").exists());
    for name in ["backup.info", "backup.info.copy"] {
        std::fs::copy(pre_info, repo.join(format!("backup/{STANZA}/{name}"))).expect("rewind info");
    }
}

/// Normalise a resume log into a map keyed by the repository path or manifest name the line is
/// about, so the live cluster's drift does not make the comparison flaky.
fn normalize(log: &str, root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in log.lines() {
        if !(line.contains("resumable backup")
            || line.contains("cannot be resumed")
            || line.contains("from resumed backup (")
            || line.contains("resumed backup file ")
            || line.contains("checksum resumed file "))
        {
            continue;
        }

        let mut normalized = line.to_string();
        normalized = normalize_line(&normalized, root);

        // Key by the path/name the line is about.
        let key = if let Some(pos) = normalized.find("checksum resumed file ") {
            normalized[pos + "checksum resumed file ".len()..]
                .split(' ')
                .next()
                .unwrap_or("")
                .to_string()
        } else if let Some(pos) = normalized.find("remove ") {
            // `remove file '<path>' ...`, `remove path '<path>' ...`, `remove special file '<path>'`.
            let rest = &normalized[pos..];
            match (
                rest.find('\''),
                rest.find('\'').and_then(|q1| rest[q1 + 1..].find('\'')),
            ) {
                (Some(q1), Some(q2)) => rest[q1 + 1..q1 + 1 + q2].to_string(),
                _ => rest.to_string(),
            }
        } else if let Some(pos) = normalized.find("resumed backup file ") {
            normalized[pos + "resumed backup file ".len()..]
                .split(' ')
                .next()
                .unwrap_or("")
                .to_string()
        } else {
            // The resume warning itself is a single key.
            "resume-warning".to_string()
        };
        out.insert(key, normalized);
    }
    out
}

/// Normalise the fields the fixture cluster or the two processes make variable: timestamp, process
/// id, backup label, root path and the percentage. Nothing else is rewritten.
fn normalize_line(line: &str, root: &Path) -> String {
    let mut result = String::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Timestamp: YYYY-MM-DD HH:MM:SS.mmm
        if bytes[i].is_ascii_digit()
            && i + 23 <= bytes.len()
            && bytes[i..i + 4].iter().all(u8::is_ascii_digit)
            && bytes[i + 4] == b'-'
            && bytes[i + 10] == b' '
            && bytes[i + 13] == b':'
            && bytes[i + 16] == b':'
            && bytes[i + 19] == b'.'
            && bytes[i + 20..i + 23].iter().all(u8::is_ascii_digit)
        {
            result.push_str("<TS>");
            i += 23;
            continue;
        }
        // Process id: P<n>
        if bytes[i] == b'P' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            result.push_str("P<n>");
            i = j;
            continue;
        }
        // Backup label: YYYYMMDD-HHMMSS[FDI] with an optional "_YYYYMMDD-HHMMSS[DI]" suffix.
        if bytes[i].is_ascii_digit()
            && i + 15 <= bytes.len()
            && bytes[i + 8] == b'-'
            && bytes[i + 15..]
                .first()
                .is_some_and(|b| matches!(b, b'F' | b'D' | b'I'))
            && bytes[i..i + 8].iter().all(u8::is_ascii_digit)
            && bytes[i + 9..i + 15].iter().all(u8::is_ascii_digit)
        {
            let mut j = i + 16;
            if j < bytes.len() && bytes[j] == b'_' {
                j += 17;
            }
            result.push_str("<LABEL>");
            i = j;
            continue;
        }
        // Percentage: 12.34%
        if bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j + 3 <= bytes.len()
                && bytes[j] == b'.'
                && bytes[j + 1..j + 3].iter().all(u8::is_ascii_digit)
                && bytes[j + 3] == b'%'
            {
                result.push_str("<PCT>");
                i = j + 4;
                continue;
            }
        }
        result.push(bytes[i] as char);
        i += 1;
    }

    result.replace(&root.to_string_lossy().to_string(), "<ROOT>")
}

fn resume_reasons(log: &str) -> BTreeSet<String> {
    let mut reasons = BTreeSet::new();
    for line in log.lines() {
        if let Some(pos) = line.find("from resumed backup (") {
            let rest = &line[pos + "from resumed backup (".len()..];
            if let Some(end) = rest.find(')') {
                reasons.insert(rest[..end].to_string());
            }
        }
    }
    reasons
}

#[test]
fn resume_differential_and_cross_restore() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the resume oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let pg = PathBuf::from(pgdata());
    assert!(
        !pg.as_os_str().is_empty() && pg.join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    let root = temp_root("diff");
    let our_repo = root.join("our/repo");
    let oracle_repo = root.join("oracle/repo");
    std::fs::create_dir_all(&our_repo).expect("our repo");
    std::fs::create_dir_all(&oracle_repo).expect("oracle repo");

    // ── each binary takes a full backup from which the partial state is built ──
    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        our_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("our stanza-create");
    let our_pre_info = root.join("our-pre.info");
    std::fs::copy(
        our_repo.join(format!("backup/{STANZA}/backup.info")),
        &our_pre_info,
    )
    .expect("snapshot our info");
    let our_conf = write_conf(&root, "our", &our_repo);
    run_backup(&our_conf, &[]);
    let our_label = latest_label(&our_repo);

    let oracle_conf = write_conf(&root, "oracle", &oracle_repo);
    let sc = run_oracle(&oracle_conf, &["stanza-create"]);
    assert!(sc.status.success(), "oracle stanza-create");
    let oracle_pre_info = root.join("oracle-pre.info");
    std::fs::copy(
        oracle_repo.join(format!("backup/{STANZA}/backup.info")),
        &oracle_pre_info,
    )
    .expect("snapshot oracle info");
    let ob = run_oracle(
        &oracle_conf,
        &["backup", "--type=full", "--no-archive-check"],
    );
    assert!(
        ob.status.success(),
        "oracle backup: {}",
        String::from_utf8_lossy(&ob.stderr)
    );
    let oracle_label = latest_label(&oracle_repo);
    assert_ne!(
        our_label, oracle_label,
        "the two runs must be distinguishable by label"
    );

    // ── reconstruct the partial state and resume, each on its own backup ──
    make_partial(&our_repo, &our_label, &our_pre_info);
    make_partial(&oracle_repo, &oracle_label, &oracle_pre_info);

    run_backup(&our_conf, &[]);
    let our_resumed_label = latest_label(&our_repo);
    assert_eq!(our_resumed_label, our_label, "we resume our own backup");

    let or = run_oracle(
        &oracle_conf,
        &["backup", "--type=full", "--no-archive-check"],
    );
    assert!(
        or.status.success(),
        "oracle resume: {}",
        String::from_utf8_lossy(&or.stderr)
    );
    let oracle_resumed_label = latest_label(&oracle_repo);
    assert_eq!(
        oracle_resumed_label, oracle_label,
        "the oracle resumes its own backup"
    );

    // ── compare the resume log lines for the files both runs share ──
    let our_log = read_log(&root, "our");
    let oracle_log = read_log(&root, "oracle");
    assert!(
        our_log.contains("resumable backup") && our_log.contains("will resume"),
        "our resume must be logged"
    );
    assert!(
        oracle_log.contains("resumable backup") && oracle_log.contains("will resume"),
        "the oracle's resume must be logged"
    );

    let ours = normalize(&our_log, &root);
    let theirs = normalize(&oracle_log, &root);
    let common: Vec<&String> = ours
        .keys()
        .filter(|key| theirs.contains_key(*key))
        .collect();
    assert!(
        common.len() > 100,
        "the two runs must share most resumed files, got {}",
        common.len()
    );
    for key in &common {
        assert_eq!(
            ours.get(*key),
            theirs.get(*key),
            "log line for '{key}' must match the oracle's"
        );
    }
    assert_eq!(
        resume_reasons(&our_log),
        resume_reasons(&oracle_log),
        "the set of removal reasons must match the oracle's"
    );
    assert_eq!(
        ours.get("resume-warning"),
        theirs.get("resume-warning"),
        "the resume warning must match the oracle's"
    );

    // ── cross restore: each binary restores the other's resumed backup ──
    let oracle_of_ours = root.join("oracle-of-ours");
    std::fs::create_dir_all(&oracle_of_ours).expect("restore dir");
    let restore = Command::new(ORACLE)
        .args([
            "--stanza",
            STANZA,
            "--repo1-path",
            our_repo.to_str().unwrap(),
            "--pg1-path",
            oracle_of_ours.to_str().unwrap(),
            "--log-level-console=off",
            "--type=none",
            "--set",
            &our_resumed_label,
            "--allow-root",
            "restore",
        ])
        .output()
        .expect("oracle restore");
    assert!(
        restore.status.success(),
        "the reference binary must restore our resumed backup: {}",
        String::from_utf8_lossy(&restore.stderr)
    );
    assert!(oracle_of_ours.join("PG_VERSION").exists());

    let ours_of_oracle = root.join("ours-of-oracle");
    std::fs::create_dir_all(&ours_of_oracle).expect("restore dir");
    restore_from_repo(
        oracle_repo.to_str().unwrap(),
        STANZA,
        &oracle_resumed_label,
        ours_of_oracle.to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("we must restore the oracle's resumed backup");
    assert!(ours_of_oracle.join("PG_VERSION").exists());

    let _ = std::fs::remove_dir_all(&root);
}
