//! Oracle differential for `--repo-hardlink` (`src/command/backup/process.c.inc`).
//!
//! The reference binary writes a full + diff chain with `--repo-hardlink`; PgBackRust writes its own
//! diff on a copy of the same full. The `hardlink <file> to <reference>` log lines must agree, the
//! fallback (`repo-type=cifs`, which does not report the hard-link feature) must log the `reference`
//! lines instead, and each binary must restore the other's hard-linked backup to an identical tree.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or a live cluster is absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CipherSpec;
use crate_postgres::client::PgClient;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-hardlink-oracle-{name}-{}-{}",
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

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

/// The live cluster port: `PGBR_PGPORT`, else `PGBR_PGDATA/postmaster.pid`, else 5432.
fn live_port() -> u16 {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if let Ok(port) = port.parse() {
            return port;
        }
    }
    if let Ok(pgdata) = std::env::var("PGBR_PGDATA") {
        if let Some(port) = std::fs::read_to_string(format!("{pgdata}/postmaster.pid"))
            .ok()
            .and_then(|text| {
                text.lines()
                    .nth(3)
                    .and_then(|port| port.trim().parse::<u16>().ok())
            })
        {
            return port;
        }
    }
    5432
}

/// Discover the data directory and port of the live cluster, or skip.
fn discover_live() -> Option<(String, u16)> {
    let mut client = PgClient::connect_port(
        Path::new("/var/run/postgresql"),
        "postgres",
        &os_user(),
        live_port(),
    )
    .ok()?;
    let dir = client
        .simple_query("show data_directory")
        .ok()?
        .rows
        .first()?
        .first()?
        .clone();
    let port: u16 = client
        .simple_query("show port")
        .ok()?
        .rows
        .first()?
        .first()?
        .parse()
        .ok()?;
    Some((dir, port))
}

/// Copy a repository tree, preserving symlinks.
fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create copy dir");
    for entry in std::fs::read_dir(src).expect("read dir") {
        let entry = entry.expect("dir entry");
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let file_type = entry.file_type().expect("file type");
        if file_type.is_dir() {
            copy_dir(&from, &to);
        } else if file_type.is_symlink() {
            let target = std::fs::read_link(&from).expect("read link");
            std::os::unix::fs::symlink(target, &to).expect("create symlink");
        } else {
            std::fs::copy(&from, &to).expect("copy file");
        }
    }
}

fn write_conf(root: &Path, repo: &Path, log: &Path, live: &str, port: u16) -> PathBuf {
    std::fs::create_dir_all(log).expect("create log dir");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=detail\n\n\
             [{STANZA}]\npg1-path={live}\npg1-port={port}\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    conf
}

fn oracle(conf: &Path, args: &[&str]) {
    let output = Command::new(ORACLE)
        .arg(format!("--config={}", conf.display()))
        .arg(format!("--stanza={STANZA}"))
        .arg("--allow-root")
        .args(args)
        .output()
        .expect("run the reference binary");
    assert!(
        output.status.success(),
        "reference binary {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_ours(conf: &Path, backup_type: &str, extra: &[&str]) {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        format!("--type={backup_type}"),
        "--no-archive-check".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    cmd_backup().expect("our backup must succeed");
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join("backup/test/latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

/// Detail lines that begin with `prefix`, with the timestamp/pid prefix stripped.
fn detail_lines(log_dir: &Path, prefix: &str) -> Vec<String> {
    let log_file = log_dir.join(format!("{STANZA}-backup.log"));
    let text = std::fs::read_to_string(&log_file).expect("read log file");
    let mut lines: Vec<String> = text
        .lines()
        .filter_map(|line| {
            let idx = line.find("DETAIL: ")?;
            let rest = &line[idx + "DETAIL: ".len()..];
            rest.starts_with(prefix).then(|| rest.to_string())
        })
        .collect();
    lines.sort();
    lines
}

fn reset_log(log_dir: &Path) {
    let log_file = log_dir.join(format!("{STANZA}-backup.log"));
    let _ = std::fs::remove_file(&log_file);
}

/// The live cluster rewrites a few files between the two diffs — a checkpoint writes the
/// replication-origin checkpoint and the stats collector its temporary files — so one binary can
/// reference a file the other had to re-copy. Those files are not part of the behaviour under test
/// and are excluded, but the bulk of the reference set (thousands of files) is still compared.
fn without_volatile_files(lines: Vec<String>) -> Vec<String> {
    const VOLATILE: &[&str] = &[
        "pg_data/pg_logical/",
        "pg_data/pg_stat_tmp/",
        "pg_data/pg_stat/",
        "pg_data/postmaster.pid",
    ];
    lines
        .into_iter()
        .filter(|line| {
            let name = line
                .split_once(' ')
                .map(|(_, rest)| rest)
                .unwrap_or(line.as_str());
            !VOLATILE.iter().any(|prefix| name.starts_with(prefix))
        })
        .collect()
}

fn oracle_restore(repo: &Path, dir: &Path, label: &str) {
    std::fs::create_dir_all(dir).expect("create restore dir");
    let output = Command::new(ORACLE)
        .arg("--stanza")
        .arg(STANZA)
        .arg("--repo1-path")
        .arg(repo)
        .arg("--pg1-path")
        .arg(dir)
        .arg("--log-level-console=off")
        .arg("--type=none")
        .arg("--set")
        .arg(label)
        .arg("--allow-root")
        .arg("restore")
        .output()
        .expect("run oracle restore");
    assert!(
        output.status.success(),
        "the reference binary could not restore {label}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn our_restore(repo: &Path, dir: &Path, label: &str) {
    std::fs::create_dir_all(dir).expect("create restore dir");
    restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        label,
        dir.to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("our restore must succeed");
}

/// Compare two restored trees, ignoring the files both backing-up and restoring leave to PostgreSQL.
fn assert_trees_equal(left: &Path, right: &Path) {
    let output = Command::new("diff")
        .arg("-r")
        .arg("--no-dereference")
        .args(["-x", "postgresql.auto.conf"])
        .args(["-x", "recovery.signal"])
        .args(["-x", "standby.signal"])
        .args(["-x", "recovery.conf"])
        .arg(left)
        .arg(right)
        .output()
        .expect("run diff");
    assert!(
        output.status.success(),
        "the restored trees differ:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn hardlink_differential_against_the_oracle() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the hardlink oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let Some((live, port)) = discover_live() else {
        panic!("PGBR_VERIFY_ORACLE is set but no live PostgreSQL cluster is reachable");
    };

    let root = temp_root("diff");
    let oracle_repo = root.join("oracle-repo");
    let our_repo = root.join("our-repo");
    let cifs_oracle_repo = root.join("cifs-oracle-repo");
    let cifs_our_repo = root.join("cifs-our-repo");
    let oracle_log = root.join("oracle-log");
    let our_log = root.join("our-log");
    let cifs_oracle_log = root.join("cifs-oracle-log");
    let cifs_our_log = root.join("cifs-our-log");
    std::fs::create_dir_all(&oracle_repo).expect("oracle repo dir");

    // ── the oracle writes the full + a hard-linked diff ─────────────────
    let control = pg_control_from_path(&live).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        oracle_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");

    let oracle_conf = write_conf(&root, &oracle_repo, &oracle_log, &live, port);
    reset_log(&oracle_log);
    oracle(
        &oracle_conf,
        &["backup", "--type=full", "--no-archive-check"],
    );
    let full_label = latest_label(&oracle_repo);

    reset_log(&oracle_log);
    oracle(
        &oracle_conf,
        &[
            "backup",
            "--type=diff",
            "--no-archive-check",
            "--repo1-hardlink=y",
        ],
    );
    let oracle_diff_label = latest_label(&oracle_repo);
    let oracle_hardlinks = without_volatile_files(detail_lines(&oracle_log, "hardlink "));
    assert!(
        oracle_hardlinks.len() > 1000,
        "the oracle diff must have logged a large hardlink set, got {}",
        oracle_hardlinks.len()
    );

    // ── PgBackRust writes its own diff on a copy of the same full ────────
    copy_dir(&oracle_repo, &our_repo);
    let our_conf = write_conf(&root, &our_repo, &our_log, &live, port);
    reset_log(&our_log);
    run_ours(&our_conf, "diff", &["--repo1-hardlink=y"]);
    let our_diff_label = latest_label(&our_repo);
    let our_hardlinks = without_volatile_files(detail_lines(&our_log, "hardlink "));
    assert_eq!(
        our_hardlinks, oracle_hardlinks,
        "PgBackRust's hardlink log lines must match the oracle's"
    );
    assert!(
        our_diff_label != oracle_diff_label,
        "each binary writes its own diff label"
    );

    // ── both restore each other's hard-linked backup ────────────────────
    let ours_of_ours = root.join("ours-of-ours");
    let oracle_of_ours = root.join("oracle-of-ours");
    our_restore(&our_repo, &ours_of_ours, &our_diff_label);
    oracle_restore(&our_repo, &oracle_of_ours, &our_diff_label);
    assert_trees_equal(&ours_of_ours, &oracle_of_ours);

    let ours_of_oracle = root.join("ours-of-oracle");
    let oracle_of_oracle = root.join("oracle-of-oracle");
    our_restore(&oracle_repo, &ours_of_oracle, &oracle_diff_label);
    oracle_restore(&oracle_repo, &oracle_of_oracle, &oracle_diff_label);
    assert_trees_equal(&ours_of_oracle, &oracle_of_oracle);

    // ── the cifs fallback: no hard links, the reference line is logged ──
    copy_dir(&oracle_repo, &cifs_oracle_repo);
    copy_dir(&oracle_repo, &cifs_our_repo);

    let cifs_oracle_conf = write_conf(&root, &cifs_oracle_repo, &cifs_oracle_log, &live, port);
    reset_log(&cifs_oracle_log);
    oracle(
        &cifs_oracle_conf,
        &[
            "backup",
            "--type=diff",
            "--no-archive-check",
            "--repo1-type=cifs",
            "--repo1-hardlink=y",
        ],
    );
    let cifs_oracle_references =
        without_volatile_files(detail_lines(&cifs_oracle_log, "reference "));
    assert!(
        cifs_oracle_references.len() > 1000,
        "the cifs oracle diff must have logged a large reference set, got {}",
        cifs_oracle_references.len()
    );
    assert!(
        detail_lines(&cifs_oracle_log, "hardlink ").is_empty(),
        "a cifs repository must not hard-link"
    );

    let cifs_our_conf = write_conf(&root, &cifs_our_repo, &cifs_our_log, &live, port);
    reset_log(&cifs_our_log);
    run_ours(
        &cifs_our_conf,
        "diff",
        &["--repo1-type=cifs", "--repo1-hardlink=y"],
    );
    let cifs_our_references = without_volatile_files(detail_lines(&cifs_our_log, "reference "));
    assert!(
        detail_lines(&cifs_our_log, "hardlink ").is_empty(),
        "PgBackRust must not hard-link on a cifs repository"
    );

    assert_eq!(
        cifs_our_references, cifs_oracle_references,
        "the fallback reference lines must match the oracle's"
    );
    assert!(
        oracle_hardlinks
            .iter()
            .all(|line| line.ends_with(&format!(" to {full_label}"))),
        "every hardlink must point at the full backup {full_label}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
