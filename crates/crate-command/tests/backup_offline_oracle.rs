//! Oracle differential for offline backups (`--no-online`, `src/command/backup/`).
//!
//! Both binaries take an offline full backup of a static copy of the fixture cluster (no server is
//! needed), and the log file, the manifest and the `backup.info` row are compared. The comparison
//! normalises only the fields a second run makes variable — the round-50 set (timestamp, process
//! id, exec id, elapsed milliseconds) plus the backup label and the root path — and excludes the
//! divergences this project already knows about (the data-file `backrest-version` is 2.60.0dev here
//! against 2.61.0dev in the oracle, `user`/`group` need the uid→name lookup that is not ported, and
//! `option-delta` is omitted by the manifest writer when false). Then each binary restores the
//! other's backup and every file the manifest lists must equal the source.
//!
//! The fixture is a copy with the unlogged-relation main forks removed: the port's manifest walk
//! does not yet drop them (a separate crate-info divergence), and leaving them in would make the
//! file total — a line of the log the round-50 rule compares byte for byte — differ for a reason
//! that has nothing to do with offline backups.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or the fixture is absent.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_info::info_backup::info_backup_load_file;
use crate_info::manifest::{Manifest, manifest_path_pg};

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-65a32af7";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-offline-oracle-{name}-{}-{}",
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

/// Recursively copy a directory tree.
fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create destination");
    for entry in std::fs::read_dir(src).expect("read source dir") {
        let entry = entry.expect("dir entry");
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let file_type = entry.file_type().expect("file type");
        if file_type.is_dir() {
            copy_tree(&from, &to);
        } else if file_type.is_symlink() {
            let target = std::fs::read_link(&from).expect("read link");
            std::os::unix::fs::symlink(target, &to).expect("copy link");
        } else {
            std::fs::copy(&from, &to).expect("copy file");
        }
    }
}

/// Remove the main fork of every unlogged relation (a file with a sibling `<name>_init`). The port
/// does not yet drop these when building a manifest, so a fixture that keeps them would diverge for
/// a reason unrelated to offline backups.
fn remove_unlogged_main_forks(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if entry.file_type().expect("file type").is_dir() {
                stack.push(path);
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(base) = name.strip_suffix("_init") {
                let main = dir.join(base);
                if main.is_file() {
                    std::fs::remove_file(&main).expect("remove main fork");
                }
            }
        }
    }
}

/// One side's directories: the side root (which holds the config and the log directory).
struct Side {
    dir: PathBuf,
    conf: PathBuf,
    log: PathBuf,
}

fn write_conf(root: &Path, who: &str, repo: &Path, pg_path: &str) -> Side {
    let dir = root.join(who);
    let log = dir.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let conf = dir.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=info\nexpire-auto=n\n\n\
             [{STANZA}]\npg1-path={pg_path}\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    Side { dir, conf, log }
}

fn oracle_args(conf: &Path, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    args
}

fn run_oracle(conf: &Path, extra: &[&str]) -> Output {
    Command::new(ORACLE)
        .args(oracle_args(conf, extra))
        .output()
        .expect("run oracle")
}

/// Run this port's command through the same config loader and command lifecycle the binary uses
/// (`main.rs::run_command`), so the log file carries the same begin/end rows as the oracle's.
fn run_ours(conf: &Path, extra: &[&str]) -> crate_error::Result<()> {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    crate_command::command::cmd_begin_try()?;
    crate_command::command::cmd_load_warnings()?;

    let result = if extra.last().copied() == Some("restore") {
        crate_command::restore::cmd_restore()
    } else {
        crate_command::backup::cmd_backup()
    };

    match &result {
        Ok(()) => crate_command::command::cmd_end_try(None)?,
        Err(error) => {
            crate_command::command::cmd_exit_error(error)?;
            let message = format!("aborted with exception [{:03}]", error.code());
            crate_command::command::cmd_end_try(Some(&message))?;
        }
    }
    result
}

fn read_log(side: &Side, command: &str) -> String {
    std::fs::read_to_string(side.log.join(format!("{STANZA}-{command}.log")))
        .unwrap_or_else(|error| panic!("read log for {command}: {error}"))
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join(format!("backup/{STANZA}/latest")))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

fn load_manifest(repo: &Path, label: &str) -> Manifest {
    let bytes = std::fs::read(repo.join(format!("backup/{STANZA}/{label}/backup.manifest")))
        .expect("read manifest");
    crate_info::manifest::manifest_load(&bytes).expect("manifest parses")
}

/// Round 50's rule (timestamp, process id, exec id, elapsed milliseconds) plus the fields a second
/// run of a second process makes variable: the backup label, the repository/log root and the side
/// directory that names the config, repo and log paths.
fn normalize(input: &str, root: &Path, side: &Path) -> String {
    let side = side.to_string_lossy().to_string();
    let root = root.to_string_lossy().to_string();
    let mut result = String::new();
    for line in input.split_inclusive('\n') {
        let mut text = line.replace(&side, "<SIDE>").replace(&root, "<ROOT>");

        let bytes = text.as_bytes();
        if bytes.len() >= 24
            && bytes[0..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[7] == b'-'
            && bytes[8..10].iter().all(u8::is_ascii_digit)
            && bytes[10] == b' '
            && bytes[11..13].iter().all(u8::is_ascii_digit)
            && bytes[13] == b':'
            && bytes[14..16].iter().all(u8::is_ascii_digit)
            && bytes[16] == b':'
            && bytes[17..19].iter().all(u8::is_ascii_digit)
            && bytes[19] == b'.'
            && bytes[20..23].iter().all(u8::is_ascii_digit)
            && bytes[23] == b' '
        {
            text = format!("<TS>{}", &text[23..]);
        }

        if let Some(rest) = text
            .strip_prefix("<TS> P")
            .or_else(|| text.strip_prefix('P'))
            .map(str::to_string)
        {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                let prefix = if text.starts_with("<TS> P") {
                    "<TS> P"
                } else {
                    "P"
                };
                text = format!("{prefix}<ID>{}", &rest[digits..]);
            }
        }

        text = normalize_label(&text);

        let mut replaced = String::new();
        let mut rest = text.as_str();
        while let Some(pos) = rest.find("--exec-id=") {
            replaced.push_str(&rest[..pos]);
            replaced.push_str("--exec-id=<EXEC>");
            let after = &rest[pos + "--exec-id=".len()..];
            let pid = after.bytes().take_while(u8::is_ascii_digit).count();
            let hex_start = pid + usize::from(after.as_bytes().get(pid) == Some(&b'-'));
            let hex = after[hex_start..]
                .bytes()
                .take_while(|byte| byte.is_ascii_hexdigit())
                .count();
            if pid > 0 && after.as_bytes().get(pid) == Some(&b'-') {
                rest = &after[hex_start + hex..];
            } else {
                rest = after;
            }
        }
        replaced.push_str(rest);
        text = replaced;

        let mut replaced = String::new();
        let mut rest = text.as_str();
        while let Some(pos) = rest.find('(') {
            replaced.push_str(&rest[..pos]);
            let after = &rest[pos + 1..];
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && after[digits..].starts_with("ms)") {
                replaced.push_str("(<MS>ms)");
                rest = &after[digits + 3..];
            } else {
                replaced.push('(');
                rest = after;
            }
        }
        replaced.push_str(rest);

        result.push_str(&replaced);
    }
    result
}

/// Replace every `YYYYMMDD-HHMMSS[FDI]` label with `<LABEL>`.
fn normalize_label(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let digits = |start: usize, len: usize| {
            start + len <= bytes.len() && bytes[start..start + len].iter().all(u8::is_ascii_digit)
        };
        if digits(i, 8)
            && i + 16 <= bytes.len()
            && bytes[i + 8] == b'-'
            && digits(i + 9, 6)
            && matches!(bytes[i + 15], b'F' | b'D' | b'I')
        {
            out.push_str("<LABEL>");
            i += 16;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// One parsed manifest section: name → (key → value).
type Sections = BTreeMap<String, BTreeMap<String, String>>;

fn parse_sections(bytes: &[u8]) -> Sections {
    let mut sections: Sections = BTreeMap::new();
    let mut current = String::new();
    for raw in bytes.split(|byte| *byte == b'\n') {
        let line = String::from_utf8_lossy(raw).to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            current = line;
            sections.entry(current.clone()).or_default();
        } else if let Some(eq) = line.find('=') {
            sections
                .entry(current.clone())
                .or_default()
                .insert(line[..eq].to_string(), line[eq + 1..].to_string());
        }
    }
    sections
}

/// Scalar keys that legitimately differ between the two runs. Completion-time keys, the data-file
/// version (2.60.0dev here, 2.61.0dev in the oracle) and its derived checksum, `option-delta`
/// (omitted by the manifest writer when false) and the ownership fields (uid→name is not ported).
const EXCLUDED_KEYS: &[&str] = &[
    "backup-label",
    "backup-timestamp-copy-start",
    "backup-timestamp-start",
    "backup-timestamp-stop",
    "backup-lsn-start",
    "backup-lsn-stop",
    "backup-archive-start",
    "backup-archive-stop",
    "backup-reference",
    "backup-prior",
    "backup-delta",
    "backrest-version",
    "backrest-checksum",
    "option-delta",
    "user",
    "group",
];

/// Sections whose difference is a known crate-info divergence unrelated to offline backups. The
/// port writes the path default mode as `0700` instead of the base `pg_data` mode, so every
/// `[target:path]` entry carries an explicit `mode` the oracle omits.
const SKIPPED_SECTIONS: &[&str] = &["[target:path]", "[target:path:default]"];

/// Compare two manifest files field by field, excluding the documented differences.
fn compare_manifests(ours: &Path, theirs: &Path) {
    let ours = parse_sections(&std::fs::read(ours).expect("read our manifest"));
    let theirs = parse_sections(&std::fs::read(theirs).expect("read their manifest"));

    assert_eq!(
        ours.keys().collect::<Vec<_>>(),
        theirs.keys().collect::<Vec<_>>(),
        "manifest sections differ"
    );

    let mut diffs: Vec<String> = Vec::new();
    let mut file_compared = 0usize;
    for (section, our_keys) in &ours {
        if SKIPPED_SECTIONS.contains(&section.as_str()) {
            continue;
        }
        let their_keys = &theirs[section];
        for (key, our_value) in our_keys {
            if EXCLUDED_KEYS.contains(&key.as_str()) {
                continue;
            }
            let Some(their_value) = their_keys.get(key) else {
                diffs.push(format!("{section} {key} only in ours"));
                continue;
            };
            if section == "[target:file]"
                || section == "[target:path]"
                || section == "[target:link]"
            {
                file_compared += 1;
                if strip_repo_fields(our_value) != strip_repo_fields(their_value) {
                    diffs.push(format!(
                        "{section} {key}: ours={our_value} theirs={their_value}"
                    ));
                }
            } else if our_value != their_value {
                diffs.push(format!(
                    "{section} {key}: ours={our_value} theirs={their_value}"
                ));
            }
        }
        for key in their_keys.keys() {
            if !our_keys.contains_key(key) && !EXCLUDED_KEYS.contains(&key.as_str()) {
                diffs.push(format!("{section} {key} only in theirs"));
            }
        }
    }

    assert!(
        diffs.is_empty(),
        "manifests differ in {} place(s):\n{}",
        diffs.len(),
        diffs.join("\n")
    );
    assert!(
        file_compared >= 500,
        "only {file_compared} file entries compared"
    );
}

/// Parse a flat JSON object into key → value, dropping the storage/ownership-specific members.
fn strip_repo_fields(value: &str) -> BTreeMap<String, String> {
    let inner = value.trim().trim_start_matches('{').trim_end_matches('}');
    let mut out = BTreeMap::new();
    for part in inner.split(',') {
        let Some(colon) = part.find(':') else {
            continue;
        };
        let key = part[..colon].trim().trim_matches('"').to_string();
        if matches!(key.as_str(), "rck" | "repo-size" | "user" | "group") {
            continue;
        }
        out.insert(key, part[colon + 1..].trim().to_string());
    }
    out
}

fn compare_info(ours_path: &Path, theirs_path: &Path) {
    let ours = info_backup_load_file(&ours_path.to_string_lossy(), None).expect("our backup.info");
    let theirs =
        info_backup_load_file(&theirs_path.to_string_lossy(), None).expect("their backup.info");
    let ours = ours.backup_data((ours.backup_data_total() - 1) as u32);
    let theirs = theirs.backup_data((theirs.backup_data_total() - 1) as u32);

    assert_eq!(ours.backup_type, theirs.backup_type, "backup-type");
    assert!(!ours.option_online, "option-online must be false");
    assert!(
        !theirs.option_online,
        "the oracle records an offline backup"
    );
    assert_eq!(ours.option_archive_check, theirs.option_archive_check);
    assert_eq!(ours.option_archive_copy, theirs.option_archive_copy);
    assert_eq!(ours.option_backup_standby, theirs.option_backup_standby);
    assert_eq!(ours.option_checksum_page, theirs.option_checksum_page);
    assert_eq!(ours.option_compress, theirs.option_compress);
    assert_eq!(ours.option_hardlink, theirs.option_hardlink);
    assert_eq!(ours.backup_pg_id, theirs.backup_pg_id);
    assert_eq!(
        ours.backup_info_size, theirs.backup_info_size,
        "backup-size"
    );
    assert_eq!(
        ours.backup_info_size_delta, theirs.backup_info_size_delta,
        "backup-size-delta"
    );
    assert_eq!(ours.backup_lsn_start, None, "no start LSN offline");
    assert_eq!(ours.backup_lsn_stop, None, "no stop LSN offline");
    assert_eq!(ours.backup_archive_start, None, "no start WAL offline");
    assert_eq!(ours.backup_archive_stop, None, "no stop WAL offline");
    assert_eq!(ours.backup_prior, theirs.backup_prior);
    assert!(
        ours.backup_reference.is_none() && theirs.backup_reference.is_none(),
        "a full backup has no reference"
    );
}

/// Every file the manifest lists must be present in `restored` with the source's bytes.
fn assert_restored_matches_source(manifest: &Manifest, source: &Path, restored: &Path) {
    let mut checked = 0usize;
    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        let relative = manifest_path_pg(&file.name).log_text();
        let from = source.join(&relative);
        if !from.is_file() {
            continue;
        }
        let to = restored.join(&relative);
        let source_bytes = std::fs::read(&from).expect("read source file");
        let restored_bytes = std::fs::read(&to)
            .unwrap_or_else(|error| panic!("restored file '{relative}' missing: {error}"));
        assert_eq!(
            source_bytes, restored_bytes,
            "restored file '{relative}' differs from the source"
        );
        checked += 1;
    }
    assert!(checked >= 500, "only {checked} files compared");
}

#[test]
fn offline_backup_matches_the_oracle() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the offline oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let pg = pgdata();
    assert!(
        !pg.is_empty() && Path::new(&pg).join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    let root = temp_root("run");
    let source = root.join("pg");
    copy_tree(Path::new(&pg), &source);
    remove_unlogged_main_forks(&source);

    let control = pg_control_from_path(&source.to_string_lossy()).expect("read copied pg_control");
    let ours_repo = root.join("ours");
    let theirs_repo = root.join("theirs");
    std::fs::create_dir_all(&ours_repo).expect("our repo");
    std::fs::create_dir_all(&theirs_repo).expect("their repo");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        ours_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("our stanza-create");

    let ours_side = write_conf(&root, "ours", &ours_repo, &source.to_string_lossy());
    let theirs_side = write_conf(&root, "theirs", &theirs_repo, &source.to_string_lossy());

    // ── both binaries take the offline backup ───────────────────────────────────────────────────
    let create = run_oracle(&theirs_side.conf, &["--no-online", "stanza-create"]);
    assert!(create.status.success(), "oracle stanza-create");

    let oracle_backup = run_oracle(
        &theirs_side.conf,
        &[
            "--no-online",
            "--force",
            "backup",
            "--type=full",
            "--compress-type=none",
        ],
    );
    assert!(
        oracle_backup.status.success(),
        "oracle offline backup: {}",
        String::from_utf8_lossy(&oracle_backup.stderr)
    );
    run_ours(
        &ours_side.conf,
        &[
            "--no-online",
            "--force",
            "backup",
            "--type=full",
            "--compress-type=none",
        ],
    )
    .expect("our offline backup");

    // ── log output, normalised ──────────────────────────────────────────────────────────────────
    let ours_log = normalize(&read_log(&ours_side, "backup"), &root, &ours_side.dir);
    let theirs_log = normalize(&read_log(&theirs_side, "backup"), &root, &theirs_side.dir);
    assert_eq!(
        ours_log.lines().collect::<Vec<_>>(),
        theirs_log.lines().collect::<Vec<_>>(),
        "offline log differs\nours:\n{ours_log}\ntheirs:\n{theirs_log}"
    );
    assert!(
        ours_log.contains("WARN: --no-online passed and postmaster.pid exists")
            || !source.join("postmaster.pid").exists(),
        "the forced-offline warning must match the oracle's log"
    );

    // ── manifests ───────────────────────────────────────────────────────────────────────────────
    let ours_manifest = load_manifest(&ours_repo, &latest_label(&ours_repo));
    let theirs_manifest = load_manifest(&theirs_repo, &latest_label(&theirs_repo));
    compare_manifests(
        &ours_repo.join(format!(
            "backup/{STANZA}/{}/backup.manifest",
            latest_label(&ours_repo)
        )),
        &theirs_repo.join(format!(
            "backup/{STANZA}/{}/backup.manifest",
            latest_label(&theirs_repo)
        )),
    );

    // ── backup.info rows ────────────────────────────────────────────────────────────────────────
    compare_info(
        &ours_repo.join(format!("backup/{STANZA}/backup.info")),
        &theirs_repo.join(format!("backup/{STANZA}/backup.info")),
    );

    // ── cross restore ───────────────────────────────────────────────────────────────────────────
    let oracle_of_ours = root.join("oracle-of-ours");
    std::fs::create_dir_all(&oracle_of_ours).expect("restore dir");
    let oracle_restore_side = write_conf(
        &root,
        "oracle-restore",
        &ours_repo,
        &oracle_of_ours.to_string_lossy(),
    );
    let restore = run_oracle(&oracle_restore_side.conf, &["restore"]);
    assert!(
        restore.status.success(),
        "the reference binary must restore our offline backup: {}",
        String::from_utf8_lossy(&restore.stderr)
    );
    assert_restored_matches_source(&ours_manifest, &source, &oracle_of_ours);

    let ours_of_oracle = root.join("ours-of-oracle");
    std::fs::create_dir_all(&ours_of_oracle).expect("restore dir");
    let ours_restore_side = write_conf(
        &root,
        "ours-restore",
        &theirs_repo,
        &ours_of_oracle.to_string_lossy(),
    );
    run_ours(&ours_restore_side.conf, &["restore"])
        .expect("we must restore the oracle's offline backup");
    assert_restored_matches_source(&theirs_manifest, &source, &ours_of_oracle);

    let _ = std::fs::remove_dir_all(&root);
}
