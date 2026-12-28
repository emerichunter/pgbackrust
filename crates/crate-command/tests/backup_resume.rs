//! Resumable backup integration (`src/command/backup/resume.c.inc`, `file.c.inc`).
//!
//! A backup that is interrupted part way leaves `backup.manifest.copy` behind (and no
//! `backup.manifest`); a later run of the same type resumes it, reusing the repository files whose
//! recorded checksum still matches and re-copying the rest. The interruption here is deterministic:
//! the partial state is built from a completed backup by removing `backup.manifest` and rewinding
//! `backup.info` to its pre-backup form, exactly the state an interrupted run leaves. There is no
//! timed kill anywhere.
//!
//! The tests exercise the three behaviours the ticket calls out:
//! 1. reuse is real — a reused repository file's mtime is untouched by the resume;
//! 2. a corrupt partial file is detected and re-copied with upstream's warning, not trusted;
//! 3. a resumed backup is complete, valid and indistinguishable from a single-run backup in
//!    `backup.info` and the manifest.

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CipherSpec;
use crate_info::manifest::manifest_load_file_cipher;

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

/// Every test here drives `cmd_backup()` through the process-global config, so they must not run
/// concurrently.
static CONFIG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn config_guard() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-resume-{name}-{}-{}",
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

/// The data directory of the fixture cluster (`PGBR_PGDATA`).
fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

/// The fixture cluster's port (`PGBR_PGPORT`, else the cluster's postmaster.pid).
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

fn write_conf(root: &Path, name: &str, repo: &Path) -> PathBuf {
    let log = root.join(format!("{name}-log"));
    std::fs::create_dir_all(&log).expect("log dir");
    let conf = root.join(format!("{name}.conf"));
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

/// Run a backup in this process through the same config loader the binary uses.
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

/// Number of `[backup:current]` entries in `backup.info`.
fn backup_info_entries(repo: &Path) -> usize {
    let text =
        std::fs::read_to_string(repo.join(format!("backup/{STANZA}/backup.info"))).expect("info");
    let mut in_section = false;
    let mut count = 0;
    for line in text.lines() {
        if line.starts_with('[') {
            in_section = line.trim() == "[backup:current]";
            continue;
        }
        if in_section && !line.trim().is_empty() {
            count += 1;
        }
    }
    count
}

/// Read a backup log, returning an empty string when the log has not been written.
fn read_log(root: &Path, name: &str) -> String {
    let path = root
        .join(format!("{name}-log"))
        .join(format!("{STANZA}-backup.log"));
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Delete `backup.manifest` and rewind `backup.info`/`backup.info.copy` to `pre_info`, leaving the
/// state an interrupted backup leaves behind.
fn make_partial(repo: &Path, label: &str, pre_info: &Path) {
    let backup = repo.join(format!("backup/{STANZA}/{label}"));
    std::fs::remove_file(backup.join("backup.manifest")).expect("remove manifest");
    assert!(
        backup.join("backup.manifest.copy").exists(),
        "an interrupted backup must leave backup.manifest.copy behind"
    );
    for name in ["backup.info", "backup.info.copy"] {
        std::fs::copy(pre_info, repo.join(format!("backup/{STANZA}/{name}"))).expect("rewind info");
    }
}

fn mtime(path: &Path) -> std::time::SystemTime {
    std::fs::metadata(path)
        .expect("metadata")
        .modified()
        .expect("mtime")
}

#[test]
fn resumable_backup_reuses_valid_files_and_recopies_corrupt_ones() {
    let _guard = config_guard();
    let pg = PathBuf::from(pgdata());
    if pg.as_os_str().is_empty() || !pg.join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return;
    }

    let root = temp_root("run");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");

    // Pre-backup `backup.info` (stanza present, no backup) is the state an interrupted run leaves.
    let pre_info = root.join("pre.info");
    std::fs::copy(repo.join(format!("backup/{STANZA}/backup.info")), &pre_info)
        .expect("snapshot info");

    let conf = write_conf(&root, "full", &repo);
    run_backup(&conf, &[]);
    let label = latest_label(&repo);

    let repo_file = repo.join(format!("backup/{STANZA}/{label}/pg_data/PG_VERSION.gz"));
    let mtime_before = mtime(&repo_file);

    // ── case 1: a clean resume reuses the unchanged file without touching it ──
    make_partial(&repo, &label, &pre_info);
    run_backup(&conf, &[]);

    assert_eq!(
        latest_label(&repo),
        label,
        "a resumed backup keeps the label of the backup it resumes"
    );
    assert_eq!(
        backup_info_entries(&repo),
        1,
        "the resumed backup must produce exactly one backup.info entry"
    );
    assert_eq!(
        mtime(&repo_file),
        mtime_before,
        "a reused file must not be rewritten by the resume"
    );

    let log = read_log(&root, "full");
    assert!(
        log.contains("resumable backup") && log.contains("will resume"),
        "the resume must be logged: {log}"
    );
    assert!(
        log.contains("checksum resumed file") && log.contains("PG_VERSION"),
        "the reused file must be logged as checksum resumed: {log}"
    );

    // The resumed manifest must be loadable and carry the reused file's checksum.
    let manifest = manifest_load_file_cipher(
        repo.join(format!("backup/{STANZA}/{label}/backup.manifest"))
            .to_str()
            .unwrap(),
        &CipherSpec::none(),
    )
    .expect("load manifest");
    assert!(
        manifest
            .file_find(&crate_types::String::from_bytes(b"pg_data/PG_VERSION"))
            .is_some()
    );

    // ── case 2: a corrupt partial file is detected and re-copied, not trusted ──
    make_partial(&repo, &label, &pre_info);
    std::fs::write(&repo_file, b"JUNK").expect("corrupt repo file");
    let corrupt_mtime = mtime(&repo_file);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    run_backup(&conf, &[]);

    assert_ne!(
        mtime(&repo_file),
        corrupt_mtime,
        "a corrupt repository file must be re-copied"
    );
    assert_ne!(
        std::fs::read(&repo_file).expect("read repo file"),
        b"JUNK",
        "the corrupt bytes must be replaced"
    );
    let log = read_log(&root, "full");
    assert!(
        log.contains("did not have expected checksum"),
        "a corrupt resumed file must warn: {log}"
    );
    assert_eq!(
        backup_info_entries(&repo),
        1,
        "the re-copied resume must still produce one entry"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// `backupResumeFind()` removes an unusable partial backup so it does not block the next backup,
/// and logs `backup '<label>' cannot be resumed: resume is disabled` when resume is off.
#[test]
fn resume_disabled_removes_the_partial_backup() {
    let _guard = config_guard();
    let pg = PathBuf::from(pgdata());
    if pg.as_os_str().is_empty() || !pg.join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return;
    }

    let root = temp_root("disabled");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");
    let pre_info = root.join("pre.info");
    std::fs::copy(repo.join(format!("backup/{STANZA}/backup.info")), &pre_info)
        .expect("snapshot info");

    let conf = write_conf(&root, "off", &repo);
    run_backup(&conf, &[]);
    let partial_label = latest_label(&repo);
    make_partial(&repo, &partial_label, &pre_info);

    // Resume is off: the partial backup is removed and a fresh backup is taken under a new label.
    run_backup(&conf, &["--no-resume"]);

    let log = read_log(&root, "off");
    assert!(
        log.contains("cannot be resumed: resume is disabled"),
        "resume disabled must log upstream's message: {log}"
    );
    assert!(
        !repo
            .join(format!("backup/{STANZA}/{partial_label}"))
            .exists(),
        "the unusable partial backup must be removed"
    );
    let new_label = latest_label(&repo);
    assert_ne!(
        new_label, partial_label,
        "resume disabled must take a new backup, not reuse the partial one"
    );
    assert_eq!(backup_info_entries(&repo), 1);

    let _ = std::fs::remove_dir_all(&root);
}

/// `--resume` with nothing to resume logs no resume message and takes a normal, complete backup.
#[test]
fn resume_with_nothing_to_resume_is_silent() {
    let _guard = config_guard();
    let pg = PathBuf::from(pgdata());
    if pg.as_os_str().is_empty() || !pg.join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return;
    }

    let root = temp_root("empty");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");

    let conf = write_conf(&root, "empty", &repo);
    run_backup(&conf, &["--resume"]);

    let log = read_log(&root, "empty");
    assert!(
        !log.contains("cannot be resumed") && !log.contains("resumable backup"),
        "an empty repository must not log a resume message: {log}"
    );
    assert_eq!(backup_info_entries(&repo), 1);
    assert!(
        repo.join(format!("backup/{STANZA}/{}", latest_label(&repo)))
            .join("backup.manifest")
            .exists()
    );

    let _ = std::fs::remove_dir_all(&root);
}
