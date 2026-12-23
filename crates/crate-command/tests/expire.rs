//! Integration tests for the `expire` command (`src/command/expire/expire.c`).
//!
//! A repository is built by hand with a `backup.info` that lists several backups and with a
//! directory (and `backup.manifest`) per backup on disk, so expiration can be checked on both the
//! info file and the filesystem. The command is then driven through the real config loader.

use std::path::{Path, PathBuf};

use crate_command::expire::cmd_expire;
use crate_config::load::cfg_load;
use crate_crypto::spec::CipherSpec;
use crate_info::info_backup::{
    BackupType, InfoBackup, InfoBackupData, info_backup_load_file, info_backup_save_file,
};
use crate_types::String as PgString;

const STANZA: &str = "test";
const PG_VERSION: u32 = 160000;
const PG_CATALOG_VERSION: u32 = 202307071;
const PG_SYSTEM_ID: u64 = 7_291_000_000_000_000_001;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-expire-{name}-{}-{}",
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

fn backup_dir(repo: &Path) -> PathBuf {
    repo.join("backup").join(STANZA)
}

fn backup_data(
    label: &str,
    backup_type: BackupType,
    prior: Option<&str>,
    pg_id: u32,
    ts_start: i64,
    ts_stop: i64,
) -> InfoBackupData {
    InfoBackupData {
        backup_label: PgString::from_bytes(label.as_bytes()),
        backrest_format: 5,
        backrest_version: PgString::from_bytes(b"2.60.0"),
        backup_annotation: None,
        backup_archive_start: None,
        backup_archive_stop: None,
        backup_info_repo_size: 0,
        backup_info_repo_size_delta: 0,
        backup_info_repo_size_map: None,
        backup_info_repo_size_map_delta: None,
        backup_info_size: 0,
        backup_info_size_delta: 0,
        backup_lsn_start: None,
        backup_lsn_stop: None,
        backup_pg_id: pg_id,
        backup_prior: prior.map(|value| PgString::from_bytes(value.as_bytes())),
        backup_reference: None,
        backup_timestamp_start: ts_start,
        backup_timestamp_stop: ts_stop,
        backup_type,
        backup_error: Some(false),
        option_archive_check: false,
        option_archive_copy: false,
        option_backup_standby: false,
        option_checksum_page: false,
        option_compress: true,
        option_hardlink: false,
        option_online: false,
    }
}

/// Write `backup.info` (and its `.copy`) and create a directory with a manifest for every backup.
fn build_repo(root: &Path, backups: &[InfoBackupData]) -> PathBuf {
    let repo = root.join("repo");
    let dir = backup_dir(&repo);
    std::fs::create_dir_all(&dir).expect("create backup dir");

    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 5, None);
    for backup in backups {
        info.data_add(backup);
    }
    info_backup_save_file(
        &mut info,
        dir.join("backup.info").to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("write backup.info");

    for backup in backups {
        let backup_path = dir.join(backup.backup_label.log_text());
        std::fs::create_dir_all(&backup_path).expect("create backup path");
        std::fs::write(backup_path.join("backup.manifest"), b"").expect("write manifest");
    }

    repo
}

fn load_expire_config(repo: &Path, log: &Path, extra: &[&str]) {
    let conf = log.parent().expect("log parent").join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-stderr=off\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");

    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    args.push("expire".to_string());
    cfg_load(&args);
}

/// The labels currently in `backup.info`.
fn labels(repo: &Path) -> Vec<std::string::String> {
    let info = info_backup_load_file(backup_dir(repo).join("backup.info").to_str().unwrap(), None)
        .expect("load backup.info");
    (0..info.backup_data_total())
        .map(|idx| info.backup_data(idx as u32).backup_label.log_text())
        .collect()
}

fn has_dir(repo: &Path, label: &str) -> bool {
    backup_dir(repo).join(label).is_dir()
}

/// Serialise the tests: `cfg_load` publishes a process-global configuration, so concurrent tests
/// would overwrite each other's options.
fn config_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ── Count-based retention ────────────────────────────────────────────────────────────────────────

#[test]
fn full_retention_expires_the_oldest_full_and_its_dependents() {
    let _guard = config_lock();
    let root = temp_root("full");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let d1 = "20240101-000000F_20240101-010000D";
    let f2 = "20240102-000000F";
    let f3 = "20240103-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data(f1, BackupType::Full, None, 1, 1_700_000_000, 1_700_000_100),
            backup_data(
                d1,
                BackupType::Diff,
                Some(f1),
                1,
                1_700_000_100,
                1_700_000_200,
            ),
            backup_data(f2, BackupType::Full, None, 1, 1_700_100_000, 1_700_100_100),
            backup_data(f3, BackupType::Full, None, 1, 1_700_200_000, 1_700_200_100),
        ],
    );

    load_expire_config(&repo, &log, &["--repo1-retention-full=2"]);
    cmd_expire().expect("expire");

    // F1 and its dependent D1 are gone; F2 and F3 remain.
    assert_eq!(labels(&repo), vec![f2.to_string(), f3.to_string()]);
    assert!(!has_dir(&repo, f1), "F1 directory must be removed");
    assert!(
        !has_dir(&repo, d1),
        "dependent D1 directory must be removed"
    );
    assert!(has_dir(&repo, f2));
    assert!(has_dir(&repo, f3));

    // The backup.info companions are rewritten too.
    assert!(backup_dir(&repo).join("backup.info.copy").exists());
}

#[test]
fn dry_run_removes_nothing() {
    let _guard = config_lock();
    let root = temp_root("dry");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data(f1, BackupType::Full, None, 1, 1_700_000_000, 1_700_000_100),
            backup_data(f2, BackupType::Full, None, 1, 1_700_100_000, 1_700_100_100),
        ],
    );

    load_expire_config(&repo, &log, &["--repo1-retention-full=1", "--dry-run"]);
    cmd_expire().expect("expire");

    assert_eq!(labels(&repo), vec![f1.to_string(), f2.to_string()]);
    assert!(has_dir(&repo, f1), "dry run must keep F1");
}

// ── Adhoc expiration ─────────────────────────────────────────────────────────────────────────────

#[test]
fn set_expires_a_backup_and_its_dependents() {
    let _guard = config_lock();
    let root = temp_root("adhoc");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let d1 = "20240101-000000F_20240101-010000D";
    let f2 = "20240102-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data(f1, BackupType::Full, None, 1, 1_700_000_000, 1_700_000_100),
            backup_data(
                d1,
                BackupType::Diff,
                Some(f1),
                1,
                1_700_000_100,
                1_700_000_200,
            ),
            backup_data(f2, BackupType::Full, None, 1, 1_700_100_000, 1_700_100_100),
        ],
    );

    load_expire_config(&repo, &log, &[&format!("--set={f1}")]);
    cmd_expire().expect("expire");

    assert_eq!(labels(&repo), vec![f2.to_string()]);
    assert!(!has_dir(&repo, f1));
    assert!(!has_dir(&repo, d1));
}

#[test]
fn the_latest_full_backup_cannot_be_expired_by_set() {
    let _guard = config_lock();
    let root = temp_root("latest");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let repo = build_repo(
        &root,
        &[backup_data(
            f1,
            BackupType::Full,
            None,
            1,
            1_700_000_000,
            1_700_000_100,
        )],
    );

    load_expire_config(&repo, &log, &[&format!("--set={f1}")]);
    let error = cmd_expire().expect_err("the only full backup cannot be expired");

    assert_eq!(error.name(), "command");
    assert!(
        error.message().contains("1 error(s)"),
        "{}",
        error.message()
    );
    assert!(has_dir(&repo, f1), "the backup must not be removed");
}

#[test]
fn oldest_expires_exactly_one_full_backup() {
    let _guard = config_lock();
    let root = temp_root("oldest");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let f3 = "20240103-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data(f1, BackupType::Full, None, 1, 1_700_000_000, 1_700_000_100),
            backup_data(f2, BackupType::Full, None, 1, 1_700_100_000, 1_700_100_100),
            backup_data(f3, BackupType::Full, None, 1, 1_700_200_000, 1_700_200_100),
        ],
    );

    load_expire_config(&repo, &log, &["--oldest"]);
    cmd_expire().expect("expire");

    assert_eq!(labels(&repo), vec![f2.to_string(), f3.to_string()]);
    assert!(!has_dir(&repo, f1));
}

// ── Option validation ────────────────────────────────────────────────────────────────────────────

#[test]
fn oldest_and_set_together_are_rejected() {
    let _guard = config_lock();
    let root = temp_root("conflict");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let repo = build_repo(
        &root,
        &[backup_data(
            f1,
            BackupType::Full,
            None,
            1,
            1_700_000_000,
            1_700_000_100,
        )],
    );

    load_expire_config(&repo, &log, &["--oldest", &format!("--set={f1}")]);
    let error = cmd_expire().expect_err("conflict");
    assert_eq!(error.name(), "option-invalid");
    assert_eq!(
        error.message(),
        "--oldest and --set cannot be used together"
    );
}

#[test]
fn an_invalid_set_label_is_rejected() {
    let _guard = config_lock();
    let root = temp_root("badlabel");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let repo = build_repo(
        &root,
        &[backup_data(
            f1,
            BackupType::Full,
            None,
            1,
            1_700_000_000,
            1_700_000_100,
        )],
    );

    load_expire_config(&repo, &log, &["--set=not-a-label"]);
    let error = cmd_expire().expect_err("invalid label");
    assert_eq!(error.name(), "option-invalid-value");
    assert_eq!(
        error.message(),
        "'not-a-label' is not a valid backup label format"
    );
}
