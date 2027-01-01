//! Integration tests for the `expire` command (`src/command/expire/expire.c`).
//!
//! A repository is built by hand with a `backup.info` that lists several backups and with a
//! directory (and `backup.manifest`) per backup on disk, so expiration can be checked on both the
//! info file and the filesystem. The command is then driven through the real config loader.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::expire::{cmd_expire, expire_backup_cipher};
use crate_config::load::cfg_load;
use crate_crypto::hash::HASH_TYPE_SHA1;
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_format::cipher_spec_map::{
    CIPHER_SPEC_MAP_ID_DEFAULT, cipher_spec_map_add, cipher_spec_map_new,
};
use crate_info::info_archive::{InfoArchive, info_archive_load_file, info_archive_save_file};
use crate_info::info_backup::{
    BackupType, InfoBackup, InfoBackupData, info_backup_load_file, info_backup_save_file,
};
use crate_log::LogLevel;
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
///
/// An `archive.info` at the same format and with the same database history is written too, because
/// `expire` cross-checks the two info files (`checkStanzaInfoFormat`).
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

    let archive_dir = archive_dir(&repo);
    std::fs::create_dir_all(&archive_dir).expect("create archive dir");
    let archive = InfoArchive::new(PG_VERSION, PG_SYSTEM_ID, 5, None);
    info_archive_save_file(
        &archive,
        archive_dir.join("archive.info").to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("write archive.info");

    repo
}

fn archive_dir(repo: &Path) -> PathBuf {
    repo.join("archive").join(STANZA)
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

// ── Incremental retention ────────────────────────────────────────────────────────────────────────

/// The upstream `expireIncrBackup()` fixture: a full, two incrementals and a differential on it,
/// a dependent incremental on the differential, and a second full.
fn build_incr_fixture(root: &Path) -> PathBuf {
    const TS_START: i64 = 1_542_640_898;
    const TS_STOP: i64 = 1_542_640_911;
    build_repo(
        root,
        &[
            backup_data(
                "20181119-152138F",
                BackupType::Full,
                None,
                1,
                TS_START,
                TS_STOP,
            ),
            backup_data(
                "20181119-152138F_20181119-152140I",
                BackupType::Incr,
                Some("20181119-152138F"),
                1,
                TS_START,
                TS_STOP,
            ),
            backup_data(
                "20181119-152138F_20181119-152145I",
                BackupType::Incr,
                Some("20181119-152138F_20181119-152140I"),
                1,
                TS_START,
                TS_STOP,
            ),
            backup_data(
                "20181119-152138F_20181119-152150D",
                BackupType::Diff,
                Some("20181119-152138F"),
                1,
                TS_START,
                TS_STOP,
            ),
            backup_data(
                "20181119-152138F_20181119-152155I",
                BackupType::Incr,
                Some("20181119-152138F_20181119-152150D"),
                1,
                TS_START,
                TS_STOP,
            ),
            backup_data(
                "20181119-152800F",
                BackupType::Full,
                None,
                1,
                TS_START,
                TS_STOP,
            ),
        ],
    )
}

/// Start the file log handler and return the file it writes to (see `set_with_a_missing_backup_warns...`).
fn open_log(log: &Path) -> PathBuf {
    let log_file = log.join("test-expire.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Info,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(log_file.to_str().unwrap()).expect("log file");
    log_file
}

#[test]
fn incr_retention_unset_expires_nothing() {
    let _guard = config_lock();
    let root = temp_root("incr-unset");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let repo = build_incr_fixture(&root);
    let before = labels(&repo);

    load_expire_config(&repo, &log, &[]);
    cmd_expire().expect("expire");

    assert_eq!(
        labels(&repo),
        before,
        "no retention option must expire nothing"
    );
}

#[test]
fn incr_retention_too_soon_expires_nothing() {
    let _guard = config_lock();
    let root = temp_root("incr-soon");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let repo = build_incr_fixture(&root);
    let before = labels(&repo);

    // Three full/differential backups exist, so retaining three of them expires nothing.
    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-incr-type=diff",
            "--repo1-retention-incr=3",
        ],
    );
    cmd_expire().expect("expire");

    assert_eq!(
        labels(&repo),
        before,
        "retention-incr=3 must expire nothing"
    );
}

#[test]
fn incr_retention_type_diff_expires_older_incrementals_and_dependents() {
    let _guard = config_lock();
    let root = temp_root("incr-diff");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let log_file = open_log(&log);

    let repo = build_incr_fixture(&root);
    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-incr-type=diff",
            "--repo1-retention-incr=2",
        ],
    );
    cmd_expire().expect("expire");
    crate_log::handler::close_file().expect("close log");

    // Fulls and differentials count; the cutoff is the differential, so both incrementals older
    // than it (and the dependent one) expire while the full they depend on survives.
    assert_eq!(
        labels(&repo),
        vec![
            "20181119-152138F".to_string(),
            "20181119-152138F_20181119-152150D".to_string(),
            "20181119-152138F_20181119-152155I".to_string(),
            "20181119-152800F".to_string(),
        ]
    );

    let text = std::fs::read_to_string(&log_file).expect("read log");
    assert!(
        text.contains(
            "repo1: expire incr backup set 20181119-152138F_20181119-152140I, 20181119-152138F_20181119-152145I"
        ),
        "the incremental and its dependent must be expired as a set: {text}"
    );
}

#[test]
fn incr_retention_type_full_expires_all_older_incrementals() {
    let _guard = config_lock();
    let root = temp_root("incr-full");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let log_file = open_log(&log);

    let repo = build_incr_fixture(&root);
    // The default type is `full`, so the cutoff is the newest full and every older incremental
    // (including the one that depends on the differential) expires.
    load_expire_config(&repo, &log, &["--repo1-retention-incr=1"]);
    cmd_expire().expect("expire");
    crate_log::handler::close_file().expect("close log");

    assert_eq!(
        labels(&repo),
        vec![
            "20181119-152138F".to_string(),
            "20181119-152138F_20181119-152150D".to_string(),
            "20181119-152800F".to_string(),
        ]
    );

    let text = std::fs::read_to_string(&log_file).expect("read log");
    assert!(
        text.contains("repo1: expire incr backup 20181119-152138F_20181119-152155I"),
        "the incremental that depends on the differential must be expired: {text}"
    );
}

#[test]
fn incr_retention_is_skipped_with_set() {
    let _guard = config_lock();
    let root = temp_root("incr-set");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let log_file = open_log(&log);

    let repo = build_incr_fixture(&root);
    let before = labels(&repo);

    // These retention options expire I1/I2 without --set; with a (valid-format, missing) --set the
    // adhoc branch runs instead, so incremental retention is skipped and nothing is expired.
    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-incr-type=diff",
            "--repo1-retention-incr=2",
            "--set=20181119-152800F_20181119-152850I",
        ],
    );
    cmd_expire().expect("expire");
    crate_log::handler::close_file().expect("close log");

    assert_eq!(
        labels(&repo),
        before,
        "--set must skip incremental retention"
    );

    let text = std::fs::read_to_string(&log_file).expect("read log");
    assert!(
        text.contains("backup 20181119-152800F_20181119-152850I does not exist"),
        "the missing --set backup must warn: {text}"
    );
    assert!(
        !text.contains("expire incr backup"),
        "incremental retention must not run under --set: {text}"
    );
}

/// The upstream 7-backup fixture, with archive ranges, for the ordering and archive interaction.
fn build_incr_ordering_fixture(root: &Path) -> PathBuf {
    fn archived(
        label: &str,
        backup_type: BackupType,
        prior: Option<&str>,
        archive_start: &str,
        archive_stop: &str,
    ) -> InfoBackupData {
        let mut backup = backup_data(label, backup_type, prior, 1, 1_542_640_898, 1_542_640_911);
        backup.backup_archive_start = Some(PgString::from_bytes(archive_start.as_bytes()));
        backup.backup_archive_stop = Some(PgString::from_bytes(archive_stop.as_bytes()));
        backup
    }

    build_repo(
        root,
        &[
            archived(
                "20181119-152138F",
                BackupType::Full,
                None,
                "000000010000000000000002",
                "000000010000000000000002",
            ),
            archived(
                "20181119-152138F_20181119-152140I",
                BackupType::Incr,
                Some("20181119-152138F"),
                "000000010000000000000004",
                "000000010000000000000004",
            ),
            archived(
                "20181119-152800F",
                BackupType::Full,
                None,
                "000000010000000000000006",
                "000000010000000000000006",
            ),
            archived(
                "20181119-152800F_20181119-152810I",
                BackupType::Incr,
                Some("20181119-152800F"),
                "000000010000000000000008",
                "000000010000000000000008",
            ),
            archived(
                "20181119-152800F_20181119-152820D",
                BackupType::Diff,
                Some("20181119-152800F"),
                "00000001000000000000000A",
                "00000001000000000000000A",
            ),
            archived(
                "20181119-152800F_20181119-152830I",
                BackupType::Incr,
                Some("20181119-152800F_20181119-152820D"),
                "00000001000000000000000C",
                "00000001000000000000000C",
            ),
            archived(
                "20181119-152800F_20181119-152840D",
                BackupType::Diff,
                Some("20181119-152800F"),
                "00000001000000000000000E",
                "00000001000000000000000E",
            ),
        ],
    )
}

#[test]
fn incr_retention_runs_after_full_and_diff_retention() {
    let _guard = config_lock();
    let root = temp_root("incr-order");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let log_file = open_log(&log);

    let repo = build_incr_ordering_fixture(&root);
    archive_generate(&repo, "16-1", "0000000100000000", 15);

    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-full=2",
            "--repo1-retention-diff=1",
            "--repo1-retention-incr-type=diff",
            "--repo1-retention-incr=2",
            "--repo1-retention-archive-type=incr",
            "--repo1-retention-archive=2",
        ],
    );
    cmd_expire().expect("expire");
    crate_log::handler::close_file().expect("close log");

    // The differential D1 and its dependent I3 expire first; only then does incremental retention
    // count, so I2 (newer than the cutoff F2) survives and I1 (older) is expired. The fulls the
    // incrementals depend on survive.
    assert_eq!(
        labels(&repo),
        vec![
            "20181119-152138F".to_string(),
            "20181119-152800F".to_string(),
            "20181119-152800F_20181119-152810I".to_string(),
            "20181119-152800F_20181119-152840D".to_string(),
        ]
    );

    // Archive retention ran after the incrementals were gone: WAL for I1 (0004) and for the
    // expired D1/I3 (000A/000C) is removed, while the WAL the retained backups reference stays.
    assert_eq!(
        archive_segments(&repo, "16-1", "0000000100000000"),
        vec![
            "000000010000000000000002",
            "000000010000000000000006",
            "000000010000000000000008",
            "000000010000000000000009",
            "00000001000000000000000A",
            "00000001000000000000000B",
            "00000001000000000000000C",
            "00000001000000000000000D",
            "00000001000000000000000E",
            "00000001000000000000000F",
        ],
        "WAL for the expired backups must be removed"
    );

    let text = std::fs::read_to_string(&log_file).expect("read log");
    assert!(
        text.contains("repo1: expire diff backup set 20181119-152800F_20181119-152820D, 20181119-152800F_20181119-152830I"),
        "the differential and its dependent must expire first: {text}"
    );
    assert!(
        text.contains("repo1: expire incr backup 20181119-152138F_20181119-152140I"),
        "incremental retention must expire the older incremental afterwards: {text}"
    );
}

#[test]
fn incr_retention_type_without_retention_warns() {
    let _guard = config_lock();
    let root = temp_root("incr-warn");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let log_file = open_log(&log);

    let repo = build_incr_fixture(&root);
    load_expire_config(&repo, &log, &["--repo1-retention-incr-type=diff"]);
    crate_log::handler::close_file().expect("close log");

    let text = std::fs::read_to_string(&log_file).expect("read log");
    assert!(
        text.contains(
            "WARN: option 'repo1-retention-incr' is not set for 'repo1-retention-incr-type=diff', \
             incremental backups will only expire with the backups they depend on"
        ),
        "the warning text must match upstream byte for byte: {text}"
    );
}

#[test]
fn incr_retention_type_with_retention_does_not_warn() {
    let _guard = config_lock();
    let root = temp_root("incr-nowarn");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let log_file = open_log(&log);

    let repo = build_incr_fixture(&root);
    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-incr-type=diff",
            "--repo1-retention-incr=2",
        ],
    );
    crate_log::handler::close_file().expect("close log");

    let text = std::fs::read_to_string(&log_file).expect("read log");
    assert!(
        !text.contains("incremental backups will only expire with the backups they depend on"),
        "no warning may be emitted when retention-incr is set: {text}"
    );
}

// ── Archive retention ────────────────────────────────────────────────────────────────────────────

/// Create `<repo>/archive/<stanza>/<archive_id>/<major>/<segment>` for segment suffixes 1..=count.
fn archive_generate(repo: &Path, archive_id: &str, major: &str, count: u32) {
    let dir = archive_dir(repo).join(archive_id).join(major);
    std::fs::create_dir_all(&dir).expect("create archive major path");
    for idx in 1..=count {
        let segment = format!("{major}{idx:08X}");
        std::fs::write(dir.join(segment), b"").expect("write segment");
    }
}

/// The segment file names under `<archive_id>/<major>`, sorted ascending.
fn archive_segments(repo: &Path, archive_id: &str, major: &str) -> Vec<std::string::String> {
    let dir = archive_dir(repo).join(archive_id).join(major);
    let mut names: Vec<std::string::String> = std::fs::read_dir(dir)
        .map(|iter| {
            iter.flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// `backup_data` with the archive start/stop fields set.
fn backup_data_archive(
    label: &str,
    pg_id: u32,
    ts_start: i64,
    ts_stop: i64,
    archive_start: &str,
    archive_stop: &str,
) -> InfoBackupData {
    let mut backup = backup_data(label, BackupType::Full, None, pg_id, ts_start, ts_stop);
    backup.backup_archive_start = Some(PgString::from_bytes(archive_start.as_bytes()));
    backup.backup_archive_stop = Some(PgString::from_bytes(archive_stop.as_bytes()));
    backup
}

#[test]
fn archive_retention_by_count_keeps_wal_a_retained_backup_references() {
    let _guard = config_lock();
    let root = temp_root("archive-count");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let f3 = "20240103-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data_archive(
                f1,
                1,
                1_700_000_000,
                1_700_000_100,
                "000000010000000000000002",
                "000000010000000000000002",
            ),
            backup_data_archive(
                f2,
                1,
                1_700_100_000,
                1_700_100_100,
                "000000010000000000000004",
                "000000010000000000000005",
            ),
            backup_data_archive(
                f3,
                1,
                1_700_200_000,
                1_700_200_100,
                "000000010000000000000007",
                "000000010000000000000007",
            ),
        ],
    );
    archive_generate(&repo, "16-1", "0000000100000000", 10);

    load_expire_config(
        &repo,
        &log,
        &["--repo1-retention-full=3", "--repo1-retention-archive=2"],
    );
    cmd_expire().expect("expire");

    // The archive id is kept because a retained backup (F2) references it, and the segments needed
    // to make F1/F2 consistent are kept while the unreferenced segments are removed.
    assert!(
        archive_dir(&repo).join("16-1").is_dir(),
        "the archive id referenced by a retained backup must survive"
    );
    assert_eq!(
        archive_segments(&repo, "16-1", "0000000100000000"),
        vec![
            "000000010000000000000002",
            "000000010000000000000004",
            "000000010000000000000005",
            "000000010000000000000006",
            "000000010000000000000007",
            "000000010000000000000008",
            "000000010000000000000009",
            "00000001000000000000000A",
        ],
        "segments 0001 and 0003 are unreferenced; 0002 is F1's start/stop and 0004+ is F2's"
    );

    // archive.info still parses and still lists its history.
    let archive = info_archive_load_file(
        archive_dir(&repo).join("archive.info").to_str().unwrap(),
        None,
    )
    .expect("archive.info must still parse");
    assert_eq!(archive.data_total(), 1);
}

#[test]
fn archive_retention_by_time_removes_wal_before_the_retained_backup() {
    let _guard = config_lock();
    let root = temp_root("archive-time");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs() as i64;
    let old = now - 40 * 86_400;

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let f3 = "20240103-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data_archive(
                f1,
                1,
                old - 200,
                old,
                "000000010000000000000001",
                "000000010000000000000001",
            ),
            backup_data_archive(
                f2,
                1,
                old - 100,
                old,
                "000000010000000000000004",
                "000000010000000000000004",
            ),
            backup_data_archive(
                f3,
                1,
                now - 100,
                now,
                "000000010000000000000008",
                "000000010000000000000008",
            ),
        ],
    );
    archive_generate(&repo, "16-1", "0000000100000000", 10);

    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-full-type=time",
            "--repo1-retention-full=30",
        ],
    );
    cmd_expire().expect("expire");

    // F1 was expired by the time-based full retention; archive retention defaults from the number
    // of full backups retained, so everything before F2's archive start is removed.
    assert!(
        !has_dir(&repo, f1),
        "the oldest full backup must be expired"
    );
    assert_eq!(
        archive_segments(&repo, "16-1", "0000000100000000"),
        vec![
            "000000010000000000000004",
            "000000010000000000000005",
            "000000010000000000000006",
            "000000010000000000000007",
            "000000010000000000000008",
            "000000010000000000000009",
            "00000001000000000000000A",
        ],
        "WAL before F2's archive start must be removed"
    );
}

// ── Backup-history retention ─────────────────────────────────────────────────────────────────────

/// Create a `backup.history/<year>/<file>` entry.
fn history_put(repo: &Path, year: &str, file: &str) {
    let dir = backup_dir(repo).join("backup.history").join(year);
    std::fs::create_dir_all(&dir).expect("create history year");
    std::fs::write(dir.join(file), b"").expect("write history manifest");
}

#[test]
fn history_retention_removes_old_years_and_manifests() {
    let _guard = config_lock();
    let root = temp_root("history");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20261201-000000F";
    let f2 = "20261215-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data(f1, BackupType::Full, None, 1, 1_700_000_000, 1_700_000_100),
            backup_data(f2, BackupType::Full, None, 1, 1_700_100_000, 1_700_100_100),
        ],
    );

    history_put(&repo, "2023", "20230101-000000F.manifest.gz");
    history_put(&repo, "2026", "20260101-000000F.manifest.gz");
    history_put(&repo, "2026", &format!("{f1}.manifest.gz"));
    history_put(&repo, "2026", &format!("{f2}.manifest.gz"));

    load_expire_config(&repo, &log, &["--repo1-retention-history=15"]);
    cmd_expire().expect("expire");

    let history = backup_dir(&repo).join("backup.history");
    assert!(
        !history.join("2023").exists(),
        "the 2023 history year must be removed"
    );
    assert!(
        !history.join("2026/20260101-000000F.manifest.gz").exists(),
        "a history manifest older than the retention period must be removed"
    );
    assert!(
        history.join(format!("2026/{f1}.manifest.gz")).exists(),
        "a history manifest for a current backup must be kept"
    );
    assert!(
        history.join(format!("2026/{f2}.manifest.gz")).exists(),
        "a history manifest for a current backup must be kept"
    );
}

/// A `--repo-retention-history` that reaches back before 1970 (the option maximum, here) must not
/// compute a pre-epoch timestamp. Upstream skips history expiration in that case and retains all
/// history; the same run must not overflow or panic.
#[test]
fn history_retention_at_or_above_days_since_epoch_retains_all_history() {
    let _guard = config_lock();
    let root = temp_root("history-epoch");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20261201-000000F";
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

    history_put(&repo, "2023", "20230101-000000F.manifest.gz");

    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-full=2",
            "--repo1-retention-history=9999999",
        ],
    );
    cmd_expire().expect("expire must not overflow for a pre-epoch retention");

    let history = backup_dir(&repo).join("backup.history");
    assert!(
        history.join("2023").exists(),
        "a pre-epoch retention horizon must retain all history"
    );
}

// ── Cipher key expiration ────────────────────────────────────────────────────────────────────────

#[test]
fn backup_cipher_removes_expired_keys_and_keeps_retained_and_current() {
    let _guard = config_lock();
    let root = temp_root("cipher");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let repo = root.join("repo");
    std::fs::create_dir_all(backup_dir(&repo)).expect("create backup dir");
    load_expire_config(&repo, &log, &[]);

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let expired = "20230101-000000F";

    let spec =
        CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, b"cipher-test-pass").expect("cipher spec");
    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 6, Some(&spec));

    // Key of a backup set that no longer exists, then the two retained sets (F2 becomes current).
    cipher_spec_map_add(&mut info.cipher_spec_map, expired, &spec);
    cipher_spec_map_add(&mut info.cipher_spec_map, f1, &spec);
    cipher_spec_map_add(&mut info.cipher_spec_map, f2, &spec);

    info.data_add(&backup_data(
        f1,
        BackupType::Full,
        None,
        1,
        1_700_000_000,
        1_700_000_100,
    ));
    info.data_add(&backup_data(
        f2,
        BackupType::Full,
        None,
        1,
        1_700_100_000,
        1_700_100_100,
    ));

    // A dry run still computes the removal set without writing.
    expire_backup_cipher(&mut info, &[], 0, true).expect("expire backup cipher");

    let mut ids: Vec<std::string::String> = (0..info.cipher_spec_map.len())
        .map(|idx| info.cipher_spec_map.get_idx(idx).id.clone())
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        vec![f1.to_string(), f2.to_string()],
        "the expired set's key is removed; the retained sets' keys and the current key are kept"
    );
    assert_eq!(info.cipher_spec_map.id_current(), Some(f2));
}

/// An encrypted format-5 repository must not rotate the archive key on automatic expiry.
///
/// The reference `expireArchiveCipherRotate()` (src/command/expire/expire.c:1103-1112) rotates only
/// when `infoArchiveFormat >= REPOSITORY_FORMAT_6`; a format-5 repository has a single archive key
/// that cannot be rotated, so it warns (when the option is not at its default) and does nothing. The
/// expiry run must succeed without panicking and leave `archive.info` at format 5 with its single
/// migrated key intact. The format read from the encrypted file is asserted to be 5.
#[test]
fn encrypted_format_5_repo_does_not_rotate_archive_key_on_auto_expire() {
    let _guard = config_lock();
    let root = temp_root("cipher-rotate-f5");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let repo = root.join("repo");
    let dir = backup_dir(&repo);
    std::fs::create_dir_all(&dir).expect("create backup dir");
    let archive_dir = archive_dir(&repo);
    std::fs::create_dir_all(&archive_dir).expect("create archive dir");

    // Format 5 derives its info files' keys with SHA-1; the digest is explicit so the writer's
    // pre-format-6 check passes and the on-disk bytes match what the reference wrote.
    let spec = CipherSpec::new(
        CIPHER_TYPE_AES_256_CBC,
        HASH_TYPE_SHA1,
        b"cipher-rotate-pass",
    )
    .expect("cipher spec");
    let pass: &[u8] = b"cipher-rotate-pass";

    // One full backup so automatic expiry has something (and archive history) to process.
    let f1 = "20240101-000000F";
    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 5, Some(&spec));
    info.data_add(&backup_data(
        f1,
        BackupType::Full,
        None,
        1,
        1_700_000_000,
        1_700_000_100,
    ));
    info_backup_save_file(&mut info, dir.join("backup.info").to_str().unwrap(), &spec)
        .expect("write encrypted backup.info");

    let backup_path = dir.join(f1);
    std::fs::create_dir_all(&backup_path).expect("create backup path");
    std::fs::write(backup_path.join("backup.manifest"), b"").expect("write manifest");

    let mut archive_map = cipher_spec_map_new();
    cipher_spec_map_add(&mut archive_map, CIPHER_SPEC_MAP_ID_DEFAULT, &spec);
    let archive = InfoArchive::new(PG_VERSION, PG_SYSTEM_ID, 5, Some(&archive_map));
    info_archive_save_file(
        &archive,
        archive_dir.join("archive.info").to_str().unwrap(),
        &spec,
    )
    .expect("write encrypted archive.info");

    // The file that drives the panic: an encrypted format-5 archive.info. Confirm the loader reads
    // format 5 from under the `Salted__` header before anything else touches it.
    let loaded = info_archive_load_file(
        archive_dir.join("archive.info").to_str().unwrap(),
        Some(pass),
    )
    .expect("load encrypted archive.info");
    assert_eq!(
        loaded.format, 5,
        "the encrypted file is at repository format 5"
    );

    // Automatic expiry: a retention of one full backup triggers the post-backup expire path. The
    // cipher passphrase must live in the config file, not the command line (the loader rejects it
    // there to keep secrets out of the process list).
    let conf = log.parent().expect("log parent").join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass=cipher-rotate-pass\n\
             log-path={}\nlog-level-console=off\nlog-level-stderr=off\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "--repo1-retention-full=1".to_string(),
        "expire".to_string(),
    ];
    cfg_load(&args);

    // Before the fix this panicked with the REPOSITORY_FORMAT_6 assertion in
    // info_archive_cipher_rotate. It must now complete and skip the rotation.
    cmd_expire().expect("automatic expiry on an encrypted format-5 repo must not panic");

    // The archive key is not rotated: the file is still format 5 with its single migrated key.
    let after = info_archive_load_file(
        archive_dir.join("archive.info").to_str().unwrap(),
        Some(pass),
    )
    .expect("reload encrypted archive.info");
    assert_eq!(after.format, 5, "archive.info stays at format 5");
    assert_eq!(
        after.cipher_spec_map.len(),
        1,
        "the single migrated archive key is not rotated"
    );
}

// ── Failure consistency ──────────────────────────────────────────────────────────────────────────

#[test]
fn a_failed_run_leaves_backup_and_archive_info_consistent() {
    let _guard = config_lock();
    let root = temp_root("failure");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data_archive(
                f1,
                1,
                1_700_000_000,
                1_700_000_100,
                "000000010000000000000002",
                "000000010000000000000002",
            ),
            backup_data_archive(
                f2,
                1,
                1_700_100_000,
                1_700_100_100,
                "000000010000000000000004",
                "000000010000000000000004",
            ),
        ],
    );
    archive_generate(&repo, "16-1", "0000000100000000", 5);

    // Make archive.info disagree with backup.info's history so archive expiration throws midway.
    let mismatched = InfoArchive::new(PG_VERSION, PG_SYSTEM_ID + 1, 5, None);
    info_archive_save_file(
        &mismatched,
        archive_dir(&repo).join("archive.info").to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("write mismatched archive.info");

    load_expire_config(
        &repo,
        &log,
        &["--repo1-retention-full=1", "--repo1-retention-archive=1"],
    );
    let error = cmd_expire().expect_err("archive expiration must fail");
    assert_eq!(error.name(), "command");
    assert!(
        error.message().contains("1 error(s)"),
        "{}",
        error.message()
    );

    // backup.info was written before the failure and still parses; it lists exactly the backups that
    // remain on disk. archive.info still parses.
    let labels = labels(&repo);
    assert_eq!(labels, vec![f2.to_string()]);
    assert!(!has_dir(&repo, f1), "the expired backup directory is gone");
    assert!(
        has_dir(&repo, f2),
        "the retained backup directory is on disk"
    );

    info_archive_load_file(
        archive_dir(&repo).join("archive.info").to_str().unwrap(),
        None,
    )
    .expect("archive.info must still parse");
}

// ── Oracle differential ──────────────────────────────────────────────────────────────────────────

/// The reference pgBackRest binary. The differential skips when it is unavailable.
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create copy dir");
    for entry in std::fs::read_dir(src).expect("read dir").flatten() {
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &target);
        } else {
            std::fs::copy(&path, &target).expect("copy file");
        }
    }
}

/// The archive id directories on disk under `archive/<stanza>`, sorted.
fn archive_ids(repo: &Path) -> Vec<std::string::String> {
    let mut ids: Vec<std::string::String> = std::fs::read_dir(archive_dir(repo))
        .map(|iter| {
            iter.flatten()
                .filter(|entry| entry.path().is_dir())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

/// An info file with the `[backrest]` header version and its checksum removed. The port and the
/// oracle report different `PROJECT_VERSION`s (2.60.0dev vs 2.61.0dev) and the checksum covers the
/// header, so those two lines are the only permitted difference after an expire.
fn info_without_version(bytes: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|line| {
            !line.starts_with("backrest-version=") && !line.starts_with("backrest-checksum=")
        })
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes()
}

#[test]
fn expire_oracle_differential() {
    let _guard = config_lock();
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let root = temp_root("oracle");
    let template = root.join("template");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let f3 = "20240103-000000F";
    let template_repo = build_repo(
        &template,
        &[
            backup_data_archive(
                f1,
                1,
                1_700_000_000,
                1_700_000_100,
                "000000010000000000000002",
                "000000010000000000000002",
            ),
            backup_data_archive(
                f2,
                1,
                1_700_100_000,
                1_700_100_100,
                "000000010000000000000004",
                "000000010000000000000005",
            ),
            backup_data_archive(
                f3,
                1,
                1_700_200_000,
                1_700_200_100,
                "000000010000000000000007",
                "000000010000000000000007",
            ),
        ],
    );
    archive_generate(&template_repo, "16-1", "0000000100000000", 10);

    let oracle_repo = root.join("oracle-repo");
    let our_repo = root.join("our-repo");
    copy_dir(&template_repo, &oracle_repo);
    copy_dir(&template_repo, &our_repo);

    let oracle_log = root.join("oracle-log");
    let our_log = root.join("our-log");
    std::fs::create_dir_all(&oracle_log).expect("oracle log dir");
    std::fs::create_dir_all(&our_log).expect("our log dir");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=info\n",
            oracle_repo.display(),
            oracle_log.display(),
        ),
    )
    .expect("write oracle config");

    let retention = ["--repo1-retention-full=2", "--repo1-retention-archive=1"];

    let mut args = vec![
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "expire".to_string(),
    ];
    args.extend(retention.iter().map(|value| (*value).to_string()));

    let oracle = Command::new(ORACLE)
        .args(&args)
        .output()
        .expect("run oracle expire");
    assert!(
        oracle.status.success(),
        "oracle expire failed: {}",
        String::from_utf8_lossy(&oracle.stderr)
    );

    let our_log_file = our_log.join("test-expire.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Info,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(our_log_file.to_str().unwrap()).expect("log file");

    load_expire_config(&our_repo, &our_log, &retention);
    cmd_expire().expect("our expire");
    crate_log::handler::close_file().expect("close log");

    // The same backups survive and the same archive id is left.
    let oracle_labels = labels(&oracle_repo);
    let our_labels = labels(&our_repo);
    assert_eq!(
        our_labels, oracle_labels,
        "the retained backup labels must match"
    );
    assert_eq!(our_labels, vec![f2.to_string(), f3.to_string()]);

    assert_eq!(archive_ids(&oracle_repo), archive_ids(&our_repo));
    assert_eq!(
        archive_segments(&our_repo, "16-1", "0000000100000000"),
        archive_segments(&oracle_repo, "16-1", "0000000100000000"),
        "the retained WAL segments must match"
    );

    // Both archive.info files parse and agree on the history count.
    let oracle_archive = info_archive_load_file(
        archive_dir(&oracle_repo)
            .join("archive.info")
            .to_str()
            .unwrap(),
        None,
    )
    .expect("oracle archive.info");
    let our_archive = info_archive_load_file(
        archive_dir(&our_repo)
            .join("archive.info")
            .to_str()
            .unwrap(),
        None,
    )
    .expect("our archive.info");
    assert_eq!(
        our_archive.data_total(),
        oracle_archive.data_total(),
        "the archive history counts must match"
    );

    // The rewritten `backup.info` matches the oracle's except for the `[backrest]` header version
    // and its checksum: the port and the oracle report different `PROJECT_VERSION`s (2.60.0dev vs
    // 2.61.0dev), and the checksum covers the header. Everything else — the surviving rows, the
    // `[db]`/`[db:history]` sections — is byte-identical, which is what `info`/`check` read.
    let oracle_backup_info =
        std::fs::read(backup_dir(&oracle_repo).join("backup.info")).expect("oracle backup.info");
    let our_backup_info =
        std::fs::read(backup_dir(&our_repo).join("backup.info")).expect("our backup.info");
    assert_eq!(
        info_without_version(&our_backup_info),
        info_without_version(&oracle_backup_info),
        "backup.info must match the oracle after expire"
    );

    // Both logs record the same removal messages. The log file name and the timestamp prefix
    // differ between the binaries, so only the message text from `repo1:` onward is compared.
    let oracle_text = std::fs::read_dir(&oracle_log)
        .expect("oracle log dir")
        .flatten()
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .collect::<Vec<_>>()
        .join("");
    let our_text = std::fs::read_to_string(&our_log_file).expect("read our log");

    let oracle_messages: Vec<std::string::String> = oracle_text
        .lines()
        .filter_map(|line| line.find("repo1: ").map(|pos| line[pos..].to_string()))
        .collect();
    assert!(
        !oracle_messages.is_empty(),
        "the oracle log had no repo messages"
    );
    for message in &oracle_messages {
        assert!(
            our_text.contains(message),
            "our log must contain '{message}': {our_text}"
        );
    }
}

/// Oracle differential for `expire` with incremental retention (round 50's rule: the hand-built
/// repository gives both binaries identical labels, so only the timestamp/pid/exec-id/elapsed
/// fields differ and the `repo1:` messages can be compared verbatim).
#[test]
fn expire_incr_oracle_differential() {
    let _guard = config_lock();
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let root = temp_root("oracle-incr");
    let template = root.join("template");
    let template_repo = build_incr_ordering_fixture(&template);
    archive_generate(&template_repo, "16-1", "0000000100000000", 15);

    let oracle_repo = root.join("oracle-repo");
    let our_repo = root.join("our-repo");
    copy_dir(&template_repo, &oracle_repo);
    copy_dir(&template_repo, &our_repo);

    let oracle_log = root.join("oracle-log");
    let our_log = root.join("our-log");
    std::fs::create_dir_all(&oracle_log).expect("oracle log dir");
    std::fs::create_dir_all(&our_log).expect("our log dir");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=info\n",
            oracle_repo.display(),
            oracle_log.display(),
        ),
    )
    .expect("write oracle config");

    let retention = [
        "--repo1-retention-full=2",
        "--repo1-retention-diff=1",
        "--repo1-retention-incr-type=diff",
        "--repo1-retention-incr=2",
        "--repo1-retention-archive-type=incr",
        "--repo1-retention-archive=2",
    ];

    let mut args = vec![
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "expire".to_string(),
    ];
    args.extend(retention.iter().map(|value| (*value).to_string()));

    let oracle = Command::new(ORACLE)
        .args(&args)
        .output()
        .expect("run oracle expire");
    assert!(
        oracle.status.success(),
        "oracle expire failed: {}",
        String::from_utf8_lossy(&oracle.stderr)
    );

    let our_log_file = our_log.join("test-expire.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Info,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(our_log_file.to_str().unwrap()).expect("log file");

    load_expire_config(&our_repo, &our_log, &retention);
    cmd_expire().expect("our expire");
    crate_log::handler::close_file().expect("close log");

    // The same backups survive and the same WAL is retained.
    assert_eq!(
        labels(&our_repo),
        labels(&oracle_repo),
        "the retained backup labels must match"
    );
    assert_eq!(
        archive_segments(&our_repo, "16-1", "0000000100000000"),
        archive_segments(&oracle_repo, "16-1", "0000000100000000"),
        "the retained WAL segments must match"
    );

    // Both logs record the same removal messages.
    let oracle_text = std::fs::read_dir(&oracle_log)
        .expect("oracle log dir")
        .flatten()
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .collect::<Vec<_>>()
        .join("");
    let our_text = std::fs::read_to_string(&our_log_file).expect("read our log");

    let oracle_messages: Vec<std::string::String> = oracle_text
        .lines()
        .filter_map(|line| line.find("repo1: ").map(|pos| line[pos..].to_string()))
        .collect();
    assert!(
        !oracle_messages.is_empty(),
        "the oracle log had no repo messages"
    );
    assert!(
        oracle_messages
            .iter()
            .any(|message| message.contains("expire incr backup")),
        "the oracle must log an incremental expiry: {oracle_messages:?}"
    );
    for message in &oracle_messages {
        assert!(
            our_text.contains(message),
            "our log must contain '{message}': {our_text}"
        );
    }
}

#[test]
fn an_invalid_archive_expire_before_segment_is_rejected() {
    let _guard = config_lock();
    let root = temp_root("bad-segment");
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

    load_expire_config(&repo, &log, &["--archive-expire-before=not-a-segment"]);
    let error = cmd_expire().expect_err("invalid segment");
    assert_eq!(error.name(), "option-invalid-value");
    assert_eq!(
        error.message(),
        "'not-a-segment' is not a valid WAL segment name for option '--archive-expire-before'"
    );
}

#[test]
fn archive_expire_before_keeps_wal_at_and_after_the_segment() {
    let _guard = config_lock();
    let root = temp_root("archive-before");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let f3 = "20240103-000000F";
    let repo = build_repo(
        &root,
        &[
            backup_data_archive(
                f1,
                1,
                1_700_000_000,
                1_700_000_100,
                "000000010000000000000002",
                "000000010000000000000002",
            ),
            backup_data_archive(
                f2,
                1,
                1_700_100_000,
                1_700_100_100,
                "000000010000000000000004",
                "000000010000000000000005",
            ),
            backup_data_archive(
                f3,
                1,
                1_700_200_000,
                1_700_200_100,
                "000000010000000000000007",
                "000000010000000000000007",
            ),
        ],
    );
    archive_generate(&repo, "16-1", "0000000100000000", 10);

    load_expire_config(
        &repo,
        &log,
        &[
            "--repo1-retention-full=3",
            "--repo1-retention-archive=2",
            "--archive-expire-before=000000010000000000000003",
        ],
    );
    cmd_expire().expect("expire");

    // Only segment 0001 is strictly before the boundary; 0003 is preserved by the boundary range.
    assert_eq!(
        archive_segments(&repo, "16-1", "0000000100000000"),
        vec![
            "000000010000000000000002",
            "000000010000000000000003",
            "000000010000000000000004",
            "000000010000000000000005",
            "000000010000000000000006",
            "000000010000000000000007",
            "000000010000000000000008",
            "000000010000000000000009",
            "00000001000000000000000A",
        ]
    );
}

// ── Stop file ────────────────────────────────────────────────────────────────────────────────────

#[test]
fn expire_refuses_when_a_stop_file_exists() {
    let _guard = config_lock();
    let root = temp_root("stop");
    let log = root.join("log");
    let lock = root.join("lock");
    std::fs::create_dir_all(&log).expect("log dir");
    std::fs::create_dir_all(&lock).expect("lock dir");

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

    load_expire_config(&repo, &log, &[&format!("--lock-path={}", lock.display())]);

    // `lockStopTest()` is the first thing `cmdExpire()` does (`expire.c:1410`); it checks the
    // stanza stop file first (`command/control/common.c:31-54`).
    std::fs::write(
        crate_command::control::lock_stop_file_name(Some(STANZA)),
        b"",
    )
    .expect("write stop file");

    let error = cmd_expire().expect_err("a stop file must abort expire");
    assert_eq!(error.name(), "stop");
    assert_eq!(error.message(), "stop file exists for stanza test");
    assert!(has_dir(&repo, f1), "nothing may be removed");
}

// ── Resumable backup protection ──────────────────────────────────────────────────────────────────

/// Write a resumable backup on disk: a `backup.manifest.copy` with `backup-prior` set and no
/// `backup.manifest`, the state an interrupted backup leaves (`backupResumeFind`).
fn put_resumable_backup(repo: &Path, label: &str, prior: &str) {
    let dir = backup_dir(repo).join(label);
    std::fs::create_dir_all(&dir).expect("create resumable backup dir");

    let mut manifest = crate_info::manifest::Manifest::new(5);
    manifest.data.backup_label_prior = Some(PgString::from_bytes(prior.as_bytes()));
    std::fs::write(
        dir.join("backup.manifest.copy"),
        crate_info::manifest::manifest_save(&manifest)
            .unwrap()
            .bytes(),
    )
    .expect("write resumable manifest");
}

#[test]
fn adhoc_expire_keeps_a_resumable_backup_whose_ancestor_survives() {
    let _guard = config_lock();
    let root = temp_root("resume-keep");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let d = "20240102-000000F_20240102-010000D";
    let resumable = "20240102-000000F_20240102-020000I";
    let repo = build_repo(
        &root,
        &[
            backup_data(f1, BackupType::Full, None, 1, 1_700_000_000, 1_700_000_100),
            backup_data(f2, BackupType::Full, None, 1, 1_700_100_000, 1_700_100_100),
            backup_data(
                d,
                BackupType::Diff,
                Some(f2),
                1,
                1_700_100_100,
                1_700_100_200,
            ),
        ],
    );
    put_resumable_backup(&repo, resumable, f2);

    load_expire_config(&repo, &log, &[&format!("--set={d}")]);
    cmd_expire().expect("expire");

    assert!(!has_dir(&repo, d), "the adhoc backup must be removed");
    assert!(
        has_dir(&repo, resumable),
        "the resumable backup's ancestor F2 survives, so it must be kept"
    );
}

#[test]
fn adhoc_expire_removes_a_resumable_backup_whose_ancestor_is_gone() {
    let _guard = config_lock();
    let root = temp_root("resume-gone");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");

    let f1 = "20240101-000000F";
    let f2 = "20240102-000000F";
    let resumable = "20240102-000000F_20240102-020000I";
    let repo = build_repo(
        &root,
        &[
            backup_data(f1, BackupType::Full, None, 1, 1_700_000_000, 1_700_000_100),
            backup_data(f2, BackupType::Full, None, 1, 1_700_100_000, 1_700_100_100),
        ],
    );
    put_resumable_backup(&repo, resumable, f2);

    load_expire_config(&repo, &log, &[&format!("--set={f2}")]);
    cmd_expire().expect("expire");

    assert!(!has_dir(&repo, f2), "the adhoc full backup must be removed");
    assert!(
        !has_dir(&repo, resumable),
        "the resumable backup's ancestor F2 is gone, so it must be removed"
    );
}

// ── Retention policy table (upstream expireTest.c `backupInfoBase`) ──────────────────────────────

/// The six backups upstream `expireTest.c` uses for its retention tables: F1, F2, a diff and an
/// incr on F2, F3, and a diff on F3.
fn upstream_backup_set() -> Vec<InfoBackupData> {
    let f1 = "20181119-152138F";
    let f2 = "20181119-152800F";
    let d2 = "20181119-152800F_20181119-152152D";
    let i2 = "20181119-152800F_20181119-152155I";
    let f3 = "20181119-152900F";
    let d3 = "20181119-152900F_20181119-152600D";
    vec![
        backup_data(f1, BackupType::Full, None, 1, 1542640898, 1542640911),
        backup_data(f2, BackupType::Full, None, 1, 1542640898, 1542640911),
        backup_data(d2, BackupType::Diff, Some(f2), 1, 1542640912, 1542640915),
        backup_data(i2, BackupType::Incr, Some(d2), 1, 1542640912, 1542640915),
        backup_data(f3, BackupType::Full, None, 1, 1542640898, 1542640911),
        backup_data(d3, BackupType::Diff, Some(f3), 1, 1542640912, 1542640915),
    ]
}

#[test]
fn full_retention_two_expires_only_the_oldest_full() {
    let _guard = config_lock();
    let root = temp_root("full-table-2");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let repo = build_repo(&root, &upstream_backup_set());

    load_expire_config(&repo, &log, &["--repo1-retention-full=2"]);
    cmd_expire().expect("expire");

    // `expireFullBackup()` with retention-full=2: F1 is expired, F2 and its dependents survive.
    assert_eq!(
        labels(&repo),
        vec![
            "20181119-152800F".to_string(),
            "20181119-152800F_20181119-152152D".to_string(),
            "20181119-152800F_20181119-152155I".to_string(),
            "20181119-152900F".to_string(),
            "20181119-152900F_20181119-152600D".to_string(),
        ]
    );
    assert!(!has_dir(&repo, "20181119-152138F"));
}

#[test]
fn full_retention_one_expires_a_full_backup_with_its_dependents() {
    let _guard = config_lock();
    let root = temp_root("full-table-1");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let repo = build_repo(&root, &upstream_backup_set());

    load_expire_config(&repo, &log, &["--repo1-retention-full=1"]);
    cmd_expire().expect("expire");

    // `expireFullBackup()` with retention-full=1: F1, then F2 with its diff and incr dependents,
    // are expired; F3 and its diff survive.
    assert_eq!(
        labels(&repo),
        vec![
            "20181119-152900F".to_string(),
            "20181119-152900F_20181119-152600D".to_string(),
        ]
    );
    assert!(!has_dir(&repo, "20181119-152800F"));
    assert!(!has_dir(&repo, "20181119-152800F_20181119-152152D"));
    assert!(!has_dir(&repo, "20181119-152800F_20181119-152155I"));
}

#[test]
fn diff_retention_counts_full_backups_but_does_not_expire_them() {
    let _guard = config_lock();
    let root = temp_root("diff-table");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let repo = build_repo(&root, &upstream_backup_set());

    load_expire_config(&repo, &log, &["--repo1-retention-diff=2"]);
    cmd_expire().expect("expire");

    // `expireDiffBackup()` with retention-diff=2: F1 and F2 count toward the retention but are
    // skipped; the oldest diff (D2) and its dependent incr (I2) are expired.
    assert_eq!(
        labels(&repo),
        vec![
            "20181119-152138F".to_string(),
            "20181119-152800F".to_string(),
            "20181119-152900F".to_string(),
            "20181119-152900F_20181119-152600D".to_string(),
        ]
    );
    assert!(!has_dir(&repo, "20181119-152800F_20181119-152152D"));
    assert!(!has_dir(&repo, "20181119-152800F_20181119-152155I"));
}

#[test]
fn set_with_a_missing_backup_warns_and_removes_nothing() {
    let _guard = config_lock();
    let root = temp_root("set-missing");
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

    // `cfgLoad` opens `<log-path>/<stanza>-expire.log`; set the same path so the warning is
    // captured (`expire.c:1524-1529`).
    let log_file = log.join("test-expire.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Info,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(log_file.to_str().unwrap()).expect("log file");

    load_expire_config(&repo, &log, &["--set=20240101-000000F_20240101-010000D"]);
    cmd_expire().expect("a missing --set backup is a warning, not an error");
    crate_log::handler::close_file().expect("close log");

    let text = std::fs::read_to_string(&log_file).expect("read log");
    assert!(
        text.contains("backup 20240101-000000F_20240101-010000D does not exist"),
        "the warning must name the missing backup: {text}"
    );
    assert!(has_dir(&repo, f1), "nothing may be removed");
}
