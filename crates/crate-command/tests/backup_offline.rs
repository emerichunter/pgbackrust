//! Offline backups (`--no-online`, `src/command/backup/`).
//!
//! An offline backup reads `pg_control` from disk, never connects to PostgreSQL and never takes a
//! backup point, so the completed manifest carries no LSN/archive range and no `backup_label`/
//! `tablespace_map`, the log has no `execute backup start`/`stop` lines, and `archive-check`
//! resolves to false. These tests build a minimal PGDATA (a real `pg_control` plus one relation) so
//! the whole path runs without a live server, and drive it through the same config loader and
//! command handler the binary uses.
//!
//! The scenarios share the process-global configuration, so they live in one `#[test]`.

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_info::info_backup::info_backup_load_file;
use crate_info::manifest::{manifest_load, manifest_path_pg};

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-offline-{name}-{}-{}",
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
    std::env::var("PGBR_PGDATA").unwrap_or_else(|_| "/var/lib/postgresql/16/frozen".to_string())
}

/// A minimal but valid PGDATA: the fixture's `pg_control`, a `PG_VERSION`, and one relation page
/// whose `pd_upper` is non-zero so it is not skipped as an all-zero page.
fn synthetic_pgdata(root: &Path) -> String {
    let pg = root.join("pg");
    std::fs::create_dir_all(pg.join("global")).expect("global dir");
    std::fs::create_dir_all(pg.join("base/1")).expect("base dir");
    std::fs::copy(
        Path::new(&pgdata()).join("global/pg_control"),
        pg.join("global/pg_control"),
    )
    .expect("copy pg_control");
    std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("PG_VERSION");

    let mut page = vec![0u8; 8192];
    page[14..16].copy_from_slice(&0x2000u16.to_ne_bytes());
    std::fs::write(pg.join("base/1/12345"), page).expect("relation");

    pg.to_string_lossy().to_string()
}

fn write_conf(root: &Path, repo: &Path, pg_path: &str) -> PathBuf {
    let conf = root.join("pgbackrest.conf");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=detail\nexpire-auto=n\n\n\
             [{STANZA}]\npg1-path={pg_path}\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    conf
}

fn run_backup(conf: &Path, extra: &[&str]) -> crate_error::Result<()> {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--compress-type=none".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    cmd_backup()
}

fn backup_log(root: &Path) -> String {
    std::fs::read_to_string(root.join("log").join(format!("{STANZA}-backup.log")))
        .expect("read backup log")
}

/// Advance to the next whole second so the next backup's label is later than the last one's. The
/// label is per-second and a second full backup in the same second is refused as a clock error
/// (`backupLabelCreate`), which would mask the offline checks these scenarios exercise.
fn sleep_remainder() {
    let subsec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before epoch")
        .subsec_millis();
    std::thread::sleep(std::time::Duration::from_millis(
        u64::from(1000 - subsec) + 50,
    ));
}

fn latest_manifest(repo: &Path) -> crate_info::manifest::Manifest {
    let label = std::fs::read_link(repo.join(format!("backup/{STANZA}/latest")))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string();
    let bytes = std::fs::read(repo.join(format!("backup/{STANZA}/{label}/backup.manifest")))
        .expect("read manifest");
    manifest_load(&bytes).expect("manifest parses")
}

fn manifest_files(manifest: &crate_info::manifest::Manifest) -> Vec<String> {
    (0..manifest.file_total())
        .map(|idx| manifest_path_pg(&manifest.file(idx as u32).name).log_text())
        .collect()
}

/// The whole offline surface in one test so the global configuration is not reloaded concurrently.
#[test]
fn offline_backup_never_connects_and_records_no_wal_range() {
    if !Path::new(&pgdata()).join("global/pg_control").exists() {
        eprintln!("skipping: no pg_control in PGBR_PGDATA");
        return;
    }

    let root = temp_root("surface");
    let repo = root.join("repo");
    let pg_path = synthetic_pgdata(&root);
    std::fs::create_dir_all(&repo).expect("repo dir");

    let control = pg_control_from_path(&pg_path).expect("read synthetic pg_control");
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

    let conf = write_conf(&root, &repo, &pg_path);

    // ── offline full backup, forced past a postmaster.pid ───────────────────────────────────────
    std::fs::write(Path::new(&pg_path).join("postmaster.pid"), b"1234\n").expect("postmaster.pid");
    run_backup(&conf, &["--no-online", "--force"]).expect("forced offline backup");

    let manifest = latest_manifest(&repo);
    assert!(
        !manifest.data.backup_option_online,
        "the manifest must record an offline backup"
    );
    assert_eq!(manifest.data.lsn_start, None, "offline has no start LSN");
    assert_eq!(manifest.data.lsn_stop, None, "offline has no stop LSN");
    assert_eq!(
        manifest.data.archive_start, None,
        "offline has no start WAL"
    );
    assert_eq!(manifest.data.archive_stop, None, "offline has no stop WAL");
    assert_eq!(
        manifest
            .data
            .backup_option_checksum_page
            .as_ref()
            .map(crate_types::variant::var_bool),
        Some(false),
        "checksum-page is not set offline, so it resolves to false"
    );

    let files = manifest_files(&manifest);
    assert!(
        !files.iter().any(|name| name == "backup_label"),
        "an offline backup copies no backup_label: {files:?}"
    );
    assert!(
        !files.iter().any(|name| name == "tablespace_map"),
        "an offline backup copies no tablespace_map"
    );

    let info = info_backup_load_file(
        &repo
            .join(format!("backup/{STANZA}/backup.info"))
            .to_string_lossy(),
        None,
    )
    .expect("load backup.info");
    let entry = info.backup_data((info.backup_data_total() - 1) as u32);
    assert!(
        !entry.option_online,
        "backup.info records option-online=false"
    );
    assert!(
        !entry.option_archive_check,
        "archive-check resolves to false offline"
    );

    // ── the log surface ─────────────────────────────────────────────────────────────────────────
    let log = backup_log(&root);
    assert!(
        log.contains(
            "--no-online passed and postmaster.pid exists but --force was passed so backup will continue"
        ),
        "the forced-offline warning must be logged:\n{log}"
    );
    assert!(
        !log.contains("execute backup start"),
        "an offline backup never starts a backup point:\n{log}"
    );
    assert!(
        !log.contains("execute backup stop"),
        "an offline backup never stops a backup point:\n{log}"
    );
    assert!(
        log.contains("new backup label = "),
        "the label line is logged:\n{log}"
    );
    assert!(
        log.contains("full backup size = "),
        "the size line is logged:\n{log}"
    );

    // ── backup-standby is refused with a warning naming the option ──────────────────────────────
    sleep_remainder();
    run_backup(&conf, &["--no-online", "--force", "--backup-standby=y"])
        .expect("backup-standby offline is a warning, not an error");
    let log = backup_log(&root);
    assert!(
        log.contains(
            "option backup-standby is enabled but backup is offline - backups will be performed from the primary"
        ),
        "backup-standby offline warning missing:\n{log}"
    );

    // ── without --force a postmaster.pid aborts with upstream's error ───────────────────────────
    sleep_remainder();
    let error = run_backup(&conf, &["--no-online"]).expect_err("running cluster must abort");
    assert_eq!(error.error_type(), crate_error::error_type("pg-running"));
    assert_eq!(
        error.message(),
        "--no-online passed but postmaster.pid exists - looks like PostgreSQL is running. Shut down \
PostgreSQL and try again, or use --force."
    );

    // ── an explicit --checksum-page=y is kept offline ───────────────────────────────────────────
    sleep_remainder();
    run_backup(&conf, &["--no-online", "--force", "--checksum-page=y"])
        .expect("offline backup with explicit checksum-page");
    let manifest = latest_manifest(&repo);
    assert_eq!(
        manifest
            .data
            .backup_option_checksum_page
            .as_ref()
            .map(crate_types::variant::var_bool),
        Some(true),
        "an explicitly enabled checksum-page is not reset offline"
    );

    // ── a path without a readable control file fails as upstream fails ──────────────────────────
    let empty = root.join("empty");
    std::fs::create_dir_all(&empty).expect("empty dir");
    let empty_conf = write_conf(&root, &repo, &empty.to_string_lossy());
    let error = run_backup(&empty_conf, &["--no-online", "--force"])
        .expect_err("missing pg_control must abort");
    assert_eq!(error.error_type(), crate_error::error_type("file-missing"));
    assert_eq!(
        error.message(),
        format!(
            "unable to open missing file '{}/global/pg_control' for read",
            empty.display()
        )
    );

    let _ = std::fs::remove_dir_all(&root);
}
