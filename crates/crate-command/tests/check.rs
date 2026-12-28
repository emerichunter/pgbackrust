//! Integration tests for the `check` command (`src/command/check/`).
//!
//! These drive the real command layer over a repository this test creates with
//! [`stanza_create_repo`], so the info files, their `.copy` companions and the repository layout
//! are exactly what the writer produces. `check` is then required to accept the clean repository
//! and to reject the same repository once an info file is corrupted or missing, naming the file.
//!
//! The `check --report` document is compared byte for byte against the reference binary, which
//! serves `check --report` without a database connection.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::check::cmd_check;
use crate_command::check::common::{
    DbConfig, check_db_config, check_stanza_info, check_stanza_info_pg,
};
use crate_command::check::report::check_report;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_config::load::cfg_load;
use crate_info::info_archive::InfoArchive;
use crate_info::info_backup::InfoBackup;

/// The reference pgBackRest binary, used for the report differential.
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-check-{name}-{}-{}",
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

fn pgport() -> String {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if !port.is_empty() {
            return port;
        }
    }
    std::fs::read_to_string(format!("{}/postmaster.pid", pgdata()))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse::<u16>().ok())
        })
        .map(|port| port.to_string())
        .unwrap_or_else(|| "5432".to_string())
}

fn require_pgdata() -> Option<String> {
    let pg = pgdata();
    if pg.is_empty() || !Path::new(&pg).join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return None;
    }
    Some(pg)
}

/// Create an empty (unencrypted) stanza the way `stanza-create` does.
fn make_repo(repo: &Path, log: &Path) -> std::path::PathBuf {
    std::fs::create_dir(repo).expect("create repo root");
    std::fs::create_dir(log).expect("create log root");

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
    std::path::PathBuf::from(repo)
}

/// Write the config file the command is loaded with.
fn write_config(root: &Path, repo: &Path, log: &Path) -> PathBuf {
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-stderr=off\n\n\
             [{STANZA}]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            log.display(),
            pgdata(),
            pgport(),
        ),
    )
    .expect("write config");
    conf
}

fn load_check_config(conf: &Path) {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "check".to_string(),
    ];
    cfg_load(&args);
}

/// Flip the first `db-id=1` to `db-id=2` so the file's checksum no longer matches.
fn tamper_info(path: &Path) {
    let data = std::fs::read(path).expect("read info file");
    let needle = b"db-id=1";
    let pos = data
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("info file must contain db-id");
    let mut tampered = data;
    tampered[pos + needle.len() - 1] = b'2';
    std::fs::write(path, tampered).expect("write tampered info file");
}

#[test]
fn check_accepts_a_clean_repository_and_rejects_a_damaged_one() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("repo");
    let repo = make_repo(&root.join("repo"), &root.join("log"));
    let conf = write_config(&root, &repo, &root.join("log"));

    load_check_config(&conf);

    // ── checkDbConfig() ──────────────────────────────────────────────────
    let db = DbConfig {
        version: 160000,
        data_path: pgdata(),
        archive_mode: Some("on".to_string()),
        archive_command: Some(format!("pgbackrest --stanza={STANZA} archive-push %p")),
    };
    check_db_config(160000, 0, &db, false).expect("matching db config");

    let version_err = check_db_config(150000, 0, &db, false).expect_err("version mismatch");
    assert!(
        version_err
            .message()
            .contains("do not match version '15' and"),
        "unexpected mismatch message: {}",
        version_err.message()
    );

    let off = DbConfig {
        version: 160000,
        data_path: pgdata(),
        archive_mode: Some("off".to_string()),
        archive_command: None,
    };
    let off_err = check_db_config(160000, 0, &off, false).expect_err("archive_mode off");
    assert_eq!(off_err.message(), "archive_mode must be enabled");

    // ── checkStanzaInfo() ────────────────────────────────────────────────
    let archive = InfoArchive::new(100000, 6_569_239_123_849_665_679, REPO_FORMAT, None);
    let backup = InfoBackup::new(
        100000,
        6_569_239_123_849_665_679,
        201707211,
        REPO_FORMAT,
        None,
    );
    check_stanza_info(
        0,
        &archive.info_pg,
        archive.format,
        &backup.info_pg,
        backup.format,
    )
    .expect("stanza info files match");

    // A different system id must be reported with both values.
    let backup_bad = InfoBackup::new(
        100000,
        6_569_239_123_849_665_999,
        201707211,
        REPO_FORMAT,
        None,
    );
    let sysid_err = check_stanza_info(
        0,
        &archive.info_pg,
        archive.format,
        &backup_bad.info_pg,
        backup_bad.format,
    )
    .expect_err("system id mismatch");
    assert!(
        sysid_err.message().contains("6569239123849665999"),
        "unexpected mismatch message: {}",
        sysid_err.message()
    );

    // A format mismatch names the repository the mismatch was found in and the newer format.
    let archive_6 = InfoArchive::new(100000, 6_569_239_123_849_665_679, 6, None);
    let format_err = check_stanza_info(0, &archive_6.info_pg, 6, &backup.info_pg, 5)
        .expect_err("format mismatch");
    assert!(
        format_err.message().contains("--repo1-format=6"),
        "unexpected format message: {}",
        format_err.message()
    );

    // ── cmdCheck() clean ─────────────────────────────────────────────────
    cmd_check().expect("clean repository must pass");

    // ── checkStanzaInfoPg() ──────────────────────────────────────────────
    let control = pg_control_from_path(&pgdata()).expect("pg_control");
    check_stanza_info_pg(0, control.version, control.system_id)
        .expect("info files must match the current database");

    let pg_err = check_stanza_info_pg(0, control.version, control.system_id ^ 1)
        .expect_err("system id mismatch");
    assert!(
        pg_err.message().contains("do not match the database"),
        "unexpected database mismatch message: {}",
        pg_err.message()
    );

    // ── cmdCheck() with a corrupt info file ──────────────────────────────
    let archive_dir = repo.join("archive").join(STANZA);
    let backup_info = repo.join("backup").join(STANZA).join("backup.info");
    let backup_copy = repo.join("backup").join(STANZA).join("backup.info.copy");
    assert!(archive_dir.exists(), "archive.info must have been written");

    tamper_info(&backup_info);
    tamper_info(&backup_copy);
    let corrupt_err = cmd_check().expect_err("corrupt repository must fail");
    assert!(
        corrupt_err.message().contains("backup.info"),
        "corrupt failure must name the file: {}",
        corrupt_err.message()
    );

    // ── cmdCheck() with a missing info file ──────────────────────────────
    std::fs::remove_file(&backup_info).expect("remove backup.info");
    std::fs::remove_file(&backup_copy).expect("remove backup.info.copy");
    let missing_err = cmd_check().expect_err("missing repository must fail");
    assert!(
        missing_err.message().contains("backup.info"),
        "missing failure must name the file: {}",
        missing_err.message()
    );

    // ── cmdCheck() --report writes the document and returns ──────────────
    cfg_load(&[
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "--report".to_string(),
        "check".to_string(),
    ]);
    cmd_check().expect("report command must succeed");
}

/// `check --report` is byte-identical to the reference binary.
///
/// `check --report` needs no database, so the reference binary renders the document from an empty
/// environment and no config file: `{"cfg":{"env":{},"file":null}}`. The test is skipped if this
/// process carries `PGBACKREST_*` variables (which would change our side) or the oracle is
/// unavailable, so it never fails for an environmental reason.
#[test]
fn check_report_matches_the_oracle() {
    if !Path::new(ORACLE).exists() {
        return;
    }
    if std::env::vars().any(|(key, _)| key.starts_with("PGBACKREST_")) {
        return;
    }

    let output = Command::new(ORACLE)
        .env_clear()
        .args(["--allow-root", "--report", "check"])
        .output()
        .expect("run the reference binary");
    let oracle = String::from_utf8_lossy(&output.stdout).into_owned();

    assert_eq!(
        oracle, "{\"cfg\":{\"env\":{},\"file\":null}}",
        "reference report differs from the expected document"
    );
    assert_eq!(oracle, check_report().log_text());
}
