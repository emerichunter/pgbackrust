//! Online-path tests for `pgValidate()` (`src/command/stanza/common.c:53-80`).
//!
//! The port's `pgValidate()` has two branches: with `--online` (the default) it discovers the
//! primary through the database helper, reads that session's `pg_control`, and checks the
//! configured `pg-path`/version (and archive settings) against the live cluster; with
//! `--no-online` it reads the control file from `pg-path` directly.
//!
//! These tests need a live cluster and the two clusters this host provides: the *main* cluster on
//! port 5432 and the *frozen* copy on port 55432 (`PGBR_PGDATA`, defaulting to the frozen data
//! directory). The mismatch test is the exact failure the encrypted-oracle differential caught:
//! `pg-path` pointing at one cluster while `pg-port` reaches the other.
//!
//! They live in their own binary because the configuration is a process-wide singleton.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate_command::check::common::{DbConfig, check_db_config};
use crate_command::db::db_get;
use crate_command::stanza::{cmd_stanza_create, pg_control_from_path, pg_validate};
use crate_config::load::cfg_load;
use crate_postgres::db::Db;

const STANZA: &str = "test";

/// Serialise the tests: `cfg_load` publishes a process-global configuration.
fn config_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-stanza-online-{name}-{}-{}",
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

/// The data directory of the fixture cluster (`PGBR_PGDATA`). The test skips when it is unset.
fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

fn require_pgdata() -> Option<String> {
    let pg = pgdata();
    if pg.is_empty() || !Path::new(&pg).join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return None;
    }
    Some(pg)
}

fn port_of(pg: &str) -> String {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if !port.is_empty() {
            return port;
        }
    }
    std::fs::read_to_string(format!("{pg}/postmaster.pid"))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse::<u16>().ok())
        })
        .map(|port| port.to_string())
        .unwrap_or_else(|| "5432".to_string())
}

/// The port of the fixture cluster (`PGBR_PGPORT`, else the cluster's postmaster.pid).
fn pgport() -> String {
    port_of(&pgdata())
}

/// The data directory of the other cluster on this host, used as the "wrong" port target.
fn main_pgdata() -> String {
    std::env::var("PGBR_MAIN_PGDATA").unwrap_or_default()
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

/// Write a config with one `pg[N]` stanza section.
fn write_config(root: &Path, repo: &Path, log: &Path, pg_path: &str, pg_port: &str) -> PathBuf {
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-stderr=off\n\n\
             [{STANZA}]\npg1-path={pg_path}\npg1-port={pg_port}\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    conf
}

fn load(conf: &Path, command: &str, extra: &[&str]) {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    args.push(command.to_string());
    cfg_load(&args);
}

fn make_dirs(root: &Path) -> (PathBuf, PathBuf) {
    let repo = root.join("repo");
    let log = root.join("log");
    std::fs::create_dir_all(&repo).expect("create repo");
    std::fs::create_dir_all(&log).expect("create log");
    (repo, log)
}

/// The exact upstream message for a `pg-path`/`pg-port` mismatch, as the reference binary emits
/// it. `pg_version` is the control-file version (the configured path's cluster), `db_version` and
/// `db_path` are what the queried cluster reports.
fn mismatch_message(
    pg_version: &str,
    db_path: &str,
    db_version: &str,
    configured_path: &str,
) -> String {
    format!(
        "version '{db_version}' and path '{db_path}' queried from cluster do not match version \
         '{pg_version}' and '{configured_path}' read from '{configured_path}/global/pg_control'\n\
         HINT: the pg1-path and pg1-port settings likely reference different clusters.",
    )
}

/// `stanza-create` (online) aborts with the 058 mismatch when the configured `pg-path` is one
/// cluster and `pg-port` reaches another — the exact differential failure.
#[test]
fn stanza_create_online_aborts_with_058_on_path_port_mismatch() {
    if require_pgdata().is_none() {
        return;
    }
    let main_pg = main_pgdata();
    if main_pg.is_empty() || !Path::new(&main_pg).join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_MAIN_PGDATA to a second PostgreSQL data directory");
        return;
    }
    let _guard = config_lock();
    let root = temp_root("mismatch");
    let (repo, log) = make_dirs(&root);

    let pg_path = pgdata();
    let control = pg_control_from_path(&pg_path).expect("read control from the configured path");

    let main_port: u16 = port_of(&main_pg).parse().expect("main port");
    let main = Db::open_with_port(Path::new(&main_pg), "postgres", &os_user(), main_port)
        .expect("connect to the main cluster");
    let db_path = main.pg_data_path().to_string();
    let db_version = crate_postgres::version::pg_version_to_str(main.pg_version());

    let conf = write_config(&root, &repo, &log, &pg_path, &main_port.to_string());
    load(&conf, "stanza-create", &[]);

    let error = cmd_stanza_create().expect_err("path/port mismatch must abort");
    assert_eq!(error.code(), 58, "exit code must be the upstream 058");
    assert_eq!(error.name(), "db-mismatch");
    assert_eq!(
        error.message(),
        mismatch_message(
            &crate_postgres::version::pg_version_to_str(control.version),
            &db_path,
            &db_version,
            &pg_path,
        ),
    );
}

/// `stanza-create` (online) succeeds when `pg-path` and `pg-port` name the same cluster.
#[test]
fn stanza_create_online_succeeds_when_path_and_port_agree() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = config_lock();
    let root = temp_root("agree");
    let (repo, log) = make_dirs(&root);

    let conf = write_config(&root, &repo, &log, &pgdata(), &pgport());
    load(&conf, "stanza-create", &[]);

    cmd_stanza_create().expect("path/port agreement must make stanza-create succeed");

    // The online path validated the cluster and wrote the info pair.
    assert!(repo.join(format!("archive/{STANZA}/archive.info")).exists());
    assert!(repo.join(format!("backup/{STANZA}/backup.info")).exists());
}

/// `archive_mode = off` reaches `archive_mode must be enabled` when the command validates the
/// archive configuration (`checkDbConfig()`, common.c:75-95).
///
/// The check through a command is the `check` command: upstream's config marks `archive-check`
/// valid for `archive-push`, `backup` and `check` only (`build/config.yaml:1091-1108`), so
/// `stanza-create` does not perform it — verified against the reference binary, which exits 0 for
/// `stanza-create` on this frozen cluster with `archive_mode = off`. `stanza-create` still
/// performs the path/version check through the same `checkDbConfig()` call, which the mismatch
/// test above proves. This test therefore drives the archive branch through the command that
/// actually carries the option, using the same online helper `pgValidate()` now uses.
#[test]
fn check_db_config_archive_mode_off_is_reached_from_online_session() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = config_lock();
    let root = temp_root("archive-off");
    let (repo, log) = make_dirs(&root);

    let conf = write_config(&root, &repo, &log, &pgdata(), &pgport());
    load(&conf, "check", &[]);

    let db_group = db_get(false, false, false).expect("discover the primary");
    let primary = db_group
        .primary
        .expect("a primary cluster must be reachable");
    let db_config = DbConfig::from_db(&primary);
    assert_eq!(db_config.archive_mode.as_deref(), Some("off"));

    // The session also carries the checkpoint_timeout GUC (dbCheckpointTimeout()); reading the row
    // is what makes it non-zero rather than a default.
    assert!(
        primary.checkpoint_timeout() > 0,
        "checkpoint_timeout must be read from the live session"
    );

    let error = check_db_config(
        primary.pg_control().version,
        db_group.primary_idx,
        &db_config,
        false,
    )
    .expect_err("archive_mode=off must be rejected");
    assert_eq!(error.name(), "archive-disabled");
    assert_eq!(error.code(), 87);
    assert_eq!(error.message(), "archive_mode must be enabled");
}

/// With `--no-online` the control file is read directly from `pg-path` and no database is
/// required (common.c:77-79).
#[test]
fn no_online_reads_the_control_file_without_a_database() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = config_lock();
    let root = temp_root("offline");
    let (repo, log) = make_dirs(&root);

    // A data directory holding only a copy of `global/pg_control`. If the offline branch used a
    // database at all this would fail, since nothing is listening here.
    let fake_pgdata = root.join("fake-pgdata");
    std::fs::create_dir_all(fake_pgdata.join("global")).expect("create fake pgdata");
    let control_src = Path::new(&pgdata()).join("global").join("pg_control");
    std::fs::copy(&control_src, fake_pgdata.join("global").join("pg_control"))
        .expect("copy pg_control");

    let conf = write_config(&root, &repo, &log, fake_pgdata.to_str().unwrap(), "59999");
    load(&conf, "stanza-create", &["--no-online"]);

    let control = pg_validate().expect("offline validation must read the control file");
    let expected = pg_control_from_path(&pgdata()).expect("read the real control file");
    assert_eq!(control.version, expected.version);
    assert_eq!(control.system_id, expected.system_id);
    assert_eq!(control.catalog_version, expected.catalog_version);
}
