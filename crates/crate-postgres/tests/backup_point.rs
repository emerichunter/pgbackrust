//! Online backup start/stop parity tests against a live PostgreSQL cluster.
//!
//! # Pre-requisites
//!
//! Set `PGBR_PGDATA` or fall back to `/var/lib/postgresql/16/main`. Tests are skipped
//! with an explicit eprintln if no cluster is found.
//!
//! # PostgreSQL 15+ note
//!
//! `pg_is_in_backup()` was removed in PostgreSQL 15 with the exclusive-backup API, and the
//! backup started by `pg_backup_start()` is session-local. "The backup was stopped" is
//! therefore verified with the server directly: a second `pg_backup_stop()` in the same
//! session errors with "backup is not in progress".

use std::path::PathBuf;

use crate_postgres::db::Db;
use crate_postgres::lsn::Lsn;

fn find_pgdata() -> Option<PathBuf> {
    if let Ok(pgdata) = std::env::var("PGBR_PGDATA") {
        let path = PathBuf::from(&pgdata);
        if path.join("global/pg_control").exists() {
            return Some(path);
        }
        eprintln!(
            "[backup_point] PGBR_PGDATA={pgdata} but global/pg_control not found there — skipping"
        );
        return None;
    }
    let default = PathBuf::from("/var/lib/postgresql/16/main");
    if default.join("global/pg_control").exists() {
        return Some(default);
    }
    eprintln!(
        "[backup_point] no PGDATA found (tried PGBR_PGDATA env and /var/lib/postgresql/16/main) — skipping"
    );
    None
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

/// Extract the LSN named by `START WAL LOCATION:` in a `backup_label` file.
fn label_start_lsn(label: &str) -> Lsn {
    let rest = label
        .split_once("START WAL LOCATION:")
        .expect("label file must contain START WAL LOCATION")
        .1;
    let lsn = rest
        .split_whitespace()
        .next()
        .expect("label file has no LSN after START WAL LOCATION");
    lsn.parse().expect("label file LSN is not valid X/Y hex")
}

#[test]
fn backup_start_then_stop_round_trip() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };
    let user = os_user();

    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

    let start = db
        .backup_start("pgbackrust-c2-test", false)
        .expect("failed to start backup");

    // The start LSN parses (it is an Lsn, not a string) and is non-zero.
    assert!(!start.lsn.is_zero(), "start LSN must be non-zero");
    assert!(
        !start.wal_segment_name.is_empty(),
        "start WAL segment name must not be empty"
    );

    let stop = db.backup_stop().expect("failed to stop backup");

    // The returned label file names the same LSN the start reported.
    assert!(
        stop.backup_label.contains("START WAL LOCATION:"),
        "label file must contain START WAL LOCATION"
    );
    assert_eq!(
        label_start_lsn(&stop.backup_label),
        start.lsn,
        "label file must name the start LSN {}",
        start.lsn
    );

    // The session no longer reports a backup open.
    assert!(
        !db.is_in_backup(),
        "session must not be in backup after stop"
    );

    // Server-verified: a second stop in the same session errors because the backup is gone.
    match db.backup_stop() {
        Err(err) => {
            assert_eq!(err.name(), "db-query", "server error is DbQueryError");
            assert!(
                err.message().contains("not in progress"),
                "expected a 'backup is not in progress' error, got: {}",
                err.message()
            );
        }
        Ok(_) => panic!("a second backup_stop must fail: the backup was already stopped"),
    }
}

#[test]
fn dropping_session_stops_backup() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };
    let user = os_user();

    {
        let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");
        db.backup_start("pgbackrust-c2-guard", false)
            .expect("failed to start backup");
        assert!(db.is_in_backup(), "session must report an open backup");
        // `db` is dropped here without an explicit stop; the guard must stop it.
    }

    // A fresh session must be able to take and release a backup, proving the cluster was not
    // left in a broken state by the dropped session.
    let mut fresh = Db::open(&pgdata, "postgres", &user).expect("failed to open fresh session");
    assert!(
        !fresh.is_in_backup(),
        "fresh session must not report an open backup"
    );
    fresh
        .backup_start("pgbackrust-c2-guard-check", false)
        .expect("cluster unusable after drop: could not start a backup");
    fresh
        .backup_stop()
        .expect("cluster unusable after drop: could not stop a backup");
}

#[test]
fn second_backup_on_same_session_errors() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };
    let user = os_user();

    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

    db.backup_start("pgbackrust-c2-double", false)
        .expect("failed to start backup");

    let err = db
        .backup_start("pgbackrust-c2-double-2", false)
        .expect_err("a second backup start on the same session must fail");

    assert_eq!(err.name(), "db-query", "server error is DbQueryError");
    assert!(
        err.message().contains("already in progress"),
        "expected a 'backup is already in progress' error, got: {}",
        err.message()
    );

    db.backup_stop()
        .expect("failed to clean up the first backup");
}
