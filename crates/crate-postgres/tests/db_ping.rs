//! Db::ping / Db::replay_wait integration tests against a live PostgreSQL cluster.
//!
//! # Pre-requisites
//!
//! Set `PGBR_PGDATA` to a live cluster data directory. Tests are skipped with an explicit
//! `eprintln!` when the variable is unset or the directory has no `global/pg_control`. A
//! primary (non-recovery) cluster is required.

use std::path::PathBuf;

use crate_postgres::db::Db;

fn find_pgdata() -> Option<PathBuf> {
    if let Ok(pgdata) = std::env::var("PGBR_PGDATA") {
        let path = PathBuf::from(&pgdata);
        if path.join("global/pg_control").exists() {
            return Some(path);
        }
        eprintln!(
            "[db_ping] PGBR_PGDATA={pgdata} but global/pg_control not found there — skipping"
        );
        return None;
    }
    eprintln!("[db_ping] skipping: set PGBR_PGDATA to a PostgreSQL data directory");
    None
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

fn port_of(pgdata: &std::path::Path) -> u16 {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if let Ok(port) = port.parse() {
            return port;
        }
    }
    std::fs::read_to_string(pgdata.join("postmaster.pid"))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse::<u16>().ok())
        })
        .unwrap_or(5432)
}

#[test]
fn ping_on_primary_returns_ok() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut db = Db::open_with_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to open session");

    // First ping — must query the server
    let result = db.ping(false);
    assert!(
        result.is_ok(),
        "ping(false) on a primary must succeed: {result:?}",
    );

    // Second immediate ping — must NOT query (interval check), but must return Ok
    let result2 = db.ping(false);
    assert!(
        result2.is_ok(),
        "second ping(false) on a primary must succeed: {result2:?}",
    );
}

#[test]
fn ping_force_on_primary_returns_ok() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut db = Db::open_with_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to open session");

    // Force-ping — always queries the server
    let result = db.ping(true);
    assert!(
        result.is_ok(),
        "ping(true) on a primary must succeed: {result:?}",
    );
}

#[test]
fn replay_wait_on_primary_errors_not_a_standby() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut db = Db::open_with_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to open session");

    // replay_wait on a primary: either the checkpoint-ahead check fires first
    // (because checkpoint > target) or the null-lsn check fires.  Both are
    // valid failure modes — we just verify a typed error with a non-empty message.
    let err = db
        .replay_wait("0/0", 1, 1000)
        .expect_err("replay_wait on a primary must error");

    let msg = err.message();
    assert!(!msg.is_empty(), "error message must not be empty");
    assert!(
        matches!(err.name(), "db-mismatch" | "archive-timeout"),
        "replay_wait error must carry its upstream class, got: {}",
        err.name()
    );

    // The error should mention either the null-lsn query or a checkpoint ahead
    let mentions_replay_query = msg.contains("unable to query replay lsn on the standby");
    let mentions_checkpoint_ahead = msg.contains("checkpoint") && msg.contains("ahead of target");
    assert!(
        mentions_replay_query || mentions_checkpoint_ahead,
        "error must mention either the replay-lsn query or a checkpoint-ahead: {msg:?}",
    );
}
