//! Db::ping / Db::replay_wait integration tests against a live PostgreSQL cluster.
//!
//! # Pre-requisites
//!
//! Set `PGBR_PGDATA` or fall back to `/var/lib/postgresql/16/main`. Tests are skipped
//! with an explicit `eprintln!` if no cluster is found.  A primary (non-recovery)
//! cluster is required.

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
    let default = PathBuf::from("/var/lib/postgresql/16/main");
    if default.join("global/pg_control").exists() {
        return Some(default);
    }
    eprintln!(
        "[db_ping] no PGDATA found (tried PGBR_PGDATA env and /var/lib/postgresql/16/main) — skipping"
    );
    None
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

#[test]
fn ping_on_primary_returns_ok() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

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
    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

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
    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

    // replay_wait on a primary: either the checkpoint-ahead check fires first
    // (because checkpoint > target) or the null-lsn check fires.  Both are
    // valid failure modes — we just verify an error with a non-empty message.
    let result = db.replay_wait("0/0", 1, 1000);
    assert!(
        result.is_err(),
        "replay_wait on a primary must error: {result:?}",
    );

    // Get the error string via pattern matching
    let msg: String = match result {
        Err(e) => e,
        _ => panic!("expected error but got Ok: {result:?}"),
    };

    assert!(!msg.is_empty(), "error message must not be empty");

    // The error should mention either the null-lsn query or a checkpoint ahead
    let mentions_replay_query = msg.contains("unable to query replay lsn on the standby");
    let mentions_checkpoint_ahead = msg.contains("checkpoint") && msg.contains("ahead of target");
    assert!(
        mentions_replay_query || mentions_checkpoint_ahead,
        "error must mention either the replay-lsn query or a checkpoint-ahead: {msg:?}",
    );
}

#[test]
fn replay_wait_always_errors_on_primary() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

    // replay_wait with target_lsn below checkpoint should still err because
    // on a primary the null-replay-lsn check fires first.
    let result = db.replay_wait("0/0", 1, 1000);
    assert!(
        result.is_err(),
        "replay_wait must error on a primary: {result:?}"
    );

    let msg: String = match result {
        Err(e) => e,
        _ => panic!("expected error: {result:?}"),
    };

    // The error text must be non-empty and meaningful
    assert!(!msg.is_empty(), "error message must not be empty");
}
