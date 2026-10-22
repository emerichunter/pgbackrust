//! Catalogue-walk parity tests against a live PostgreSQL cluster.
//!
//! `databases()` and `tablespaces()` are compared against the live catalogue, queried
//! through the crate's own client. Each list is asserted non-empty before the comparison so
//! a walk that walks nothing fails rather than vacuously passing.
//!
//! # Pre-requisites
//!
//! Set `PGBR_PGDATA` or fall back to `/var/lib/postgresql/16/main`. Tests are skipped
//! with an explicit eprintln if no cluster is found.

use std::path::PathBuf;

use crate_postgres::client::PgClient;
use crate_postgres::db::Db;

fn find_pgdata() -> Option<PathBuf> {
    if let Ok(pgdata) = std::env::var("PGBR_PGDATA") {
        let path = PathBuf::from(&pgdata);
        if path.join("global/pg_control").exists() {
            return Some(path);
        }
        eprintln!(
            "[catalogue] PGBR_PGDATA={pgdata} but global/pg_control not found there — skipping"
        );
        return None;
    }
    let default = PathBuf::from("/var/lib/postgresql/16/main");
    if default.join("global/pg_control").exists() {
        return Some(default);
    }
    eprintln!(
        "[catalogue] no PGDATA found (tried PGBR_PGDATA env and /var/lib/postgresql/16/main) — skipping"
    );
    None
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

/// Run an oracle query through the crate's client and return `(oid, name)` pairs.
fn oracle_pairs(pgdata: &std::path::Path, query: &str) -> Vec<(u32, String)> {
    let user = os_user();
    let mut client =
        PgClient::connect(pgdata, "postgres", &user).expect("failed to connect oracle");

    let result = client.simple_query(query).expect("oracle query failed");
    assert!(!result.rows.is_empty(), "oracle query returned nothing");

    result
        .rows
        .iter()
        .map(|row| {
            let oid: u32 = row[0].parse().expect("oracle oid not an integer");
            (oid, row[1].clone())
        })
        .collect()
}

#[test]
fn databases_match_catalogue() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

    let ours = db.databases().expect("databases() failed");
    assert!(!ours.is_empty(), "databases() must not be empty");

    let oracle = oracle_pairs(&pgdata, "SELECT oid, datname FROM pg_database ORDER BY oid");
    assert!(!oracle.is_empty(), "live catalogue returned no databases");

    assert_eq!(ours, oracle, "databases() differs from the live catalogue");
}

#[test]
fn tablespaces_match_catalogue() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut db = Db::open(&pgdata, "postgres", &user).expect("failed to open session");

    let ours = db.tablespaces().expect("tablespaces() failed");
    assert!(!ours.is_empty(), "tablespaces() must not be empty");

    let oracle = oracle_pairs(
        &pgdata,
        "select oid::oid, spcname::text from pg_catalog.pg_tablespace",
    );
    assert!(!oracle.is_empty(), "live catalogue returned no tablespaces");

    assert_eq!(
        ours, oracle,
        "tablespaces() differs from the live catalogue"
    );
}
