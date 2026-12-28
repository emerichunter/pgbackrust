//! Catalogue-walk parity tests against a live PostgreSQL cluster.
//!
//! `databases()` and `tablespaces()` are compared against the live catalogue, queried
//! through the crate's own client. Each list is asserted non-empty before the comparison so
//! a walk that walks nothing fails rather than vacuously passing.
//!
//! # Pre-requisites
//!
//! Set `PGBR_PGDATA` to a live cluster data directory. Tests are skipped with an explicit
//! eprintln when the variable is unset or the directory has no `global/pg_control`.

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
    eprintln!("[catalogue] skipping: set PGBR_PGDATA to a PostgreSQL data directory");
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

/// Run an oracle query through the crate's client and return `(oid, name)` pairs.
fn oracle_pairs(pgdata: &std::path::Path, query: &str) -> Vec<(u32, String)> {
    let user = os_user();
    let mut client = PgClient::connect_port(pgdata, "postgres", &user, port_of(pgdata))
        .expect("failed to connect oracle");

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
    let mut db = Db::open_with_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to open session");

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
    let mut db = Db::open_with_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to open session");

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
