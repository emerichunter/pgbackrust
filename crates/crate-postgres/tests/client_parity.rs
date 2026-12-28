//! Client parity test against a live PostgreSQL cluster over Unix socket.
//!
//! # Pre-requisites
//!
//! Set `PGBR_PGDATA` to a live cluster data directory. Tests are skipped with an explicit
//! eprintln when the variable is unset or the directory has no `global/pg_control`.
//!
//! # Tests
//!
//! 1. `SELECT 1` returns `1`.
//! 2. `SELECT datname FROM pg_database ORDER BY 1` returns the expected database names,
//!    verified against a native Postgres client query.
//! 3. `SELECT * FROM does_not_exist` returns an error message and does not hang or panic.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate_postgres::client::PgClient;

fn find_pgdata() -> Option<PathBuf> {
    if let Ok(pgdata) = std::env::var("PGBR_PGDATA") {
        let path = PathBuf::from(&pgdata);
        if path.join("global/pg_control").exists() {
            return Some(path);
        }
        eprintln!(
            "[client_parity] PGBR_PGDATA={pgdata} but global/pg_control not found there — skipping"
        );
        return None;
    }
    eprintln!("[client_parity] skipping: set PGBR_PGDATA to a PostgreSQL data directory");
    None
}

#[test]
fn test_select_one_returns_one() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut client = PgClient::connect_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to connect to PostgreSQL");

    let result = client.simple_query("SELECT 1").expect("SELECT 1 failed");
    assert!(
        !result.rows.is_empty(),
        "expected at least one row from SELECT 1"
    );
    assert!(
        !result.columns.is_empty(),
        "expected at least one column from SELECT 1"
    );
    assert_eq!(result.rows[0][0], "1", "SELECT 1 should return 1");
}

#[test]
fn test_select_databases_matches_oracle() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut client = PgClient::connect_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to connect to PostgreSQL");

    let result = client
        .simple_query("SELECT datname FROM pg_database ORDER BY 1")
        .expect("SELECT datname failed");

    let names: Vec<String> = result.rows.iter().map(|r| r[0].clone()).collect();
    assert!(!names.is_empty(), "expected at least one database name");

    // Get oracle list via psql -Atc
    let oracle_names = get_oracle_databases(&pgdata);

    assert!(
        !oracle_names.is_empty(),
        "oracle returned zero databases — test is invalid"
    );
    assert!(
        !names.is_empty(),
        "PgClient returned zero databases — test is invalid"
    );

    for (i, (ours, oracle)) in names.iter().zip(oracle_names.iter()).enumerate() {
        assert_eq!(
            ours, oracle,
            "database name mismatch at index {i}: PgClient='{ours}' vs oracle='{oracle}'"
        );
    }
    assert_eq!(
        names.len(),
        oracle_names.len(),
        "row count mismatch: PgClient={} vs oracle={}",
        names.len(),
        oracle_names.len()
    );
}

#[test]
fn test_failed_query_returns_error() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let user = os_user();
    let mut client = PgClient::connect_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to connect to PostgreSQL");

    let result = client.simple_query("SELECT * FROM does_not_exist");
    match result {
        Err(err) => {
            let msg = err.message();
            assert_eq!(err.name(), "db-query", "server error is DbQueryError");
            assert!(
                msg.to_lowercase().contains("exist") || msg.to_lowercase().contains("relation"),
                "error message should mention the relation does not exist, got: {msg}"
            );
        }
        Ok(_) => {
            panic!("expected an error from query on non-existent table, but it succeeded");
        }
    }
}

/// Get database names using the system psql (oracle, not library code).
fn get_oracle_databases(pgdata: &Path) -> Vec<String> {
    let sock_dir = find_socket_dir(pgdata);
    let output = Command::new("psql")
        .args(["-Atc", "SELECT datname FROM pg_database ORDER BY 1"])
        .env("PGDATA", pgdata)
        .env("PGHOST", sock_dir)
        .env("PGPORT", port_of(pgdata).to_string())
        .output()
        .expect("psql not found or failed to run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Get the current OS username for peer auth.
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
fn find_socket_dir(pgdata: &Path) -> String {
    let conf_path = pgdata.join("postgresql.conf");
    if let Ok(file) = std::fs::File::open(&conf_path) {
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.starts_with("unix_socket_directories") {
                if let Some(val) = trimmed
                    .split('=')
                    .nth(1)
                    .map(|s| s.trim().trim_matches('\''))
                {
                    if !val.is_empty() {
                        return val.to_string();
                    }
                }
            }
        }
    }
    "/var/run/postgresql".to_string()
}
