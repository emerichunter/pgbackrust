//! pg_control parity test against a live PostgreSQL cluster.
//!
//! Reads `pg_control` from the cluster's `PGDATA` and asserts that every parsed field
//! matches what the cluster itself reports via SQL.
//!
//! # Pre-requisites
//!
//! Set `PGBR_PGDATA` to the cluster data directory; if it is unset or has no
//! `global/pg_control`, the test returns early with an explicit eprintln — never silently.
//!
//! # Comparisons
//!
//! | pg_control field | SQL oracle |
//! |------------------|------------|
//! | `system_identifier` | `SELECT system_identifier FROM pg_control_system()` |
//! | `wal_segment_size`  | `SELECT current_setting('wal_segment_size')` (compare as bytes) |
//! | `block_size`        | `SELECT current_setting('block_size')` |
//! | `pg_control_version`| `SELECT current_setting('server_version_num')::int / 10000` |

use std::fs;
use std::path::PathBuf;

use crate_postgres::client::PgClient;
use crate_postgres::control::PgControl;
use crate_postgres::version::pg_version_from_server_num;

/// Find the PGDATA path from env or default fallback.
fn find_pgdata() -> Option<PathBuf> {
    if let Ok(pgdata) = std::env::var("PGBR_PGDATA") {
        let path = PathBuf::from(&pgdata);
        if path.join("global/pg_control").exists() {
            return Some(path);
        }
        eprintln!(
            "[pg_control_parity] PGBR_PGDATA={pgdata} but global/pg_control not found there — skipping"
        );
        return None;
    }
    eprintln!("[pg_control_parity] skipping: set PGBR_PGDATA to a PostgreSQL data directory");
    None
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

#[test]
fn pg_control_values_match_cluster() {
    let pgdata = match find_pgdata() {
        Some(p) => p,
        None => return,
    };

    let control_path = pgdata.join("global/pg_control");
    let data = fs::read(&control_path).expect("failed to read pg_control");
    let control = PgControl::from_bytes(&data[..512]).expect("failed to parse pg_control");

    // Floor: every field must have a non-zero value
    assert!(control.system_id > 0, "system_identifier must be non-zero");
    assert!(control.block_size > 0, "block_size must be non-zero");
    assert!(
        control.wal_segment_size > 0,
        "wal_segment_size must be non-zero"
    );
    assert!(
        control.catalog_version > 0,
        "catalog_version must be non-zero"
    );

    // Connect to the cluster to get oracle values
    let user = os_user();
    let mut client = PgClient::connect_port(&pgdata, "postgres", &user, port_of(&pgdata))
        .expect("failed to connect to PostgreSQL");

    // 1. system_identifier == pg_control_system()
    let result = client
        .simple_query("SELECT system_identifier FROM pg_control_system()")
        .expect("failed to query pg_control_system()");
    assert!(
        !result.rows.is_empty(),
        "pg_control_system() returned zero rows — test invalid"
    );
    let oracle_system_id: u64 = result.rows[0][0]
        .parse()
        .expect("system_identifier not an integer");
    assert_eq!(
        control.system_id, oracle_system_id,
        "system_identifier mismatch: pg_control={} vs pg_control_system()={}",
        control.system_id, oracle_system_id
    );

    // 2. wal_segment_size == current_setting('wal_segment_size')
    let result = client
        .simple_query("SELECT current_setting('wal_segment_size')")
        .expect("failed to query wal_segment_size");
    assert!(
        !result.rows.is_empty(),
        "wal_segment_size returned zero rows — test invalid"
    );
    let oracle_wal_seg: String = result.rows[0][0].clone();
    let oracle_wal_seg_bytes = parse_pg_size(&oracle_wal_seg);
    assert_eq!(
        control.wal_segment_size, oracle_wal_seg_bytes,
        "wal_segment_size mismatch: pg_control={} vs current_setting='{}' ({} bytes)",
        control.wal_segment_size, oracle_wal_seg, oracle_wal_seg_bytes
    );

    // 3. block_size == current_setting('block_size')
    let result = client
        .simple_query("SELECT current_setting('block_size')")
        .expect("failed to query block_size");
    assert!(
        !result.rows.is_empty(),
        "block_size returned zero rows — test invalid"
    );
    let oracle_block_size: u32 = result.rows[0][0]
        .parse()
        .expect("block_size not an integer");
    assert_eq!(
        control.block_size, oracle_block_size,
        "block_size mismatch: pg_control={} vs current_setting={}",
        control.block_size, oracle_block_size
    );

    // 4. pg_control_version (from file) == server_version_num / 10000
    //    server_version_num is e.g. 160002; /10000 = 16 (major version)
    let result = client
        .simple_query("SELECT current_setting('server_version_num')")
        .expect("failed to query server_version_num");
    assert!(
        !result.rows.is_empty(),
        "server_version_num returned zero rows — test invalid"
    );
    let server_version_num: u32 = result.rows[0][0]
        .parse()
        .expect("server_version_num not an integer");
    let oracle_major = server_version_num / 10000;
    // The version field we detected should match the cluster's major version
    assert_eq!(
        control.version / 10000,
        oracle_major,
        "detected version major {} does not match server {} -> major {}",
        control.version / 10000,
        server_version_num,
        oracle_major
    );

    // Verify the detected version via pg_version_from_server_num
    assert_eq!(
        pg_version_from_server_num(server_version_num),
        control.version,
        "detected version {} does not match server_version_num {server_version_num}",
        control.version
    );

    eprintln!(
        "[pg_control_parity] OK: system_id={} wal_seg_size={} block_size={} version={}",
        control.system_id, control.wal_segment_size, control.block_size, control.version
    );
}

/// Parse a PostgreSQL human-readable size like "16MB" or "1GB" into bytes.
fn parse_pg_size(s: &str) -> u32 {
    let s = s.trim();
    if let Some(n) = s.strip_suffix("kB") {
        return n.parse::<u32>().unwrap_or(0) * 1024;
    }
    if let Some(n) = s.strip_suffix("MB") {
        return n.parse::<u32>().unwrap_or(0) * 1024 * 1024;
    }
    if let Some(n) = s.strip_suffix("GB") {
        return n.parse::<u32>().unwrap_or(0) * 1024 * 1024 * 1024;
    }
    s.parse::<u32>().unwrap_or(0)
}
