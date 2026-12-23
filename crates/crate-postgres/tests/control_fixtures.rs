//! Fixture-based `pg_control` verification that needs no running cluster.
//!
//! Every PostgreSQL major this project claims to support must have a real control file committed
//! under `tests/fixtures/`. A row in `CONTROL_LAYOUTS` without a fixture is a transcription, not a
//! verification, and `docs/PG_CONTROL_VERSIONS.md` says so in writing.
//!
//! These tests are the enforcement: a fixture that nobody registered fails, and a registered major
//! without a fixture fails.

use std::path::{Path, PathBuf};

use crate_postgres::control::PgControl;

/// Majors backed by a committed control file from a real cluster.
///
/// Adding a major here requires the fixture and the expected values below. Today that is
/// PostgreSQL 16 only: it is the cluster this host runs. The sweep that fills in 9.6 through 18 is
/// scheduled for after PostgreSQL 16 is certified working end to end.
const VERIFIED_MAJORS: &[u32] = &[16];

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read_fixture(major: u32) -> Vec<u8> {
    let path = fixtures_dir().join(format!("pg{major}.pg_control"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("missing fixture {}: {e}", path.display()))
}

#[test]
fn fixtures_and_claims_agree() {
    for major in VERIFIED_MAJORS {
        let path = fixtures_dir().join(format!("pg{major}.pg_control"));
        let len = std::fs::metadata(&path)
            .unwrap_or_else(|e| panic!("missing fixture for claimed major {major}: {e}"))
            .len();
        assert_eq!(
            len,
            8192,
            "{} is {len} bytes; pg_control is 8192",
            path.display()
        );
    }

    let mut found: Vec<u32> = std::fs::read_dir(fixtures_dir())
        .expect("fixtures directory")
        .filter_map(|entry| entry.ok()?.file_name().to_str().map(str::to_owned))
        .filter_map(|name| {
            name.strip_prefix("pg")?
                .strip_suffix(".pg_control")?
                .parse()
                .ok()
        })
        .collect();
    found.sort_unstable();
    let mut claimed = VERIFIED_MAJORS.to_vec();
    claimed.sort_unstable();
    assert_eq!(
        found, claimed,
        "fixtures on disk {found:?} do not match VERIFIED_MAJORS {claimed:?}"
    );
}

#[test]
fn pg16_fixture_parses_to_the_values_pg_controldata_reported() {
    let data = read_fixture(16);
    let control = PgControl::from_bytes(&data[..512]).expect("fixture must parse");

    // Recorded from `pg_controldata -D /var/lib/postgresql/16/main` and SQL on 2026-10-22.
    assert_eq!(control.version, 160000, "version");
    assert_eq!(control.control_version, 1300, "pg_control version number");
    assert_eq!(control.catalog_version, 202307071, "catalog version number");
    assert_eq!(
        control.system_id, 7_696_811_664_993_587_904,
        "database system identifier"
    );
    assert_eq!(control.block_size, 8192, "database block size");
    assert_eq!(
        control.wal_segment_size,
        16 * 1024 * 1024,
        "bytes per WAL segment"
    );
    assert_eq!(
        control.data_checksum_version, 0,
        "data page checksum version"
    );
}

#[test]
fn corrupt_control_file_is_rejected() {
    let mut data = read_fixture(16);

    // Byte 100 lies inside the CRC-covered region and outside the version fields, so only the
    // checksum can catch it. If this passes, the CRC is not being validated.
    data[100] ^= 0xff;

    let err =
        PgControl::from_bytes(&data[..512]).expect_err("a corrupted control file must not parse");
    assert_eq!(
        err.name(),
        "checksum",
        "corrupt pg_control is ChecksumError"
    );
    assert!(
        err.message().contains("checksum") || err.message().contains("corrupt"),
        "expected a checksum failure, got: {}",
        err.message()
    );
}
