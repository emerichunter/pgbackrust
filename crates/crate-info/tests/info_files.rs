//! Tests for crate-info.
#![allow(
    clippy::bool_assert_comparison,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::needless_range_loop,
    clippy::manual_find
)]

use crate_format::format::{PROJECT_VERSION, REPOSITORY_FORMAT_5};
use crate_info::info_backup::{BackupType, InfoBackup};
use crate_info::info_pg::{
    InfoPgData, InfoPgType, PG_VERSION_10, PG_VERSION_96, info_pg_archive_id,
    info_pg_data_from_json, info_pg_data_to_json, pg_version_from_str, pg_version_to_str,
};
use crate_info::{InfoSection, build_info_bytes, compute_info_checksum, encode_hex_sha1};
use crate_types::Buffer;
use crate_types::String;
use crate_types::json::JsonRead;

fn s(text: &str) -> String {
    String::from_bytes(text.as_bytes())
}

fn find_byte(bytes: &[u8], needle: u8) -> i32 {
    for i in 0..bytes.len() {
        if bytes[i] == needle {
            return i as i32;
        }
    }
    -1
}

fn harness_checksum(content: &str) -> Buffer {
    let mut sections: Vec<InfoSection> = Vec::new();
    let mut current_entries: Vec<(String, String)> = Vec::new();
    let mut current_sec: Option<String> = None;
    let bytes = content.as_bytes();
    let mut pos: usize = 0;

    while pos < bytes.len() {
        let start = pos;
        while pos < bytes.len() && bytes[pos] != b'\n' {
            pos += 1;
        }
        let line_bytes = &bytes[start..pos];
        if pos < bytes.len() {
            pos += 1;
        }

        let mut ts = 0;
        let mut te = line_bytes.len();
        while ts < te
            && (line_bytes[ts] == b' ' || line_bytes[ts] == b'\t' || line_bytes[ts] == b'\r')
        {
            ts += 1;
        }
        while te > ts
            && (line_bytes[te - 1] == b' '
                || line_bytes[te - 1] == b'\t'
                || line_bytes[te - 1] == b'\r')
        {
            te -= 1;
        }
        let line = &line_bytes[ts..te];
        if line.len() == 0 {
            continue;
        }

        if line[0] == b'[' && line[line.len() - 1] == b']' {
            if current_entries.len() > 0 {
                let n = current_sec.unwrap();
                sections.push(InfoSection {
                    name: n,
                    entries: current_entries,
                });
            }
            current_sec = Some(String::from_bytes(&line[1..line.len() - 1]));
            current_entries = Vec::new();
        } else {
            let eq = find_byte(line, b'=');
            if eq >= 0 {
                current_entries.push((
                    String::from_bytes(&line[..eq as usize]),
                    String::from_bytes(&line[eq as usize + 1..]),
                ));
            }
        }
    }
    if current_entries.len() > 0 {
        let n = current_sec.unwrap();
        sections.push(InfoSection {
            name: n,
            entries: current_entries,
        });
    }

    let bytes = build_info_bytes(&sections, REPOSITORY_FORMAT_5, &s(PROJECT_VERSION));
    Buffer::from_bytes(bytes.bytes())
}

// ---------------------------------------------------------------------------
// info_pg tests
// ---------------------------------------------------------------------------

#[test]
fn test_pg_version_from_str() {
    assert_eq!(pg_version_from_str(&s("9.6")), 90600);
    assert_eq!(pg_version_from_str(&s("10")), 100000);
    assert_eq!(pg_version_from_str(&s("18")), 180000);
    assert_eq!(pg_version_from_str(&s("7.3")), 70300);
}

#[test]
fn test_pg_version_to_str() {
    assert_eq!(pg_version_to_str(90600).bytes(), b"9.6");
    assert_eq!(pg_version_to_str(100000).bytes(), b"10");
    assert_eq!(pg_version_to_str(180000).bytes(), b"18");
    assert_eq!(pg_version_to_str(70300).bytes(), b"7.3");
}

#[test]
fn test_pg_archive_id() {
    let data = InfoPgData {
        id: 1,
        version: 90600,
        system_id: 6569239123849665679,
        catalog_version: 0,
        control_version: 0,
    };
    assert_eq!(info_pg_archive_id(&data).bytes(), b"9.6-1");
}

// ---------------------------------------------------------------------------
// InfoArchive tests
// ---------------------------------------------------------------------------

#[test]
fn test_archive_info_new_save_roundtrip() {
    let ar = crate_info::info_archive::InfoArchive::new(
        PG_VERSION_96,
        6569239123849665679,
        REPOSITORY_FORMAT_5,
    );
    assert_eq!(ar.data_total(), 1);
    assert_eq!(ar.archive_id().bytes(), b"9.6-1");

    let bytes = ar.save_to_bytes();
    let ar2_result = crate_info::info_archive::InfoArchive::load_from_bytes(bytes.bytes());
    assert!(ar2_result.is_ok());
    let ar2 = ar2_result.ok().unwrap();
    assert_eq!(ar2.data_total(), 1);
    assert_eq!(ar2.current_data().id, 1);
    assert_eq!(ar2.current_data().version, PG_VERSION_96);
    assert_eq!(ar2.current_data().system_id, 6569239123849665679);
}

#[test]
fn test_archive_info_load_checksummed() {
    let content = "[db]\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"9.6\"\n\n[db:history]\n1={\"db-id\":6569239123849665679,\"db-version\":\"9.6\"}\n";
    let bytes = harness_checksum(content);
    let ar_result = crate_info::info_archive::InfoArchive::load_from_bytes(bytes.bytes());
    assert!(ar_result.is_ok());
    let ar = ar_result.ok().unwrap();
    assert_eq!(ar.data_total(), 1);
    assert_eq!(ar.current_data().version, PG_VERSION_96);
    assert_eq!(ar.current_data().system_id, 6569239123849665679);
}

// ---------------------------------------------------------------------------
// InfoBackup tests
// ---------------------------------------------------------------------------

#[test]
fn test_backup_info_create() {
    let ib = InfoBackup::new(
        PG_VERSION_96,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
    );
    assert_eq!(ib.pg_data_total(), 1);
    assert_eq!(ib.backup_data_total(), 0);
    assert_eq!(ib.format, REPOSITORY_FORMAT_5);
    assert!(ib.updated);

    let pg0 = ib.current_pg_data();
    assert_eq!(pg0.id, 1);
    assert_eq!(pg0.version, PG_VERSION_96);
    assert_eq!(pg0.system_id, 6569239123849665679);
    assert_eq!(pg0.catalog_version, 201608131);
    assert_eq!(pg0.control_version, 960);
}

#[test]
fn test_backup_info_save_load_new() {
    let ib = InfoBackup::new(
        PG_VERSION_96,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
    );
    let bytes = ib.save_to_bytes();
    assert!(find_byte(bytes.bytes(), b'[') >= 0);

    let ib2_result = InfoBackup::load_from_bytes(bytes.bytes());
    assert!(ib2_result.is_ok());
    let ib2 = ib2_result.ok().unwrap();
    assert_eq!(ib2.pg_data_total(), 1);
    assert_eq!(ib2.current_pg_data().id, 1);
    assert_eq!(ib2.current_pg_data().version, PG_VERSION_96);
}

#[test]
fn test_backup_info_load_with_backups() {
    let content = "[backup:current]\n20161219-212741F={\"backrest-format\":5,\"backrest-version\":\"2.04\",\"backup-archive-start\":\"00000007000000000000001C\",\"backup-archive-stop\":\"00000007000000000000001C\",\"backup-error\":false,\"backup-info-repo-size\":3159776,\"backup-info-repo-size-delta\":3159776,\"backup-info-size\":26897030,\"backup-info-size-delta\":26897030,\"backup-timestamp-start\":1482182846,\"backup-timestamp-stop\":1482182861,\"backup-type\":\"full\",\"db-id\":1,\"option-archive-check\":true,\"option-archive-copy\":false,\"option-backup-standby\":false,\"option-checksum-page\":false,\"option-compress\":true,\"option-hardlink\":false,\"option-online\":true}\n20161219-212741F_20161219-212803D={\"backrest-format\":5,\"backrest-version\":\"2.04\",\"backup-archive-start\":\"00000008000000000000001E\",\"backup-archive-stop\":\"00000008000000000000001E\",\"backup-error\":true,\"backup-info-repo-size\":3159811,\"backup-info-repo-size-delta\":15765,\"backup-info-size\":26897030,\"backup-info-size-delta\":163866,\"backup-prior\":\"20161219-212741F\",\"backup-reference\":[\"20161219-212741F\"],\"backup-timestamp-start\":1482182877,\"backup-timestamp-stop\":1482182883,\"backup-type\":\"diff\",\"db-id\":1,\"option-archive-check\":true,\"option-archive-copy\":false,\"option-backup-standby\":false,\"option-checksum-page\":false,\"option-compress\":true,\"option-hardlink\":false,\"option-online\":true}\n\n[db]\ndb-catalog-version=201608131\ndb-control-version=960\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"9.6\"\n\n[db:history]\n1={\"db-catalog-version\":201608131,\"db-control-version\":960,\"db-system-id\":6569239123849665679,\"db-version\":\"9.6\"}\n";

    let bytes = harness_checksum(content);
    let ib_result = InfoBackup::load_from_bytes(bytes.bytes());
    assert!(ib_result.is_ok());
    let ib = ib_result.ok().unwrap();

    assert_eq!(ib.backup_data_total(), 2);
    assert_eq!(ib.pg_data_total(), 1);

    let b0 = ib.backup_data(0);
    assert_eq!(b0.backup_label.bytes(), b"20161219-212741F");
    assert_eq!(b0.backup_type, BackupType::Full);
    assert_eq!(b0.backrest_format, 5);
    assert!(b0.backup_archive_start.is_some());
    assert_eq!(
        b0.backup_archive_start.as_ref().unwrap().bytes(),
        b"00000007000000000000001C"
    );
    assert_eq!(b0.backup_info_repo_size, 3159776u64);
    assert_eq!(b0.backup_info_size, 26897030u64);
    assert_eq!(b0.backup_timestamp_start, 1482182846i64);
    assert_eq!(b0.backup_timestamp_stop, 1482182861i64);
    assert_eq!(b0.backup_pg_id, 1);

    let b1 = ib.backup_data(1);
    assert_eq!(
        b1.backup_label.bytes(),
        b"20161219-212741F_20161219-212803D"
    );
    assert_eq!(b1.backup_type, BackupType::Diff);
    assert!(b1.backup_prior.is_some());
    assert_eq!(
        b1.backup_prior.as_ref().unwrap().bytes(),
        b"20161219-212741F"
    );
    assert!(b1.backup_error.is_some());
    assert!(b1.backup_error.unwrap());
    assert_eq!(b1.backup_info_repo_size, 3159811u64);
    assert_eq!(b1.backup_info_repo_size_delta, 15765u64);
}

#[test]
fn test_backup_info_load_with_map() {
    let content = "[backup:current]\n20161219-212918I={\"backrest-format\":5,\"backrest-version\":\"2.04\",\"backup-archive-start\":null,\"backup-archive-stop\":null,\"backup-info-repo-size\":3159811,\"backup-info-repo-size-delta\":15765,\"backup-info-repo-size-map\":100,\"backup-info-repo-size-map-delta\":12,\"backup-info-size\":26897030,\"backup-info-size-delta\":163866,\"backup-prior\":\"20161219-212741F\",\"backup-reference\":[\"20161219-212741F\"],\"backup-timestamp-start\":1482182877,\"backup-timestamp-stop\":1482182883,\"backup-type\":\"incr\",\"db-id\":1,\"option-archive-check\":true,\"option-archive-copy\":false,\"option-backup-standby\":false,\"option-checksum-page\":false,\"option-compress\":true,\"option-hardlink\":false,\"option-online\":true}\n\n[db]\ndb-catalog-version=201608131\ndb-control-version=960\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"9.6\"\n\n[db:history]\n1={\"db-catalog-version\":201608131,\"db-control-version\":960,\"db-system-id\":6569239123849665679,\"db-version\":\"9.6\"}\n";

    let bytes = harness_checksum(content);
    let ib_result = InfoBackup::load_from_bytes(bytes.bytes());
    assert!(ib_result.is_ok());
    let ib = ib_result.ok().unwrap();

    assert_eq!(ib.backup_data_total(), 1);
    let b0 = ib.backup_data(0);
    assert_eq!(b0.backup_type, BackupType::Incr);
    assert!(b0.backup_info_repo_size_map.is_some());
    assert_eq!(b0.backup_info_repo_size_map.unwrap(), 100);
    assert_eq!(b0.backup_info_repo_size_map_delta.unwrap(), 12);
    assert!(b0.backup_archive_start.is_none());
    assert!(b0.backup_archive_stop.is_none());
}

#[test]
fn test_backup_info_missing_optional_fields() {
    let content = "[backup:current]\ntestbackup={\"backrest-format\":5,\"backrest-version\":\"2.04\",\"backup-info-repo-size\":1000,\"backup-info-repo-size-delta\":1000,\"backup-info-size\":5000,\"backup-info-size-delta\":5000,\"backup-timestamp-start\":1482182846,\"backup-timestamp-stop\":1482182861,\"backup-type\":\"full\",\"db-id\":1,\"option-archive-check\":true,\"option-archive-copy\":false,\"option-backup-standby\":false,\"option-checksum-page\":false,\"option-compress\":false,\"option-hardlink\":false,\"option-online\":true}\n\n[db]\ndb-catalog-version=201608131\ndb-control-version=960\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"9.6\"\n\n[db:history]\n1={\"db-catalog-version\":201608131,\"db-control-version\":960,\"db-system-id\":6569239123849665679,\"db-version\":\"9.6\"}\n";

    let bytes = harness_checksum(content);
    let ib_result = InfoBackup::load_from_bytes(bytes.bytes());
    assert!(ib_result.is_ok());
    let ib = ib_result.ok().unwrap();
    assert_eq!(ib.backup_data_total(), 1);
    let b0 = ib.backup_data(0);
    assert!(b0.backup_archive_start.is_none());
    assert!(b0.backup_archive_stop.is_none());
    assert!(b0.backup_error.is_none());
    assert!(b0.backup_annotation.is_none());
    assert!(b0.backup_prior.is_none());
    assert!(b0.backup_reference.is_none());
    assert!(b0.backup_lsn_start.is_none());
    assert!(b0.backup_lsn_stop.is_none());
}

// ---------------------------------------------------------------------------
// Checksum tests
// ---------------------------------------------------------------------------

#[test]
fn test_checksum_compute() {
    let sec = InfoSection {
        name: s("db"),
        entries: vec![(s("db-id"), s("1")), (s("db-version"), s("\"9.6\""))],
    };
    let checksum = compute_info_checksum(&[sec], false);
    let hex = encode_hex_sha1(&checksum);
    assert_eq!(hex.size(), 40);
}

// ---------------------------------------------------------------------------
// JSON roundtrip for info_pg
// ---------------------------------------------------------------------------

#[test]
fn test_pg_data_json_roundtrip_backup() {
    let data = InfoPgData {
        id: 1,
        version: PG_VERSION_96,
        system_id: 6569239123849665679,
        catalog_version: 201608131,
        control_version: 960,
    };
    let json = info_pg_data_to_json(&data, InfoPgType::Backup);
    let mut jr = JsonRead::new(&json);
    jr.object_begin();
    let loaded = info_pg_data_from_json(&mut jr, InfoPgType::Backup, 1);

    assert_eq!(loaded.version, data.version);
    assert_eq!(loaded.system_id, data.system_id);
    assert_eq!(loaded.catalog_version, data.catalog_version);
    assert_eq!(loaded.control_version, data.control_version);
}

#[test]
fn test_pg_data_json_roundtrip_archive() {
    let data = InfoPgData {
        id: 2,
        version: PG_VERSION_10,
        system_id: 6626363367545678089,
        catalog_version: 0,
        control_version: 0,
    };
    let json = info_pg_data_to_json(&data, InfoPgType::Archive);
    let mut jr = JsonRead::new(&json);
    jr.object_begin();
    let loaded = info_pg_data_from_json(&mut jr, InfoPgType::Archive, 2);

    assert_eq!(loaded.version, data.version);
    assert_eq!(loaded.system_id, data.system_id);
    assert_eq!(loaded.id, 2);
}
