//! Tests for crate-info.
#![allow(
    clippy::bool_assert_comparison,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::needless_range_loop,
    clippy::manual_find
)]

use crate_crypto::cipher_block::{CipherBlockHeader, decrypt_one_shot, encrypt_one_shot};
use crate_crypto::hash::{HASH_TYPE_SHA1, HASH_TYPE_SHA256};
use crate_format::format::{PROJECT_VERSION, REPOSITORY_FORMAT_5};
use crate_info::info::info_cipher_spec_from_map;
use crate_info::info_archive::InfoArchive;
use crate_info::info_archive::{
    info_archive_cipher_rotate, info_archive_format_set, info_archive_id_history_match,
    info_archive_load_file, info_archive_new_load, info_archive_pg_set, info_archive_save_file,
};
use crate_info::info_backup::{BackupType, InfoBackup, InfoBackupData};
use crate_info::info_backup::{
    info_backup_data_add, info_backup_data_annotation_set, info_backup_data_delete,
    info_backup_data_dependent_list, info_backup_data_label_list, info_backup_data_to_log,
    info_backup_format_set, info_backup_load_file, info_backup_new_load, info_backup_pg_set,
    info_backup_save_file,
};
use crate_info::info_pg::{
    InfoPg, InfoPgData, InfoPgType, PG_VERSION_10, PG_VERSION_17, info_pg_archive_id,
    info_pg_data_from_json, info_pg_data_to_json, info_pg_data_to_log, pg_version_from_str,
    pg_version_to_str,
};
use crate_info::{InfoSection, build_info_bytes, compute_info_checksum, encode_hex_sha1};
use crate_types::json::JsonRead;
use crate_types::key_value::KeyValue;
use crate_types::{Buffer, EncodingType, String, encode_to_str};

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

    let bytes = build_info_bytes(&sections, REPOSITORY_FORMAT_5, &s(PROJECT_VERSION)).unwrap();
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
// InfoPg new methods
// ---------------------------------------------------------------------------

#[test]
fn test_info_pg_new_set() {
    let mut info_pg = InfoPg::new();
    assert_eq!(info_pg.data_total(), 0);
    assert_eq!(info_pg.data_current_id(), 0);

    info_pg.set(
        PG_VERSION_10,
        6569239123849665679,
        202201001,
        InfoPgType::Archive,
    );
    assert_eq!(info_pg.data_total(), 1);
    assert_eq!(info_pg.data_current_id(), 0);
    assert_eq!(info_pg.current_data_id(), 1);
    let data = info_pg.data_current();
    assert_eq!(data.id, 1);
    assert_eq!(data.system_id, 6569239123849665679);
    assert_eq!(data.version, PG_VERSION_10);

    info_pg.set(
        PG_VERSION_17,
        6569239123849665999,
        201608131,
        InfoPgType::Archive,
    );
    assert_eq!(info_pg.data_total(), 2);
    assert_eq!(info_pg.current_data_id(), 2);
    let data2 = info_pg.data_current();
    assert_eq!(data2.id, 2);
    assert_eq!(data2.system_id, 6569239123849665999);

    let mut info_pg2 = InfoPg::new();
    info_pg2.set(
        PG_VERSION_10,
        6569239123849665679,
        202201001,
        InfoPgType::Backup,
    );
    let data3 = info_pg2.data_current();
    assert_eq!(data3.catalog_version, 202201001);
    assert_eq!(data3.control_version, 1000);
}

#[test]
fn test_info_pg_new_load_from_bytes() {
    let content = "[db]\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"18\"\n\n[db:history]\n1={\"db-id\":6569239123849665679,\"db-version\":\"18\"}\n";
    let bytes = harness_checksum(content);
    let result = InfoPg::new_load_from_bytes(bytes.bytes(), InfoPgType::Archive);
    assert!(result.is_ok());
    let (info_pg, fmt, ver) = result.unwrap();
    assert_eq!(info_pg.data_total(), 1);
    assert_eq!(info_pg.data_current().id, 1);
    assert_eq!(info_pg.data_current().system_id, 6569239123849665679);
    assert_eq!(info_pg.data_current().version, 180000);
    assert_eq!(fmt, REPOSITORY_FORMAT_5);
    assert!(ver.bytes().len() > 0);
}

#[test]
fn test_info_pg_save_to_bytes() {
    let mut info_pg = InfoPg::new();
    info_pg.set(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        InfoPgType::Archive,
    );
    let bytes = info_pg
        .save_to_bytes(
            InfoPgType::Archive,
            REPOSITORY_FORMAT_5,
            &s(PROJECT_VERSION),
        )
        .unwrap();
    assert!(find_byte(bytes.bytes(), b'[') >= 0);
    assert!(bytes.bytes().contains(&b'd'));

    let result = InfoPg::new_load_from_bytes(bytes.bytes(), InfoPgType::Archive);
    assert!(result.is_ok());
    let (info_pg2, _, _) = result.unwrap();
    assert_eq!(info_pg2.data_total(), 1);
    assert_eq!(info_pg2.current_data_id(), 1);
}

#[test]
fn test_info_pg_data_to_log() {
    let data = InfoPgData {
        id: 4294967295,
        version: 4294967295,
        system_id: 18446744073709551615,
        catalog_version: 200101011,
        control_version: 0,
    };
    let log = info_pg_data_to_log(&data);
    assert!(log.bytes().starts_with(b"{id: 4294967295"));
    assert!(find_byte(log.bytes(), b'v') >= 0);
    assert!(log.bytes().ends_with(b"}"));
}

// ---------------------------------------------------------------------------
// InfoArchive tests
// ---------------------------------------------------------------------------

#[test]
fn test_archive_info_new_save_roundtrip() {
    let ar = InfoArchive::new(
        PG_VERSION_17,
        6569239123849665679,
        REPOSITORY_FORMAT_5,
        None,
    );
    assert_eq!(ar.data_total(), 1);
    assert_eq!(ar.archive_id().bytes(), b"17-1");

    let bytes = ar.save_to_bytes().unwrap();
    let ar2_result = InfoArchive::load_from_bytes(bytes.bytes());
    assert!(ar2_result.is_ok());
    let ar2 = ar2_result.ok().unwrap();
    assert_eq!(ar2.data_total(), 1);
    assert_eq!(ar2.current_data().id, 1);
    assert_eq!(ar2.current_data().version, PG_VERSION_17);
    assert_eq!(ar2.current_data().system_id, 6569239123849665679);
}

#[test]
fn test_archive_info_load_checksummed() {
    let content = "[db]\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"9.6\"\n\n[db:history]\n1={\"db-id\":6569239123849665679,\"db-version\":\"9.6\"}\n";
    let bytes = harness_checksum(content);
    let ar_result = InfoArchive::load_from_bytes(bytes.bytes());
    assert!(ar_result.is_ok());
    let ar = ar_result.ok().unwrap();
    assert_eq!(ar.data_total(), 1);
    assert_eq!(ar.current_data().version, 90600);
    assert_eq!(ar.current_data().system_id, 6569239123849665679);
}

#[test]
fn test_info_archive_new_load() {
    let content = "[db]\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"9.6\"\n\n[db:history]\n1={\"db-id\":6569239123849665679,\"db-version\":\"9.6\"}\n";
    let bytes = harness_checksum(content);
    let result = info_archive_new_load(bytes.bytes());
    assert!(result.is_ok());
    let ar = result.unwrap();
    assert_eq!(ar.info_pg.data_total(), 1);
    assert_eq!(ar.info_pg.data_current().id, 1);
}

#[test]
fn test_info_archive_pg_set() {
    let mut ar = InfoArchive::new(
        PG_VERSION_17,
        6569239123849665679,
        REPOSITORY_FORMAT_5,
        None,
    );
    info_archive_pg_set(&mut ar, PG_VERSION_10, 6626363367545678089);
    assert_eq!(ar.info_pg.data_total(), 2);
    assert_eq!(ar.info_pg.current_data_id(), 2);
    let cur = ar.info_pg.data_current();
    assert_eq!(cur.version, PG_VERSION_10);
    assert_eq!(cur.system_id, 6626363367545678089);
}

#[test]
fn test_info_archive_format_set() {
    let mut ar = InfoArchive::new(
        PG_VERSION_17,
        6569239123849665679,
        REPOSITORY_FORMAT_5,
        None,
    );
    assert_eq!(ar.format, REPOSITORY_FORMAT_5);
    info_archive_format_set(&mut ar, 6);
    assert_eq!(ar.format, 6);
}

#[test]
fn test_info_archive_cipher_rotate() {
    // Rotate at format 6: the first rotation adds key id "1", makes it current and sets the
    // rotation time (infoArchiveCipherRotate, infoArchive.c:115-141).
    let mut ar = InfoArchive::new(PG_VERSION_17, 6569239123849665679, 6, None);
    let cipher_spec = crate_crypto::CipherSpec::new(
        crate_crypto::CIPHER_TYPE_AES_256_CBC,
        HASH_TYPE_SHA256,
        b"subpass",
    )
    .unwrap();
    info_archive_cipher_rotate(&mut ar, &cipher_spec, 1700000000);

    assert_eq!(ar.cipher_spec_map.id_current().unwrap(), "1");
    assert_eq!(ar.cipher_spec_map.len(), 1);
    let stored = ar.cipher_spec_map.get("1").expect("key 1 must exist");
    assert_eq!(stored.pass(), b"subpass");
    assert_eq!(stored.digest(), HASH_TYPE_SHA256);
    assert_eq!(ar.cipher_rotate_time(), 1700000000);

    // A second rotation follows to id "2".
    let cipher_spec2 = crate_crypto::CipherSpec::new(
        crate_crypto::CIPHER_TYPE_AES_256_CBC,
        HASH_TYPE_SHA256,
        b"subpass2",
    )
    .unwrap();
    info_archive_cipher_rotate(&mut ar, &cipher_spec2, 1700000100);
    assert_eq!(ar.cipher_spec_map.id_current().unwrap(), "2");
    assert_eq!(ar.cipher_spec_map.len(), 2);
    assert_eq!(ar.cipher_rotate_time(), 1700000100);
}

#[test]
fn test_info_archive_id_history_match() {
    let content = "[db]\ndb-id=2\ndb-system-id=6626363367545678089\ndb-version=\"17\"\n\n[db:history]\n1={\"db-id\":6625592122879095702,\"db-version\":\"9.6\"}\n2={\"db-id\":6626363367545678089,\"db-version\":\"17\"}\n";
    let bytes = harness_checksum(content);
    let result = info_archive_new_load(bytes.bytes());
    assert!(result.is_ok());
    let ar = result.unwrap();

    let match_result = info_archive_id_history_match(&ar, 2, 170000, 6626363367545678089);
    assert!(match_result.is_ok());
    assert_eq!(match_result.unwrap().bytes(), b"17-2");

    let match2 = info_archive_id_history_match(&ar, 1, 90600, 6625592122879095702);
    assert!(match2.is_ok());
    assert_eq!(match2.unwrap().bytes(), b"9.6-1");

    let match3 = info_archive_id_history_match(&ar, 2, 90600, 6625592122879095799);
    assert!(match3.is_err());
}

#[test]
fn test_info_archive_load_file() {
    let result = info_archive_load_file("/nonexistent/path/archive.info", None);
    assert!(result.is_err());

    let tmp_dir = "/tmp/pgbackrust_test_archive";
    let _ = std::fs::create_dir_all(tmp_dir);
    let file_path = format!("{}/archive.info", tmp_dir);

    let ar = InfoArchive::new(
        PG_VERSION_17,
        6569239123849665679,
        REPOSITORY_FORMAT_5,
        None,
    );
    let save_result = info_archive_save_file(&ar, &file_path, &crate_crypto::CipherSpec::none());
    assert!(save_result.is_ok());

    let load_result = info_archive_load_file(&file_path, None);
    assert!(load_result.is_ok());
    let ar_loaded = load_result.unwrap();
    assert_eq!(ar_loaded.info_pg.data_total(), 1);
    assert_eq!(
        ar_loaded.info_pg.data_current().system_id,
        6569239123849665679
    );

    let _ = std::fs::remove_file(tmp_dir.to_string() + "/archive.info");
    let _ = std::fs::remove_file(tmp_dir.to_string() + "/archive.info.copy");
    let _ = std::fs::remove_dir(tmp_dir);
}

// ---------------------------------------------------------------------------
// InfoBackup tests
// ---------------------------------------------------------------------------

#[test]
fn test_backup_info_create() {
    let ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    assert_eq!(ib.pg_data_total(), 1);
    assert_eq!(ib.backup_data_total(), 0);
    assert_eq!(ib.format, REPOSITORY_FORMAT_5);
    assert!(ib.updated);

    let pg0 = ib.current_pg_data();
    assert_eq!(pg0.id, 1);
    assert_eq!(pg0.version, PG_VERSION_17);
    assert_eq!(pg0.system_id, 6569239123849665679);
    assert_eq!(pg0.catalog_version, 201608131);
    assert_eq!(pg0.control_version, 1700);
}

#[test]
fn test_backup_info_save_load_new() {
    let ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let bytes = ib.save_to_bytes().unwrap();
    assert!(find_byte(bytes.bytes(), b'[') >= 0);

    let ib2_result = InfoBackup::load_from_bytes(bytes.bytes());
    assert!(ib2_result.is_ok());
    let ib2 = ib2_result.ok().unwrap();
    assert_eq!(ib2.pg_data_total(), 1);
    assert_eq!(ib2.current_pg_data().id, 1);
    assert_eq!(ib2.current_pg_data().version, PG_VERSION_17);
}

fn make_test_backup_data(
    label: &str,
    prior: Option<&str>,
    repo_size: u64,
    btype: BackupType,
) -> InfoBackupData {
    let prior_str = prior.map(|s| String::from_bytes(s.as_bytes()));
    InfoBackupData {
        backup_label: String::from_bytes(label.as_bytes()),
        backrest_format: 5,
        backrest_version: s("2.04"),
        backup_annotation: None,
        backup_archive_start: None,
        backup_archive_stop: None,
        backup_info_repo_size: repo_size,
        backup_info_repo_size_delta: repo_size,
        backup_info_repo_size_map: None,
        backup_info_repo_size_map_delta: None,
        backup_info_size: repo_size * 10,
        backup_info_size_delta: repo_size * 10,
        backup_lsn_start: None,
        backup_lsn_stop: None,
        backup_pg_id: 1,
        backup_prior: prior_str,
        backup_reference: None,
        backup_timestamp_start: 1700000000,
        backup_timestamp_stop: 1700000100,
        backup_type: btype,
        backup_error: None,
        option_archive_check: true,
        option_archive_copy: false,
        option_backup_standby: false,
        option_checksum_page: false,
        option_compress: true,
        option_hardlink: false,
        option_online: true,
    }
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
// InfoBackup new function tests
// ---------------------------------------------------------------------------

#[test]
fn test_info_backup_new_load() {
    let content = "[backup:current]\n20161219-212741F={\"backrest-format\":5,\"backrest-version\":\"2.04\",\"backup-error\":false,\"backup-info-repo-size\":3159776,\"backup-info-repo-size-delta\":3159776,\"backup-info-size\":26897030,\"backup-info-size-delta\":26897030,\"backup-timestamp-start\":1482182846,\"backup-timestamp-stop\":1482182861,\"backup-type\":\"full\",\"db-id\":1,\"option-archive-check\":true,\"option-archive-copy\":false,\"option-backup-standby\":false,\"option-checksum-page\":false,\"option-compress\":true,\"option-hardlink\":false,\"option-online\":true}\n\n[db]\ndb-catalog-version=201608131\ndb-control-version=960\ndb-id=1\ndb-system-id=6569239123849665679\ndb-version=\"9.6\"\n\n[db:history]\n1={\"db-catalog-version\":201608131,\"db-control-version\":960,\"db-system-id\":6569239123849665679,\"db-version\":\"9.6\"}\n";
    let bytes = harness_checksum(content);
    let result = info_backup_new_load(bytes.bytes());
    assert!(result.is_ok());
    let ib = result.unwrap();
    assert_eq!(ib.backup_data_total(), 1);
    assert_eq!(ib.pg_data_total(), 1);
    assert!(!ib.updated);
}

#[test]
fn test_info_backup_pg_set() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    assert_eq!(ib.pg_data_total(), 1);
    info_backup_pg_set(&mut ib, PG_VERSION_10, 6626363367545678089, 202201001);
    assert_eq!(ib.pg_data_total(), 2);
    assert!(ib.updated);
    assert_eq!(ib.current_pg_data().version, PG_VERSION_10);
}

#[test]
fn test_info_backup_format_set() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    assert_eq!(ib.format, REPOSITORY_FORMAT_5);
    info_backup_format_set(&mut ib, 6);
    assert_eq!(ib.format, 6);
    assert!(ib.updated);
}

#[test]
fn test_info_backup_data_add() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let b1 = make_test_backup_data("20240101-000001F", None, 1000, BackupType::Full);
    info_backup_data_add(&mut ib, &b1);
    assert_eq!(ib.backup_data_total(), 1);
    assert!(ib.updated);

    let b2 = make_test_backup_data("20230101-000001F", None, 2000, BackupType::Full);
    info_backup_data_add(&mut ib, &b2);
    assert_eq!(ib.backup_data_total(), 2);
    assert_eq!(ib.backup_data(0).backup_label.bytes(), b"20230101-000001F");
    assert_eq!(ib.backup_data(1).backup_label.bytes(), b"20240101-000001F");
}

#[test]
fn test_info_backup_data_annotation_set() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let b = make_test_backup_data("20240101-000001F", None, 1000, BackupType::Full);
    info_backup_data_add(&mut ib, &b);

    let mut kv = KeyValue::new();
    let note_val: Option<String> = Some(s("test annotation"));
    kv.put(&s("note"), &note_val);
    info_backup_data_annotation_set(&mut ib, &s("20240101-000001F"), &kv);
    assert!(ib.backup_data(0).backup_annotation.is_some());
    assert!(ib.updated);
}

#[test]
fn test_info_backup_data_delete() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let b1 = make_test_backup_data("label1", None, 100, BackupType::Full);
    info_backup_data_add(&mut ib, &b1);

    info_backup_data_delete(&mut ib, &s("label1"));
    assert_eq!(ib.backup_data_total(), 0);
    assert!(ib.updated);
}

#[test]
fn test_info_backup_data_dependent_list() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let b1 = make_test_backup_data("full1", None, 100, BackupType::Full);
    let b2 = make_test_backup_data("incr1", Some("full1"), 200, BackupType::Incr);
    info_backup_data_add(&mut ib, &b1);
    info_backup_data_add(&mut ib, &b2);

    let deps = info_backup_data_dependent_list(&ib, &s("full1"));
    assert!((0..deps.size()).any(|i| deps.get(i).bytes() == b"full1"));
    assert!((0..deps.size()).any(|i| deps.get(i).bytes() == b"incr1"));
}

#[test]
fn test_info_backup_data_label_list() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let b1 = make_test_backup_data("labelA", None, 100, BackupType::Full);
    let b2 = make_test_backup_data("labelB", None, 200, BackupType::Full);
    info_backup_data_add(&mut ib, &b1);
    info_backup_data_add(&mut ib, &b2);

    let all_labels = info_backup_data_label_list(&ib, None);
    assert_eq!(all_labels.size(), 2);

    let filtered = info_backup_data_label_list(&ib, Some(&s("labelA")));
    assert_eq!(filtered.size(), 1);
    assert_eq!(filtered.get(0).bytes(), b"labelA");
}

#[test]
fn test_info_backup_data_to_log() {
    let b = make_test_backup_data("20240101-000001F", None, 100, BackupType::Full);
    let log = info_backup_data_to_log(&b);
    assert_eq!(log.bytes(), b"{label: 20240101-000001F, pgId: 1}");
}

#[test]
fn test_info_backup_save_load_file() {
    let tmp_dir = "/tmp/pgbackrust_test_backup";
    let _ = std::fs::create_dir_all(tmp_dir);
    let file_path = format!("{}/backup.info", tmp_dir);

    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let save_result = info_backup_save_file(&mut ib, &file_path, &crate_crypto::CipherSpec::none());
    assert!(save_result.is_ok());

    let load_result = info_backup_load_file(&file_path, None);
    assert!(load_result.is_ok());
    let ib_loaded = load_result.unwrap();
    assert_eq!(ib_loaded.pg_data_total(), 1);
    assert_eq!(ib_loaded.format, REPOSITORY_FORMAT_5);

    let _ = std::fs::remove_file(tmp_dir.to_string() + "/backup.info");
    let _ = std::fs::remove_file(tmp_dir.to_string() + "/backup.info.copy");
    let _ = std::fs::remove_dir(tmp_dir);
}

#[test]
fn test_info_backup_load_file_not_found() {
    let result = info_backup_load_file("/nonexistent/path/backup.info", None);
    assert!(result.is_err());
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
        version: PG_VERSION_17,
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

// ---------------------------------------------------------------------------
// Round trip tests for all types
// ---------------------------------------------------------------------------

#[test]
fn test_backup_round_trip_full() {
    let mut ib = InfoBackup::new(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        REPOSITORY_FORMAT_5,
        None,
    );
    let b = InfoBackupData {
        backup_label: s("test-backup"),
        backrest_format: 5,
        backrest_version: s(PROJECT_VERSION),
        backup_annotation: None,
        backup_archive_start: Some(s("0/1")),
        backup_archive_stop: Some(s("0/2")),
        backup_info_repo_size: 1000,
        backup_info_repo_size_delta: 1000,
        backup_info_repo_size_map: None,
        backup_info_repo_size_map_delta: None,
        backup_info_size: 5000,
        backup_info_size_delta: 5000,
        backup_lsn_start: Some(s("0/1")),
        backup_lsn_stop: Some(s("0/2")),
        backup_pg_id: 1,
        backup_prior: None,
        backup_reference: None,
        backup_timestamp_start: 1700000000,
        backup_timestamp_stop: 1700000100,
        backup_type: BackupType::Full,
        backup_error: Some(false),
        option_archive_check: true,
        option_archive_copy: false,
        option_backup_standby: false,
        option_checksum_page: false,
        option_compress: true,
        option_hardlink: false,
        option_online: true,
    };
    info_backup_data_add(&mut ib, &b);

    let bytes = ib.save_to_bytes().unwrap();
    let ib2_result = info_backup_new_load(bytes.bytes());
    assert!(ib2_result.is_ok());
    let ib2 = ib2_result.unwrap();
    assert_eq!(ib2.backup_data_total(), 1);
    assert_eq!(ib2.backup_data(0).backup_label.bytes(), b"test-backup");
    assert_eq!(ib2.backup_data(0).backup_info_repo_size, 1000);
    assert_eq!(
        ib2.backup_data(0)
            .backup_archive_start
            .as_ref()
            .unwrap()
            .bytes(),
        b"0/1"
    );
}

#[test]
fn test_archive_round_trip_full() {
    let mut ar = InfoArchive::new(
        PG_VERSION_17,
        6569239123849665679,
        REPOSITORY_FORMAT_5,
        None,
    );
    info_archive_pg_set(&mut ar, PG_VERSION_10, 6626363367545678089);

    let bytes = ar.save_to_bytes().unwrap();
    let ar2_result = InfoArchive::load_from_bytes(bytes.bytes());
    assert!(ar2_result.is_ok());
    let ar2 = ar2_result.unwrap();
    assert_eq!(ar2.info_pg.data_total(), 2);
    assert_eq!(ar2.info_pg.data_current().system_id, 6626363367545678089);

    let ar3_result = info_archive_new_load(bytes.bytes());
    assert!(ar3_result.is_ok());
    let ar3 = ar3_result.unwrap();
    assert_eq!(ar3.info_pg.data_total(), 2);
}

#[test]
fn test_info_pg_round_trip() {
    let mut info_pg = InfoPg::new();
    info_pg.set(
        PG_VERSION_17,
        6569239123849665679,
        201608131,
        InfoPgType::Backup,
    );
    info_pg.set(
        PG_VERSION_10,
        6626363367545678089,
        202201001,
        InfoPgType::Backup,
    );

    let bytes = info_pg
        .save_to_bytes(InfoPgType::Backup, REPOSITORY_FORMAT_5, &s(PROJECT_VERSION))
        .unwrap();
    let result = InfoPg::new_load_from_bytes(bytes.bytes(), InfoPgType::Backup);
    assert!(result.is_ok());
    let (info_pg2, _, _) = result.unwrap();
    assert_eq!(info_pg2.data_total(), 2);
    assert_eq!(info_pg2.data_current().id, 2);
    assert_eq!(info_pg2.data(1).id, 1);
    assert_eq!(info_pg2.data(1).version, PG_VERSION_17);
}

// ---------------------------------------------------------------------------
// Repository format 6 cipher keys (upstream 528a84366a15)
// ---------------------------------------------------------------------------

/// Build a format-6 info file with a `[db]`, `[db:history]` and `[cipher]` section.
fn build_format_6_info_with_cipher(cipher_entries: &[(&str, &str)]) -> String {
    let mut sections: Vec<InfoSection> = Vec::new();
    sections.push(InfoSection {
        name: s("db"),
        entries: vec![
            (s("db-catalog-version"), s("201608131")),
            (s("db-control-version"), s("960")),
            (s("db-id"), s("1")),
            (s("db-system-id"), s("6569239123849665679")),
            (s("db-version"), s("\"9.6\"")),
        ],
    });
    sections.push(InfoSection {
        name: s("db:history"),
        entries: vec![(
            s("1"),
            s("{\"db-catalog-version\":201608131,\"db-control-version\":960,\"db-system-id\":6569239123849665679,\"db-version\":\"9.6\"}"),
        )],
    });
    let cipher_entries: Vec<(String, String)> =
        cipher_entries.iter().map(|(k, v)| (s(k), s(v))).collect();
    sections.push(InfoSection {
        name: s("cipher"),
        entries: cipher_entries,
    });
    build_info_bytes(&sections, 6, &s(PROJECT_VERSION)).unwrap()
}

#[test]
fn format_6_key_is_base64_decoded_before_derivation() {
    // A format-6 subkey is 256 random bits stored as base64 in the info file. The key is derived
    // from the decoded bytes, not from the base64 text (info.c, 528a84366a15).
    let key_bytes: [u8; 32] = [
        0x93, 0xd8, 0x6a, 0x1e, 0x5f, 0x0c, 0x2b, 0x44, 0x7a, 0x11, 0x9e, 0x30, 0x6d, 0x52, 0x88,
        0x04, 0x1b, 0x63, 0xa7, 0xdf, 0x02, 0xe9, 0x44, 0x9c, 0x5d, 0x37, 0xf1, 0xbb, 0x08, 0x0a,
        0xd6, 0x2e,
    ];
    let key_b64 = encode_to_str(EncodingType::Base64, &key_bytes);
    let cipher_pass = format!(
        "{{\"key1\":{{\"digest\":\"sha256\",\"key\":\"{}\"}}}}",
        key_b64.log_text()
    );
    let bytes = build_format_6_info_with_cipher(&[
        ("cipher-pass-current", "\"key1\""),
        ("cipher-pass", &cipher_pass),
    ]);

    let ib = InfoBackup::load_from_bytes(bytes.bytes()).expect("format-6 info must load");
    let cipher_spec = info_cipher_spec_from_map(&ib.cipher_spec_map)
        .expect("format-6 cipher spec must be present");
    assert_eq!(cipher_spec.digest(), HASH_TYPE_SHA256);
    assert_eq!(cipher_spec.pass(), key_bytes.as_slice());

    // Encrypt with the 32 decoded bytes as the passphrase: only a spec derived from the decoded
    // bytes (not the base64 text) can decrypt this.
    let payload = b"pgBackRest format 6 subkey payload";
    let encrypted = encrypt_one_shot(
        &key_bytes,
        HASH_TYPE_SHA256,
        CipherBlockHeader::Magic,
        payload,
    )
    .expect("encrypt must succeed");
    let decrypted = decrypt_one_shot(cipher_spec.pass(), cipher_spec.digest(), &encrypted)
        .expect("loaded spec must decrypt with the decoded key bytes");
    assert_eq!(decrypted, payload);
}

#[test]
fn format_6_sha1_key_stays_text() {
    // A key that derives with SHA-1 was migrated from format 5 and is stored as its original
    // text, not base64 encoded (info.c, 528a84366a15).
    let pass_text = "format-5-migrated-passphrase-0123456789";
    let cipher_pass = format!(
        "{{\"key1\":{{\"digest\":\"sha1\",\"key\":\"{}\"}}}}",
        pass_text
    );
    let bytes = build_format_6_info_with_cipher(&[
        ("cipher-pass-current", "\"key1\""),
        ("cipher-pass", &cipher_pass),
    ]);

    let ib = InfoBackup::load_from_bytes(bytes.bytes()).expect("format-6 info must load");
    let cipher_spec = info_cipher_spec_from_map(&ib.cipher_spec_map)
        .expect("format-6 cipher spec must be present");
    assert_eq!(cipher_spec.digest(), HASH_TYPE_SHA1);
    assert_eq!(cipher_spec.pass(), pass_text.as_bytes());

    let payload = b"migrated format 5 payload";
    let encrypted = encrypt_one_shot(
        pass_text.as_bytes(),
        HASH_TYPE_SHA1,
        CipherBlockHeader::Magic,
        payload,
    )
    .expect("encrypt must succeed");
    let decrypted = decrypt_one_shot(cipher_spec.pass(), cipher_spec.digest(), &encrypted)
        .expect("sha1 key text stays the passphrase");
    assert_eq!(decrypted, payload);
}

#[test]
fn format_6_invalid_base64_key_is_an_error() {
    // A malformed base64 key must be an error, never a silent fallback to using the text.
    let bytes = build_format_6_info_with_cipher(&[
        ("cipher-pass-current", "\"key1\""),
        (
            "cipher-pass",
            "{\"key1\":{\"digest\":\"sha256\",\"key\":\"###not-base64###\"}}",
        ),
    ]);

    let err = InfoBackup::load_from_bytes(bytes.bytes())
        .expect_err("invalid base64 key must be an error");
    assert!(
        err.message().contains("base64 invalid character"),
        "unexpected message: {}",
        err.message()
    );
}
