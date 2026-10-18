//! Tests for crate-info manifest module.
#![allow(
    clippy::bool_assert_comparison,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::useless_format,
    clippy::bool_comparison,
)]

use crate_format::format::{PROJECT_VERSION, REPOSITORY_FORMAT_5};
use crate_info::manifest::{
    BLOCK_INCR_SIZE_FACTOR, BackupType, CompressType, Manifest, ManifestBlockIncrSizeMap,
    ManifestData, ManifestDb, ManifestFile, ManifestLink, ManifestPath, ManifestTarget,
    ManifestTargetType, manifest_load, manifest_save,
};
use crate_info::{InfoSection, build_info_bytes, compute_info_checksum, encode_hex_sha1};
use crate_types::json::JsonRead;
use crate_types::string_list::StringList;
use crate_types::variant::{Variant, var_new_bool, var_new_str, var_new_uint, var_new_uint64};
use crate_types::{Buffer, String};

fn s(text: &str) -> String {
    String::from_bytes(text.as_bytes())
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
                sections.push(InfoSection {
                    name: current_sec.unwrap(),
                    entries: current_entries,
                });
            }
            current_sec = Some(String::from_bytes(&line[1..line.len() - 1]));
            current_entries = Vec::new();
        } else {
            let mut eq = -1i32;
            for i in 0..line.len() {
                if line[i] == b'=' {
                    eq = i as i32;
                    break;
                }
            }
            if eq >= 0 {
                current_entries.push((
                    String::from_bytes(&line[..eq as usize]),
                    String::from_bytes(&line[eq as usize + 1..]),
                ));
            }
        }
    }
    if current_entries.len() > 0 {
        sections.push(InfoSection {
            name: current_sec.unwrap(),
            entries: current_entries,
        });
    }

    // Add backrest header and compute checksum
    let format_str = format!("{}", REPOSITORY_FORMAT_5);
    let ver_str = format!("{}", PROJECT_VERSION);
    let all_sections: Vec<InfoSection> = {
        let backrest_entries: Vec<(String, String)> = vec![
            (
                String::from_bytes(b"backrest-format"),
                String::from_bytes(format_str.as_bytes()),
            ),
            (
                String::from_bytes(b"backrest-version"),
                String::from_bytes(format!("\"{}\"", ver_str).as_bytes()),
            ),
        ];
        let mut result = vec![InfoSection {
            name: String::from_bytes(b"backrest"),
            entries: backrest_entries,
        }];
        for sec in sections {
            result.push(sec);
        }
        result
    };

    let checksum = compute_info_checksum(&all_sections, false);
    let checksum_hex = encode_hex_sha1(&checksum);

    // Build full INI
    let mut result = String::new();
    // backrest header
    result.cat_z(b"[backrest]\n");
    for (k, v) in &all_sections[0].entries {
        result.cat(k);
        result.cat_chr(b'=');
        result.cat(v);
        result.cat_chr(b'\n');
    }
    // content
    for sec_idx in 1..all_sections.len() {
        let sec = &all_sections[sec_idx];
        result.cat_chr(b'\n');
        result.cat_chr(b'[');
        result.cat(&sec.name);
        result.cat_z(b"]\n");
        for (k, v) in &sec.entries {
            result.cat(k);
            result.cat_chr(b'=');
            result.cat(v);
            result.cat_chr(b'\n');
        }
    }
    // checksum footer
    result.cat_z(b"\n[backrest]\nbackrest-checksum=\"");
    result.cat(&checksum_hex);
    result.cat_z(b"\"\n");

    Buffer::from_bytes(result.bytes())
}

fn harness_checksum_str(content: &str) -> String {
    String::from_bytes(harness_checksum(content).bytes())
}

// ── Test helpers ───────────────────────────────────────────────────────────

fn make_minimal_manifest() -> Manifest {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    m.backup_label_set(&s("test-backup"));
    m.data.backup_timestamp_start = 1565282120;
    m.data.pg_version = 90600;
    m.data.pg_catalog_version = 201608131;
    m.data.backup_option_online = false;
    m.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/test/pg"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    m.path_add(&ManifestPath {
        name: s("pg_data"),
        mode: 0o700,
        user: None,
        group: None,
    });
    m.file_user_default = Some(s("testuser"));
    m.file_group_default = Some(s("testgroup"));
    m
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[test]
fn manifest_new() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    assert!(m.data.backup_label.is_none());
    assert!(m.data.backup_type == BackupType::Full);
    assert!(m.file_list.is_empty());
    assert!(m.link_list.is_empty());
    assert!(m.path_list.is_empty());
    assert!(m.target_list.is_empty());
    assert!(m.db_list.is_empty());
    assert!(m.reference_list.is_empty());
    assert!(m.format == REPOSITORY_FORMAT_5);
    assert!(m.file_mode_default == 0o600);
}

#[test]
fn manifest_backup_label_set() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    m.backup_label_set(&s("20250101-000000F"));
    assert!(m.data.backup_label.unwrap().bytes().eq(b"20250101-000000F"));
}

#[test]
fn manifest_save_load_roundtrip_minimal() {
    let mut m = make_minimal_manifest();
    let bytes = manifest_save(&m);
    let m2 = manifest_load(bytes.bytes());
    assert!(m2.is_ok(), "manifest_load should succeed");
    let loaded = m2.ok().unwrap();

    // Check fields
    assert!(
        loaded
            .data
            .backup_label
            .as_ref()
            .unwrap()
            .bytes()
            .eq(b"test-backup")
    );
    assert!(loaded.data.backup_timestamp_start == 1565282120);
    assert!(loaded.data.backup_type == BackupType::Full);
    assert!(loaded.data.pg_version == 90600);
    assert!(loaded.data.pg_catalog_version == 201608131);
    assert!(loaded.file_mode_default == 0o600);
    assert!(
        loaded
            .file_user_default
            .as_ref()
            .unwrap()
            .bytes()
            .eq(b"testuser")
    );
    assert!(
        loaded
            .file_group_default
            .as_ref()
            .unwrap()
            .bytes()
            .eq(b"testgroup")
    );

    // Check target
    assert!(loaded.target_total() == 1);
    let t = loaded.target(0);
    assert!(t.name.bytes().eq(b"pg_data"));
    assert!(t.type_ == ManifestTargetType::Path);
    assert!(t.path.bytes().eq(b"/test/pg"));

    // Check path (mode may be 0 if using default)
    assert!(loaded.path_total() == 1);
    let p = loaded.path(0);
    assert!(p.name.bytes().eq(b"pg_data"));
}

#[test]
fn manifest_save_file_with_checksum() {
    let mut m = make_minimal_manifest();
    let mut f = ManifestFile {
        name: s("pg_data/PG_VERSION"),
        size: 4,
        size_original: 4,
        size_repo: 4,
        timestamp: 1565282100,
        checksum_sha1: Some(vec![
            0x5b, 0x58, 0x2b, 0x1e, 0x6a, 0x45, 0x0b, 0x91, 0xd1, 0xe0, 0x9b, 0x5e, 0xc7, 0x87,
            0x88, 0xcf, 0x0f, 0x82, 0x37, 0x8b,
        ]),
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: m.file_mode_default,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
    };
    m.file_add(&f);

    let bytes = manifest_save(&m);
    let m2 = manifest_load(bytes.bytes()).ok().unwrap();

    assert!(m2.file_total() == 1);
    let f2 = m2.file(0);
    assert!(f2.name.bytes().eq(b"pg_data/PG_VERSION"));
    assert!(f2.size == 4);
    assert!(f2.timestamp == 1565282100);
    assert!(f2.checksum_sha1.is_some());
    assert!(f2.checksum_sha1.as_ref().unwrap().len() == 20);
}

#[test]
fn manifest_save_load_with_options() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    m.backup_label_set(&s("20250101-000000F"));
    m.data.backup_timestamp_start = 1565282120;
    m.data.pg_version = 120000;
    m.data.pg_catalog_version = 201909212;
    m.data.pg_system_id = 123456789;
    m.data.pg_id = 1;
    m.data.backup_option_archive_check = true;
    m.data.backup_option_archive_copy = true;
    m.data.backup_option_hard_link = true;
    m.data.backup_option_online = true;
    m.data.backup_option_compress_type = CompressType::Gz;
    m.data.backup_option_standby = Some(Variant::Bool(true));

    m.path_add(&ManifestPath {
        name: s("pg_data"),
        mode: 0o700,
        user: None,
        group: None,
    });
    m.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/test/pg"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    m.file_user_default = Some(s("postgres"));
    m.file_group_default = Some(s("postgres"));

    let bytes = manifest_save(&m);
    let m2 = manifest_load(bytes.bytes()).ok().unwrap();

    assert!(m2.data.backup_option_archive_check == true);
    assert!(m2.data.backup_option_archive_copy == true);
    assert!(m2.data.backup_option_hard_link == true);
    assert!(m2.data.backup_option_online == true);
    assert!(m2.data.backup_option_compress_type == CompressType::Gz);
    assert!(m2.data.pg_version == 120000);
    assert!(m2.data.pg_id == 1);
    assert!(m2.data.pg_system_id == 123456789);
}

#[test]
fn manifest_file_find_helpers() {
    let mut m = make_minimal_manifest();
    let mut f1 = ManifestFile {
        name: s("pg_data/PG_VERSION"),
        size: 3,
        size_original: 3,
        size_repo: 3,
        timestamp: 1565282100,
        checksum_sha1: None,
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: m.file_mode_default,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
    };
    let mut f2 = ManifestFile {
        name: s("pg_data/base/1/16384"),
        size: 8,
        size_original: 8,
        size_repo: 8,
        timestamp: 1565282115,
        checksum_sha1: None,
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: m.file_mode_default,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
    };
    m.file_add(&f1);
    m.file_add(&f2);

    assert!(m.file_total() == 2);
    assert!(m.file_exists(&s("pg_data/PG_VERSION")));
    assert!(m.file_exists(&s("pg_data/base/1/16384")));
    assert!(!m.file_exists(&s("nonexistent")));

    let found = m.file_find(&s("pg_data/PG_VERSION"));
    assert!(found.is_some());
    assert!(found.unwrap().size == 3);

    let not_found = m.file_find(&s("nonexistent"));
    assert!(not_found.is_none());
}

#[test]
fn manifest_count_consistency() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    assert!(m.file_total() == 0);
    assert!(m.link_total() == 0);
    assert!(m.path_total() == 0);
    assert!(m.target_total() == 0);
    assert!(m.db_total() == 0);
}

#[test]
fn manifest_reference_list() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    assert!(m.reference_list().is_empty());
    m.reference_list.add(&s("ref1"));
    assert!(m.reference_list().size() == 1);
}

#[test]
fn manifest_link_helpers() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    let link = ManifestLink {
        name: s("pg_data/pg_hba.conf"),
        destination: s("../config/pg_hba.conf"),
        user: None,
        group: None,
    };
    m.link_add(&link);

    assert!(m.link_total() == 1);
    let found = m.link_find(&s("pg_data/pg_hba.conf"));
    assert!(found.is_some());
    assert!(
        found
            .unwrap()
            .destination
            .bytes()
            .eq(b"../config/pg_hba.conf")
    );

    m.link_update(&s("pg_data/pg_hba.conf"), &s("/new/path/pg_hba.conf"));
    let updated = m.link_find(&s("pg_data/pg_hba.conf"));
    assert!(
        updated
            .unwrap()
            .destination
            .bytes()
            .eq(b"/new/path/pg_hba.conf")
    );

    m.link_remove(&s("pg_data/pg_hba.conf"));
    assert!(m.link_total() == 0);
}

#[test]
fn manifest_path_helpers() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    let path = ManifestPath {
        name: s("pg_data/base"),
        mode: 0o700,
        user: None,
        group: None,
    };
    m.path_add(&path);

    assert!(m.path_total() == 1);
    let found = m.path_find(&s("pg_data/base"));
    assert!(found.is_some());
    assert!(found.unwrap().mode == 0o700);
}

#[test]
fn manifest_target_base() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    // No target yet
    assert!(m.target_base().is_none());

    m.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/test/pg"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    assert!(m.target_base().is_some());
    assert!(m.target_base().unwrap().path.bytes().eq(b"/test/pg"));
}

#[test]
fn manifest_target_helpers() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    let target = ManifestTarget {
        name: s("pg_tblspc/1"),
        type_: ManifestTargetType::Link,
        path: s("../../ts/1"),
        file: None,
        tablespace_id: 1,
        tablespace_name: Some(s("tblspc1")),
    };
    m.target_add(&target);

    assert!(m.target_total() == 1);
    let found = m.target_find(&s("pg_tblspc/1"));
    assert!(found.is_some());
    assert!(found.unwrap().type_ == ManifestTargetType::Link);
    assert!(found.unwrap().tablespace_id == 1);
    assert!(
        found
            .as_ref()
            .unwrap()
            .tablespace_name
            .as_ref()
            .unwrap()
            .bytes()
            .eq(b"tblspc1")
    );

    m.target_remove(&s("pg_tblspc/1"));
    assert!(m.target_total() == 0);
}

#[test]
fn manifest_target_update() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    m.target_add(&ManifestTarget {
        name: s("pg_data/pg_hba.conf"),
        type_: ManifestTargetType::Link,
        path: s("../config"),
        file: Some(s("pg_hba.conf")),
        tablespace_id: 0,
        tablespace_name: None,
    });

    m.target_update(
        &s("pg_data/pg_hba.conf"),
        &s("../config-new"),
        Some(&s("new_file.conf")),
    );
    let t = m.target_find(&s("pg_data/pg_hba.conf")).unwrap();
    assert!(t.path.bytes().eq(b"../config-new"));
    assert!(t.file.as_ref().unwrap().bytes().eq(b"new_file.conf"));
}

#[test]
fn manifest_file_update() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    let f = ManifestFile {
        name: s("pg_data/PG_VERSION"),
        size: 4,
        size_original: 4,
        size_repo: 4,
        timestamp: 1565282100,
        checksum_sha1: None,
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: 0o600,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
    };
    m.file_add(&f);

    let updated = ManifestFile {
        name: s("pg_data/PG_VERSION"),
        size: 5,
        size_original: 5,
        size_repo: 5,
        timestamp: 1565282101,
        checksum_sha1: None,
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: 0o600,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
    };
    m.file_update(&updated);

    let f2 = m.file_find(&s("pg_data/PG_VERSION")).unwrap();
    assert!(f2.size == 5);
    assert!(f2.timestamp == 1565282101);
}

#[test]
fn manifest_file_remove() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    let f = ManifestFile {
        name: s("pg_data/PG_VERSION"),
        size: 4,
        size_original: 4,
        size_repo: 4,
        timestamp: 1565282100,
        checksum_sha1: None,
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: 0o600,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
    };
    m.file_add(&f);
    assert!(m.file_total() == 1);
    m.file_remove(&s("pg_data/PG_VERSION"));
    assert!(m.file_total() == 0);
}

#[test]
fn manifest_save_with_archive_range() {
    let mut m = make_minimal_manifest();
    m.data.archive_start = Some(s("000000010000000000000001"));
    m.data.archive_stop = Some(s("000000010000000000000005"));
    m.data.lsn_start = Some(s("0/1000028"));
    m.data.lsn_stop = Some(s("0/20000A8"));
    m.data.backup_timestamp_stop = 1565282125;
    m.data.backup_label_prior = Some(s("20250101-000000F"));

    let bytes = manifest_save(&m);
    let m2 = manifest_load(bytes.bytes()).ok().unwrap();

    assert!(
        m2.data
            .archive_start
            .unwrap()
            .bytes()
            .eq(b"000000010000000000000001")
    );
    assert!(
        m2.data
            .archive_stop
            .unwrap()
            .bytes()
            .eq(b"000000010000000000000005")
    );
    assert!(m2.data.lsn_start.unwrap().bytes().eq(b"0/1000028"));
    assert!(m2.data.lsn_stop.unwrap().bytes().eq(b"0/20000A8"));
    assert!(m2.data.backup_timestamp_stop == 1565282125);
    assert!(
        m2.data
            .backup_label_prior
            .unwrap()
            .bytes()
            .eq(b"20250101-000000F")
    );
}

#[test]
fn manifest_save_with_block_incr_file() {
    let mut m = make_minimal_manifest();
    m.data.block_incr = true;
    m.data.bundle = true;
    m.data.bundle_raw = true;

    let f = ManifestFile {
        name: s("pg_data/128k"),
        size: 131072,
        size_original: 131072,
        size_repo: 131072,
        timestamp: 1570000000,
        block_incr_size: 128 * 1024,
        block_incr_checksum_size: 8,
        block_incr_map_size: 42,
        checksum_sha1: Some(vec![
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        ]),
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: m.file_mode_default,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
    };
    m.file_add(&f);

    let bytes = manifest_save(&m);
    let m2 = manifest_load(bytes.bytes()).ok().unwrap();

    assert!(m2.data.block_incr == true);
    assert!(m2.data.bundle == true);
    assert!(m2.data.bundle_raw == true);

    let f2 = m2.file_find(&s("pg_data/128k")).unwrap();
    // Block incr size is stored divided by BLOCK_INCR_SIZE_FACTOR and loaded back multiplied
    assert!(f2.block_incr_size == 131072); // 16 * 8192 = 131072
    assert!(f2.block_incr_checksum_size == 8);
    assert!(f2.block_incr_map_size == 42);
}

#[test]
fn manifest_db_helpers() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    // Db list is populated from manifest_load, but we can test the helpers
    assert!(m.db_total() == 0);
    assert!(m.db_find(&s("postgres")).is_none());
}

#[test]
fn manifest_save_checksum_page() {
    let mut m = make_minimal_manifest();
    let f = ManifestFile {
        name: s("pg_data/base/1/16384"),
        size: 8,
        size_original: 8,
        size_repo: 8,
        timestamp: 1565282115,
        checksum_page: true,
        checksum_page_error: false,
        checksum_sha1: None,
        copy: false,
        delta: false,
        resume: false,
        checksum_page_error_list: Some(s("[\"page 1 offset 0\"]")),
        mode: m.file_mode_default,
        checksum_repo_sha1: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
    };
    m.file_add(&f);

    let bytes = manifest_save(&m);
    let m2 = manifest_load(bytes.bytes()).ok().unwrap();
    let f2 = m2.file_find(&s("pg_data/base/1/16384")).unwrap();

    assert!(f2.checksum_page == true);
    assert!(f2.checksum_page_error == false);
}

#[test]
fn manifest_save_load_multiple_files() {
    let mut m = make_minimal_manifest();

    for name in [
        "pg_data/PG_VERSION",
        "pg_data/base/1/16384",
        "pg_data/global/pg_control",
    ] {
        let f = ManifestFile {
            name: s(name),
            size: 4,
            size_original: 4,
            size_repo: 4,
            timestamp: 1565282100,
            checksum_sha1: None,
            copy: false,
            delta: false,
            resume: false,
            checksum_page: false,
            checksum_page_error: false,
            mode: m.file_mode_default,
            checksum_repo_sha1: None,
            checksum_page_error_list: None,
            user: None,
            group: None,
            reference: None,
            bundle_id: 0,
            bundle_offset: 0,
            block_incr_size: 0,
            block_incr_checksum_size: 6,
            block_incr_map_size: 0,
        };
        m.file_add(&f);
    }

    let bytes = manifest_save(&m);
    let m2 = manifest_load(bytes.bytes()).ok().unwrap();

    assert!(m2.file_total() == 3);
    assert!(m2.file_exists(&s("pg_data/PG_VERSION")));
    assert!(m2.file_exists(&s("pg_data/base/1/16384")));
    assert!(m2.file_exists(&s("pg_data/global/pg_control")));
}

#[test]
fn manifest_save_different_compress_types() {
    for ct in [
        CompressType::None,
        CompressType::Gz,
        CompressType::Bz2,
        CompressType::Lz4,
        CompressType::Zst,
    ] {
        let mut m = make_minimal_manifest();
        m.data.backup_option_compress_type = ct;

        let bytes = manifest_save(&m);
        let m2 = manifest_load(bytes.bytes()).ok().unwrap();
        assert!(
            m2.data.backup_option_compress_type == ct,
            "compress type round-trip for {:?}",
            ct
        );
    }
}

#[test]
fn manifest_save_different_backup_types() {
    for bt in [BackupType::Full, BackupType::Diff, BackupType::Incr] {
        let mut m = Manifest::new(REPOSITORY_FORMAT_5);
        m.data.backup_type = bt;
        m.backup_label_set(&s("test-backup"));
        m.data.backup_timestamp_start = 1565282120;
        m.data.pg_version = 120000;
        m.data.pg_catalog_version = 201909212;
        m.path_add(&ManifestPath {
            name: s("pg_data"),
            mode: 0o700,
            user: None,
            group: None,
        });
        m.target_add(&ManifestTarget {
            name: s("pg_data"),
            type_: ManifestTargetType::Path,
            path: s("/test/pg"),
            file: None,
            tablespace_id: 0,
            tablespace_name: None,
        });

        let bytes = manifest_save(&m);
        let m2 = manifest_load(bytes.bytes()).ok().unwrap();
        assert!(
            m2.data.backup_type == bt,
            "backup type round-trip for {:?}",
            bt
        );
    }
}

#[test]
fn manifest_file_update_overwrite_and_sort() {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);

    fn mkfile(name: &str, size: u64) -> ManifestFile {
        ManifestFile {
            name: s(name),
            size,
            size_original: size,
            size_repo: size,
            timestamp: (1000000 + size) as i64,
            checksum_sha1: None,
            copy: false,
            delta: false,
            resume: false,
            checksum_page: false,
            checksum_page_error: false,
            mode: 0o600,
            checksum_repo_sha1: None,
            checksum_page_error_list: None,
            user: None,
            group: None,
            reference: None,
            bundle_id: 0,
            bundle_offset: 0,
            block_incr_size: 0,
            block_incr_checksum_size: 6,
            block_incr_map_size: 0,
        }
    }

    m.file_add(&mkfile("c", 3));
    m.file_add(&mkfile("a", 1));
    m.file_add(&mkfile("b", 2));
    assert!(m.file_total() == 3);
    assert!(m.file(0).name.bytes().eq(b"a"));
    assert!(m.file(1).name.bytes().eq(b"b"));
    assert!(m.file(2).name.bytes().eq(b"c"));

    // Update existing
    let mut f = mkfile("b", 99);
    m.file_update(&f);
    assert!(m.file_total() == 3);
    assert!(m.file_find(&s("b")).unwrap().size == 99);
}
