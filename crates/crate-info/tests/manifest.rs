//! Tests for crate-info manifest module.
#![allow(
    clippy::bool_assert_comparison,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::useless_format,
    clippy::bool_comparison
)]

use crate_format::format::REPOSITORY_FORMAT_5;
use crate_info::manifest::{
    BackupType, CompressType, Manifest, ManifestFile, ManifestLink, ManifestPath, ManifestTarget,
    ManifestTargetType, manifest_build_incr, manifest_load, manifest_save,
};
use crate_types::String;
use crate_types::variant::Variant;

fn s(text: &str) -> String {
    String::from_bytes(text.as_bytes())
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
    let m = Manifest::new(REPOSITORY_FORMAT_5);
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
    let m = make_minimal_manifest();
    let bytes = manifest_save(&m).unwrap();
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
    let f = ManifestFile {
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

    let bytes = manifest_save(&m).unwrap();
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

    let bytes = manifest_save(&m).unwrap();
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
    let f1 = ManifestFile {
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
    let f2 = ManifestFile {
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
    let m = Manifest::new(REPOSITORY_FORMAT_5);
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

    let bytes = manifest_save(&m).unwrap();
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

    let bytes = manifest_save(&m).unwrap();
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
    let m = Manifest::new(REPOSITORY_FORMAT_5);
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

    let bytes = manifest_save(&m).unwrap();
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

    let bytes = manifest_save(&m).unwrap();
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

        let bytes = manifest_save(&m).unwrap();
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

        let bytes = manifest_save(&m).unwrap();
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
    let f = mkfile("b", 99);
    m.file_update(&f);
    assert!(m.file_total() == 3);
    assert!(m.file_find(&s("b")).unwrap().size == 99);
}

/// Helper to create a minimal manifest with pg_data target and path for incr tests.
fn make_build_manifest(pg_version: u32, online: bool) -> Manifest {
    let mut m = Manifest::new(REPOSITORY_FORMAT_5);
    m.backup_label_set(&s("20250101-000001F"));
    m.data.backup_timestamp_start = 1570000000;
    m.data.pg_version = pg_version;
    m.data.pg_catalog_version = 201909212;
    m.data.backup_option_online = online;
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
    m.file_user_default = Some(s("testuser"));
    m.file_group_default = Some(s("testgroup"));
    m
}

#[test]
fn manifest_build_incr_block_size_gate() {
    // Vector: a non-incr prior (no block map) — the build-time block incr values are kept
    // when the file will be copied (upstream 1eefc207e82a).
    let mut build = make_build_manifest(120000, true);
    build.data.backup_type = BackupType::Full;
    build.data.block_incr = true;
    build.file_add(&ManifestFile {
        name: s("pg_data/block-incr-same-size"),
        copy: true,
        size: 6,
        size_original: 6,
        size_repo: 6,
        block_incr_size: 8192,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
        timestamp: 1482182861,
        checksum_sha1: None,
        user: None,
        group: None,
        reference: None,
        mode: 0o600,
        bundle_id: 0,
        bundle_offset: 0,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
    });

    // Prior has NO block map but the same size
    let mut prior = make_build_manifest(120000, true);
    prior.data.backup_type = BackupType::Full;
    prior.backup_label_set(&s("20190101-010101F"));
    prior.file_add(&ManifestFile {
        name: s("pg_data/block-incr-same-size"),
        copy: false,
        size: 6,
        size_original: 6,
        size_repo: 6,
        block_incr_size: 0,
        block_incr_checksum_size: 0,
        block_incr_map_size: 0,
        timestamp: 1482182860,
        checksum_sha1: Some(vec![
            0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xbb, 0xbb, 0xbb, 0xbb,
            0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
            0xcc, 0xcc, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        ]),
        user: None,
        group: None,
        reference: None,
        mode: 0o600,
        bundle_id: 0,
        bundle_offset: 0,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
    });

    manifest_build_incr(
        &mut build,
        &prior,
        BackupType::Incr,
        Some(&s("000000030000000300000003")),
    );

    let f = build.file_find(&s("pg_data/block-incr-same-size")).unwrap();
    // The prior had no block map → build-time values kept (file will be copied)
    assert!(
        f.block_incr_size == 8192,
        "block_incr_size should be 8192 (build-time)"
    );
    assert!(
        f.block_incr_checksum_size == 6,
        "checksum size should be 6 (build-time)"
    );
    assert!(
        f.block_incr_map_size == 0,
        "map size should be 0 (no prior map)"
    );
}

#[test]
fn manifest_build_incr_block_size_gate_with_map() {
    // Vector: a prior WITH a block map below the block size — block incr fields are copied
    // from the prior (upstream 1eefc207e82a).
    let mut build = make_build_manifest(120000, true);
    build.data.backup_type = BackupType::Full;
    build.data.block_incr = true;
    // Build file has size=6, no block_incr build-time
    build.file_add(&ManifestFile {
        name: s("pg_data/block-incr-same-size-map"),
        copy: true,
        size: 6,
        size_original: 6,
        size_repo: 6,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
        timestamp: 1482182860,
        checksum_sha1: None,
        user: None,
        group: None,
        reference: None,
        mode: 0o600,
        bundle_id: 0,
        bundle_offset: 0,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
    });

    // Prior HAS a block map
    let mut prior = make_build_manifest(120000, true);
    prior.data.backup_type = BackupType::Full;
    prior.backup_label_set(&s("20190101-010101F"));
    prior.file_add(&ManifestFile {
        name: s("pg_data/block-incr-same-size-map"),
        copy: false,
        size: 6,
        size_original: 6,
        size_repo: 37,
        block_incr_size: 8192,
        block_incr_checksum_size: 6,
        block_incr_map_size: 31,
        timestamp: 1482182860,
        checksum_sha1: Some(vec![
            0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xbb, 0xbb, 0xbb, 0xbb,
            0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
            0xcc, 0xcc, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        ]),
        user: None,
        group: None,
        reference: None,
        mode: 0o600,
        bundle_id: 0,
        bundle_offset: 0,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
    });

    manifest_build_incr(
        &mut build,
        &prior,
        BackupType::Incr,
        Some(&s("000000030000000300000003")),
    );

    let f = build
        .file_find(&s("pg_data/block-incr-same-size-map"))
        .unwrap();
    // Prior had a block map → values copied from prior even when below block size
    assert!(f.block_incr_size == 8192, "block_incr_size 8192 from prior");
    assert!(
        f.block_incr_checksum_size == 6,
        "checksum size 6 from prior"
    );
    assert!(f.block_incr_map_size == 31, "map size 31 from prior");
    assert!(f.size_repo == 37, "size_repo 37 from prior");
}

/// Build the manifest of a data directory.
fn build_from(pg: &std::path::Path) -> Manifest {
    let storage =
        crate_storage::posix::storage_posix_new(pg.to_str().unwrap(), 0o640, 0o750, false);
    crate_info::manifest::manifest_new_build(
        &storage,
        160_000,
        202_307_071,
        REPOSITORY_FORMAT_5,
        1_700_000_000,
        true,
        true,
        false,
        false,
        None,
        None,
        Some(&vec![(16384, s("ts1")), (16385, s("ts2"))]),
    )
}

/// An empty scratch directory for one test.
fn build_root(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("pgbr-manifest-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// The names in a manifest list that belong to tablespaces.
fn tablespace_names(names: Vec<std::string::String>) -> Vec<std::string::String> {
    names.into_iter().filter(|n| n.contains("tblspc")).collect()
}

#[test]
fn manifest_build_tablespaces() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = build_root("tablespace");
    let pg = root.join("pg");
    std::fs::create_dir_all(pg.join("pg_tblspc")).unwrap();
    std::fs::set_permissions(&pg, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(pg.join("pg_tblspc"), std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::write(pg.join("PG_VERSION"), "16\n").unwrap();
    for oid in ["16384", "16385"] {
        let ts = root.join(format!("ts{oid}"));
        // PostgreSQL 15 left its own directory in the same location
        for version in ["PG_16_202307071", "PG_15_202209061"] {
            std::fs::create_dir_all(ts.join(version).join("5")).unwrap();
            std::fs::write(ts.join(version).join("5/100"), "x").unwrap();
        }
        symlink(&ts, pg.join("pg_tblspc").join(oid)).unwrap();
    }

    let m = build_from(&pg);

    for (oid, id, name) in [("16384", 16384, "ts1"), ("16385", 16385, "ts2")] {
        let destination = root.join(format!("ts{oid}"));
        let destination = destination.to_str().unwrap();
        let target = m.target_find(&s(&format!("pg_tblspc/{oid}"))).unwrap();
        assert!(target.type_ == ManifestTargetType::Link);
        assert_eq!(target.path.log_text(), destination);
        assert!(target.file.is_none());
        assert_eq!(target.tablespace_id, id);
        assert_eq!(target.tablespace_name.as_ref().unwrap().log_text(), name);
        let link = m
            .link_find(&s(&format!("pg_data/pg_tblspc/{oid}")))
            .unwrap();
        assert_eq!(link.destination.log_text(), destination);
    }
    assert_eq!(m.link_total(), 2);
    assert_eq!(m.target_total(), 3);

    assert_eq!(
        tablespace_names(m.path_list.iter().map(|p| p.name.log_text()).collect()),
        [
            "pg_data/pg_tblspc",
            "pg_tblspc",
            "pg_tblspc/16384",
            "pg_tblspc/16384/PG_16_202307071",
            "pg_tblspc/16384/PG_16_202307071/5",
            "pg_tblspc/16385",
            "pg_tblspc/16385/PG_16_202307071",
            "pg_tblspc/16385/PG_16_202307071/5",
        ]
    );
    // The dummy paths take their modes from pg_data and pg_data/pg_tblspc respectively
    assert_eq!(m.path_find(&s("pg_tblspc")).unwrap().mode, 0o700);
    assert_eq!(m.path_find(&s("pg_tblspc/16385")).unwrap().mode, 0o750);

    assert_eq!(
        tablespace_names(m.file_list.iter().map(|f| f.name.log_text()).collect()),
        [
            "pg_tblspc/16384/PG_16_202307071/5/100",
            "pg_tblspc/16385/PG_16_202307071/5/100",
        ]
    );
    // Relations in a tablespace get page checksums like those in base
    assert!(
        m.file_list
            .iter()
            .filter(|f| f.name.log_text().contains("tblspc"))
            .all(|f| f.checksum_page)
    );

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn manifest_build_links_outside_tablespaces() {
    use std::os::unix::fs::symlink;

    let root = build_root("link");
    let pg = root.join("pg");
    std::fs::create_dir_all(&pg).unwrap();
    std::fs::create_dir_all(root.join("wal/archive_status")).unwrap();
    std::fs::create_dir_all(root.join("conf")).unwrap();
    std::fs::write(root.join("conf/main.conf"), "a=1\n").unwrap();
    std::fs::write(root.join("conf/other.conf"), "b=1\n").unwrap();
    std::fs::write(pg.join("PG_VERSION"), "16\n").unwrap();
    symlink(root.join("wal"), pg.join("pg_wal")).unwrap();
    symlink("../conf/main.conf", pg.join("postgresql.conf")).unwrap();

    let m = build_from(&pg);

    let wal = m.target_find(&s("pg_data/pg_wal")).unwrap();
    assert_eq!(wal.path.log_text(), root.join("wal").to_str().unwrap());
    assert!(wal.file.is_none());
    let conf = m.target_find(&s("pg_data/postgresql.conf")).unwrap();
    assert_eq!(conf.path.log_text(), "../conf");
    assert_eq!(conf.file.as_ref().unwrap().log_text(), "main.conf");
    assert_eq!(
        m.link_find(&s("pg_data/postgresql.conf"))
            .unwrap()
            .destination
            .log_text(),
        "../conf/main.conf"
    );

    let paths: Vec<_> = m.path_list.iter().map(|p| p.name.log_text()).collect();
    assert_eq!(
        paths,
        ["pg_data", "pg_data/pg_wal", "pg_data/pg_wal/archive_status"]
    );
    let files: Vec<_> = m.file_list.iter().map(|f| f.name.log_text()).collect();
    assert_eq!(files, ["pg_data/PG_VERSION", "pg_data/postgresql.conf"]);

    std::fs::remove_dir_all(&root).unwrap();
}

// ── Robustness: block checksum size bounds (upstream manifest serialize check) ───────────────────

/// A manifest whose `[target:file]` entry carries a block checksum size above the maximum must be
/// refused at load with the upstream `FormatError` message, rather than overflowing the 16-byte
/// block-map buffer the size is consumed in.
#[test]
fn manifest_load_rejects_block_checksum_size_above_max() {
    let manifest = "[backrest]\nbackrest-format=5\nbackrest-version=\"2.61.0\"\n\n\
        [target:file]\npg_data/bogus={\"bi\":1,\"bic\":17,\"size\":0,\"timestamp\":0}\n";
    let err = manifest_load(manifest.as_bytes()).expect_err("checksum size above max must error");
    assert_eq!(err.name(), "format");
    assert_eq!(
        err.message(),
        "invalid block checksum size 17 for file 'pg_data/bogus'"
    );
}

/// A block checksum size of zero is also refused: it divides by zero in the restore and manifest
/// paths.
#[test]
fn manifest_load_rejects_block_checksum_size_zero() {
    let manifest = "[backrest]\nbackrest-format=5\nbackrest-version=\"2.61.0\"\n\n\
        [target:file]\npg_data/bogus={\"bi\":1,\"bic\":0,\"size\":0,\"timestamp\":0}\n";
    let err = manifest_load(manifest.as_bytes()).expect_err("checksum size zero must error");
    assert_eq!(err.name(), "format");
    assert_eq!(
        err.message(),
        "invalid block checksum size 0 for file 'pg_data/bogus'"
    );
}

// ── Robustness: linefeed rejection (manifest save path) ──────────────────────────────────────────

/// A manifest file entry whose name (the INI key) contains a linefeed must be refused at save, with
/// the same `FormatError` message the info-file save path uses. The name is written raw as the INI
/// key, so a linefeed would split the line and make the manifest unloadable.
#[test]
fn manifest_save_rejects_linefeed_in_file_name() {
    let mut m = make_minimal_manifest();
    let f = ManifestFile {
        name: s("pg_data/line\nfeed"),
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: m.file_mode_default,
        checksum_sha1: None,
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
        size: 0,
        size_original: 0,
        size_repo: 0,
        timestamp: 0,
    };
    m.file_add(&f);

    let err = manifest_save(&m).expect_err("a linefeed in a manifest key must error");
    assert_eq!(err.name(), "format");
    assert_eq!(
        err.message(),
        "key/value contains a linefeed: section 'target:file', key \"pg_data/line\\nfeed\""
    );
}
