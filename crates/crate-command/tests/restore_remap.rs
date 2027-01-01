//! Tablespace and link remapping for restore (`remap.c.inc`).
//!
//! Two layers are exercised. The manifest-level tests port the upstream `restoreManifestMap()`
//! cases from `restoreTest.c` one for one: which target path and link destination a mapping
//! produces, and the exact error text when a mapping cannot be applied. The filesystem-level tests
//! restore a synthetic repository that contains a tablespace and a directory link, then assert the
//! destination is a symlink with the expected target string — not merely that a path exists — so a
//! link restored as a regular file fails the suite.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate_command::restore::{
    ManifestMap, RestoreDelta, restore_from_repo_with_delta_and_map, restore_manifest_map,
};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::CipherSpec;
use crate_info::info_backup::{BackupType as InfoBackupType, InfoBackup, InfoBackupData};
use crate_info::manifest::{
    BackupType as ManifestBackupType, CompressType as ManifestCompressType, Manifest, ManifestFile,
    ManifestLink, ManifestPath, ManifestTarget, ManifestTargetType, manifest_save,
};
use crate_io::compress::CompressType;
use crate_types::Buffer;
use crate_types::String as PgString;

const STANZA: &str = "test";
const LABEL: &str = "20240101-000000F";
const PG_VERSION: u32 = 160000;
const PG_CATALOG_VERSION: u32 = 202307071;
const PG_SYSTEM_ID: u64 = 7_291_000_000_000_000_001;
const TS_ID: u32 = 1;
const TS_VER_DIR: &str = "PG_16_202307071";
const TS_OID_DIR: &str = "12345";
const FILE_TIME: i64 = 1_700_000_000;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-remap-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp root");
    path
}

fn s(value: &str) -> PgString {
    PgString::from_bytes(value.as_bytes())
}

fn compress(data: &[u8]) -> Vec<u8> {
    let mut filter = CompressType::Gz
        .compress_filter(6, false)
        .expect("gzip compressor");
    let input = Buffer::from_bytes(data);
    let mut output = Buffer::new(data.len().saturating_mul(2).max(1024));
    filter.process_in_out(Some(&input), &mut output);

    while !filter.done() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        let _ = output.append(more.bytes());
    }

    output.bytes().to_vec()
}

fn manifest_file(name: &str, raw: &[u8], stored: &[u8], mode: u32) -> ManifestFile {
    ManifestFile {
        name: s(name),
        copy: true,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode,
        checksum_sha1: Some(hash_one(HASH_TYPE_SHA1, raw).expect("hash raw")),
        checksum_repo_sha1: Some(hash_one(HASH_TYPE_SHA1, stored).expect("hash stored")),
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
        size: raw.len() as u64,
        size_original: raw.len() as u64,
        size_repo: stored.len() as u64,
        timestamp: FILE_TIME,
    }
}

// ── Manifest-level parity tests (ports of restoreTest.c restoreManifestMap()) ────────────────────

fn minimal_manifest(pg_path: &str) -> Manifest {
    let mut manifest = Manifest::new(5);
    manifest.data.pg_version = PG_VERSION;
    manifest.data.pg_catalog_version = PG_CATALOG_VERSION;
    manifest.data.pg_system_id = PG_SYSTEM_ID;
    manifest.data.pg_id = 1;
    manifest.data.backup_timestamp_start = FILE_TIME;
    manifest.data.backup_timestamp_copy_start = FILE_TIME + 1;
    manifest.backup_label_set(&s(LABEL));

    manifest.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s(pg_path),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    manifest.path_add(&ManifestPath {
        name: s("pg_data"),
        mode: 0o700,
        user: None,
        group: None,
    });

    manifest
}

fn add_tablespace(manifest: &mut Manifest, id: u32, name: &str, path: &str) {
    let target_name = format!("pg_tblspc/{id}");
    manifest.target_add(&ManifestTarget {
        name: s(&target_name),
        type_: ManifestTargetType::Link,
        path: s(path),
        file: None,
        tablespace_id: id,
        tablespace_name: Some(s(name)),
    });
    manifest.link_add(&ManifestLink {
        name: s(&format!("pg_data/{target_name}")),
        destination: s(path),
        user: None,
        group: None,
    });
}

fn map_pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn target_path(manifest: &Manifest, name: &str) -> String {
    manifest
        .target_find(&s(name))
        .expect("target exists")
        .path
        .log_text()
}

fn link_dest(manifest: &Manifest, name: &str) -> String {
    manifest
        .link_find(&s(name))
        .expect("link exists")
        .destination
        .log_text()
}

#[test]
fn data_directory_is_remapped_when_pg_path_differs() {
    let mut manifest = minimal_manifest("/old/pg");
    let map_none = ManifestMap::none();

    restore_manifest_map(&mut manifest, &s("/pg"), &map_none).expect("map");
    assert_eq!(target_path(&manifest, "pg_data"), "/pg");

    // The base path already matches: nothing changes.
    restore_manifest_map(&mut manifest, &s("/pg"), &map_none).expect("map");
    assert_eq!(target_path(&manifest, "pg_data"), "/pg");
}

#[test]
fn tablespace_is_remapped_by_id_and_by_name() {
    let mut manifest = minimal_manifest("/pg");
    add_tablespace(&mut manifest, 1, "1", "/1");
    add_tablespace(&mut manifest, 2, "ts2", "/2");

    let map = ManifestMap {
        tablespace_map: map_pairs(&[("1", "/1-2"), ("ts2", "/2-2")]),
        ..ManifestMap::none()
    };
    restore_manifest_map(&mut manifest, &s("/pg"), &map).expect("map");

    assert_eq!(target_path(&manifest, "pg_tblspc/1"), "/1-2");
    assert_eq!(link_dest(&manifest, "pg_data/pg_tblspc/1"), "/1-2");
    assert_eq!(target_path(&manifest, "pg_tblspc/2"), "/2-2");
    assert_eq!(link_dest(&manifest, "pg_data/pg_tblspc/2"), "/2-2");
}

#[test]
fn tablespace_map_all_applies_to_every_tablespace() {
    let mut manifest = minimal_manifest("/pg");
    add_tablespace(&mut manifest, 1, "1", "/1");
    add_tablespace(&mut manifest, 2, "ts2", "/2");

    // An individual id mapping wins over map-all for that tablespace.
    let map = ManifestMap {
        tablespace_map: map_pairs(&[("2", "/2-3")]),
        tablespace_map_all: Some("/all".to_string()),
        ..ManifestMap::none()
    };
    restore_manifest_map(&mut manifest, &s("/pg"), &map).expect("map");

    assert_eq!(target_path(&manifest, "pg_tblspc/1"), "/all/1");
    assert_eq!(link_dest(&manifest, "pg_data/pg_tblspc/1"), "/all/1");
    assert_eq!(target_path(&manifest, "pg_tblspc/2"), "/2-3");
    assert_eq!(link_dest(&manifest, "pg_data/pg_tblspc/2"), "/2-3");
}

#[test]
fn tablespace_map_all_uses_the_tablespace_name_as_the_subdirectory() {
    let mut manifest = minimal_manifest("/pg");
    add_tablespace(&mut manifest, 1, "1", "/1");
    add_tablespace(&mut manifest, 2, "ts2", "/2");

    let map = ManifestMap {
        tablespace_map_all: Some("/all2".to_string()),
        ..ManifestMap::none()
    };
    restore_manifest_map(&mut manifest, &s("/pg"), &map).expect("map");

    assert_eq!(target_path(&manifest, "pg_tblspc/1"), "/all2/1");
    assert_eq!(target_path(&manifest, "pg_tblspc/2"), "/all2/ts2");
}

#[test]
fn conflicting_name_and_id_paths_are_an_error() {
    let mut manifest = minimal_manifest("/pg");
    add_tablespace(&mut manifest, 2, "ts2", "/2");

    let map = ManifestMap {
        tablespace_map: map_pairs(&[("2", "/2"), ("ts2", "/ts2")]),
        ..ManifestMap::none()
    };
    let error = restore_manifest_map(&mut manifest, &s("/pg"), &map).expect_err("conflict");

    assert_eq!(error.name(), "tablespace-map");
    assert_eq!(
        error.message(),
        "tablespace remapped by name 'ts2' and id 2 with different paths"
    );
}

#[test]
fn invalid_tablespace_key_is_an_error_naming_it() {
    let mut manifest = minimal_manifest("/pg");

    let map = ManifestMap {
        tablespace_map: map_pairs(&[("bogus", "/bogus")]),
        ..ManifestMap::none()
    };
    let error = restore_manifest_map(&mut manifest, &s("/pg"), &map).expect_err("invalid");

    assert_eq!(error.name(), "tablespace-map");
    assert_eq!(
        error.message(),
        "unable to remap invalid tablespace 'bogus'"
    );
}

#[test]
fn tablespace_map_key_that_matches_no_tablespace_is_an_error_naming_the_key() {
    let mut manifest = minimal_manifest("/pg");
    add_tablespace(&mut manifest, 99, "ts99", "/99");

    // The tablespace exists but the map names a different OID.
    let map = ManifestMap {
        tablespace_map: map_pairs(&[("1", "/mapped")]),
        ..ManifestMap::none()
    };
    let error = restore_manifest_map(&mut manifest, &s("/pg"), &map).expect_err("invalid");

    assert_eq!(error.name(), "tablespace-map");
    assert_eq!(error.message(), "unable to remap invalid tablespace '1'");
}

#[test]
fn file_link_is_created_and_split_into_path_and_file() {
    let mut manifest = minimal_manifest("/pg");
    manifest.file_add(&manifest_file(
        "pg_data/pg_hba.conf",
        b"abcd",
        b"abcd",
        0o600,
    ));

    let map = ManifestMap {
        link_map: map_pairs(&[("pg_hba.conf", "../conf/pg_hba.conf")]),
        ..ManifestMap::none()
    };
    restore_manifest_map(&mut manifest, &s("/pg"), &map).expect("map");

    let target = manifest
        .target_find(&s("pg_data/pg_hba.conf"))
        .expect("target added");
    assert_eq!(target.path.log_text(), "../conf");
    assert_eq!(
        target.file.as_ref().map(PgString::log_text),
        Some("pg_hba.conf".to_string())
    );
    assert_eq!(
        link_dest(&manifest, "pg_data/pg_hba.conf"),
        "../conf/pg_hba.conf"
    );
}

#[test]
fn link_that_is_not_a_backup_path_or_file_is_an_error() {
    let mut manifest = minimal_manifest("/pg");

    let map = ManifestMap {
        link_map: map_pairs(&[("bogus", "bogus")]),
        ..ManifestMap::none()
    };
    let error = restore_manifest_map(&mut manifest, &s("/pg"), &map).expect_err("invalid link");

    assert_eq!(error.name(), "link-map");
    assert_eq!(
        error.message(),
        "unable to map link 'bogus'\nHINT: Does the link reference a valid backup path or file?"
    );
}

#[test]
fn file_link_destination_without_a_path_component_is_an_error() {
    let mut manifest = minimal_manifest("/pg");
    manifest.file_add(&manifest_file(
        "pg_data/pg_hba.conf",
        b"abcd",
        b"abcd",
        0o600,
    ));

    // First create the link with a valid destination...
    let map = ManifestMap {
        link_map: map_pairs(&[("pg_hba.conf", "../conf/pg_hba.conf")]),
        ..ManifestMap::none()
    };
    restore_manifest_map(&mut manifest, &s("/pg"), &map).expect("map");

    // ...then remap it to something with no directory part.
    let map = ManifestMap {
        link_map: map_pairs(&[("pg_hba.conf", "bogus")]),
        ..ManifestMap::none()
    };
    let error = restore_manifest_map(&mut manifest, &s("/pg"), &map).expect_err("too short");

    assert_eq!(error.name(), "link-map");
    assert_eq!(
        error.message(),
        "'bogus' is not long enough to be the destination for file link 'pg_hba.conf'"
    );
}

#[test]
fn path_link_is_remapped_and_unmapped_links_are_removed() {
    let mut manifest = minimal_manifest("/pg");
    manifest.path_add(&ManifestPath {
        name: s("pg_data/pg_wal"),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.target_add(&ManifestTarget {
        name: s("pg_data/pg_xact"),
        type_: ManifestTargetType::Link,
        path: s("/pg_xact"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    manifest.link_add(&ManifestLink {
        name: s("pg_data/pg_xact"),
        destination: s("/pg_xact"),
        user: None,
        group: None,
    });

    // pg_wal is mapped, pg_xact is not, so pg_xact is removed.
    let map = ManifestMap {
        link_map: map_pairs(&[("pg_wal", "/wal")]),
        ..ManifestMap::none()
    };
    restore_manifest_map(&mut manifest, &s("/pg"), &map).expect("map");

    let target = manifest
        .target_find(&s("pg_data/pg_wal"))
        .expect("pg_wal target added");
    assert_eq!(target.path.log_text(), "/wal");
    assert!(target.file.is_none());
    assert_eq!(link_dest(&manifest, "pg_data/pg_wal"), "/wal");

    assert!(manifest.target_find(&s("pg_data/pg_xact")).is_none());
    assert!(manifest.link_find(&s("pg_data/pg_xact")).is_none());
}

#[test]
fn tablespace_cannot_be_remapped_through_the_link_map() {
    let mut manifest = minimal_manifest("/pg");
    // A tablespace link may appear as a target under its pg_data-prefixed name.
    manifest.target_add(&ManifestTarget {
        name: s("pg_data/pg_tblspc/1"),
        type_: ManifestTargetType::Link,
        path: s("/tblspc1"),
        file: None,
        tablespace_id: 1,
        tablespace_name: Some(s("ts1")),
    });
    manifest.link_add(&ManifestLink {
        name: s("pg_data/pg_tblspc/1"),
        destination: s("/tblspc1"),
        user: None,
        group: None,
    });

    let map = ManifestMap {
        link_map: map_pairs(&[("pg_tblspc/1", "/ignored")]),
        ..ManifestMap::none()
    };
    let error = restore_manifest_map(&mut manifest, &s("/pg"), &map).expect_err("tablespace");

    assert_eq!(error.name(), "link-map");
    assert_eq!(
        error.message(),
        "unable to remap tablespace 'pg_tblspc/1'\nHINT: use 'tablespace-map' option to remap tablespaces."
    );
}

// ── Filesystem-level restore tests ───────────────────────────────────────────────────────────────

fn base_manifest(pg_path: &str) -> Manifest {
    let mut manifest = minimal_manifest(pg_path);
    manifest.data.backup_type = ManifestBackupType::Full;
    manifest.data.backup_option_online = false;
    manifest.data.backup_option_compress_type = ManifestCompressType::Gz;

    // pg_tblspc is the directory the tablespace link lives in.
    manifest.path_add(&ManifestPath {
        name: s("pg_data/pg_tblspc"),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest
}

/// Manifest paths for the tablespace version directory.
fn add_tablespace_paths(manifest: &mut Manifest) {
    manifest.path_add(&ManifestPath {
        name: s("pg_tblspc"),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.path_add(&ManifestPath {
        name: s("pg_tblspc/1"),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.path_add(&ManifestPath {
        name: s(&format!("pg_tblspc/1/{TS_VER_DIR}")),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.path_add(&ManifestPath {
        name: s(&format!("pg_tblspc/1/{TS_VER_DIR}/{TS_OID_DIR}")),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.path_add(&ManifestPath {
        name: s("pg_data/pg_log"),
        mode: 0o700,
        user: None,
        group: None,
    });
}

fn write_repo_file(repo: &Path, name: &str, raw: &[u8]) -> Vec<u8> {
    let stored = compress(raw);
    let path = repo
        .join("backup")
        .join(STANZA)
        .join(LABEL)
        .join(format!("{name}.gz"));
    std::fs::create_dir_all(path.parent().expect("repo file parent")).expect("create repo path");
    std::fs::write(&path, &stored).expect("write repo file");
    stored
}

fn write_info(repo: &Path) {
    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 5, None);
    info.data_add(&InfoBackupData {
        backup_label: s(LABEL),
        backrest_format: 5,
        backrest_version: s("2.60.0"),
        backup_annotation: None,
        backup_archive_start: None,
        backup_archive_stop: None,
        backup_info_repo_size: 0,
        backup_info_repo_size_delta: 0,
        backup_info_repo_size_map: None,
        backup_info_repo_size_map_delta: None,
        backup_info_size: 0,
        backup_info_size_delta: 0,
        backup_lsn_start: None,
        backup_lsn_stop: None,
        backup_pg_id: 1,
        backup_prior: None,
        backup_reference: None,
        backup_timestamp_start: FILE_TIME,
        backup_timestamp_stop: FILE_TIME + 2,
        backup_type: InfoBackupType::Full,
        backup_error: Some(false),
        option_archive_check: false,
        option_archive_copy: false,
        option_backup_standby: false,
        option_checksum_page: false,
        option_compress: true,
        option_hardlink: false,
        option_online: false,
    });
    let bytes = info.save_to_bytes().unwrap();
    let dir = repo.join("backup").join(STANZA);
    std::fs::create_dir_all(&dir).expect("create info dir");
    std::fs::write(dir.join("backup.info"), bytes.bytes()).expect("write backup.info");
    std::fs::write(dir.join("backup.info.copy"), bytes.bytes()).expect("write backup.info.copy");
}

/// A repository with a tablespace file and a directory link (`pg_data/pg_log`).
fn build_fixture(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    let mut manifest = base_manifest("/original/pg");

    // pg_tblspc/1 is a tablespace link whose destination is remapped at restore time.
    manifest.target_add(&ManifestTarget {
        name: s(&format!("pg_tblspc/{TS_ID}")),
        type_: ManifestTargetType::Link,
        path: s("/original/ts1"),
        file: None,
        tablespace_id: TS_ID,
        tablespace_name: Some(s("ts1")),
    });
    manifest.link_add(&ManifestLink {
        name: s(&format!("pg_data/pg_tblspc/{TS_ID}")),
        destination: s("/original/ts1"),
        user: None,
        group: None,
    });

    // pg_log is an ordinary directory link.
    manifest.target_add(&ManifestTarget {
        name: s("pg_data/pg_log"),
        type_: ManifestTargetType::Link,
        path: s("/original/log"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    manifest.link_add(&ManifestLink {
        name: s("pg_data/pg_log"),
        destination: s("/original/log"),
        user: None,
        group: None,
    });

    add_tablespace_paths(&mut manifest);
    manifest.path_add(&ManifestPath {
        name: s("pg_data/base"),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.path_add(&ManifestPath {
        name: s("pg_data/base/1"),
        mode: 0o700,
        user: None,
        group: None,
    });

    // Files.
    let version_raw = b"16\n";
    let version_stored = write_repo_file(&repo, "pg_data/PG_VERSION", version_raw);
    manifest.file_add(&manifest_file(
        "pg_data/PG_VERSION",
        version_raw,
        &version_stored,
        0o600,
    ));

    let rel_raw = b"ordinary relation bytes";
    let rel_stored = write_repo_file(&repo, "pg_data/base/1/rel_a", rel_raw);
    manifest.file_add(&manifest_file(
        "pg_data/base/1/rel_a",
        rel_raw,
        &rel_stored,
        0o640,
    ));

    let ts_name = format!("pg_tblspc/{TS_ID}/{TS_VER_DIR}/{TS_OID_DIR}/rel_ts");
    let ts_raw = b"tablespace relation bytes";
    let ts_stored = write_repo_file(&repo, &ts_name, ts_raw);
    manifest.file_add(&manifest_file(&ts_name, ts_raw, &ts_stored, 0o600));

    let dir = repo.join("backup").join(STANZA).join(LABEL);
    std::fs::create_dir_all(&dir).expect("create manifest dir");
    std::fs::write(
        dir.join("backup.manifest"),
        manifest_save(&manifest).unwrap().bytes(),
    )
    .expect("write manifest");

    write_info(&repo);
    repo
}

fn restore(repo: &Path, pg: &Path, delta: RestoreDelta, map: &ManifestMap) {
    restore_from_repo_with_delta_and_map(
        repo.to_str().expect("repo path"),
        STANZA,
        LABEL,
        pg.to_str().expect("pg path"),
        &CipherSpec::none(),
        delta,
        map,
    )
    .expect("restore must succeed");
}

fn assert_symlink(path: &Path, expected_target: &Path) {
    let meta = std::fs::symlink_metadata(path).expect("link metadata");
    assert!(
        meta.file_type().is_symlink(),
        "'{}' must be a symlink, not a regular file or directory",
        path.display()
    );
    let target = std::fs::read_link(path).expect("read link");
    assert_eq!(target, expected_target, "symlink target must match");
}

/// A repository with a file link: `pg_data/postgresql.conf` is a symlink to a file elsewhere.
fn build_file_link_fixture(root: &Path) -> (PathBuf, Vec<u8>) {
    let repo = root.join("repo");
    let mut manifest = base_manifest("/original/pg");

    manifest.target_add(&ManifestTarget {
        name: s("pg_data/postgresql.conf"),
        type_: ManifestTargetType::Link,
        path: s("/original/conf"),
        file: Some(s("postgresql.conf")),
        tablespace_id: 0,
        tablespace_name: None,
    });
    manifest.link_add(&ManifestLink {
        name: s("pg_data/postgresql.conf"),
        destination: s("/original/conf/postgresql.conf"),
        user: None,
        group: None,
    });
    manifest.path_add(&ManifestPath {
        name: s("pg_data/base"),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.path_add(&ManifestPath {
        name: s("pg_data/base/1"),
        mode: 0o700,
        user: None,
        group: None,
    });

    let raw = b"shared_preload_libraries = ''\n";
    let stored = write_repo_file(&repo, "pg_data/postgresql.conf", raw);
    manifest.file_add(&manifest_file(
        "pg_data/postgresql.conf",
        raw,
        &stored,
        0o600,
    ));

    let dir = repo.join("backup").join(STANZA).join(LABEL);
    std::fs::create_dir_all(&dir).expect("create manifest dir");
    std::fs::write(
        dir.join("backup.manifest"),
        manifest_save(&manifest).unwrap().bytes(),
    )
    .expect("write manifest");
    write_info(&repo);

    (repo, raw.to_vec())
}

#[test]
fn tablespace_link_is_created_and_files_land_in_the_mapped_directory() {
    let root = temp_root("tablespace");
    let repo = build_fixture(&root);
    let pg = root.join("pg");
    let ts_dir = root.join("ts_dir");

    // The remapped directories must not exist beforehand (the restore creates them).
    let map = ManifestMap {
        tablespace_map: map_pairs(&[("ts1", ts_dir.to_str().unwrap())]),
        // pg_log is left unremapped, so with --no-link-all it is restored as a directory.
        ..ManifestMap::none()
    };
    restore(&repo, &pg, RestoreDelta::disabled(), &map);

    // The tablespace link is a symlink to the mapped directory.
    assert_symlink(
        &pg.join(format!("pg_tblspc/{TS_ID}")),
        Path::new(ts_dir.to_str().unwrap()),
    );

    // The tablespace file lives in the mapped directory and is reachable through the link.
    let ts_file = ts_dir.join(TS_VER_DIR).join(TS_OID_DIR).join("rel_ts");
    assert_eq!(
        std::fs::read(&ts_file).expect("read ts file"),
        b"tablespace relation bytes"
    );
    assert_eq!(
        std::fs::read(pg.join(format!(
            "pg_tblspc/{TS_ID}/{TS_VER_DIR}/{TS_OID_DIR}/rel_ts"
        )))
        .expect("read via link"),
        b"tablespace relation bytes"
    );

    // The unmapped directory link is not a link: --no-link-all removes it and the contents are
    // restored in a directory at the same location.
    let pg_log = pg.join("pg_log");
    let log_meta = std::fs::symlink_metadata(&pg_log).expect("pg_log metadata");
    assert!(
        !log_meta.file_type().is_symlink(),
        "an unremapped link must not be restored as a symlink"
    );
    assert!(
        log_meta.is_dir(),
        "an unremapped link is restored as a directory"
    );
}

#[test]
fn link_all_recreates_a_mapped_link_as_a_link() {
    let root = temp_root("link");
    let repo = build_fixture(&root);
    let pg = root.join("pg");
    let ts_dir = root.join("ts_dir");
    let log_dir = root.join("log_dir");

    let map = ManifestMap {
        tablespace_map: map_pairs(&[("ts1", ts_dir.to_str().unwrap())]),
        link_map: map_pairs(&[("pg_log", log_dir.to_str().unwrap())]),
        link_all: true,
        ..ManifestMap::none()
    };
    restore(&repo, &pg, RestoreDelta::disabled(), &map);

    // The mapped link is a symlink whose target string is the mapped destination.
    assert_symlink(&pg.join("pg_log"), Path::new(log_dir.to_str().unwrap()));
    assert!(
        log_dir.is_dir(),
        "the link destination directory is created"
    );

    // And the tablespace link still points at its own mapped directory.
    assert_symlink(
        &pg.join(format!("pg_tblspc/{TS_ID}")),
        Path::new(ts_dir.to_str().unwrap()),
    );
}

#[test]
fn delta_repairs_a_file_under_the_remapped_tablespace_link() {
    let root = temp_root("delta");
    let repo = build_fixture(&root);
    let pg = root.join("pg");
    let ts_dir = root.join("ts_dir");

    let map = ManifestMap {
        tablespace_map: map_pairs(&[("ts1", ts_dir.to_str().unwrap())]),
        ..ManifestMap::none()
    };
    restore(&repo, &pg, RestoreDelta::disabled(), &map);

    // Corrupt the file through the symlinked path in PGDATA.
    let via_link = pg.join(format!(
        "pg_tblspc/{TS_ID}/{TS_VER_DIR}/{TS_OID_DIR}/rel_ts"
    ));
    std::fs::write(&via_link, b"corrupted tablespace bytes").expect("corrupt");

    // A delta restore compares and rewrites the remapped destination.
    restore(
        &repo,
        &pg,
        RestoreDelta {
            delta: true,
            delta_force: false,
        },
        &map,
    );

    // The physical file in the mapped directory is repaired, still reachable through the link.
    let ts_file = ts_dir.join(TS_VER_DIR).join(TS_OID_DIR).join("rel_ts");
    assert_eq!(
        std::fs::read(&ts_file).expect("read ts file"),
        b"tablespace relation bytes"
    );
    assert_eq!(
        std::fs::read(&via_link).expect("read via link"),
        b"tablespace relation bytes"
    );
}

#[test]
fn file_link_is_a_symlink_and_the_file_is_written_through_it() {
    let root = temp_root("filelink");
    let (repo, raw) = build_file_link_fixture(&root);
    let pg = root.join("pg");
    let conf_file = root.join("conf").join("postgresql.conf");

    let map = ManifestMap {
        link_map: map_pairs(&[("postgresql.conf", conf_file.to_str().unwrap())]),
        ..ManifestMap::none()
    };
    restore(&repo, &pg, RestoreDelta::disabled(), &map);

    // The link must be a symlink, not a regular file, with the mapped target string.
    assert_symlink(&pg.join("postgresql.conf"), &conf_file);

    // The file content is written through the link into the mapped directory.
    assert_eq!(std::fs::read(&conf_file).expect("read conf"), raw);
    assert_eq!(
        std::fs::read(pg.join("postgresql.conf")).expect("read via link"),
        raw
    );
}

#[test]
fn unmapped_link_that_cannot_be_restored_in_place_keeps_a_directory() {
    // The pg_log destination does not exist and no mapping is given, so the default `--no-link-all`
    // removes the link and creates the path as a directory instead of trying to create the
    // original destination. This is the behaviour the warning in remap.c.inc describes.
    let root = temp_root("noremap");
    let repo = build_fixture(&root);
    let pg = root.join("pg");
    let ts_dir = root.join("ts_dir");

    let map = ManifestMap {
        tablespace_map: map_pairs(&[("ts1", ts_dir.to_str().unwrap())]),
        ..ManifestMap::none()
    };
    restore(&repo, &pg, RestoreDelta::disabled(), &map);

    let meta = std::fs::symlink_metadata(pg.join("pg_log")).expect("pg_log");
    assert!(meta.is_dir() && !meta.file_type().is_symlink());
}

// Keep the fixture honest: the manifest must round-trip through save/load so the restore reads what
// the tests wrote.
#[test]
fn fixture_manifest_round_trips() {
    let root = temp_root("roundtrip");
    let repo = build_fixture(&root);
    let bytes = std::fs::read(
        repo.join("backup")
            .join(STANZA)
            .join(LABEL)
            .join("backup.manifest"),
    )
    .expect("read manifest");
    let manifest = crate_info::manifest::manifest_load(&bytes).expect("load manifest");

    let ts = manifest
        .target_find(&s(&format!("pg_tblspc/{TS_ID}")))
        .expect("tablespace target");
    assert_eq!(ts.tablespace_id, TS_ID);
    assert_eq!(
        ts.tablespace_name.as_ref().map(PgString::log_text),
        Some("ts1".to_string())
    );
    assert_eq!(manifest.link_total(), 2);
    assert!(
        manifest
            .file_find(&s(&format!(
                "pg_tblspc/{TS_ID}/{TS_VER_DIR}/{TS_OID_DIR}/rel_ts"
            )))
            .is_some()
    );
}

// A relative symlink target must be preserved verbatim when it is mapped.
#[test]
fn relative_link_destination_is_kept_verbatim() {
    let mut manifest = minimal_manifest("/pg");
    manifest.path_add(&ManifestPath {
        name: s("pg_data/conf"),
        mode: 0o700,
        user: None,
        group: None,
    });
    manifest.target_add(&ManifestTarget {
        name: s("pg_data/conf"),
        type_: ManifestTargetType::Link,
        path: s("/original/conf"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    manifest.link_add(&ManifestLink {
        name: s("pg_data/conf"),
        destination: s("/original/conf"),
        user: None,
        group: None,
    });

    let map = ManifestMap {
        link_map: map_pairs(&[("conf", "../etc/conf")]),
        ..ManifestMap::none()
    };
    restore_manifest_map(&mut manifest, &s("/pg"), &map).expect("map");
    assert_eq!(link_dest(&manifest, "pg_data/conf"), "../etc/conf");
}
