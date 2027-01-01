//! Delta restore on a synthetic repository.
//!
//! The fixture is written by hand so the comparison is unambiguous: the repository holds one
//! block-incremental file (a `.pgbi` file with a block map) and one ordinary file, plus a
//! `PG_VERSION` marker so the destination looks like a data directory after the first restore.
//!
//! The tests materialise with delta off, then restore again with delta on. An unchanged file must
//! be preserved without touching its inode or mtime; a file with one changed block must be
//! repaired to the correct bytes. `--delta --force` matches on size and mtime instead.

#![allow(clippy::bool_assert_comparison)]

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate_command::block_checksum::block_checksum_data;
use crate_command::block_map::{BlockMap, BlockMapItem, block_map_write};
use crate_command::restore::{RestoreDelta, restore_from_repo_with_delta};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::CipherSpec;
use crate_info::manifest::{
    BackupType as ManifestBackupType, CompressType as ManifestCompressType, Manifest, ManifestFile,
    ManifestPath, ManifestTarget, ManifestTargetType,
};
use crate_io::Buffer;
use crate_io::IoWrite as _;
use crate_io::buffer_write::BufferWrite;
use crate_types::String as PgString;

const STANZA: &str = "test";
const LABEL: &str = "20240101-000000F";
/// Block size must be a multiple of `BLOCK_INCR_SIZE_FACTOR` (8192) to survive the manifest.
const BLOCK_SIZE: usize = 8192;
const CHECKSUM_SIZE: usize = 8;
const PG_VERSION: u32 = 160000;
const PG_CATALOG_VERSION: u32 = 202307071;
const PG_SYSTEM_ID: u64 = 7_291_000_000_000_000_001;
const COPY_TIME_BEGIN: i64 = 1_700_000_500;

/// Two full blocks of distinct bytes, so a change in one block is easy to target.
fn block_incr_raw() -> Vec<u8> {
    let mut raw = vec![0x41u8; BLOCK_SIZE];
    raw.extend(std::iter::repeat_n(0x42u8, BLOCK_SIZE));
    raw
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-delta-{name}-{}-{}",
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

fn manifest_file(name: &str, raw: &[u8], mode: u32, timestamp: i64) -> ManifestFile {
    ManifestFile {
        name: s(name),
        copy: true,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode,
        checksum_sha1: Some(hash_one(HASH_TYPE_SHA1, raw).expect("hash raw")),
        checksum_repo_sha1: Some(hash_one(HASH_TYPE_SHA1, raw).expect("hash stored")),
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: CHECKSUM_SIZE as u64,
        block_incr_map_size: 0,
        size: raw.len() as u64,
        size_original: raw.len() as u64,
        size_repo: raw.len() as u64,
        timestamp,
    }
}

/// Encode a block map for `raw` with one super block holding every block, stored uncompressed.
fn block_incr_repo_bytes(raw: &[u8]) -> (Vec<u8>, u64) {
    let mut map = BlockMap::new();
    for (block_no, block) in raw.chunks(BLOCK_SIZE).enumerate() {
        let checksum = block_checksum_data(BLOCK_SIZE, CHECKSUM_SIZE, block);
        map.add(BlockMapItem {
            reference: 0,
            super_block_size: raw.len() as u64,
            bundle_id: 0,
            offset: 0,
            size: raw.len() as u64,
            block: block_no as u64,
            checksum,
        });
    }

    let mut map_bytes = Buffer::new(0);
    {
        let mut write = BufferWrite::new_open(&mut map_bytes).expect("buffer write");
        block_map_write(&map, &mut write, BLOCK_SIZE, CHECKSUM_SIZE).expect("write block map");
        write.close().expect("close");
    }
    let map_len = map_bytes.bytes().len() as u64;

    let mut repo = raw.to_vec();
    repo.extend_from_slice(map_bytes.bytes());
    (repo, map_len)
}

fn base_manifest() -> Manifest {
    let mut manifest = Manifest::new(5);
    manifest.data.pg_version = PG_VERSION;
    manifest.data.pg_catalog_version = PG_CATALOG_VERSION;
    manifest.data.pg_system_id = PG_SYSTEM_ID;
    manifest.data.pg_id = 1;
    manifest.data.backup_timestamp_start = 1_700_000_000;
    manifest.data.backup_timestamp_copy_start = COPY_TIME_BEGIN + 100;
    manifest.data.backup_timestamp_stop = 1_700_000_010;
    manifest.data.backup_type = ManifestBackupType::Full;
    manifest.data.backup_option_online = true;
    manifest.data.backup_option_compress_type = ManifestCompressType::None;
    manifest.backup_label_set(&s(LABEL));

    manifest.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/original/pg_data"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    for name in [
        "pg_data",
        "pg_data/base",
        "pg_data/base/1",
        "pg_data/global",
    ] {
        manifest.path_add(&ManifestPath {
            name: s(name),
            mode: 0o700,
            user: None,
            group: None,
        });
    }

    manifest
}

/// Build a repository with `PG_VERSION`, a block-incremental file and an ordinary file.
fn build_fixture(root: &Path) -> (PathBuf, PathBuf) {
    let repo = root.join("repo");
    let pg = root.join("pg");
    let backup_dir = repo.join("backup").join(STANZA).join(LABEL);
    std::fs::create_dir_all(&backup_dir).expect("create backup dir");

    let mut manifest = base_manifest();

    // PG_VERSION marks the destination as a data directory for the delta validation.
    let version_path = backup_dir.join("pg_data/PG_VERSION");
    std::fs::create_dir_all(version_path.parent().expect("version parent"))
        .expect("create version parent");
    std::fs::write(&version_path, b"16\n").expect("write PG_VERSION");
    manifest.file_add(&manifest_file(
        "pg_data/PG_VERSION",
        b"16\n",
        0o600,
        1_700_000_000,
    ));

    // Ordinary file: written whole.
    let normal_name = "pg_data/base/1/rel_norm";
    let normal_path = backup_dir.join(normal_name);
    std::fs::create_dir_all(normal_path.parent().expect("normal parent"))
        .expect("create normal parent");
    std::fs::write(&normal_path, b"ordinary relation bytes").expect("write normal repo file");
    manifest.file_add(&manifest_file(
        normal_name,
        b"ordinary relation bytes",
        0o640,
        1_700_000_001,
    ));

    // Block-incremental file: written through the block map.
    let raw = block_incr_raw();
    let bi_name = "pg_data/base/1/rel_bi";
    let (repo_bytes, map_len) = block_incr_repo_bytes(&raw);
    let bi_path = backup_dir.join(format!("{bi_name}.pgbi"));
    std::fs::create_dir_all(bi_path.parent().expect("bi parent")).expect("create bi parent");
    std::fs::write(&bi_path, &repo_bytes).expect("write block incr repo file");

    let mut bi_file = manifest_file(bi_name, &raw, 0o600, 1_700_000_002);
    bi_file.block_incr_size = BLOCK_SIZE as u64;
    bi_file.block_incr_checksum_size = CHECKSUM_SIZE as u64;
    bi_file.block_incr_map_size = map_len;
    bi_file.size = raw.len() as u64;
    bi_file.size_original = raw.len() as u64;
    bi_file.size_repo = repo_bytes.len() as u64;
    bi_file.checksum_repo_sha1 = Some(hash_one(HASH_TYPE_SHA1, &repo_bytes).expect("hash repo"));
    manifest.file_add(&bi_file);

    std::fs::write(
        backup_dir.join("backup.manifest"),
        crate_info::manifest::manifest_save(&manifest)
            .unwrap()
            .bytes(),
    )
    .expect("write manifest");

    (repo, pg)
}

fn time_of(path: &Path) -> i64 {
    std::fs::metadata(path)
        .expect("metadata")
        .modified()
        .expect("mtime")
        .duration_since(UNIX_EPOCH)
        .expect("after epoch")
        .as_secs() as i64
}

fn restore(repo: &Path, pg: &Path, delta: RestoreDelta) {
    restore_from_repo_with_delta(
        repo.to_str().expect("repo path"),
        STANZA,
        LABEL,
        pg.to_str().expect("pg path"),
        &CipherSpec::none(),
        delta,
    )
    .expect("restore must succeed");
}

#[test]
fn delta_preserves_an_unchanged_file_in_place() {
    let root = temp_root("preserve");
    let (repo, _) = build_fixture(&root);

    // Materialise without delta.
    let pg = root.join("pg-preserve");
    restore(&repo, &pg, RestoreDelta::disabled());

    let normal = pg.join("base/1/rel_norm");
    let block_incr = pg.join("base/1/rel_bi");
    assert_eq!(std::fs::read(&normal).unwrap(), b"ordinary relation bytes");
    assert_eq!(std::fs::read(&block_incr).unwrap(), block_incr_raw());

    // Align the mtimes with the manifest so the preserve path is a complete no-op.
    for (path, time) in [(&normal, 1_700_000_001), (&block_incr, 1_700_000_002)] {
        let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(time);
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_accessed(timestamp)
                    .set_modified(timestamp),
            )
            .unwrap();
    }

    let normal_before = std::fs::metadata(&normal).unwrap();
    let bi_before = std::fs::metadata(&block_incr).unwrap();

    restore(
        &repo,
        &pg,
        RestoreDelta {
            delta: true,
            delta_force: false,
        },
    );

    assert_eq!(std::fs::read(&normal).unwrap(), b"ordinary relation bytes");
    assert_eq!(std::fs::read(&block_incr).unwrap(), block_incr_raw());

    // Nothing was written: both inode and mtime are untouched.
    let normal_after = std::fs::metadata(&normal).unwrap();
    let bi_after = std::fs::metadata(&block_incr).unwrap();
    assert_eq!(normal_before.ino(), normal_after.ino());
    assert_eq!(normal_before.mtime(), normal_after.mtime());
    assert_eq!(bi_before.ino(), bi_after.ino());
    assert_eq!(bi_before.mtime(), bi_after.mtime());
}

#[test]
fn delta_repairs_a_changed_block() {
    let root = temp_root("changed");
    let (repo, _) = build_fixture(&root);
    let pg = root.join("pg-changed");

    restore(&repo, &pg, RestoreDelta::disabled());

    // Corrupt one byte inside the second block.
    let block_incr = pg.join("base/1/rel_bi");
    let mut corrupt = block_incr_raw();
    corrupt[BLOCK_SIZE] = 0x58;
    std::fs::write(&block_incr, &corrupt).unwrap();
    std::fs::write(pg.join("base/1/rel_norm"), b"corrupted normal").unwrap();

    restore(
        &repo,
        &pg,
        RestoreDelta {
            delta: true,
            delta_force: false,
        },
    );

    // Both files are repaired to the repository bytes.
    assert_eq!(std::fs::read(&block_incr).unwrap(), block_incr_raw());
    assert_eq!(
        std::fs::read(pg.join("base/1/rel_norm")).unwrap(),
        b"ordinary relation bytes"
    );
}

#[test]
fn delta_force_matches_on_size_and_time() {
    let root = temp_root("force");
    let (repo, _) = build_fixture(&root);
    let pg = root.join("pg-force");

    restore(&repo, &pg, RestoreDelta::disabled());

    let normal = pg.join("base/1/rel_norm");
    // Set the mtime to the manifest value so force preserves the file.
    let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_001);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&normal)
        .unwrap()
        .set_times(
            std::fs::FileTimes::new()
                .set_accessed(timestamp)
                .set_modified(timestamp),
        )
        .unwrap();

    let before = std::fs::metadata(&normal).unwrap();
    restore(
        &repo,
        &pg,
        RestoreDelta {
            delta: true,
            delta_force: true,
        },
    );
    let after = std::fs::metadata(&normal).unwrap();

    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.mtime(), after.mtime());
    assert_eq!(time_of(&normal), 1_700_000_001);
}
