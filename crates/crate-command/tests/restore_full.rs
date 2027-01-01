//! Restore mechanics on a small synthetic repository.
//!
//! The fixture is written by hand so the invariants are unambiguous: a full backup owns one file,
//! a differential manifest references it and adds a second file, and an unlisted file exists in
//! the repository only to prove it is never restored. The corrupt case flips a manifest checksum
//! and requires the restore to fail instead of publishing invalid bytes.

#![allow(clippy::bool_assert_comparison)]

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate_command::restore::{restore_from_repo, select_backup_label};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::CipherSpec;
use crate_info::info_backup::{
    BackupType as InfoBackupType, InfoBackup, InfoBackupData, info_backup_load_file,
};
use crate_info::manifest::{
    BackupType as ManifestBackupType, CompressType as ManifestCompressType, Manifest, ManifestFile,
    ManifestPath, ManifestTarget, ManifestTargetType, manifest_save,
};
use crate_io::compress::CompressType;
use crate_types::Buffer;
use crate_types::String as PgString;
use crate_types::string_list::StringList;

const STANZA: &str = "test";
const FULL_LABEL: &str = "20240101-000000F";
const DIFF_LABEL: &str = "20240101-000000F_20240101-000001D";
const FILE_TIME_FULL: i64 = 1_700_000_000;
const FILE_TIME_DIFF: i64 = 1_700_000_100;
const PG_VERSION: u32 = 160000;
const PG_CATALOG_VERSION: u32 = 202307071;
const PG_SYSTEM_ID: u64 = 7_291_000_000_000_000_001;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-{name}-{}-{}",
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

fn manifest_file(
    name: &str,
    raw: &[u8],
    stored: &[u8],
    mode: u32,
    timestamp: i64,
    reference: Option<&str>,
) -> ManifestFile {
    ManifestFile {
        name: s(name),
        copy: reference.is_none(),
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
        reference: reference.map(s),
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
        size: raw.len() as u64,
        size_original: raw.len() as u64,
        size_repo: stored.len() as u64,
        timestamp,
    }
}

fn base_manifest(label: &str, backup_type: ManifestBackupType) -> Manifest {
    let mut manifest = Manifest::new(5);
    manifest.data.pg_version = PG_VERSION;
    manifest.data.pg_catalog_version = PG_CATALOG_VERSION;
    manifest.data.pg_system_id = PG_SYSTEM_ID;
    manifest.data.pg_id = 1;
    manifest.data.backup_timestamp_start = FILE_TIME_FULL;
    manifest.data.backup_timestamp_copy_start = FILE_TIME_FULL + 1;
    manifest.data.backup_timestamp_stop = FILE_TIME_FULL + 2;
    manifest.data.backup_type = backup_type;
    manifest.data.backup_option_online = true;
    manifest.data.backup_option_compress_type = ManifestCompressType::Gz;
    manifest.backup_label_set(&s(label));

    manifest.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/original/pg_data"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    for name in ["pg_data", "pg_data/base", "pg_data/base/1"] {
        manifest.path_add(&ManifestPath {
            name: s(name),
            mode: 0o700,
            user: None,
            group: None,
        });
    }

    manifest
}

fn write_repo_file(repo: &Path, label: &str, name: &str, raw: &[u8]) -> Vec<u8> {
    let stored = compress(raw);
    let path = repo
        .join("backup")
        .join(STANZA)
        .join(label)
        .join(format!("{name}.gz"));
    std::fs::create_dir_all(path.parent().expect("repo file parent")).expect("create repo path");
    std::fs::write(&path, &stored).expect("write repo file");
    stored
}

fn write_manifest(repo: &Path, label: &str, manifest: &Manifest) {
    let dir = repo.join("backup").join(STANZA).join(label);
    std::fs::create_dir_all(&dir).expect("create manifest dir");
    std::fs::write(
        dir.join("backup.manifest"),
        manifest_save(manifest).unwrap().bytes(),
    )
    .expect("write manifest");
}

fn backup_entry(
    label: &str,
    backup_type: InfoBackupType,
    prior: Option<&str>,
    reference: Option<&[&str]>,
    stop: i64,
) -> InfoBackupData {
    InfoBackupData {
        backup_label: s(label),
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
        backup_prior: prior.map(s),
        backup_reference: reference.map(|labels| {
            let mut list = StringList::new();
            for label in labels {
                list.add(&s(label));
            }
            list
        }),
        backup_timestamp_start: stop - 2,
        backup_timestamp_stop: stop,
        backup_type,
        backup_error: Some(false),
        option_archive_check: false,
        option_archive_copy: false,
        option_backup_standby: false,
        option_checksum_page: false,
        option_compress: true,
        option_hardlink: false,
        option_online: true,
    }
}

fn write_info(repo: &Path, full: &InfoBackupData, diff: &InfoBackupData) {
    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 5, None);
    info.data_add(full);
    info.data_add(diff);
    let bytes = info.save_to_bytes().unwrap();
    let dir = repo.join("backup").join(STANZA);
    std::fs::create_dir_all(&dir).expect("create info dir");
    std::fs::write(dir.join("backup.info"), bytes.bytes()).expect("write backup.info");
    std::fs::write(dir.join("backup.info.copy"), bytes.bytes()).expect("write backup.info.copy");
}

fn build_fixture(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    let a_raw = b"unchanged relation bytes";
    let b_raw = b"differential relation bytes";

    let mut full = base_manifest(FULL_LABEL, ManifestBackupType::Full);
    let a_stored = write_repo_file(&repo, FULL_LABEL, "pg_data/base/1/rel_a", a_raw);
    full.file_add(&manifest_file(
        "pg_data/base/1/rel_a",
        a_raw,
        &a_stored,
        0o640,
        FILE_TIME_FULL,
        None,
    ));
    write_manifest(&repo, FULL_LABEL, &full);

    let mut diff = base_manifest(DIFF_LABEL, ManifestBackupType::Diff);
    diff.data.backup_label_prior = Some(s(FULL_LABEL));
    diff.reference_list.add(&s(FULL_LABEL));
    diff.file_add(&manifest_file(
        "pg_data/base/1/rel_a",
        a_raw,
        &a_stored,
        0o640,
        FILE_TIME_FULL,
        Some(FULL_LABEL),
    ));
    let b_stored = write_repo_file(&repo, DIFF_LABEL, "pg_data/base/1/rel_b", b_raw);
    diff.file_add(&manifest_file(
        "pg_data/base/1/rel_b",
        b_raw,
        &b_stored,
        0o600,
        FILE_TIME_DIFF,
        None,
    ));
    write_manifest(&repo, DIFF_LABEL, &diff);

    // Present in the repository, absent from the manifest: must never be restored.
    let _ = write_repo_file(
        &repo,
        DIFF_LABEL,
        "pg_data/base/1/unlisted",
        b"do not restore",
    );

    write_info(
        &repo,
        &backup_entry(
            FULL_LABEL,
            InfoBackupType::Full,
            None,
            None,
            FILE_TIME_FULL + 2,
        ),
        &backup_entry(
            DIFF_LABEL,
            InfoBackupType::Diff,
            Some(FULL_LABEL),
            Some(&[FULL_LABEL]),
            FILE_TIME_DIFF + 2,
        ),
    );

    repo
}

#[test]
fn restores_a_diff_reference_and_preserves_mode_and_time() {
    let root = temp_root("diff");
    let repo = build_fixture(&root);

    let info = info_backup_load_file(
        repo.join("backup")
            .join(STANZA)
            .join("backup.info")
            .to_str()
            .unwrap(),
        None,
    )
    .expect("load backup.info");

    assert_eq!(
        select_backup_label(&info, None),
        Some(DIFF_LABEL.to_string()),
        "the latest non-error backup is the diff"
    );
    assert_eq!(
        select_backup_label(&info, Some(FULL_LABEL)),
        Some(FULL_LABEL.to_string()),
        "--set selects the named backup"
    );

    let destination = root.join("restore");
    restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        DIFF_LABEL,
        destination.to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("restore must succeed");

    let a = destination.join("base/1/rel_a");
    let b = destination.join("base/1/rel_b");
    assert_eq!(std::fs::read(&a).unwrap(), b"unchanged relation bytes");
    assert_eq!(std::fs::read(&b).unwrap(), b"differential relation bytes");
    assert!(
        !destination.join("base/1/unlisted").exists(),
        "a repository file absent from the manifest must not be restored"
    );

    let a_meta = std::fs::metadata(&a).unwrap();
    assert_eq!(a_meta.permissions().mode() & 0o777, 0o640);
    assert_eq!(
        a_meta
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        FILE_TIME_FULL as u64
    );

    let b_meta = std::fs::metadata(&b).unwrap();
    assert_eq!(b_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        b_meta
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        FILE_TIME_DIFF as u64
    );
}

#[test]
fn checksum_mismatch_fails_the_restore() {
    let root = temp_root("corrupt");
    let repo = build_fixture(&root);

    // Corrupt the diff manifest's checksum for rel_b.
    let diff_dir = repo.join("backup").join(STANZA).join(DIFF_LABEL);
    let manifest_path = diff_dir.join("backup.manifest");
    let bytes = std::fs::read(&manifest_path).unwrap();
    let mut manifest = crate_info::manifest::manifest_load(&bytes).expect("load manifest");
    let mut corrupt = manifest
        .file_find(&s("pg_data/base/1/rel_b"))
        .unwrap()
        .clone();
    corrupt.checksum_sha1 = Some(vec![0u8; 20]);
    manifest.file_update(&corrupt);
    std::fs::write(&manifest_path, manifest_save(&manifest).unwrap().bytes()).unwrap();

    let destination = root.join("restore-corrupt");
    let error = restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        DIFF_LABEL,
        destination.to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect_err("a checksum mismatch must fail the restore");

    assert!(
        error.message().contains("does not match expected checksum"),
        "unexpected error: {}",
        error.message()
    );
    assert!(
        !destination.join("base/1/rel_b").exists(),
        "corrupt bytes must not be published"
    );
}

use std::os::unix::fs::PermissionsExt as _;
