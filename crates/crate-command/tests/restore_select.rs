//! Selective restore (`--db-include` / `--db-exclude`, `select.c.inc`) and destination cleanup
//! (`clean.c.inc` steps 1-2).
//!
//! The manifest-level tests port the `restoreSelectiveExpression()` cases from `restoreTest.c`
//! one for one: which databases are found, the exact expression that is generated, and the exact
//! error when a named database matches nothing. The filesystem tests materialise a synthetic
//! repository with two databases and assert that a database excluded by a selection is written as a
//! sparse, zeroed file while the selected database keeps its bytes, and that cleanup removes a file
//! absent from the manifest with `--force` on but never a manifest link, a tablespace directory or
//! a file outside the restore target.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate_command::restore::{
    ManifestMap, RestoreDelta, RestoreOptions, RestoreSelect, restore_from_repo_with_options,
    restore_selective_expression,
};
use crate_command::restore_recovery::{
    ARCHIVE_MODE_PRESERVE, RECOVERY_TYPE_IMMEDIATE, RecoveryConfig, restore_recovery_write,
};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::CipherSpec;
use crate_info::manifest::{
    BackupType as ManifestBackupType, CompressType as ManifestCompressType, Manifest, ManifestDb,
    ManifestFile, ManifestLink, ManifestPath, ManifestTarget, ManifestTargetType, manifest_save,
};
use crate_types::String as PgString;

const STANZA: &str = "test";
const LABEL: &str = "20240101-000000F";
const PG_VERSION: u32 = 180000;
const PG_CATALOG_VERSION: u32 = 202506291;
const PG_SYSTEM_ID: u64 = 7_291_000_000_000_000_001;
const FILE_TIME: i64 = 1_700_000_000;

/// The UTF-8 database name the upstream vectors use (`restoreTest.c:32`).
const UTF8_DB_NAME: &str = "εύρηκα";

// ── Helpers ───────────────────────────────────────────────────────────────────────────────────────

fn s(value: &str) -> PgString {
    PgString::from_bytes(value.as_bytes())
}

fn hash(raw: &[u8]) -> Vec<u8> {
    hash_one(HASH_TYPE_SHA1, raw).expect("sha1")
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-select-{name}-{}-{}",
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

fn manifest_file(name: &str, raw: &[u8], mode: u32) -> ManifestFile {
    ManifestFile {
        name: s(name),
        copy: true,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode,
        checksum_sha1: Some(hash(raw)),
        checksum_repo_sha1: Some(hash(raw)),
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 8,
        block_incr_map_size: 0,
        size: raw.len() as u64,
        size_original: raw.len() as u64,
        size_repo: raw.len() as u64,
        timestamp: FILE_TIME,
    }
}

/// A manifest with the data directory target and its path, plus `PG_VERSION`.
fn expression_manifest() -> Manifest {
    let mut manifest = Manifest::new(5);
    manifest.data.pg_version = PG_VERSION;
    manifest.data.pg_catalog_version = PG_CATALOG_VERSION;
    manifest.data.backup_timestamp_start = 1;
    manifest.backup_label_set(&s(LABEL));

    manifest.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/pg"),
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
    manifest.file_add(&manifest_file("pg_data/PG_VERSION", b"18\n", 0o600));
    manifest
}

fn add_db(manifest: &mut Manifest, name: &str, id: u32) {
    manifest.db_list.push(ManifestDb {
        name: s(name),
        id,
        last_system_id: 99999,
    });
}

fn add_version_file(manifest: &mut Manifest, name: &str) {
    manifest.file_add(&manifest_file(name, b"18\n", 0o600));
}

/// A manifest whose database state mirrors `restoreTest.c:1437-1542`: the system databases plus a
/// user-made system id database and the UTF-8 database, with the `PG_VERSION` files that back them.
fn populated_manifest() -> Manifest {
    let mut manifest = expression_manifest();
    add_db(&mut manifest, "postgres", 16385);
    add_db(&mut manifest, "template0", 12168);
    add_db(&mut manifest, "template1", 1);
    add_db(&mut manifest, "user-made-system-db", 16380);
    add_db(&mut manifest, UTF8_DB_NAME, 16384);
    add_version_file(&mut manifest, "pg_data/base/1/PG_VERSION");
    add_version_file(&mut manifest, "pg_data/base/16381/PG_VERSION");
    add_version_file(&mut manifest, "pg_data/base/16385/PG_VERSION");
    manifest
}

/// Add the `test2` database and its `PG_VERSION`, plus the UTF-8 database's `PG_VERSION` that the
/// upstream "all databases selected" step left in the manifest (`restoreTest.c:1471`, `:1540-1542`).
fn add_test2(manifest: &mut Manifest) {
    add_version_file(manifest, "pg_data/base/16384/PG_VERSION");
    add_db(manifest, "test2", 32768);
    add_version_file(manifest, "pg_data/base/32768/PG_VERSION");
}

/// The `ts1` tablespace and the `test3` database in it (`restoreTest.c:1560-1585`).
fn add_tablespace(manifest: &mut Manifest) {
    manifest.target_add(&ManifestTarget {
        name: s("pg_tblspc/16387"),
        type_: ManifestTargetType::Link,
        path: s("/ts1"),
        file: None,
        tablespace_id: 16387,
        tablespace_name: Some(s("ts1")),
    });
    add_version_file(manifest, "pg_tblspc/16387/PG_18_202506291/32768/PG_VERSION");
}

/// Add the `test3` database (`restoreTest.c:1582-1584`).
fn add_test3(manifest: &mut Manifest) {
    add_db(manifest, "test3", 65536);
    add_version_file(manifest, "pg_tblspc/16387/PG_18_202506291/65536/PG_VERSION");
}

/// The full state the later vectors use: the UTF-8 database, test2, the ts1 tablespace and test3.
fn full_manifest() -> Manifest {
    let mut manifest = populated_manifest();
    add_test2(&mut manifest);
    add_tablespace(&mut manifest);
    add_test3(&mut manifest);
    manifest
}

fn select_expr(include: &[&str], exclude: &[&str]) -> RestoreSelect {
    RestoreSelect::new(
        include.iter().map(|v| (*v).to_string()).collect(),
        exclude.iter().map(|v| (*v).to_string()).collect(),
    )
}

fn expression(manifest: &Manifest, include: &[&str], exclude: &[&str]) -> Option<String> {
    restore_selective_expression(manifest, &select_expr(include, exclude))
        .expect("expression")
        .expression()
        .map(std::string::ToString::to_string)
}

fn expression_error(manifest: &Manifest, include: &[&str], exclude: &[&str]) -> (String, String) {
    let error = restore_selective_expression(manifest, &select_expr(include, exclude))
        .expect_err("must fail");
    (error.name().to_string(), error.message().to_string())
}

// ── restoreSelectiveExpression() vectors ─────────────────────────────────────────────────────────

#[test]
fn no_valid_databases_is_a_format_error() {
    let manifest = expression_manifest();
    let (name, message) = expression_error(&manifest, &[UTF8_DB_NAME], &[]);
    assert_eq!(name, "format");
    assert_eq!(
        message,
        "no databases found for selective restore\nHINT: is this a valid cluster?"
    );
}

#[test]
fn include_of_a_database_missing_on_disk_is_db_missing() {
    let manifest = populated_manifest();
    let (name, message) = expression_error(&manifest, &[UTF8_DB_NAME], &[]);
    assert_eq!(name, "db-missing");
    assert_eq!(
        message,
        format!("database to include '{UTF8_DB_NAME}' does not exist")
    );
}

#[test]
fn exclude_of_a_database_missing_on_disk_is_db_missing() {
    let manifest = populated_manifest();
    let (name, message) = expression_error(&manifest, &[], &[UTF8_DB_NAME]);
    assert_eq!(name, "db-missing");
    assert_eq!(
        message,
        format!("database to exclude '{UTF8_DB_NAME}' does not exist")
    );
}

#[test]
fn selecting_every_user_database_leaves_nothing_to_filter() {
    let mut manifest = populated_manifest();
    add_version_file(&mut manifest, "pg_data/base/16384/PG_VERSION");
    assert_eq!(expression(&manifest, &[UTF8_DB_NAME], &[]), None);
}

#[test]
fn system_database_in_the_include_list_is_invalid() {
    let mut manifest = populated_manifest();
    add_version_file(&mut manifest, "pg_data/base/16384/PG_VERSION");

    for value in ["1", "16385", "postgres"] {
        let (name, message) = expression_error(&manifest, &[value], &[]);
        assert_eq!(name, "db-invalid", "for include '{value}'");
        assert_eq!(
            message,
            "system databases (template0, postgres, etc.) are included by default"
        );
    }
}

#[test]
fn missing_database_in_the_include_list_is_db_missing() {
    let mut manifest = populated_manifest();
    add_version_file(&mut manifest, "pg_data/base/16384/PG_VERSION");
    let (name, message) = expression_error(&manifest, &["7777777"], &[]);
    assert_eq!(name, "db-missing");
    assert_eq!(message, "database to include '7777777' does not exist");
}

#[test]
fn select_a_database_by_id_generates_the_base_expression() {
    let mut manifest = populated_manifest();
    add_test2(&mut manifest);

    // Include 16384 (the UTF-8 database) => everything else, including test2, is zeroed.
    assert_eq!(
        expression(&manifest, &["16384"], &[]),
        Some("(^pg_data/base/32768/)".to_string())
    );
}

#[test]
fn select_a_database_expresses_its_tablespace_directory() {
    let mut manifest = populated_manifest();
    add_test2(&mut manifest);
    add_tablespace(&mut manifest);

    // test2 is in the tablespace, so its files are named by both a base and a tablespace path.
    assert_eq!(
        expression(&manifest, &["16384"], &[]),
        Some("(^pg_data/base/32768/)|(^pg_tblspc/16387/PG_18_202506291/32768/)".to_string())
    );
}

#[test]
fn select_a_database_by_id_in_a_tablespace_expresses_both() {
    let manifest = full_manifest();

    assert_eq!(
        expression(&manifest, &["16384"], &[]),
        Some(
            "(^pg_data/base/32768/)|(^pg_tblspc/16387/PG_18_202506291/32768/)|(^pg_data/base/65536/)\
|(^pg_tblspc/16387/PG_18_202506291/65536/)"
                .to_string()
        )
    );
}

#[test]
fn exclude_a_database_by_id() {
    let manifest = full_manifest();
    assert_eq!(
        expression(&manifest, &[], &["16384"]),
        Some("(^pg_data/base/16384/)|(^pg_tblspc/16387/PG_18_202506291/16384/)".to_string())
    );
}

#[test]
fn exclude_a_database_by_name() {
    let manifest = full_manifest();
    assert_eq!(
        expression(&manifest, &[], &[UTF8_DB_NAME]),
        Some("(^pg_data/base/16384/)|(^pg_tblspc/16387/PG_18_202506291/16384/)".to_string())
    );
}

#[test]
fn exclude_a_system_database() {
    let manifest = full_manifest();
    assert_eq!(
        expression(&manifest, &[], &["16385"]),
        Some("(^pg_data/base/16385/)|(^pg_tblspc/16387/PG_18_202506291/16385/)".to_string())
    );
}

#[test]
fn missing_database_in_the_exclude_list_is_db_missing() {
    let manifest = full_manifest();
    let (name, message) = expression_error(&manifest, &[], &["7777777"]);
    assert_eq!(name, "db-missing");
    assert_eq!(message, "database to exclude '7777777' does not exist");
}

#[test]
fn a_database_in_both_lists_is_invalid() {
    let manifest = full_manifest();
    let (name, message) = expression_error(&manifest, &["test2"], &["test2"]);
    assert_eq!(name, "db-invalid");
    assert_eq!(
        message,
        "database to include '32768' is in the exclude list"
    );
}

#[test]
fn combine_include_and_exclude() {
    let manifest = full_manifest();
    // A user database in the exclude list is silently ignored when an include list is present.
    assert_eq!(
        expression(&manifest, &["16384"], &["1", "16385", "32768"]),
        Some(
            "(^pg_data/base/1/)|(^pg_tblspc/16387/PG_18_202506291/1/)|(^pg_data/base/16385/)\
|(^pg_tblspc/16387/PG_18_202506291/16385/)|(^pg_data/base/32768/)\
|(^pg_tblspc/16387/PG_18_202506291/32768/)|(^pg_data/base/65536/)\
|(^pg_tblspc/16387/PG_18_202506291/65536/)"
                .to_string()
        )
    );
}

// ── Filesystem: zeroing, cleanup ──────────────────────────────────────────────────────────────────

const SEL_DB: u32 = 16384;
const SEL_DB_NAME: &str = "seldb";
const EXC_DB: u32 = 16385;
const EXC_DB_NAME: &str = "excdb";
const TS_ID: u32 = 5;

/// A manifest with two user databases, a `pg_log` directory link and a tablespace.
fn restore_manifest() -> Manifest {
    let mut manifest = Manifest::new(5);
    manifest.data.pg_version = PG_VERSION;
    manifest.data.pg_catalog_version = PG_CATALOG_VERSION;
    manifest.data.pg_system_id = PG_SYSTEM_ID;
    manifest.data.pg_id = 1;
    manifest.data.backup_timestamp_start = 1;
    manifest.data.backup_timestamp_copy_start = FILE_TIME + 1;
    manifest.data.backup_type = ManifestBackupType::Full;
    manifest.data.backup_option_online = false;
    manifest.data.backup_option_compress_type = ManifestCompressType::Gz;
    manifest.backup_label_set(&s(LABEL));

    manifest.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/original/pg"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    let base_paths = vec![
        "pg_data".to_string(),
        "pg_data/base".to_string(),
        format!("pg_data/base/{SEL_DB}"),
        format!("pg_data/base/{EXC_DB}"),
        "pg_data/pg_tblspc".to_string(),
        "pg_data/pg_log".to_string(),
    ];
    for path in &base_paths {
        manifest.path_add(&ManifestPath {
            name: s(path),
            mode: 0o700,
            user: None,
            group: None,
        });
    }

    // pg_log is a directory link in the manifest, so cleanup must keep it.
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

    // A tablespace whose target directory cleanup must never remove.
    manifest.target_add(&ManifestTarget {
        name: s(&format!("pg_tblspc/{TS_ID}")),
        type_: ManifestTargetType::Link,
        path: s("/original/ts"),
        file: None,
        tablespace_id: TS_ID,
        tablespace_name: Some(s("ts1")),
    });
    manifest.link_add(&ManifestLink {
        name: s(&format!("pg_data/pg_tblspc/{TS_ID}")),
        destination: s("/original/ts"),
        user: None,
        group: None,
    });

    manifest
}

fn repo_file_path(repo: &Path, name: &str) -> PathBuf {
    repo.join("backup")
        .join(STANZA)
        .join(LABEL)
        .join(format!("{name}.gz"))
}

fn gz(raw: &[u8]) -> Vec<u8> {
    use crate_io::compress::CompressType;
    use crate_types::Buffer;

    let mut filter = CompressType::Gz
        .compress_filter(6, false)
        .expect("gzip compressor");
    let input = Buffer::from_bytes(raw);
    let mut output = Buffer::new(raw.len().saturating_mul(2).max(1024));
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

fn write_repo_file(repo: &Path, name: &str, raw: &[u8]) -> Vec<u8> {
    let stored = gz(raw);
    let path = repo_file_path(repo, name);
    std::fs::create_dir_all(path.parent().expect("repo file parent")).expect("create repo path");
    std::fs::write(&path, &stored).expect("write repo file");
    stored
}

fn add_gz_file(manifest: &mut Manifest, repo: &Path, name: &str, raw: &[u8], mode: u32) {
    let stored = write_repo_file(repo, name, raw);
    let mut file = manifest_file(name, raw, mode);
    file.checksum_repo_sha1 = Some(hash(&stored));
    file.size_repo = stored.len() as u64;
    manifest.file_add(&file);
}

/// Build a repository with the two databases, the `pg_log` link and the tablespace.
fn build_restore_fixture(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    let mut manifest = restore_manifest();

    add_db(&mut manifest, SEL_DB_NAME, SEL_DB);
    add_db(&mut manifest, EXC_DB_NAME, EXC_DB);

    let sel_rel = b"selected database relation bytes";
    let exc_rel = b"excluded database relation bytes";

    add_gz_file(&mut manifest, &repo, "pg_data/PG_VERSION", b"18\n", 0o600);
    add_gz_file(
        &mut manifest,
        &repo,
        &format!("pg_data/base/{SEL_DB}/PG_VERSION"),
        b"18\n",
        0o600,
    );
    add_gz_file(
        &mut manifest,
        &repo,
        &format!("pg_data/base/{SEL_DB}/rel"),
        sel_rel,
        0o640,
    );
    add_gz_file(
        &mut manifest,
        &repo,
        &format!("pg_data/base/{EXC_DB}/PG_VERSION"),
        b"18\n",
        0o600,
    );
    add_gz_file(
        &mut manifest,
        &repo,
        &format!("pg_data/base/{EXC_DB}/rel"),
        exc_rel,
        0o640,
    );

    let dir = repo.join("backup").join(STANZA).join(LABEL);
    std::fs::create_dir_all(&dir).expect("create manifest dir");
    std::fs::write(
        dir.join("backup.manifest"),
        manifest_save(&manifest).unwrap().bytes(),
    )
    .expect("write manifest");

    repo
}

fn restore_select(
    repo: &Path,
    pg: &Path,
    include: &[&str],
    exclude: &[&str],
    delta: RestoreDelta,
    force: bool,
    map: &ManifestMap,
) -> crate_error::Result<()> {
    let select = RestoreSelect::new(
        include.iter().map(|v| (*v).to_string()).collect(),
        exclude.iter().map(|v| (*v).to_string()).collect(),
    );
    restore_from_repo_with_options(&RestoreOptions {
        repo_path: repo.to_str().expect("repo path"),
        stanza: STANZA,
        backup_label: LABEL,
        pg_path: pg.to_str().expect("pg path"),
        cipher: &CipherSpec::none(),
        delta,
        map,
        select: &select,
        force,
        sync_file_system: false,
        process_max: 1,
    })
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0)
}

/// Map the fixture's `ts1` tablespace into a temp directory, so the restore never writes to the
/// manifest's original absolute tablespace path.
fn tablespace_map(root: &Path) -> ManifestMap {
    ManifestMap {
        tablespace_map: vec![(
            "ts1".to_string(),
            root.join("ts_dir").to_str().expect("ts dir").to_string(),
        )],
        tablespace_map_all: None,
        link_map: Vec::new(),
        link_all: false,
    }
}

#[test]
fn excluded_database_files_are_sparse_zeroed_not_restored() {
    let root = temp_root("zero");
    let repo = build_restore_fixture(&root);
    let pg = root.join("pg");

    // Include only the selected database; excdb's files are zeroed.
    restore_select(
        &repo,
        &pg,
        &[SEL_DB_NAME],
        &[],
        RestoreDelta::disabled(),
        false,
        &tablespace_map(&root),
    )
    .expect("restore");

    // The selected database is restored in full.
    assert_eq!(
        std::fs::read(pg.join(format!("base/{SEL_DB}/rel"))).expect("sel rel"),
        b"selected database relation bytes"
    );

    // The excluded database's relation file exists at its recorded length but holds no data: a
    // sparse, zeroed file, exactly as `restoreFileZeroed()` produces.
    let exc_rel = pg.join(format!("base/{EXC_DB}/rel"));
    let exc_bytes = std::fs::read(&exc_rel).expect("exc rel must exist (zeroed, not skipped)");
    assert_eq!(
        exc_bytes.len(),
        b"excluded database relation bytes".len(),
        "a zeroed file keeps its recorded length"
    );
    assert!(
        all_zero(&exc_bytes),
        "the excluded database's data must not be restored"
    );

    // Its PG_VERSION is never zeroed, so the database directory is a valid partial database.
    assert_eq!(
        std::fs::read(pg.join(format!("base/{EXC_DB}/PG_VERSION"))).expect("exc version"),
        b"18\n"
    );
}

#[test]
fn exclude_writes_the_named_database_as_zeroed() {
    let root = temp_root("exclude");
    let repo = build_restore_fixture(&root);
    let pg = root.join("pg");

    restore_select(
        &repo,
        &pg,
        &[],
        &[EXC_DB_NAME],
        RestoreDelta::disabled(),
        false,
        &tablespace_map(&root),
    )
    .expect("restore");

    assert_eq!(
        std::fs::read(pg.join(format!("base/{SEL_DB}/rel"))).expect("sel rel"),
        b"selected database relation bytes"
    );
    let exc_bytes = std::fs::read(pg.join(format!("base/{EXC_DB}/rel"))).expect("exc rel");
    assert!(all_zero(&exc_bytes), "excluded database is zeroed");
}

#[test]
fn selecting_nothing_is_an_error_naming_the_database() {
    let root = temp_root("missing");
    let repo = build_restore_fixture(&root);
    let pg = root.join("pg");

    let error = restore_select(
        &repo,
        &pg,
        &["no_such_database"],
        &[],
        RestoreDelta::disabled(),
        false,
        &tablespace_map(&root),
    )
    .expect_err("must fail");
    assert_eq!(error.name(), "db-missing");
    assert_eq!(
        error.message(),
        "database to include 'no_such_database' does not exist"
    );
}

/// A manifest link, a tablespace directory and a file outside the manifest inside the restore
/// target must all survive cleanup. With `--force` off a populated destination is refused and
/// nothing is removed; with `--force` on only the file absent from the manifest is removed.
#[test]
fn cleanup_keeps_links_and_tablespaces_and_removes_only_unknown_files() {
    let root = temp_root("clean");
    let repo = build_restore_fixture(&root);
    let pg = root.join("pg");
    let log_dir = root.join("log_target");
    let ts_dir = root.join("ts_target");

    // Map the directory link and the tablespace so their destinations live under the temp root.
    let map = ManifestMap {
        tablespace_map: vec![("ts1".to_string(), ts_dir.to_str().unwrap().to_string())],
        tablespace_map_all: None,
        link_map: vec![("pg_log".to_string(), log_dir.to_str().unwrap().to_string())],
        link_all: true,
    };

    // First restore materialises the destination so the next restore is a delta/force restore.
    restore_select(&repo, &pg, &[], &[], RestoreDelta::disabled(), false, &map)
        .expect("first restore");

    // A file inside the data directory that is not in the manifest.
    let unknown = pg.join("base/1/unknown-file");
    std::fs::create_dir_all(unknown.parent().expect("unknown parent")).expect("create dir");
    std::fs::write(&unknown, b"not in the manifest").expect("write unknown");

    // No delta and no force: a populated destination is refused and nothing is removed.
    restore_select(
        &repo,
        &pg,
        &[],
        &[],
        RestoreDelta {
            delta: false,
            delta_force: false,
        },
        false,
        &map,
    )
    .expect_err("a populated destination without delta/force must fail");
    assert!(
        unknown.exists(),
        "a file outside the manifest must survive when cleanup is off"
    );

    // --force: the unknown file goes, the manifest link/tablespace/data stay.
    restore_select(&repo, &pg, &[], &[], RestoreDelta::disabled(), true, &map)
        .expect("force restore");

    assert!(
        !unknown.exists(),
        "the not-in-manifest file must be removed"
    );

    // The manifest directory link survives as a symlink to its mapped destination.
    let link_meta = std::fs::symlink_metadata(pg.join("pg_log")).expect("pg_log metadata");
    assert!(
        link_meta.file_type().is_symlink(),
        "the manifest link must survive cleanup"
    );

    // The tablespace directory and its link survive.
    assert!(ts_dir.is_dir(), "the tablespace directory must survive");
    let ts_link = std::fs::symlink_metadata(pg.join(format!("pg_tblspc/{TS_ID}")))
        .expect("tablespace link metadata");
    assert!(
        ts_link.file_type().is_symlink(),
        "the tablespace link must survive cleanup"
    );

    assert_eq!(
        std::fs::read(pg.join(format!("base/{SEL_DB}/rel"))).expect("sel rel"),
        b"selected database relation bytes"
    );
}

/// A selective restore of a partial database set still writes the recovery configuration for the
/// requested recovery type. `--type=immediate` on PostgreSQL >= 12 writes `recovery_target` and an
/// explicit `recovery_target_timeline = 'current'` plus `recovery.signal`
/// (`restoreRecoveryWriteAutoConf`, `config.c.inc:180-269`).
#[test]
fn partial_database_restore_writes_immediate_recovery_settings() {
    let root = temp_root("recovery");
    let repo = build_restore_fixture(&root);
    let pg = root.join("pg");

    restore_select(
        &repo,
        &pg,
        &[SEL_DB_NAME],
        &[],
        RestoreDelta::disabled(),
        false,
        &tablespace_map(&root),
    )
    .expect("restore");

    let config = RecoveryConfig {
        pg_version: PG_VERSION,
        recovery_type: RECOVERY_TYPE_IMMEDIATE,
        archive_mode: ARCHIVE_MODE_PRESERVE,
        cmd: "pgbackrest".to_string(),
        ..RecoveryConfig::default()
    };

    restore_recovery_write(
        pg.to_str().expect("pg path"),
        PG_VERSION,
        true,
        &config,
        0o600,
    )
    .expect("write recovery");

    assert!(
        pg.join("recovery.signal").exists(),
        "type=immediate writes recovery.signal"
    );

    let auto_conf =
        std::fs::read_to_string(pg.join("postgresql.auto.conf")).expect("postgresql.auto.conf");
    assert!(
        auto_conf.contains("recovery_target = 'immediate'"),
        "{auto_conf}"
    );
    assert!(
        auto_conf.contains("recovery_target_timeline = 'current'"),
        "{auto_conf}"
    );
}
