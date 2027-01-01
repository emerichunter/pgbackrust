//! Restore filesystem barrier (`--restore-sync-method=syncfs`, `src/command/restore/sync.c.inc`).
//!
//! The barrier must not change what lands on disk: a restore with `syncfs` selected produces the
//! same tree as the default per-file `fsync`, and it logs one `sync filesystem containing '<path>'`
//! detail line per distinct destination filesystem. The oracle differential restores the same
//! synthetic repository with the reference binary and compares the trees.
//!
//! The synthetic repository is the one from `restore_full.rs`: a hand-written format-5 full backup
//! with one file, so the invariants are unambiguous and no cluster is required.

#![allow(clippy::bool_assert_comparison)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

use crate_command::restore::{
    ManifestMap, RestoreDelta, RestoreOptions, RestoreSelect, restore_from_repo,
    restore_from_repo_with_options,
};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::CipherSpec;
use crate_info::info_backup::{BackupType as InfoBackupType, InfoBackup, InfoBackupData};
use crate_info::manifest::{
    BackupType as ManifestBackupType, CompressType as ManifestCompressType, Manifest, ManifestFile,
    ManifestPath, ManifestTarget, ManifestTargetType, manifest_save,
};
use crate_io::compress::CompressType;
use crate_log::LogLevel;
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

// ── Tests ─────────────────────────────────────────────────────────────────────────────────────────

/// A recursive snapshot of a restored tree: every file's relative path, mode and bytes.
fn tree_snapshot(root: &Path) -> std::collections::BTreeMap<String, (u32, Vec<u8>)> {
    use std::os::unix::fs::PermissionsExt as _;

    fn walk(dir: &Path, root: &Path, out: &mut std::collections::BTreeMap<String, (u32, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .expect("under root")
                .to_string_lossy()
                .into_owned();
            let meta = std::fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                out.insert(
                    format!("{relative}/"),
                    (meta.permissions().mode() & 0o777, Vec::new()),
                );
                walk(&path, root, out);
            } else {
                out.insert(
                    relative,
                    (
                        meta.permissions().mode() & 0o777,
                        std::fs::read(&path).expect("read file"),
                    ),
                );
            }
        }
    }

    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Restore the fixture with the barrier selected and with it off; the trees must be identical and
/// the barrier must log exactly one filesystem (three manifest paths share the temp device).
#[test]
fn barrier_restores_the_same_tree_and_logs_each_filesystem() {
    let root = temp_root("barrier");
    let repo = build_fixture(&root);

    // Plain restore: default `fsync` method, no barrier.
    let plain = root.join("plain");
    let plain_log = root.join("plain.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Detail,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(plain_log.to_str().unwrap()).expect("log file");
    restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        FULL_LABEL,
        plain.to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("plain restore");
    crate_log::handler::close_file().expect("close log");
    let plain_log = std::fs::read_to_string(&plain_log).expect("read plain log");
    assert!(
        !plain_log.contains("sync filesystem containing"),
        "the default method must not run the barrier: {plain_log}"
    );

    // Barrier restore: `syncfs` selected.
    let sync = root.join("sync");
    let sync_log = root.join("sync.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Detail,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(sync_log.to_str().unwrap()).expect("log file");
    restore_from_repo_with_options(&RestoreOptions {
        repo_path: repo.to_str().unwrap(),
        stanza: STANZA,
        backup_label: FULL_LABEL,
        pg_path: sync.to_str().unwrap(),
        cipher: &CipherSpec::none(),
        delta: RestoreDelta::disabled(),
        map: &ManifestMap::none(),
        select: &RestoreSelect::none(),
        force: false,
        sync_file_system: true,
        process_max: 1,
    })
    .expect("barrier restore");
    crate_log::handler::close_file().expect("close log");

    assert_eq!(
        tree_snapshot(&plain),
        tree_snapshot(&sync),
        "the barrier must not change what lands on disk"
    );

    let sync_log = std::fs::read_to_string(&sync_log).expect("read sync log");
    let expected = format!("sync filesystem containing '{}'", sync.to_str().unwrap());
    assert!(
        sync_log.contains(&expected),
        "the barrier must log the data directory filesystem: {sync_log}"
    );
    // Three manifest paths (`pg_data`, `pg_data/base`, `pg_data/base/1`) share one device, so the
    // barrier syncs and logs the filesystem once, not once per path.
    assert_eq!(
        sync_log.matches("sync filesystem containing").count(),
        1,
        "one syncfs per filesystem, not per path: {sync_log}"
    );
}

/// The reference binary and PgBackRust restore the same backup with `syncfs` to the same tree and
/// log the same barrier line.
///
/// The repository is a real full backup of the live cluster (the synthetic repository is too
/// minimal for the reference binary, which dereferences manifest fields the port tolerates as
/// absent). Skipped when the tip oracle or the live cluster is unavailable.
#[test]
fn barrier_matches_the_oracle() {
    const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the barrier oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let Some((live, port)) = discover_live() else {
        panic!("PGBR_VERIFY_ORACLE is set but no live PostgreSQL cluster is reachable");
    };

    let root = temp_root("barrier-oracle");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo dir");

    // Create the stanza, then let the reference binary write a real full backup.
    let control = pg_control_from_path(&live).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");

    let backup = Command::new(ORACLE)
        .args([
            "--stanza",
            STANZA,
            "--repo1-path",
            repo.to_str().unwrap(),
            "--pg1-path",
            &live,
            &format!("--pg1-port={port}"),
            "--log-level-console=off",
            "--no-archive-check",
            "--allow-root",
            "backup",
            "--type=full",
        ])
        .output()
        .expect("run oracle backup");
    assert!(
        backup.status.success(),
        "oracle backup failed: {}",
        String::from_utf8_lossy(&backup.stderr)
    );
    let label = std::fs::read_link(repo.join("backup").join(STANZA).join("latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .into_owned();

    // The reference binary restores with syncfs.
    let oracle_dir = root.join("oracle");
    std::fs::create_dir_all(&oracle_dir).expect("create oracle restore dir");
    let oracle = Command::new(ORACLE)
        .args([
            "--stanza",
            STANZA,
            "--repo1-path",
            repo.to_str().unwrap(),
            "--pg1-path",
            oracle_dir.to_str().unwrap(),
            "--log-level-console=detail",
            "--type=none",
            "--set",
            &label,
            "--restore-sync-method=syncfs",
            "--allow-root",
            "restore",
        ])
        .output()
        .expect("run oracle restore");
    assert!(
        oracle.status.success(),
        "oracle restore failed: {}",
        String::from_utf8_lossy(&oracle.stderr)
    );

    // PgBackRust restores with syncfs into its own directory.
    let ours_dir = root.join("ours");
    let ours_log = root.join("ours.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Detail,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(ours_log.to_str().unwrap()).expect("log file");
    restore_from_repo_with_options(&RestoreOptions {
        repo_path: repo.to_str().unwrap(),
        stanza: STANZA,
        backup_label: &label,
        pg_path: ours_dir.to_str().unwrap(),
        cipher: &CipherSpec::none(),
        delta: RestoreDelta::disabled(),
        map: &ManifestMap::none(),
        select: &RestoreSelect::none(),
        force: false,
        sync_file_system: true,
        process_max: 1,
    })
    .expect("our barrier restore");
    crate_log::handler::close_file().expect("close log");

    assert_trees_equal(&oracle_dir, &ours_dir);

    // The barrier line: one filesystem, naming the destination path, on both sides.
    let barrier_lines = |text: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| line.split_once("DETAIL: ").map(|(_, message)| message))
            .filter(|message| message.starts_with("sync filesystem containing"))
            .map(str::to_string)
            .collect()
    };

    let oracle_log = String::from_utf8_lossy(&oracle.stdout).into_owned()
        + &String::from_utf8_lossy(&oracle.stderr);
    let oracle_lines = barrier_lines(&oracle_log);
    assert_eq!(
        oracle_lines.len(),
        1,
        "the oracle syncs the data directory filesystem once: {oracle_log}"
    );
    assert!(
        oracle_lines[0].contains(oracle_dir.to_str().unwrap()),
        "the oracle names the destination path: {oracle_log}"
    );

    let ours_log = std::fs::read_to_string(&ours_log).expect("read our log");
    let ours_lines = barrier_lines(&ours_log);
    assert_eq!(ours_lines.len(), 1, "we sync one filesystem: {ours_log}");
    assert!(
        ours_lines[0].contains(ours_dir.to_str().unwrap()),
        "we name the destination path: {ours_log}"
    );
}

/// The live cluster port: `PGBR_PGPORT`, else `PGBR_PGDATA/postmaster.pid`, else 5432.
fn live_port() -> u16 {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if let Ok(port) = port.parse() {
            return port;
        }
    }
    if let Ok(pgdata) = std::env::var("PGBR_PGDATA") {
        if let Some(port) = std::fs::read_to_string(format!("{pgdata}/postmaster.pid"))
            .ok()
            .and_then(|text| {
                text.lines()
                    .nth(3)
                    .and_then(|port| port.trim().parse::<u16>().ok())
            })
        {
            return port;
        }
    }
    5432
}

/// Discover the data directory and port of the live cluster, or skip.
fn discover_live() -> Option<(String, u16)> {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string());
    let mut client = PgClient::connect_port(
        Path::new("/var/run/postgresql"),
        "postgres",
        &user,
        live_port(),
    )
    .ok()?;
    let dir = client
        .simple_query("show data_directory")
        .ok()?
        .rows
        .first()?
        .first()?
        .clone();
    let port: u16 = client
        .simple_query("show port")
        .ok()?
        .rows
        .first()?
        .first()?
        .parse()
        .ok()?;
    Some((dir, port))
}

/// Compare two restored trees, ignoring the files both a backup and a restore leave to PostgreSQL.
fn assert_trees_equal(left: &Path, right: &Path) {
    let output = Command::new("diff")
        .arg("-r")
        .arg("--no-dereference")
        .args(["-x", "postgresql.auto.conf"])
        .args(["-x", "recovery.signal"])
        .args(["-x", "standby.signal"])
        .arg(left)
        .arg(right)
        .output()
        .expect("run diff");
    assert!(
        output.status.success(),
        "the restored trees differ:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_postgres::client::PgClient;

const REPO_FORMAT: u32 = 5;
