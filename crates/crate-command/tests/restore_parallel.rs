//! The client half of the parallel restore protocol (`restoreJobCallback`/`restoreJobResult`, the
//! bundle multi-read; `src/command/restore/process.c.inc`).
//!
//! The decisive property is that `--process-max=1` and `--process-max=N` restore **byte-identical
//! trees**: same paths, modes, mtimes and bytes. The fixture has more files than workers so a race
//! has room to show itself, and every comparison is run twice.
//!
//! A single synthetic full backup carries a bundle with several members (the multi-read path), a
//! few unbundled files, a zero-length file and a `tablespace_map` file (which is never restored).
//! The parallel path needs the process configuration (for the progress lock and the default repo
//! index), so those tests load a config under a lock.
//!
//! The oracle differential is opt-in via `PGBR_VERIFY_ORACLE=1` and skips when the tip reference
//! binary or a live PostgreSQL cluster is unavailable.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use crate_command::restore::{
    ManifestMap, RestoreDelta, RestoreOptions, RestoreSelect, restore_from_repo_with_options,
};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::CipherSpec;
use crate_info::manifest::{
    CompressType as ManifestCompressType, Manifest, ManifestDb, ManifestFile, ManifestPath,
    ManifestTarget, ManifestTargetType, manifest_save,
};
use crate_io::compress::CompressType;
use crate_types::Buffer;
use crate_types::String as PgString;

const STANZA: &str = "test";
const FULL_LABEL: &str = "20240101-000000F";
const FILE_TIME: i64 = 1_700_000_000;
const PG_VERSION: u32 = 160000;
const PG_CATALOG_VERSION: u32 = 202307071;
const PG_SYSTEM_ID: u64 = 7_291_000_000_000_000_001;
const BUNDLE_MEMBERS: usize = 6;
const UNBUNDLED: usize = 3;

/// The process configuration is global, so every config-loading test serializes behind this lock.
static CONFIG_LOCK: Mutex<()> = Mutex::new(());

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

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-par-{name}-{}-{}",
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

fn gzip(data: &[u8]) -> Vec<u8> {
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
    bundle_id: u64,
    bundle_offset: u64,
) -> ManifestFile {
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
        bundle_id,
        bundle_offset,
        block_incr_size: 0,
        block_incr_checksum_size: 0,
        block_incr_map_size: 0,
        size: raw.len() as u64,
        size_original: raw.len() as u64,
        size_repo: stored.len() as u64,
        timestamp,
    }
}

/// What the fixture expects each file to hold, so the tree check has an independent oracle.
struct Expected {
    raw: Vec<u8>,
    mode: u32,
    timestamp: i64,
}

/// Build a full backup with one bundle, unbundled files, a zero-length file and a tablespace_map.
///
/// Returns the repository root, the expected `manifest name -> bytes/mode/mtime` map, and the
/// manifest as built (so a test can corrupt one recorded checksum and rewrite it).
fn build_fixture(root: &Path) -> (PathBuf, Vec<(String, Expected)>, Manifest) {
    let repo = root.join("repo");
    let backup_dir = repo.join("backup").join(STANZA).join(FULL_LABEL);
    std::fs::create_dir_all(backup_dir.join("bundle")).expect("create bundle dir");
    std::fs::create_dir_all(backup_dir.join("pg_data/base/1")).expect("create base dir");
    std::fs::create_dir_all(backup_dir.join("pg_data/global")).expect("create global dir");

    let mut manifest = Manifest::new(5);
    manifest.data.pg_version = PG_VERSION;
    manifest.data.pg_catalog_version = PG_CATALOG_VERSION;
    manifest.data.pg_system_id = PG_SYSTEM_ID;
    manifest.data.pg_id = 1;
    manifest.data.backup_timestamp_start = FILE_TIME;
    manifest.data.backup_timestamp_copy_start = FILE_TIME + 1;
    manifest.data.backup_timestamp_stop = FILE_TIME + 2;
    manifest.data.backup_type = crate_info::manifest::BackupType::Full;
    manifest.data.backup_option_online = true;
    manifest.data.backup_option_compress_type = ManifestCompressType::Gz;
    manifest.data.bundle = true;
    manifest.data.bundle_raw = false;
    manifest.backup_label_set(&s(FULL_LABEL));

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

    let mut expected = Vec::new();

    // The bundle: members are individually compressed and laid end to end (`bundleRaw` is false).
    let mut bundle = Vec::new();
    for member in 0..BUNDLE_MEMBERS {
        let name = format!("pg_data/base/1/bundle_member_{member}");
        let raw =
            format!("bundled relation number {member} with enough bytes to matter").into_bytes();
        let stored = gzip(&raw);
        let offset = bundle.len() as u64;
        bundle.extend_from_slice(&stored);
        manifest.file_add(&manifest_file(
            &name,
            &raw,
            &stored,
            0o640,
            FILE_TIME + member as i64,
            1,
            offset,
        ));
        expected.push((
            name,
            Expected {
                raw,
                mode: 0o640,
                timestamp: FILE_TIME + member as i64,
            },
        ));
    }
    std::fs::write(backup_dir.join("bundle/1"), &bundle).expect("write bundle");

    // Unbundled files.
    for idx in 0..UNBUNDLED {
        let name = format!("pg_data/base/1/unbundled_{idx}");
        let raw = format!("standalone relation {idx}").into_bytes();
        let stored = gzip(&raw);
        std::fs::write(backup_dir.join(format!("{name}.gz")), &stored).expect("write repo file");
        manifest.file_add(&manifest_file(
            &name,
            &raw,
            &stored,
            0o600,
            FILE_TIME + 100 + idx as i64,
            0,
            0,
        ));
        expected.push((
            name,
            Expected {
                raw,
                mode: 0o600,
                timestamp: FILE_TIME + 100 + idx as i64,
            },
        ));
    }

    // A zero-length file: created without touching the repository (`restoreResultZero`).
    let name = "pg_data/base/1/empty".to_string();
    let stored = gzip(b"");
    std::fs::write(backup_dir.join("pg_data/base/1/empty.gz"), &stored).expect("write empty");
    manifest.file_add(&manifest_file(
        &name,
        b"",
        &stored,
        0o600,
        FILE_TIME + 200,
        0,
        0,
    ));
    expected.push((
        name,
        Expected {
            raw: Vec::new(),
            mode: 0o600,
            timestamp: FILE_TIME + 200,
        },
    ));

    // tablespace_map is never restored.
    let name = "pg_data/tablespace_map".to_string();
    let raw = b"1 /does/not/matter\n";
    let stored = gzip(raw);
    std::fs::write(backup_dir.join("pg_data/tablespace_map.gz"), &stored).expect("write tsm");
    manifest.file_add(&manifest_file(
        &name,
        raw,
        &stored,
        0o600,
        FILE_TIME + 300,
        0,
        0,
    ));

    std::fs::write(
        backup_dir.join("backup.manifest"),
        manifest_save(&manifest).unwrap().bytes(),
    )
    .expect("write manifest");

    (repo, expected, manifest)
}

/// Rewrite the fixture manifest (used to corrupt a recorded checksum without touching the bytes).
fn rewrite_manifest(repo: &Path, manifest: &Manifest) {
    let path = repo
        .join("backup")
        .join(STANZA)
        .join(FULL_LABEL)
        .join("backup.manifest");
    std::fs::write(path, manifest_save(manifest).unwrap().bytes()).expect("rewrite manifest");
}

/// Load a minimal process config for the parallel path, under the config lock.
fn load_config(root: &Path, repo: &Path) {
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n[{STANZA}]\npg1-path={}\n",
            repo.display(),
            root.join("log").display(),
            root.display(),
        ),
    )
    .expect("write config");
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "restore".to_string(),
    ];
    crate_config::load::cfg_load(&args);
}

fn restore(repo: &Path, dest: &Path, process_max: u32) -> crate_error::Result<()> {
    restore_with_select(repo, dest, process_max, &RestoreSelect::none())
}

fn restore_with_select(
    repo: &Path,
    dest: &Path,
    process_max: u32,
    select: &RestoreSelect,
) -> crate_error::Result<()> {
    restore_with_select_label(repo, dest, process_max, select, FULL_LABEL)
}

fn restore_with_select_label(
    repo: &Path,
    dest: &Path,
    process_max: u32,
    select: &RestoreSelect,
    label: &str,
) -> crate_error::Result<()> {
    restore_from_repo_with_options(&RestoreOptions {
        repo_path: repo.to_str().unwrap(),
        stanza: STANZA,
        backup_label: label,
        pg_path: dest.to_str().unwrap(),
        cipher: &CipherSpec::none(),
        delta: RestoreDelta::disabled(),
        map: &ManifestMap::none(),
        select,
        force: false,
        sync_file_system: false,
        process_max,
    })
}

/// A recursive snapshot: every entry's mode, mtime, allocated blocks and bytes (sparse files read
/// as zeros but report far fewer blocks than their size).
fn tree_snapshot(root: &Path) -> std::collections::BTreeMap<String, (u32, i64, u64, Vec<u8>)> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    fn walk(
        dir: &Path,
        root: &Path,
        out: &mut std::collections::BTreeMap<String, (u32, i64, u64, Vec<u8>)>,
    ) {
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
                    (meta.permissions().mode() & 0o777, 0, 0, Vec::new()),
                );
                walk(&path, root, out);
            } else {
                out.insert(
                    relative,
                    (
                        meta.permissions().mode() & 0o777,
                        meta.mtime(),
                        meta.blocks(),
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

/// Verify the restored tree against the fixture's own expectation (paths, mode, mtime, bytes).
fn assert_tree(dest: &Path, expected: &[(String, Expected)]) {
    for (name, want) in expected {
        // The manifest names carry the `pg_data/` target; the restored path is the PostgreSQL
        // relative part under the destination.
        let relative = name.strip_prefix("pg_data/").unwrap_or(name);
        let path = dest.join(relative);
        let meta = std::fs::metadata(&path)
            .unwrap_or_else(|error| panic!("missing restored file {name}: {error}"));
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        assert_eq!(meta.permissions().mode() & 0o777, want.mode, "{name}: mode");
        assert_eq!(meta.mtime(), want.timestamp, "{name}: mtime");
        assert_eq!(
            std::fs::read(&path).expect("read"),
            want.raw,
            "{name}: bytes"
        );
    }

    // tablespace_map is never restored.
    assert!(
        !dest.join("tablespace_map").exists(),
        "tablespace_map must not be restored"
    );
}

/// The decisive property: one worker and several produce byte-identical trees, twice.
#[test]
fn parallel_and_sequential_produce_identical_trees() {
    let _guard = CONFIG_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    for run in 0..2 {
        let root = temp_root(&format!("identical-{run}"));
        let (repo, expected, _manifest) = build_fixture(&root);
        load_config(&root, &repo);

        let sequential = root.join("sequential");
        restore(&repo, &sequential, 1).expect("sequential restore");
        assert_tree(&sequential, &expected);

        let parallel = root.join("parallel");
        restore(&repo, &parallel, 4).expect("parallel restore");
        assert_tree(&parallel, &expected);

        assert_eq!(
            tree_snapshot(&sequential),
            tree_snapshot(&parallel),
            "run {run}: --process-max=1 and --process-max=4 must restore identical trees"
        );
    }
}

/// A worker failure fails the whole restore with upstream's checksum message, and the same failure
/// message the sequential path produces.
#[test]
fn parallel_failure_matches_sequential_and_reaps_workers() {
    let _guard = CONFIG_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let root = temp_root("failure");
    let (repo, _expected, mut manifest) = build_fixture(&root);
    load_config(&root, &repo);

    // Corrupt one bundle member's *recorded* checksum so the stored bytes still decompress but the
    // restored file no longer matches — a deterministic checksum failure, not a gzip error.
    let mut member = manifest
        .file_find(&s("pg_data/base/1/bundle_member_0"))
        .expect("bundle member")
        .clone();
    member.checksum_sha1 = Some(vec![0u8; 20]);
    manifest.file_update(&member);
    rewrite_manifest(&repo, &manifest);

    let sequential = restore(&repo, &root.join("sequential"), 1).expect_err("sequential must fail");
    let parallel = restore(&repo, &root.join("parallel"), 4).expect_err("parallel must fail");

    for (label, error) in [("sequential", &sequential), ("parallel", &parallel)] {
        let message = error.message();
        assert!(
            message.contains("does not match expected checksum"),
            "{label}: unexpected failure message: {message}"
        );
    }

    // The parallel message is the same core error the sequential path raises, prefixed with the
    // protocol client's identity (`raised from local-<n> protocol:`, `protocol/client.c:346`). The
    // worker index is whichever client drew the failing job, so only the prefix shape is fixed.
    let sequential_message = sequential.message();
    let parallel_message = parallel.message();
    assert!(
        parallel_message.starts_with("raised from local-")
            && parallel_message.contains(" protocol: "),
        "parallel failure must carry the protocol client prefix: {parallel_message}"
    );
    let core = parallel_message
        .split_once(" protocol: ")
        .expect("protocol prefix")
        .1;
    assert_eq!(
        core, sequential_message,
        "the worker's error must be the sequential error underneath the prefix"
    );

    // No worker survives: a fresh, clean fixture still restores in parallel afterwards.
    let root = temp_root("failure-after");
    let (repo, expected, _manifest) = build_fixture(&root);
    load_config(&root, &repo);
    let dest = root.join("dest");
    restore(&repo, &dest, 4).expect("a clean restore must still work");
    assert_tree(&dest, &expected);
}

const SPARSE_DB: u32 = 16384;
const SPARSE_REL_SIZE: u64 = 256 * 1024;

/// Build a fixture with one database whose relation is excluded from the restore, so it is written
/// as a sparse zeroed file (`restoreResultZero`, `file.c.inc:224-243`).
fn build_sparse_fixture(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    let backup_dir = repo.join("backup").join(STANZA).join(FULL_LABEL);
    std::fs::create_dir_all(backup_dir.join("pg_data/base/16384")).expect("create dirs");

    let mut manifest = Manifest::new(5);
    manifest.data.pg_version = PG_VERSION;
    manifest.data.pg_catalog_version = PG_CATALOG_VERSION;
    manifest.data.pg_system_id = PG_SYSTEM_ID;
    manifest.data.pg_id = 1;
    manifest.data.backup_timestamp_start = FILE_TIME;
    manifest.data.backup_timestamp_copy_start = FILE_TIME + 1;
    manifest.data.backup_timestamp_stop = FILE_TIME + 2;
    manifest.data.backup_type = crate_info::manifest::BackupType::Full;
    manifest.data.backup_option_online = true;
    manifest.data.backup_option_compress_type = ManifestCompressType::Gz;
    manifest.backup_label_set(&s(FULL_LABEL));
    manifest.target_add(&ManifestTarget {
        name: s("pg_data"),
        type_: ManifestTargetType::Path,
        path: s("/original/pg_data"),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    for name in ["pg_data", "pg_data/base", "pg_data/base/16384"] {
        manifest.path_add(&ManifestPath {
            name: s(name),
            mode: 0o700,
            user: None,
            group: None,
        });
    }
    manifest.db_list.push(ManifestDb {
        name: s("testdb"),
        id: SPARSE_DB,
        last_system_id: 99999,
    });

    // PG_VERSION files (always restored) and the excluded database's relation (zeroed).
    for name in ["pg_data/PG_VERSION", "pg_data/base/16384/PG_VERSION"] {
        let raw = b"16\n";
        let stored = gzip(raw);
        std::fs::write(backup_dir.join(format!("{name}.gz")), &stored).expect("write version");
        manifest.file_add(&manifest_file(name, raw, &stored, 0o600, FILE_TIME, 0, 0));
    }
    let raw = vec![0x5au8; SPARSE_REL_SIZE as usize];
    let stored = gzip(&raw);
    std::fs::write(backup_dir.join("pg_data/base/16384/rel.gz"), &stored).expect("write rel");
    manifest.file_add(&manifest_file(
        "pg_data/base/16384/rel",
        &raw,
        &stored,
        0o640,
        FILE_TIME,
        0,
        0,
    ));

    std::fs::write(
        backup_dir.join("backup.manifest"),
        manifest_save(&manifest).unwrap().bytes(),
    )
    .expect("write manifest");
    repo
}

/// A selective restore writes the excluded database's relation as a sparse zeroed file; the
/// parallel path produces the same sparse tree as the sequential path.
#[test]
fn parallel_sparse_restore_matches_sequential() {
    use std::os::unix::fs::MetadataExt as _;

    let _guard = CONFIG_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let root = temp_root("sparse");
    let repo = build_sparse_fixture(&root);
    load_config(&root, &repo);
    let select = RestoreSelect::new(Vec::new(), vec![SPARSE_DB.to_string()]);

    let sequential = root.join("sequential");
    restore_with_select(&repo, &sequential, 1, &select).expect("sequential restore");
    let parallel = root.join("parallel");
    restore_with_select(&repo, &parallel, 4, &select).expect("parallel restore");

    // The excluded relation is the recorded size, entirely zeros, and sparse.
    let rel = sequential.join("base/16384/rel");
    let meta = std::fs::metadata(&rel).expect("rel");
    assert_eq!(meta.len(), SPARSE_REL_SIZE, "recorded size preserved");
    assert!(
        std::fs::read(&rel)
            .expect("read")
            .iter()
            .all(|byte| *byte == 0),
        "excluded relation is zeroed"
    );
    assert!(
        meta.blocks() * 512 < SPARSE_REL_SIZE,
        "excluded relation must be sparse, not a full allocation"
    );
    // PG_VERSION is always restored, even for the excluded database.
    assert!(sequential.join("base/16384/PG_VERSION").exists());

    assert_eq!(
        tree_snapshot(&sequential),
        tree_snapshot(&parallel),
        "the sparse tree must be identical for one and several workers"
    );
}

/// The oracle differential with several workers (opt-in, `PGBR_VERIFY_ORACLE=1`).
///
/// The reference binary and PgBackRust restore the same real backup with `--process-max=4`. Only
/// the four volatile fields are normalized (timestamp, process id, exec id, elapsed ms); the
/// per-file detail lines are additionally sorted, because the parallel executor interleaves workers
/// non-deterministically — the *multiset* of per-file lines is the comparable surface, and the
/// trees are compared byte for byte.
#[test]
fn parallel_restore_matches_the_oracle() {
    const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the parallel restore differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let _guard = CONFIG_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // A live cluster is required for the oracle to take a real backup.
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string());
    let mut client = crate_postgres::client::PgClient::connect_port(
        Path::new("/var/run/postgresql"),
        "postgres",
        &user,
        live_port(),
    )
    .expect("PGBR_VERIFY_ORACLE is set but no live PostgreSQL cluster is reachable");
    let live = client
        .simple_query("show data_directory")
        .expect("data_directory")
        .rows
        .first()
        .and_then(|row| row.first())
        .cloned()
        .expect("data directory");
    let port: u16 = client
        .simple_query("show port")
        .expect("port")
        .rows
        .first()
        .and_then(|row| row.first())
        .cloned()
        .expect("port")
        .parse()
        .expect("port number");

    let root = temp_root("oracle");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    let control = crate_command::stanza::pg_control_from_path(&live).expect("read pg_control");
    crate_command::stanza::stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        5,
        0,
        &crate_command::stanza::RepoCipher::none(),
    )
    .expect("stanza-create");

    let backup = std::process::Command::new(ORACLE)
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

    let oracle_dir = root.join("oracle");
    let oracle = std::process::Command::new(ORACLE)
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
            "--process-max=4",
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

    // PgBackRust restores the same backup with the same worker count.
    load_config(&root, &repo);
    let ours_dir = root.join("ours");
    crate_log::handler::init(
        crate_log::LogLevel::Off,
        crate_log::LogLevel::Off,
        crate_log::LogLevel::Detail,
        false,
        0,
        4,
        false,
    )
    .expect("log init");
    let ours_log = root.join("ours.log");
    crate_log::handler::set_file(ours_log.to_str().unwrap()).expect("log file");
    restore_with_select_label(&repo, &ours_dir, 4, &RestoreSelect::none(), &label)
        .expect("our parallel restore");
    crate_log::handler::close_file().expect("close log");

    // Trees byte for byte (PostgreSQL's own generated files excluded).
    let diff = std::process::Command::new("diff")
        .arg("-r")
        .arg("--no-dereference")
        .args(["-x", "postgresql.auto.conf"])
        .args(["-x", "recovery.signal"])
        .args(["-x", "standby.signal"])
        .arg(&oracle_dir)
        .arg(&ours_dir)
        .output()
        .expect("run diff");
    assert!(
        diff.status.success(),
        "restored trees differ:\n{}",
        String::from_utf8_lossy(&diff.stdout)
    );

    // The per-file detail lines: normalize the four volatile fields, then compare the sorted set.
    fn detail_lines(text: &str, root: &Path) -> Vec<String> {
        let mut lines: Vec<String> = text
            .lines()
            .filter_map(|line| line.split_once("DETAIL: ").map(|(_, message)| message))
            .filter(|message| {
                (message.starts_with("restore file ")
                    || message.starts_with("restore zeroed file "))
                    && !message.contains("global/pg_control")
            })
            .map(|message| normalize_pct(&message.replace(root.to_str().unwrap(), "<DEST>")))
            .collect();
        lines.sort();
        lines
    }

    // The running percentage in `(<size>, <pct>)` is computed in the order results are applied
    // (`restoreJobResult`'s `sizeRestored`), which with several workers is the completion order on
    // *both* binaries, so it is not a stable surface — it is normalized to `<PCT>`. The pg_control
    // line is dropped: the port publishes `global/pg_control` directly while upstream restores it to
    // `global/pg_control.pgbackrest.tmp` and renames it at the end (`restoreFilePgPath`,
    // `process.c.inc:161-180`), a path difference with an identical final tree.
    fn normalize_pct(line: &str) -> String {
        let bytes = line.as_bytes();
        let mut out = String::with_capacity(line.len());
        let mut idx = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'%' {
                // Replace the preceding `[0-9]+(\.[0-9]+)?` with `<PCT>`.
                let mut start = idx;
                while start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.') {
                    start -= 1;
                }
                if start < idx {
                    out.truncate(out.len() - (idx - start));
                    out.push_str("<PCT>%");
                    idx += 1;
                    continue;
                }
            }
            out.push(bytes[idx] as char);
            idx += 1;
        }
        out
    }

    let oracle_text = String::from_utf8_lossy(&oracle.stdout).into_owned()
        + &String::from_utf8_lossy(&oracle.stderr);
    let ours_text = std::fs::read_to_string(&ours_log).expect("read our log");
    let oracle_lines = detail_lines(&oracle_text, &oracle_dir);
    let ours_lines = detail_lines(&ours_text, &ours_dir);

    assert!(!oracle_lines.is_empty(), "the oracle logged per-file lines");
    assert_eq!(
        ours_lines, oracle_lines,
        "the multiset of per-file detail lines must match the oracle"
    );
}
