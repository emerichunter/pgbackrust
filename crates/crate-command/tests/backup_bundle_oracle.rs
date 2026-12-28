//! Oracle differential for `--repo-bundle` (`src/command/backup/process.c.inc`,
//! `src/command/backup/file.c.inc`, `src/command/backup/protocol.c`).
//!
//! `--repo-bundle` packs the small files of a backup into a handful of large bundle files instead
//! of writing one repository file per source file. This differential proves the two behaviours that
//! matter for compatibility:
//!
//! 1. **Read/write round trip, both directions.** Each binary restores the *other's* bundled backup
//!    to the same tree as the binary that wrote it (`diff -r`). This is the check the manifests
//!    cannot fake: a bundle whose offsets are internally consistent but wrong relative to the
//!    repository reads back as garbage or as nothing.
//! 2. **The bundle assignment.** Both binaries backup the same cluster; the files that are bundled
//!    carry a bundle id and offset, and the files larger than `repo-bundle-limit` do not. The
//!    per-bundle copy order (which decides the offsets) is compared file by file over the files the
//!    two runs have in common.
//!
//! Exact bundle offsets are not compared across the two runs: the live cluster is written by other
//! processes between the two backups, so a file that changes changes every later offset in its
//! bundle. The deterministic assignment is pinned instead by
//! `backup::tests::bundle_plan_matches_upstream_fixture`, which reproduces the `backupTest.c`
//! fixture exactly. The comparison here exists to catch an ordering *rule* difference.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or a live cluster is
//! absent.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CipherSpec;
use crate_info::manifest::{Manifest, ManifestFile, manifest_load_file_cipher};
use crate_postgres::client::PgClient;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-bundle-oracle-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp root");
    path
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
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
    let mut client = PgClient::connect_port(
        Path::new("/var/run/postgresql"),
        "postgres",
        &os_user(),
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

fn write_conf(root: &Path, repo: &Path, log: &Path, live: &str, port: u16) -> PathBuf {
    std::fs::create_dir_all(log).expect("create log dir");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=off\n\
             start-fast=y\nprocess-max=1\n\n[{STANZA}]\npg1-path={live}\npg1-port={port}\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    conf
}

fn oracle(conf: &Path, args: &[&str]) {
    let output = Command::new(ORACLE)
        .arg(format!("--config={}", conf.display()))
        .arg(format!("--stanza={STANZA}"))
        .arg("--allow-root")
        .args(args)
        .output()
        .expect("run the reference binary");
    assert!(
        output.status.success(),
        "reference binary {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_ours(conf: &Path) {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
        "--repo1-bundle=y".to_string(),
    ];
    crate_config::load::cfg_load(&args);
    cmd_backup().expect("our bundled backup must succeed");
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join(format!("backup/{STANZA}/latest")))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

/// Load the manifest a repository actually stores, through our own repository-manifest loader.
/// This is the same code path `restore` uses on the reference binary's repository, so the
/// comparison reads exactly what the backup wrote rather than a rendering of it.
fn load_manifest(repo: &Path, label: &str) -> Manifest {
    let path = repo.join(format!("backup/{STANZA}/{label}/backup.manifest"));
    manifest_load_file_cipher(path.to_str().unwrap(), &CipherSpec::none())
        .expect("load the repository manifest")
}

/// Bundle id and offset of every file, keyed by manifest name.
fn files_by_name(manifest: &Manifest) -> BTreeMap<String, ManifestFile> {
    (0..manifest.file_total())
        .map(|idx| {
            let file = manifest.file(idx as u32).clone();
            (file.name.log_text(), file)
        })
        .collect()
}

fn oracle_restore(repo: &Path, dir: &Path, label: &str) {
    std::fs::create_dir_all(dir).expect("create restore dir");
    let output = Command::new(ORACLE)
        .arg("--stanza")
        .arg(STANZA)
        .arg("--repo1-path")
        .arg(repo)
        .arg("--pg1-path")
        .arg(dir)
        .arg("--log-level-console=off")
        .arg("--type=none")
        .arg("--set")
        .arg(label)
        .arg("--allow-root")
        .arg("restore")
        .output()
        .expect("run oracle restore");
    assert!(
        output.status.success(),
        "the reference binary could not restore {label}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn our_restore(repo: &Path, dir: &Path, label: &str) {
    std::fs::create_dir_all(dir).expect("create restore dir");
    restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        label,
        dir.to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("our restore must succeed");
}

fn assert_trees_equal(left: &Path, right: &Path) {
    let output = Command::new("diff")
        .arg("-r")
        .arg("--no-dereference")
        .args(["-x", "postgresql.auto.conf"])
        .args(["-x", "recovery.signal"])
        .args(["-x", "standby.signal"])
        .args(["-x", "recovery.conf"])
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

/// Copy order of a bundle: file names sorted by their recorded offset.
fn bundle_sequences(files: &BTreeMap<String, ManifestFile>) -> BTreeMap<u64, Vec<String>> {
    let mut bundles: BTreeMap<u64, Vec<(u64, String)>> = BTreeMap::new();
    for (name, file) in files {
        if file.bundle_id != 0 {
            bundles
                .entry(file.bundle_id)
                .or_default()
                .push((file.bundle_offset, name.clone()));
        }
    }
    bundles
        .into_iter()
        .map(|(id, mut entries)| {
            entries.sort_by_key(|(offset, _)| *offset);
            (id, entries.into_iter().map(|(_, name)| name).collect())
        })
        .collect()
}

#[test]
fn bundle_differential_against_the_oracle() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the bundle oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let Some((live, port)) = discover_live() else {
        panic!("PGBR_VERIFY_ORACLE is set but no live PostgreSQL cluster is reachable");
    };

    let root = temp_root("diff");
    let oracle_repo = root.join("oracle-repo");
    let our_repo = root.join("our-repo");
    let oracle_log = root.join("oracle-log");
    let our_log = root.join("our-log");
    std::fs::create_dir_all(&oracle_repo).expect("oracle repo dir");

    // ── each binary writes a bundled full backup ────────────────────────
    let control = pg_control_from_path(&live).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        oracle_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");
    let oracle_conf = write_conf(&root, &oracle_repo, &oracle_log, &live, port);
    oracle(
        &oracle_conf,
        &[
            "backup",
            "--type=full",
            "--no-archive-check",
            "--repo1-bundle=y",
        ],
    );
    let oracle_label = latest_label(&oracle_repo);

    let our_conf = write_conf(&root, &our_repo, &our_log, &live, port);
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        our_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("our stanza-create");
    run_ours(&our_conf);
    let our_label = latest_label(&our_repo);

    // ── both binaries must restore each other's bundle to the same tree ─
    let ours_of_ours = root.join("ours-of-ours");
    let oracle_of_ours = root.join("oracle-of-ours");
    our_restore(&our_repo, &ours_of_ours, &our_label);
    oracle_restore(&our_repo, &oracle_of_ours, &our_label);
    assert_trees_equal(&ours_of_ours, &oracle_of_ours);

    let ours_of_oracle = root.join("ours-of-oracle");
    let oracle_of_oracle = root.join("oracle-of-oracle");
    our_restore(&oracle_repo, &ours_of_oracle, &oracle_label);
    oracle_restore(&oracle_repo, &oracle_of_oracle, &oracle_label);
    assert_trees_equal(&ours_of_oracle, &oracle_of_oracle);

    // ── the bundle assignment ───────────────────────────────────────────
    let oracle_files = files_by_name(&load_manifest(&oracle_repo, &oracle_label));
    let our_files = files_by_name(&load_manifest(&our_repo, &our_label));
    assert!(
        !oracle_files.is_empty() && !our_files.is_empty(),
        "both manifests must list files"
    );

    // A file is bundled when bundling is on and its original size is within the bundle limit
    // (default 2MiB). At this size every relation file is bundled; the stop-time files
    // (`pg_data/backup_label`, `pg_data/tablespace_map`) are written outside the copy and are not.
    // A file larger than the limit is stored on its own path (`process.c.inc:400-410`).
    const BUNDLE_LIMIT: u64 = 2 * 1024 * 1024;
    let mut bundled = 0usize;
    let mut common = 0usize;
    let mut too_large_seen = false;
    for (name, our_file) in &our_files {
        if name == "pg_data/backup_label" || name == "pg_data/tablespace_map" {
            continue;
        }
        if our_file.size > BUNDLE_LIMIT {
            too_large_seen = true;
            assert_eq!(
                our_file.bundle_id, 0,
                "a file above repo-bundle-limit must stay unbundled: {name}"
            );
        } else if our_file.bundle_id != 0 {
            bundled += 1;
            assert!(
                !name.starts_with("pg_data/pg_wal/"),
                "a WAL file must not be bundled: {name}"
            );
        }
        if let Some(oracle_file) = oracle_files.get(name) {
            common += 1;
            assert_eq!(
                oracle_file.bundle_id != 0,
                our_file.bundle_id != 0,
                "both binaries must agree on whether {name} is bundled"
            );
        }
    }
    assert!(bundled > 1000, "most files must be bundled, got {bundled}");
    assert!(common > 1000, "the two runs must share most files");
    assert!(
        too_large_seen,
        "the cluster must have a file larger than repo-bundle-limit so the unbundled case is covered"
    );

    // The per-bundle copy order of the common files must be identical: it is
    // `backupFileComparator()` (size ascending, then name), which is what decides the offsets.
    // Files created between the two runs are ignored; they are why the offsets themselves are not
    // compared here.
    let oracle_bundles = bundle_sequences(&oracle_files);
    let our_bundles = bundle_sequences(&our_files);
    let mut matched = 0usize;
    for oracle_names in oracle_bundles.values() {
        let oracle_set: BTreeSet<&str> = oracle_names.iter().map(String::as_str).collect();
        for our_names in our_bundles.values() {
            let our_set: BTreeSet<&str> = our_names.iter().map(String::as_str).collect();
            let common_set: BTreeSet<&str> = oracle_set.intersection(&our_set).copied().collect();
            if common_set.len() < 100 {
                continue;
            }
            let oracle_projection: Vec<&str> = oracle_names
                .iter()
                .map(String::as_str)
                .filter(|name| common_set.contains(name))
                .collect();
            let our_projection: Vec<&str> = our_names
                .iter()
                .map(String::as_str)
                .filter(|name| common_set.contains(name))
                .collect();
            if oracle_projection == our_projection {
                matched += 1;
                break;
            }
        }
    }
    assert!(
        matched > 0,
        "the common-file copy order within a bundle must match the oracle's"
    );

    let _ = std::fs::remove_dir_all(&root);
}
