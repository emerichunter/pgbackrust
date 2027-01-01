//! End-to-end `backup --type=full` against the live cluster.
//!
//! The test writes to a temporary repository, runs the real command through the same config
//! loader used by the binary, and then inspects the on-disk surface and our own manifest. The
//! oracle acceptance (`info` + `verify`) lives in `scripts/t1-backup-compat.sh`; this test keeps
//! the local invariants fast and deterministic.
//!
//! `--no-archive-check` is used here because the shared cluster's `archive_command` points at a
//! different repository. Archive checking itself is covered by the T1 script when the environment
//! routes WAL into the repository under test.

#![allow(clippy::bool_assert_comparison)]

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::stanza::{pg_control_from_path, stanza_create_repo};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_info::manifest::{manifest_load, manifest_path_pg};
use crate_io::compress::CompressType;
use crate_postgres::db::Db;
use crate_types::buffer::Buffer;

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-backup-{name}-{}-{}",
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

fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

fn require_pgdata() -> Option<String> {
    let pg = pgdata();
    if pg.is_empty() || !Path::new(&pg).join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return None;
    }
    Some(pg)
}

fn pgport(pg: &str) -> String {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if !port.is_empty() {
            return port;
        }
    }
    std::fs::read_to_string(format!("{pg}/postmaster.pid"))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse::<u16>().ok())
        })
        .map(|port| port.to_string())
        .unwrap_or_else(|| "5432".to_string())
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

fn relative_entries(root: &Path) -> Vec<String> {
    fn walk(root: &Path, current: &Path, entries: &mut Vec<String>) {
        let mut children: Vec<_> = std::fs::read_dir(current)
            .expect("read directory")
            .map(|entry| entry.expect("directory entry").path())
            .collect();
        children.sort();

        for child in children {
            let relative = child
                .strip_prefix(root)
                .expect("child below root")
                .to_string_lossy()
                .to_string();
            entries.push(relative.clone());
            if child.is_dir() {
                walk(root, &child, entries);
            }
        }
    }

    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    entries.sort();
    entries
}

fn decompress(bytes: &[u8]) -> Vec<u8> {
    let mut filter = CompressType::Gz
        .decompress_filter(false)
        .expect("gzip decompressor");
    let input = Buffer::from_bytes(bytes);
    let mut output = Buffer::new(bytes.len().saturating_mul(4).max(1024));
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

#[test]
fn full_backup_writes_a_verifiable_layout_and_releases_the_backup_point() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("full");
    let repo = root.join("repo");
    let log = root.join("log");
    std::fs::create_dir(&repo).expect("create repo root");
    std::fs::create_dir(&log).expect("create log root");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &crate_command::stanza::RepoCipher::none(),
    )
    .expect("stanza-create");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            log.display(),
            pgdata(),
            pgport(&pgdata()),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
    ];
    crate_config::load::cfg_load(&args);

    cmd_backup().expect("full backup must succeed");

    let backup_root = repo.join("backup/test");
    let label = std::fs::read_link(backup_root.join("latest")).expect("latest symlink");
    let label = label.to_string_lossy().to_string();
    let backup = backup_root.join(&label);

    let entries = relative_entries(&repo);
    let expected = [
        "archive".to_string(),
        "archive/test".to_string(),
        "archive/test/archive.info".to_string(),
        "archive/test/archive.info.copy".to_string(),
        "backup".to_string(),
        "backup/test".to_string(),
        "backup/test/backup.info".to_string(),
        "backup/test/backup.info.copy".to_string(),
        "backup/test/backup.history".to_string(),
        // The history year comes from the backup label, never from a literal. A label is
        // `YYYYMMDD-hhmmssF`, so its first four characters are the year, and hardcoding 2026 made this
        // test fail the moment the wall clock rolled to 2027-01-01, in a file that has nothing to do
        // with the port. Taking the year from the label also keeps it stable under a mocked clock.
        format!("backup/test/backup.history/{}", &label[..4]),
        format!(
            "backup/test/backup.history/{}/{label}.manifest.gz",
            &label[..4]
        ),
        "backup/test/latest".to_string(),
        format!("backup/test/{label}"),
        format!("backup/test/{label}/backup.manifest"),
        format!("backup/test/{label}/backup.manifest.copy"),
        format!("backup/test/{label}/pg_data"),
    ];
    for wanted in &expected {
        assert!(
            entries.contains(wanted),
            "missing expected repository path {wanted}"
        );
    }
    assert!(
        !entries.iter().any(|entry| {
            entry.contains("pg_data/pg_wal/") && !entry.ends_with("pg_data/pg_wal/archive_status")
        }),
        "pg_wal contents must be excluded from an online backup"
    );

    let manifest_bytes =
        std::fs::read(backup.join("backup.manifest")).expect("read backup.manifest");
    let manifest = manifest_load(&manifest_bytes).expect("our manifest must parse");
    assert_eq!(
        std::fs::read(backup.join("backup.manifest.copy")).unwrap(),
        manifest_bytes,
        "backup.manifest and .copy must be identical"
    );

    let mut checksummed = 0usize;
    let mut sample: Option<(String, Vec<u8>)> = None;

    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        if file.size != 0 {
            assert!(
                file.checksum_sha1.is_some(),
                "every non-empty file must have a checksum: {}",
                file.name.log_text()
            );
            checksummed += 1;
        }

        let stored = backup.join(format!("{}.gz", file.name.log_text()));
        let metadata = std::fs::metadata(&stored)
            .unwrap_or_else(|error| panic!("missing repo file {}: {error}", stored.display()));
        assert_eq!(
            metadata.len(),
            file.size_repo,
            "repo size mismatch for {}",
            file.name.log_text()
        );

        let raw = decompress(&std::fs::read(&stored).expect("read repo file"));
        assert_eq!(
            raw.len() as u64,
            file.size,
            "source size mismatch for {}",
            file.name.log_text()
        );

        if sample.is_none()
            && file.size > 0
            && manifest_path_pg(&file.name).log_text() != "backup_label"
        {
            sample = Some((file.name.log_text(), file.checksum_sha1.clone().unwrap()));
        }
    }

    assert!(
        checksummed >= 200,
        "expected at least 200 checksummed files, got {checksummed}"
    );

    // Recompute one checksum from the repository bytes (after decompression) and compare it to
    // the value recorded in the manifest.
    let (sample_name, expected_checksum) = sample.expect("at least one non-empty file");
    let stored = backup.join(format!("{sample_name}.gz"));
    let raw = decompress(&std::fs::read(stored).expect("read sample file"));
    assert_eq!(
        hash_one(HASH_TYPE_SHA1, &raw).expect("hash sample"),
        expected_checksum,
        "recomputed checksum does not match the manifest for {sample_name}"
    );

    // The backup point must have been released. A second start must succeed, then be stopped.
    let mut db = Db::open_with_port(
        Path::new(&pgdata()),
        "postgres",
        &os_user(),
        pgport(&pgdata()).parse().expect("pg port"),
    )
    .expect("connect after backup");
    db.backup_start("pgbr-backup-full-test", false)
        .expect("cluster must not be left in backup mode");
    db.backup_stop().expect("stop the verification backup");
}
