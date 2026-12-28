//! End-to-end full → diff → incr backup chain against the live cluster.
//!
//! The test changes the cluster itself between backups (a table and rows are created through the
//! normal PostgreSQL protocol), so the delta logic is exercised against real relation files rather
//! than a hand-built repository. It then checks the naming rule, what was actually stored, the
//! `reference` fields in the diff/incr manifests, and that `backup.info` round-trips through our
//! own reader.
//!
//! Oracle acceptance (`info` + `verify` for the whole chain) lives in the T1/round harness; this
//! test keeps the invariants fast and local. `--no-archive-check` is used because the shared
//! cluster's `archive_command` points at a different repository.

#![allow(clippy::bool_assert_comparison)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::stanza::{pg_control_from_path, stanza_create_repo};
use crate_info::info_backup::{BackupType as InfoBackupType, info_backup_load_file};
use crate_info::manifest::{BackupType as ManifestBackupType, Manifest, manifest_load};
use crate_postgres::client::PgClient;

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-chain-{name}-{}-{}",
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

fn make_repo(root: &Path, repo: &Path, log: &Path) -> PathBuf {
    std::fs::create_dir(repo).expect("create repo root");
    std::fs::create_dir(log).expect("create log root");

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
    conf
}

fn run_backup(conf: &Path, backup_type: &str) -> crate_error::Result<()> {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "backup".to_string(),
        format!("--type={backup_type}"),
        "--no-archive-check".to_string(),
    ];
    crate_config::load::cfg_load(&args);
    cmd_backup()
}

fn run_sql(database: &str, sql: &str) {
    let mut client = PgClient::connect_port(
        Path::new(&pgdata()),
        database,
        &os_user(),
        pgport(&pgdata()).parse().expect("pg port"),
    )
    .expect("connect to PostgreSQL");
    client.simple_query(sql).expect("run SQL");
}

fn count_files(root: &Path) -> usize {
    let mut total = 0;

    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                total += 1;
            }
        }
    }

    total
}

fn load_manifest(backup_dir: &Path) -> Manifest {
    let bytes = std::fs::read(backup_dir.join("backup.manifest")).expect("read backup.manifest");
    manifest_load(&bytes).expect("our manifest reader must parse the manifest")
}

fn references(manifest: &Manifest) -> HashMap<String, String> {
    let mut result = HashMap::new();
    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        if let Some(reference) = file.reference.as_ref() {
            result.insert(file.name.log_text(), reference.log_text());
        }
    }
    result
}

fn info_label(info: &crate_info::info_backup::InfoBackup, backup_type: InfoBackupType) -> String {
    info.backups
        .iter()
        .find(|backup| backup.backup_type == backup_type)
        .unwrap_or_else(|| panic!("missing {backup_type:?} backup"))
        .backup_label
        .log_text()
}

fn info_references(
    info: &crate_info::info_backup::InfoBackup,
    backup_type: InfoBackupType,
) -> Vec<String> {
    let entry = info
        .backups
        .iter()
        .find(|backup| backup.backup_type == backup_type)
        .unwrap_or_else(|| panic!("missing {backup_type:?} backup"));
    let list = entry
        .backup_reference
        .as_ref()
        .unwrap_or_else(|| panic!("missing reference list for {backup_type:?} backup"));

    (0..list.size())
        .map(|idx| list.get(idx).log_text())
        .collect()
}

#[test]
fn full_diff_incr_chain_is_referenced_and_round_trips() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("chain");
    let repo = root.join("repo");
    let log = root.join("log");
    let conf = make_repo(&root, &repo, &log);

    let database = format!(
        "pgbr_chain_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let table = "chain_data";

    // Use a dedicated database so the test's data lives in its own relation files. It exists
    // before the full backup and is dropped at the end, leaving the cluster's other files alone.
    run_sql("postgres", &format!("create database {database}"));

    // ── full ────────────────────────────────────────────────────────────
    run_backup(&conf, "full").expect("full backup must succeed");

    let backup_root = repo.join("backup/test");
    let full_label = std::fs::read_link(backup_root.join("latest"))
        .expect("latest symlink after full")
        .to_string_lossy()
        .to_string();
    let full_dir = backup_root.join(&full_label);
    let full_manifest = load_manifest(&full_dir);

    assert!(
        full_label.len() == 16 && full_label.ends_with('F'),
        "full label must be <timestamp>F, got {full_label}"
    );

    // ── change the cluster, then diff ───────────────────────────────────
    run_sql(
        &database,
        &format!("create table {table} (id integer not null, payload text)"),
    );
    run_sql(
        &database,
        &format!(
            "insert into {table} select g, repeat(md5(g::text), 4) from generate_series(1, 20000) g"
        ),
    );
    run_sql(&database, "checkpoint");

    run_backup(&conf, "diff").expect("diff backup must succeed");

    let diff_label = std::fs::read_link(backup_root.join("latest"))
        .expect("latest symlink after diff")
        .to_string_lossy()
        .to_string();
    let diff_dir = backup_root.join(&diff_label);
    let diff_manifest = load_manifest(&diff_dir);

    assert!(
        diff_label.starts_with(&format!("{}_", &full_label[..16]))
            && diff_label.len() == 33
            && diff_label.ends_with('D'),
        "diff label must be <full>_<timestamp>D, got {diff_label}"
    );

    let diff_stored = count_files(&diff_dir);
    let full_stored = count_files(&full_dir);
    assert!(
        diff_stored < full_stored,
        "diff stored {diff_stored} files, full stored {full_stored}; unchanged files were copied"
    );

    let diff_references = references(&diff_manifest);
    assert!(
        !diff_references.is_empty(),
        "diff manifest must reference unchanged files from the full backup"
    );
    for (name, reference) in &diff_references {
        assert_eq!(
            reference, &full_label,
            "diff reference for {name} must point at the full backup"
        );
        assert!(
            !diff_dir.join(format!("{name}.gz")).exists(),
            "unchanged file {name} must not be stored again in the diff"
        );
    }

    // ── change the cluster again, then incr ─────────────────────────────
    run_sql(
        &database,
        &format!(
            "insert into {table} select g, repeat(md5(g::text), 4) from generate_series(20001, 40000) g"
        ),
    );
    run_sql(&database, "checkpoint");

    run_backup(&conf, "incr").expect("incr backup must succeed");

    let incr_label = std::fs::read_link(backup_root.join("latest"))
        .expect("latest symlink after incr")
        .to_string_lossy()
        .to_string();
    let incr_dir = backup_root.join(&incr_label);
    let incr_manifest = load_manifest(&incr_dir);

    assert!(
        incr_label.starts_with(&format!("{}_", &full_label[..16]))
            && incr_label.len() == 33
            && incr_label.ends_with('I'),
        "incr label must be <full>_<timestamp>I, got {incr_label}"
    );
    assert!(
        count_files(&incr_dir) < full_stored,
        "incr must not store a full backup's worth of files"
    );

    let incr_references = references(&incr_manifest);
    for (name, reference) in &incr_references {
        assert!(
            reference == &full_label || reference == &diff_label,
            "incr reference for {name} must point at the full or diff backup, got {reference}"
        );
        assert!(
            !incr_dir.join(format!("{name}.gz")).exists(),
            "referenced file {name} must not be stored again in the incr"
        );
    }

    // ── backup.info round-trip through our own reader ───────────────────
    let info_path = backup_root.join("backup.info");
    let info = info_backup_load_file(info_path.to_str().unwrap(), None)
        .expect("our backup.info reader must parse the chain");
    assert_eq!(
        info.backups.len(),
        3,
        "chain must have exactly three backups"
    );

    assert_eq!(info_label(&info, InfoBackupType::Full), full_label);
    assert_eq!(info_label(&info, InfoBackupType::Diff), diff_label);
    assert_eq!(info_label(&info, InfoBackupType::Incr), incr_label);

    let diff_entry = info
        .backups
        .iter()
        .find(|backup| backup.backup_type == InfoBackupType::Diff)
        .expect("diff entry");
    assert_eq!(
        diff_entry.backup_prior.as_ref().map(|s| s.log_text()),
        Some(full_label.clone()),
        "diff must record the full backup as its prior"
    );
    assert_eq!(
        info_references(&info, InfoBackupType::Diff),
        vec![full_label.clone()],
        "diff backup-reference must name the full backup"
    );

    let incr_entry = info
        .backups
        .iter()
        .find(|backup| backup.backup_type == InfoBackupType::Incr)
        .expect("incr entry");
    assert_eq!(
        incr_entry.backup_prior.as_ref().map(|s| s.log_text()),
        Some(diff_label.clone()),
        "incr must record the diff backup as its prior"
    );
    assert_eq!(
        info_references(&info, InfoBackupType::Incr),
        vec![full_label.clone(), diff_label.clone()],
        "incr backup-reference must name the full and diff backups"
    );

    assert_eq!(
        std::fs::read(&info_path).unwrap(),
        std::fs::read(backup_root.join("backup.info.copy")).unwrap(),
        "backup.info and backup.info.copy must be identical"
    );

    // Sanity: the manifests themselves carry the matching types.
    assert_eq!(full_manifest.data.backup_type, ManifestBackupType::Full);
    assert_eq!(diff_manifest.data.backup_type, ManifestBackupType::Diff);
    assert_eq!(incr_manifest.data.backup_type, ManifestBackupType::Incr);

    run_sql("postgres", &format!("drop database {database}"));

    // ── no prior full: diff fails with a message, not a panic ───────────
    let empty_root = temp_root("no-prior");
    let empty_repo = empty_root.join("repo");
    let empty_log = empty_root.join("log");
    let empty_conf = make_repo(&empty_root, &empty_repo, &empty_log);

    let error = run_backup(&empty_conf, "diff").expect_err("diff without a full backup must fail");
    let message = error.message();
    assert!(
        message.contains("no prior backup exists") && message.contains("diff"),
        "unexpected diff-without-full error: {message}"
    );
}
