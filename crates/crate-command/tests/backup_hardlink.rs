//! `--repo-hardlink` behaviour (`src/command/backup/process.c.inc`).
//!
//! A diff/incr does not copy a file that is unchanged from a referenced backup; it carries a
//! `reference` instead. With `--repo-hardlink` and a repository that reports the hard-link feature
//! those references become real hard links in the new backup's path, pointing at the file in the
//! backup they reference. This test proves the links are real (same inode, link count) rather than
//! just that the command returned zero, that the flag being off and a `--delta` re-copy both keep
//! the reference/copy behaviour, and that an empty manifest path still exists when hard-linking.
//!
//! The backup source and the SQL connection are the same cluster: the data directory is discovered
//! from the running server so the files the test changes are the files that get backed up.

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_info::info_backup::{BackupType as InfoBackupType, info_backup_load_file};
use crate_info::manifest::{Manifest, manifest_load};
use crate_postgres::client::PgClient;

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-hardlink-{name}-{}-{}",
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
        if let Ok(port) = std::fs::read_to_string(format!("{pgdata}/postmaster.pid"))
            .ok()
            .and_then(|text| {
                text.lines()
                    .nth(3)
                    .and_then(|port| port.trim().parse::<u16>().ok())
            })
            .ok_or(())
        {
            return port;
        }
    }
    5432
}

/// Discover the data directory and port of the live cluster, or skip.
///
/// Returns `None` when no cluster is reachable, so the test skips instead of failing.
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

fn sql(pgdata: &str, port: u16, database: &str, query: &str) {
    let mut client = PgClient::connect_port(Path::new(pgdata), database, &os_user(), port)
        .expect("connect to PostgreSQL");
    client.simple_query(query).expect("run SQL");
}

fn sql_row(pgdata: &str, port: u16, database: &str, query: &str) -> String {
    let mut client = PgClient::connect_port(Path::new(pgdata), database, &os_user(), port)
        .expect("connect to PostgreSQL");
    client.simple_query(query).expect("run SQL").rows[0][0].clone()
}

/// Set up a repository and a config for the discovered cluster.
fn make_repo(live: &str, port: u16, root: &Path, repo: &Path, log: &Path) -> PathBuf {
    std::fs::create_dir(repo).expect("create repo root");
    std::fs::create_dir(log).expect("create log root");

    let control = pg_control_from_path(live).expect("read pg_control");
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

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=detail\n\n\
             [{STANZA}]\npg1-path={live}\npg1-port={port}\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    conf
}

fn run_backup(conf: &Path, backup_type: &str, extra: &[&str]) -> crate_error::Result<()> {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "backup".to_string(),
        format!("--type={backup_type}"),
        "--no-archive-check".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    cmd_backup()
}

/// Run a backup and return the one log file it wrote.
fn run_backup_capturing_log(
    conf: &Path,
    log_dir: &Path,
    backup_type: &str,
    extra: &[&str],
) -> String {
    let log_file = log_dir.join(format!("{STANZA}-backup.log"));
    let _ = std::fs::remove_file(&log_file);
    run_backup(conf, backup_type, extra).expect("backup must succeed");
    std::fs::read_to_string(&log_file).expect("read backup log")
}

fn latest_label(repo: &Path) -> String {
    std::fs::read_link(repo.join("backup/test/latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

fn load_manifest(backup_dir: &Path) -> Manifest {
    let bytes = std::fs::read(backup_dir.join("backup.manifest")).expect("read backup.manifest");
    manifest_load(&bytes).expect("our manifest reader must parse the manifest")
}

fn references(manifest: &Manifest) -> Vec<(String, String)> {
    (0..manifest.file_total())
        .filter_map(|idx| {
            let file = manifest.file(idx as u32);
            file.reference
                .as_ref()
                .map(|reference| (file.name.log_text(), reference.log_text()))
        })
        .collect()
}

#[cfg(unix)]
fn inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()))
        .ino()
}

#[cfg(unix)]
fn link_count(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()))
        .nlink()
}

/// The whole behaviour in one test so the global configuration is not reloaded concurrently.
#[test]
#[cfg(unix)]
fn repo_hardlink_creates_links_and_matches_the_reference_behaviour() {
    let Some((live, port)) = discover_live() else {
        eprintln!("skipping: no live PostgreSQL cluster reachable (set PGBR_PGDATA/PGBR_PGPORT)");
        return;
    };

    let root = temp_root("behaviour");
    let repo = root.join("repo");
    let log = root.join("log");
    let conf = make_repo(&live, port, &root, &repo, &log);
    let backup_root = repo.join("backup/test");

    let database = format!(
        "pgbr_hardlink_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let table = "hard_data";

    sql(
        &live,
        port,
        "postgres",
        &format!("create database {database}"),
    );
    sql(
        &live,
        port,
        &database,
        &format!("create table {table} (id integer not null, payload text)"),
    );
    sql(
        &live,
        port,
        &database,
        &format!("insert into {table} values (1, repeat('A', 1000))"),
    );
    sql(&live, port, &database, "checkpoint");

    // ── full backup (no hardlink) ───────────────────────────────────────
    run_backup_capturing_log(&conf, &log, "full", &[]);
    let full_label = latest_label(&repo);
    let full_dir = backup_root.join(&full_label);
    let full_manifest = load_manifest(&full_dir);
    assert!(
        references(&full_manifest).is_empty(),
        "a full backup has nothing to reference"
    );

    // ── diff with --repo-hardlink ───────────────────────────────────────
    let diff_log = run_backup_capturing_log(&conf, &log, "diff", &["--repo1-hardlink=y"]);
    let diff_label = latest_label(&repo);
    let diff_dir = backup_root.join(&diff_label);
    let diff_manifest = load_manifest(&diff_dir);
    let diff_references = references(&diff_manifest);

    assert!(
        !diff_references.is_empty(),
        "the diff must reference unchanged files from the full backup"
    );

    for (name, reference) in &diff_references {
        assert_eq!(reference, &full_label, "reference label for {name}");

        // The log line upstream emits, with the manifest name and the referenced label.
        assert!(
            diff_log.contains(&format!("hardlink {name} to {reference}")),
            "missing hardlink log line for {name}; log was:\n{diff_log}"
        );
        // With hard-linking the reference fallback is not taken.
        assert!(
            !diff_log.contains(&format!("reference {name} to {reference}")),
            "hard-linked file {name} must not also log a reference"
        );

        // The link is real: same inode and a link count above one.
        let linked = diff_dir.join(format!("{name}.gz"));
        let original = full_dir.join(format!("{name}.gz"));
        assert!(
            linked.exists() && original.exists(),
            "{name} must exist in both backups"
        );
        assert_eq!(
            inode(&linked),
            inode(&original),
            "{name} in the diff must be the same inode as the full"
        );
        assert!(
            link_count(&linked) >= 2,
            "{name} must have at least two links, got {}",
            link_count(&linked)
        );
    }

    // With hard-linking every manifest path is created, even one with no files. A diff without
    // hard-linking does not create the empty paths, so this discriminates the branch. Only leaf
    // paths (no files, no nested path) are chosen, since a path that contains another path or file
    // is created indirectly by the copy.
    let path_names: Vec<String> = (0..diff_manifest.path_total())
        .map(|idx| diff_manifest.path(idx as u32).name.log_text())
        .collect();
    let file_names: Vec<String> = (0..diff_manifest.file_total())
        .map(|idx| diff_manifest.file(idx as u32).name.log_text())
        .collect();
    let empty_paths: Vec<String> = path_names
        .iter()
        .filter(|path| path.as_str() != "pg_data")
        .filter(|path| {
            !file_names
                .iter()
                .any(|file| file == *path || file.starts_with(&format!("{path}/")))
        })
        .filter(|path| {
            !path_names
                .iter()
                .any(|nested| nested != *path && nested.starts_with(&format!("{path}/")))
        })
        .cloned()
        .collect();
    assert!(
        !empty_paths.is_empty(),
        "manifest must list empty leaf paths"
    );

    for path in &empty_paths {
        assert!(
            diff_dir.join(path).is_dir(),
            "hard-linked diff must create manifest path {path}"
        );
    }

    // ── diff without the flag keeps the reference behaviour ──────────────
    let plain_log = run_backup_capturing_log(&conf, &log, "diff", &[]);
    let plain_label = latest_label(&repo);
    let plain_dir = backup_root.join(&plain_label);
    let plain_manifest = load_manifest(&plain_dir);
    let plain_references = references(&plain_manifest);

    assert!(!plain_references.is_empty(), "plain diff references files");
    assert!(
        !plain_log.contains("hardlink "),
        "a diff without --repo-hardlink must not create hard links:\n{plain_log}"
    );

    for (name, reference) in &plain_references {
        assert!(
            plain_log.contains(&format!("reference {name} to {reference}")),
            "missing reference log line for {name}; log was:\n{plain_log}"
        );
        assert!(
            !plain_dir.join(format!("{name}.gz")).exists(),
            "referenced file {name} must not be stored again"
        );
    }

    // At least one manifest path that exists with the flag is absent without it: the empty paths
    // are only created by the hard-link branch (a full backup's copy creates the rest).
    for path in &empty_paths {
        assert!(
            !plain_dir.join(path).exists(),
            "plain diff must not create the empty manifest path {path}"
        );
    }

    // ── --delta re-copies a changed file and creates no link ────────────
    // The relation keeps its size (an in-page update), so delta applies and the changed checksum
    // forces a re-copy. The reference is dropped, so no link may be created for it.
    let relpath = sql_row(
        &live,
        port,
        &database,
        &format!("select pg_relation_filepath('{table}')"),
    );
    let rel_name = format!("pg_data/{relpath}");
    sql(
        &live,
        port,
        &database,
        &format!("update {table} set payload = repeat('B', 1000) where id = 1"),
    );
    sql(&live, port, &database, "checkpoint");

    let delta_log =
        run_backup_capturing_log(&conf, &log, "diff", &["--delta", "--repo1-hardlink=y"]);
    let delta_label = latest_label(&repo);
    let delta_dir = backup_root.join(&delta_label);
    let delta_manifest = load_manifest(&delta_dir);

    let relation = delta_manifest
        .file_find(&crate_types::String::from_bytes(rel_name.as_bytes()))
        .expect("the re-copied relation must be in the delta manifest");
    assert!(
        relation.reference.is_none(),
        "a --delta re-copy must drop the reference for {rel_name}"
    );
    assert!(
        !delta_log.contains(&format!("hardlink {rel_name} to ")),
        "a re-copied file must not be hard-linked:\n{delta_log}"
    );

    let re_copied = delta_dir.join(format!("{rel_name}.gz"));
    assert!(
        re_copied.exists(),
        "the re-copied relation must be stored as a regular file"
    );
    assert_eq!(
        link_count(&re_copied),
        1,
        "the re-copied relation must be a fresh file, not a link"
    );

    // A file that did not change is still hard-linked.
    assert!(
        delta_log.contains(&format!("hardlink pg_data/PG_VERSION to {full_label}")),
        "unchanged files must still be hard-linked:\n{delta_log}"
    );

    // The backup.info entry records the flag as set.
    let info = info_backup_load_file(backup_root.join("backup.info").to_str().unwrap(), None)
        .expect("load backup.info");
    let delta_entry = (0..info.backup_data_total())
        .map(|idx| info.backup_data(idx as u32))
        .find(|entry| entry.backup_label.log_text() == delta_label)
        .expect("the delta backup entry must be in backup.info");
    assert_eq!(delta_entry.backup_type, InfoBackupType::Diff);
    assert!(
        delta_entry.option_hardlink,
        "option-hardlink must be recorded for the delta backup"
    );

    sql(
        &live,
        port,
        "postgres",
        &format!("drop database {database}"),
    );
    let _ = std::fs::remove_dir_all(&root);
}
