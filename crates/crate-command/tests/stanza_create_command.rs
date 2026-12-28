//! Integration test for `cmd_stanza_create()` (`src/command/stanza/create.c`) on an unencrypted
//! repository.
//!
//! The unit tests in `stanza_create.rs` call `stanza_create_repo` directly with a `RepoCipher`,
//! so they never exercise the command entry point's option reads. This test drives the real
//! command: with no `repo-cipher-type` configured the repository cipher must resolve to none and
//! the command must write both info files (create.c:82-106), then accept the same stanza again as
//! already valid (create.c:110-150).
//!
//! It lives in its own binary because the configuration is a process-wide singleton and
//! `cfg_load()` here must not race a config-loading test in another file.

use std::path::{Path, PathBuf};

use crate_command::stanza::cmd_stanza_create;
use crate_config::load::cfg_load;

const STANZA: &str = "test";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-stanza-create-{name}-{}-{}",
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

fn pgport() -> String {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if !port.is_empty() {
            return port;
        }
    }
    std::fs::read_to_string(format!("{}/postmaster.pid", pgdata()))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse::<u16>().ok())
        })
        .map(|port| port.to_string())
        .unwrap_or_else(|| "5432".to_string())
}

fn require_pgdata() -> Option<String> {
    let pg = pgdata();
    if pg.is_empty() || !Path::new(&pg).join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return None;
    }
    Some(pg)
}

fn write_config(root: &Path, repo: &Path, log: &Path) -> PathBuf {
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-stderr=off\n\n\
             [{STANZA}]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            log.display(),
            pgdata(),
            pgport()
        ),
    )
    .expect("write config");
    conf
}

#[test]
fn stanza_create_writes_both_info_files_for_an_unencrypted_repository() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("unencrypted");
    let repo = root.join("repo");
    let log = root.join("log");
    std::fs::create_dir(&repo).expect("create repo root");
    std::fs::create_dir(&log).expect("create log root");

    let conf = write_config(&root, &repo, &log);
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        // This test is about the on-disk repository, so the offline branch is used: the control
        // file is read from `pg-path` and no database connection is required (common.c:77-79).
        "--no-online".to_string(),
        "stanza-create".to_string(),
    ];
    cfg_load(&args);

    // No repo-cipher-type is configured: the command must not read the unset option, and must write
    // archive.info and backup.info each with a `.copy` (create.c:91-106).
    cmd_stanza_create().expect("stanza-create on an unencrypted repository must succeed");

    for file in [
        format!("archive/{STANZA}/archive.info"),
        format!("archive/{STANZA}/archive.info.copy"),
        format!("backup/{STANZA}/backup.info"),
        format!("backup/{STANZA}/backup.info.copy"),
    ] {
        assert!(
            repo.join(&file).exists(),
            "{file} must exist after stanza-create"
        );
    }

    // Running it again finds the info pair present and valid, so it succeeds without rewriting
    // (create.c:110-150).
    cmd_stanza_create().expect("an existing valid stanza must be accepted");

    std::fs::remove_dir_all(root).expect("clean temp root");
}
