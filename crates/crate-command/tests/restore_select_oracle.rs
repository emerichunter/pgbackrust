//! Oracle differential: restore the same backup with `--db-include` using both binaries and compare
//! the trees byte for byte.
//!
//! A cluster with user databases is environment-specific, so this test runs against a repository
//! named by `PGBR_SELECT_ORACLE_REPO` with the database to select in `PGBR_SELECT_ORACLE_DB`
//! (optional `PGBR_SELECT_ORACLE_STANZA`, `PGBR_SELECT_ORACLE_SET`). It restores once with the
//! reference binary and once with PgBackRust, then compares every restored file. A zeroed database
//! appears in both trees with the same length and zero content, so the comparison also proves the
//! zeroing length matches.
//!
//! It skips when the oracle or the repository is unavailable, so it never fails for environmental
//! reasons. The synthetic tests in `restore_select.rs` cover the same behaviour without a cluster.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::restore::{
    ManifestMap, RestoreDelta, RestoreOptions, RestoreSelect, restore_from_repo_with_options,
};
use crate_crypto::spec::CipherSpec;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-select-oracle-{name}-{}-{}",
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

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[test]
fn oracle_and_pgbackrust_select_the_same_database() {
    let Some(repo) = env("PGBR_SELECT_ORACLE_REPO") else {
        eprintln!("skipping: set PGBR_SELECT_ORACLE_REPO to a repository with user databases");
        return;
    };
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_SELECT_ORACLE_REPO is set but the reference binary is missing at {ORACLE}"
    );
    let Some(db) = env("PGBR_SELECT_ORACLE_DB") else {
        eprintln!("skipping: set PGBR_SELECT_ORACLE_DB to the database to include");
        return;
    };

    let stanza = env("PGBR_SELECT_ORACLE_STANZA").unwrap_or_else(|| "test".to_string());
    let backup_set = env("PGBR_SELECT_ORACLE_SET");

    let root = temp_root("diff");
    let oracle_dir = root.join("oracle");
    let our_dir = root.join("ours");
    let log_dir = root.join("log");
    std::fs::create_dir_all(&oracle_dir).expect("oracle dir");
    std::fs::create_dir_all(&our_dir).expect("our dir");
    std::fs::create_dir_all(&log_dir).expect("log dir");

    // ── reference binary restore ─────────────────────────────────────────────
    let mut oracle_cmd = Command::new(ORACLE);
    oracle_cmd
        .arg("--stanza")
        .arg(&stanza)
        .arg("--repo1-path")
        .arg(&repo)
        .arg("--pg1-path")
        .arg(&oracle_dir)
        .arg("--log-path")
        .arg(&log_dir)
        .arg("--log-level-console=off")
        .arg("--type=none")
        .arg(format!("--db-include={db}"))
        .arg("--allow-root")
        .arg("restore");
    if let Some(set) = &backup_set {
        oracle_cmd.arg("--set").arg(set);
    }

    let output = oracle_cmd.output().expect("run oracle");
    assert!(
        output.status.success(),
        "PGBR_SELECT_ORACLE_REPO is set but the reference restore failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // ── PgBackRust restore with the same selection ───────────────────────────
    let label = backup_set
        .clone()
        .unwrap_or_else(|| latest_label(&repo, &stanza));
    let select = RestoreSelect::new(vec![db.clone()], Vec::new());

    restore_from_repo_with_options(&RestoreOptions {
        repo_path: &repo,
        stanza: &stanza,
        backup_label: &label,
        pg_path: our_dir.to_str().expect("our dir path"),
        cipher: &CipherSpec::none(),
        delta: RestoreDelta::disabled(),
        map: &ManifestMap::none(),
        select: &select,
        force: false,
        sync_file_system: false,
        process_max: 1,
    })
    .expect("pgbackrust restore");

    // ── compare ──────────────────────────────────────────────────────────────
    // Every restored file must match; the reference CLI writes the recovery configuration and this
    // API path does not (recovery writing is a separate slice).
    let diff = Command::new("diff")
        .arg("-r")
        .arg("--no-dereference")
        .args(["-x", "postgresql.auto.conf"])
        .args(["-x", "recovery.signal"])
        .args(["-x", "standby.signal"])
        .args(["-x", "recovery.conf"])
        .arg(&oracle_dir)
        .arg(&our_dir)
        .output()
        .expect("run diff");
    assert!(
        diff.status.success(),
        "restored trees differ:\n{}",
        String::from_utf8_lossy(&diff.stdout)
    );
}

/// The latest backup label from `backup.info`, used when no set is named.
fn latest_label(repo: &str, stanza: &str) -> String {
    use crate_info::info_backup::info_backup_load_file;

    let info = info_backup_load_file(&format!("{repo}/backup/{stanza}/backup.info"), None)
        .expect("load backup.info");
    info.backups
        .iter()
        .rev()
        .find(|backup| backup.backup_error != Some(true))
        .map(|backup| backup.backup_label.log_text())
        .expect("a backup set")
}
