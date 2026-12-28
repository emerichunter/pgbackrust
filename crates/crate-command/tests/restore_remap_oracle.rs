//! Oracle differential: restore a repository that contains a tablespace with both binaries.
//!
//! A repository with a tablespace can only be written by a backup of a cluster that has one, which
//! is environment-specific. This test therefore runs against a repository named by
//! `PGBR_REMAP_ORACLE_REPO` (with optional `PGBR_REMAP_ORACLE_STANZA`, `PGBR_REMAP_ORACLE_SET`,
//! `PGBR_REMAP_TABLESPACE` = `name=path`, and `PGBR_REMAP_LINK` = `name=path`). It restores once
//! with the reference binary and once with PgBackRust, then compares the mapped tablespace
//! directory and the symlinks byte for byte.
//!
//! It skips when the oracle or the repository is unavailable, so it never fails for environmental
//! reasons. The synthetic tests in `restore_remap.rs` cover the same behaviour without a cluster.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::restore::{ManifestMap, RestoreDelta, restore_from_repo_with_delta_and_map};
use crate_crypto::spec::CipherSpec;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-remap-oracle-{name}-{}-{}",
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

fn split_pair(value: &str) -> (String, String) {
    value
        .split_once('=')
        .map(|(key, path)| (key.to_string(), path.to_string()))
        .expect("pair must be name=path")
}

/// Every symlink under `root` as `(relative path, target string)`.
fn symlinks(root: &Path) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let relative = path
                    .strip_prefix(root)
                    .expect("under root")
                    .to_string_lossy()
                    .into_owned();
                let target = std::fs::read_link(&path)
                    .expect("read link")
                    .to_string_lossy()
                    .into_owned();
                result.push((relative, target));
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    result.sort();
    result
}

#[test]
fn oracle_and_pgbackrust_restore_the_same_tablespace_layout() {
    let Some(repo) = env("PGBR_REMAP_ORACLE_REPO") else {
        eprintln!("skipping: set PGBR_REMAP_ORACLE_REPO to a repository containing a tablespace");
        return;
    };
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_REMAP_ORACLE_REPO is set but the reference binary is missing at {ORACLE}"
    );

    let stanza = env("PGBR_REMAP_ORACLE_STANZA").unwrap_or_else(|| "test".to_string());
    let backup_set = env("PGBR_REMAP_ORACLE_SET");
    let tablespace = env("PGBR_REMAP_TABLESPACE").map(|value| split_pair(&value));
    let link = env("PGBR_REMAP_LINK").map(|value| split_pair(&value));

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
        .arg("--allow-root")
        .arg("restore");
    if let Some(set) = &backup_set {
        oracle_cmd.arg("--set").arg(set);
    }
    if let Some((name, path)) = &tablespace {
        oracle_cmd.arg(format!("--tablespace-map={name}={path}"));
    }
    if let Some((name, path)) = &link {
        oracle_cmd.arg(format!("--link-map={name}={path}"));
    }

    let output = oracle_cmd.output().expect("run oracle");
    assert!(
        output.status.success(),
        "PGBR_REMAP_ORACLE_REPO is set but the reference restore failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // ── PgBackRust restore with the same mappings ────────────────────────────
    let label = backup_set
        .clone()
        .unwrap_or_else(|| latest_label(&repo, &stanza));

    let mut map = ManifestMap::none();
    if let Some((name, path)) = &tablespace {
        map.tablespace_map.push((name.clone(), path.clone()));
    }
    if let Some((name, path)) = &link {
        map.link_map.push((name.clone(), path.clone()));
        map.link_all = true;
    }

    restore_from_repo_with_delta_and_map(
        &repo,
        &stanza,
        &label,
        our_dir.to_str().expect("our dir path"),
        &CipherSpec::none(),
        RestoreDelta::disabled(),
        &map,
    )
    .expect("pgbackrust restore");

    // ── compare ──────────────────────────────────────────────────────────────
    assert_eq!(
        symlinks(&oracle_dir),
        symlinks(&our_dir),
        "symlink set and targets must match byte for byte"
    );

    // Compare the regular files that both restores materialise from the mapped tablespace.
    // Compare every restored file except the recovery configuration, which the reference binary's
    // CLI writes and this API path does not (recovery writing is a separate slice); the tablespace
    // layout and its symlinks are what this differential measures.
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
