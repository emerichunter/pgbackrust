//! Backup from a standby (`--backup-standby`, `src/command/backup/`).
//!
//! The read side splits by a path expression (`process.c.inc:814-819`): relation, catalogue,
//! transaction-status and tablespace paths may be served by a standby, `pg_control` and everything
//! else come from the primary. The expression and the per-path decision are unit-tested in
//! `crate_command::backup`; this file exercises the command surface around them.
//!
//! The fixture is a single cluster, so there is no standby to discover. What can be proved here is
//! the option's validation: `prefer` with no standby warns and proceeds from the primary (and
//! records `option-backup-standby=false`), and `y` with no standby refuses with upstream's message.
//! The standby-present paths — the replay wait, the per-file standby read, the routing log and the
//! `option-backup-standby=true` manifest entry — cannot be reached without a second cluster in
//! recovery and are named as the round's gap.

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_info::manifest::{manifest_load, manifest_path_pg};

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-standby-{name}-{}-{}",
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

/// A small but valid PGDATA: the fixture's `pg_control`, `PG_VERSION`, one relation page per
/// covered directory, and files the expression must leave on the primary. The manifest is built
/// from here while the database session is the live cluster on `pg1-port`.
fn synthetic_pgdata(root: &Path) -> String {
    let pg = root.join("pg");
    std::fs::create_dir_all(pg.join("global")).expect("global dir");
    std::fs::create_dir_all(pg.join("base/1")).expect("base dir");
    std::fs::create_dir_all(pg.join("pg_xact")).expect("pg_xact dir");
    std::fs::create_dir_all(pg.join("pg_multixact/offsets")).expect("multixact dir");
    std::fs::create_dir_all(pg.join("pg_wal")).expect("wal dir");
    std::fs::copy(
        Path::new(&pgdata()).join("global/pg_control"),
        pg.join("global/pg_control"),
    )
    .expect("copy pg_control");
    std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("PG_VERSION");
    std::fs::write(pg.join("base/1/12345"), b"relation data").expect("relation");
    std::fs::write(pg.join("pg_xact/0000"), b"xact").expect("xact");
    std::fs::write(pg.join("pg_multixact/offsets/0000"), b"offsets").expect("offsets");
    std::fs::write(pg.join("pg_wal/000000010000000000000001"), b"wal").expect("wal");
    std::fs::write(pg.join("postgresql.conf"), b"# config\n").expect("config");

    pg.to_string_lossy().to_string()
}

fn write_conf(root: &Path, repo: &Path, pg_path: &str) -> PathBuf {
    let conf = root.join("pgbackrest.conf");
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=detail\nexpire-auto=n\n\n\
             [{STANZA}]\npg1-path={pg_path}\npg1-port={}\n",
            repo.display(),
            log.display(),
            pgport(),
        ),
    )
    .expect("write config");
    conf
}

fn run_backup(conf: &Path, extra: &[&str]) -> crate_error::Result<()> {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
        "--start-fast".to_string(),
        "--compress-type=none".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    cmd_backup()
}

fn backup_log(root: &Path) -> String {
    std::fs::read_to_string(root.join("log").join(format!("{STANZA}-backup.log")))
        .expect("read backup log")
}

fn latest_manifest(repo: &Path) -> crate_info::manifest::Manifest {
    let label = std::fs::read_link(repo.join(format!("backup/{STANZA}/latest")))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string();
    let bytes = std::fs::read(repo.join(format!("backup/{STANZA}/{label}/backup.manifest")))
        .expect("read manifest");
    manifest_load(&bytes).expect("manifest parses")
}

/// `(path, size, checksum)` for every manifest file except `backup_label`, sorted. Two backups of
/// the same unchanged fixture must agree on this regardless of their labels or timestamps;
/// `backup_label` is excluded because it embeds the backup's own LSN and so changes by definition
/// (upstream's own harness treats it as volatile).
fn manifest_file_signatures(
    manifest: &crate_info::manifest::Manifest,
) -> Vec<(String, u64, Option<Vec<u8>>)> {
    let mut files: Vec<(String, u64, Option<Vec<u8>>)> = (0..manifest.file_total())
        .filter_map(|idx| {
            let file = manifest.file(idx as u32);
            let path = manifest_path_pg(&file.name).log_text();
            if path == "backup_label" {
                return None;
            }
            Some((path, file.size, file.checksum_sha1.clone()))
        })
        .collect();
    files.sort();
    files
}

/// The `prefer`/`y` validation and the `prefer` fallback, all in one test so the process-global
/// configuration is not reloaded concurrently.
#[test]
fn backup_standby_prefers_the_primary_and_requires_a_standby_for_y() {
    if !Path::new(&pgdata()).join("global/pg_control").is_file() {
        eprintln!("skipping: no pg_control in PGBR_PGDATA");
        return;
    }

    // Two independent repositories: the baseline and the `prefer` fallback must not share a label.
    let root_a = temp_root("baseline");
    let repo_a = root_a.join("repo");
    std::fs::create_dir_all(&repo_a).expect("repo a");
    let pg_path_a = synthetic_pgdata(&root_a);
    let control_a = pg_control_from_path(&pg_path_a).expect("pg_control a");
    stanza_create_repo(
        STANZA,
        &control_a,
        "repo1",
        repo_a.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create a");
    let conf_a = write_conf(&root_a, &repo_a, &pg_path_a);

    let root_b = temp_root("prefer");
    let repo_b = root_b.join("repo");
    std::fs::create_dir_all(&repo_b).expect("repo b");
    let pg_path_b = synthetic_pgdata(&root_b);
    let control_b = pg_control_from_path(&pg_path_b).expect("pg_control b");
    stanza_create_repo(
        STANZA,
        &control_b,
        "repo1",
        repo_b.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create b");
    let conf_b = write_conf(&root_b, &repo_b, &pg_path_b);

    // ── baseline: no backup-standby ─────────────────────────────────────────────────────────────
    run_backup(&conf_a, &[]).expect("baseline full backup");
    let baseline = latest_manifest(&repo_a);
    assert!(
        baseline.data.backup_option_online,
        "baseline is an online backup"
    );
    assert_eq!(
        baseline
            .data
            .backup_option_standby
            .as_ref()
            .map(crate_types::variant::var_bool),
        Some(false),
        "the baseline records option-backup-standby=false"
    );
    let baseline_log = backup_log(&root_a);
    assert!(
        !baseline_log.contains("unable to find a standby"),
        "the baseline must not warn about a standby:\n{baseline_log}"
    );

    // ── prefer with no standby: warn, proceed from the primary, record option-standby=false ─────
    run_backup(&conf_b, &["--backup-standby=prefer"]).expect("prefer falls back to the primary");
    let prefer = latest_manifest(&repo_b);
    assert_eq!(
        prefer
            .data
            .backup_option_standby
            .as_ref()
            .map(crate_types::variant::var_bool),
        Some(false),
        "a backup that fell back to the primary records option-backup-standby=false"
    );
    let prefer_log = backup_log(&root_b);
    assert!(
        prefer_log
            .contains("unable to find a standby to perform the backup, using primary instead"),
        "the prefer fallback must warn:\n{prefer_log}"
    );
    assert!(
        !prefer_log.contains("wait for replay on the standby"),
        "no standby means no replay wait:\n{prefer_log}"
    );

    // The fallback produced the same bytes as the baseline: the option changed nothing when no
    // standby could be found.
    assert_eq!(
        manifest_file_signatures(&prefer),
        manifest_file_signatures(&baseline),
        "prefer without a standby must produce the baseline's file set"
    );
    assert!(
        baseline.data.lsn_start.is_some(),
        "an online backup carries a start LSN"
    );
    assert!(
        prefer.data.lsn_start.is_some(),
        "the prefer fallback is still an online backup"
    );

    // ── y with no standby: refuse with upstream's message ───────────────────────────────────────
    let error = run_backup(&conf_a, &["--backup-standby=y"]).expect_err("y requires a standby");
    assert_eq!(
        error.error_type().ident,
        "DbConnectError",
        "upstream raises DbConnectError"
    );
    assert!(
        error
            .message()
            .contains("unable to find standby cluster - cannot proceed"),
        "unexpected message: {}",
        error.message()
    );
}
