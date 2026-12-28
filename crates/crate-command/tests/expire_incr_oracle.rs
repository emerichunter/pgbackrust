//! Oracle differential for incremental retention (`expireIncrBackup`, `expire.c`).
//!
//! Incremental retention is a *deletion* policy: the risk is not that we expire the wrong backup
//! silently but that the backups we keep are no longer restorable because a full or differential
//! they depend on was taken away with them. So this test builds a real full -> diff -> incremental
//! chain, runs `expire` with `--repo1-retention-incr-type=diff --repo1-retention-incr=1` (which
//! expires the incremental), and then proves the surviving backups are still usable:
//!
//! 1. the **reference binary restores every survivor** of our repository, and
//! 2. **we restore every survivor** of the reference binary's repository,
//!
//! and the two binaries leave the same backup labels behind. A test that only compared the
//! `backup.info` after expire would pass even if the retained backups had lost their data.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or the seed cluster is
//! absent. The oracle is built from the synced tip and carries `repo-retention-incr`; if a stale
//! oracle does not, the expire run fails and this test fails rather than skipping.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::expire::cmd_expire;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CipherSpec;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;
const SYNTHETIC: &str = "base/1/2100001";
/// A second relation added between backups so a diff/incr always has something to copy.
const EXTRA: &str = "base/1/2100002";
const SYNTHETIC_LEN: usize = 64 * 1024;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-expire-incr-oracle-{name}-{}-{}",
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

fn write_conf(root: &Path, who: &str, repo: &Path, pg: &Path) -> PathBuf {
    let log = root.join(who).join("log");
    std::fs::create_dir_all(&log).expect("create log dir");
    let conf = root.join(format!("{who}.conf"));
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\
             log-level-file=detail\nprocess-max=1\n\n[{STANZA}]\npg1-path={}\n",
            repo.display(),
            log.display(),
            pg.display(),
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

/// A backup label has one-second resolution and must be strictly later than the previous one.
fn label_tick() {
    std::thread::sleep(std::time::Duration::from_millis(1100));
}

fn our_backup(conf: &Path, backup_type: &str) {
    label_tick();
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        format!("--type={backup_type}"),
        "--no-online".to_string(),
        "--force".to_string(),
    ];
    crate_config::load::cfg_load(&args);
    cmd_backup().expect("our backup must succeed");
}

fn oracle_backup(conf: &Path, backup_type: &str) {
    label_tick();
    oracle(
        conf,
        &[
            "backup",
            &format!("--type={backup_type}"),
            "--no-online",
            "--force",
        ],
    );
}

fn our_expire(conf: &Path, extra: &[&str]) {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "expire".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    crate_config::load::cfg_load(&args);
    cmd_expire().expect("our expire must succeed");
}

fn oracle_expire(conf: &Path, extra: &[&str]) {
    let mut args = vec!["expire".to_string()];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    oracle(conf, &refs);
}

fn labels(repo: &Path) -> Vec<std::string::String> {
    let path = repo.join(format!("backup/{STANZA}/backup.info"));
    let info = crate_info::info_backup::info_backup_load_file(path.to_str().unwrap(), None)
        .expect("load backup.info");
    (0..info.backup_data_total())
        .map(|idx| info.backup_data(idx as u32).backup_label.log_text())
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

/// Write a deterministic relation.
fn write_synthetic(path: &Path, len: usize, seed: u64) {
    let mut data = vec![0u8; len];
    let mut x = seed | 1;
    for byte in data.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = if (x >> 24) < 240 {
            0x41
        } else {
            (x >> 24) as u8
        };
    }
    std::fs::write(path, &data).expect("write synthetic file");
}

/// A minimal offline data directory: the seed cluster's control file and `PG_VERSION` plus a
/// deterministic relation.
fn minimal_pg(root: &Path, seed: &str) -> PathBuf {
    let pg = root.join("pg");
    std::fs::create_dir_all(pg.join("global")).expect("create pg global");
    std::fs::create_dir_all(pg.join("base/1")).expect("create pg base");
    std::fs::copy(
        PathBuf::from(seed).join("PG_VERSION"),
        pg.join("PG_VERSION"),
    )
    .expect("copy PG_VERSION");
    std::fs::copy(
        PathBuf::from(seed).join("global/pg_control"),
        pg.join("global/pg_control"),
    )
    .expect("copy pg_control");
    write_synthetic(&pg.join(SYNTHETIC), SYNTHETIC_LEN, 0x5eed_1234);
    pg
}

/// Take the full -> diff -> incremental chain plus a second full on `conf`.
///
/// The synthetic relation is left untouched so every survivor restores it to the same bytes; a
/// second relation is written and then extended between backups so the reference binary accepts
/// the diff and incremental (it refuses a backup with no file changes).
fn take_chain(backup: &dyn Fn(&Path, &str), conf: &Path, pg: &Path) {
    backup(conf, "full");
    write_synthetic(&pg.join(EXTRA), 1024, 0x1234_5678);
    backup(conf, "diff");
    write_synthetic(&pg.join(EXTRA), 2048, 0x1234_5678);
    backup(conf, "incr");
    backup(conf, "full");
}

#[test]
fn expire_incr_oracle_differential() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the incremental-retention oracle");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let seed = pgdata();
    assert!(
        !seed.is_empty() && Path::new(&seed).join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    let root = temp_root("chain");
    let pg = minimal_pg(&root, &seed);
    let control = pg_control_from_path(pg.to_str().unwrap()).expect("read pg_control");
    let source_bytes = std::fs::read(pg.join(SYNTHETIC)).expect("synthetic source");

    let retention = [
        "--repo1-retention-incr-type=diff",
        "--repo1-retention-incr=1",
    ];

    // ── our repository ────────────────────────────────────────────────────
    let our_repo = root.join("our-repo");
    std::fs::create_dir_all(&our_repo).expect("our repo dir");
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
    let our_conf = write_conf(&root, "ours", &our_repo, &pg);
    take_chain(
        &|conf, backup_type| our_backup(conf, backup_type),
        &our_conf,
        &pg,
    );

    let before = labels(&our_repo);
    assert_eq!(before.len(), 4, "the chain must have four backups");

    our_expire(&our_conf, &retention);
    let our_survivors = labels(&our_repo);
    assert_eq!(our_survivors.len(), 3, "the incremental must be expired");
    assert!(
        !our_survivors.iter().any(|label| label.ends_with('I')),
        "no incremental may survive: {our_survivors:?}"
    );

    // The reference binary restores every survivor of our repository.
    for label in &our_survivors {
        let dir = root.join(format!("oracle-of-our-{label}"));
        oracle_restore(&our_repo, &dir, label);
        assert_eq!(
            std::fs::read(dir.join(SYNTHETIC)).expect("oracle-restored synthetic"),
            source_bytes,
            "the reference binary must restore our survivor {label} byte for byte"
        );
    }

    // ── the reference repository ──────────────────────────────────────────
    let oracle_repo = root.join("oracle-repo");
    std::fs::create_dir_all(&oracle_repo).expect("oracle repo dir");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        oracle_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("oracle stanza-create");
    let oracle_conf = write_conf(&root, "oracle", &oracle_repo, &pg);
    take_chain(
        &|conf, backup_type| oracle_backup(conf, backup_type),
        &oracle_conf,
        &pg,
    );

    oracle_expire(&oracle_conf, &retention);
    let oracle_survivors = labels(&oracle_repo);
    // The labels differ because the two repositories were written at different times; the shape of
    // what survives must not.
    let shape = |labels: &[std::string::String]| -> Vec<char> {
        labels
            .iter()
            .map(|label| label.chars().last().expect("non-empty label"))
            .collect()
    };
    assert_eq!(
        shape(&our_survivors),
        shape(&oracle_survivors),
        "both binaries must retain the same backups: {our_survivors:?} vs {oracle_survivors:?}"
    );

    // We restore every survivor of the reference binary's repository.
    for label in &oracle_survivors {
        let dir = root.join(format!("ours-of-oracle-{label}"));
        our_restore(&oracle_repo, &dir, label);
        assert_eq!(
            std::fs::read(dir.join(SYNTHETIC)).expect("our-restored synthetic"),
            source_bytes,
            "we must restore the reference binary's survivor {label} byte for byte"
        );
    }
}
