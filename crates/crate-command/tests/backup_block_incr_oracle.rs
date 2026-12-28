//! Oracle differential for the block-incremental (`--repo-block`) write path.
//!
//! `--repo-block` requires `--repo-bundle`, so this exercises the `bundleRaw` form: a
//! block-incremental file above `repo-bundle-limit` is stored on its own `.pgbi` path and a smaller
//! one inside a bundle, raw. The decisive check is the cross restore:
//!
//! 1. Each binary takes an offline block-incremental full backup of the same synthetic tree.
//! 2. Each binary restores the **other's** backup and both restores are compared to each other
//!    (`diff -r`). A block map whose offsets, checksums or references are wrong reconstructs a
//!    different file or fails outright, so this is the check the manifest cannot fake.
//!
//! The synthetic files are deterministic and live in the PostgreSQL data directory, so the same
//! bytes are backed up by both binaries.
//!
//! Opt in with `PGBR_VERIFY_ORACLE=1`; skipped when the reference binary or the data directory is
//! absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CipherSpec;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-block-incr-oracle-{name}-{}-{}",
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

fn pgdata_port(dir: &str) -> u16 {
    std::fs::read_to_string(format!("{dir}/postmaster.pid"))
        .ok()
        .and_then(|pid| pid.lines().nth(3).and_then(|p| p.trim().parse().ok()))
        .unwrap_or(5432)
}

fn write_conf(root: &Path, repo: &Path, log: &Path, live: &str, port: u16) -> PathBuf {
    std::fs::create_dir_all(log).expect("create log dir");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=off\n\n[{STANZA}]\npg1-path={live}\npg1-port={port}\n",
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

/// Our equivalent of the oracle backup command: offline block-incremental full.
fn our_backup(conf: &Path) {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-online".to_string(),
        "--force".to_string(),
        "--repo1-bundle=y".to_string(),
        "--repo1-block=y".to_string(),
    ];
    crate_config::load::cfg_load(&args);
    cmd_backup().expect("our block-incremental backup must succeed");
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

#[test]
fn block_incremental_differential_against_the_oracle() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!(
            "skipping: set PGBR_VERIFY_ORACLE=1 to run the block-incremental oracle differential"
        );
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let live = pgdata();
    assert!(
        !live.is_empty() && Path::new(&live).join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );
    let port = pgdata_port(&live);

    let root = temp_root("diff");
    let oracle_repo = root.join("oracle-repo");
    let our_repo = root.join("our-repo");

    // A deterministic tree both binaries back up: one file above repo-bundle-limit (standalone
    // `.pgbi`) and one small enough to be bundled raw.
    let large = PathBuf::from(&live).join("base/1/2000001");
    let small = PathBuf::from(&live).join("base/1/2000002");
    for (path, len, seed) in [
        (&large, 4 * 1024 * 1024usize, 0x1234_5678u64),
        (&small, 64 * 1024, 0x9abc_def0),
    ] {
        let mut data = vec![0u8; len];
        let mut x = seed | 1;
        for byte in data.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = (x >> 24) as u8;
        }
        std::fs::write(path, &data).expect("write synthetic file");
    }

    // ── each binary writes an offline block-incremental full backup ─────
    let control = pg_control_from_path(&live).expect("read pg_control");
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
    .expect("stanza-create");
    let oracle_conf = write_conf(&root, &oracle_repo, &root.join("oracle-log"), &live, port);
    oracle(
        &oracle_conf,
        &[
            "backup",
            "--type=full",
            "--no-online",
            "--force",
            "--repo1-bundle=y",
            "--repo1-block=y",
        ],
    );
    let oracle_label = std::fs::read_link(oracle_repo.join(format!("backup/{STANZA}/latest")))
        .expect("oracle latest")
        .to_string_lossy()
        .to_string();

    let our_conf = write_conf(&root, &our_repo, &root.join("our-log"), &live, port);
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
    our_backup(&our_conf);
    let our_label = std::fs::read_link(our_repo.join(format!("backup/{STANZA}/latest")))
        .expect("our latest")
        .to_string_lossy()
        .to_string();

    // ── both binaries must restore each other's block-incremental backup ─
    // Each pair restores the *same* backup with both readers: the reference binary reconstructs
    // our `.pgbi` maps byte for byte (and we reconstruct its), which a wrong offset, checksum or
    // reference would break.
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

    // The restored synthetic files must be byte-identical to the source, which is what proves the
    // map reconstructs the right blocks rather than merely an internally consistent file.
    for name in ["2000001", "2000002"] {
        let restored = ours_of_ours.join(format!("base/1/{name}"));
        assert_eq!(
            std::fs::read(&restored).expect("restored synthetic file"),
            std::fs::read(PathBuf::from(&live).join(format!("base/1/{name}")))
                .expect("source synthetic file"),
            "{name} did not restore byte for byte"
        );
    }

    let _ = std::fs::remove_file(&large);
    let _ = std::fs::remove_file(&small);
    let _ = std::fs::remove_dir_all(&root);
}
