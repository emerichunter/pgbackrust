//! Oracle differential: an encrypted backup written by PgBackRust must restore with the reference
//! binary, and the trees must match byte for byte.
//!
//! This is the decisive test for the encrypted write side: `backup.info` carries the manifest key,
//! the manifest carries the data-file key, and the reference binary resolves both. It needs a live
//! PostgreSQL cluster and takes minutes, so it is opt-in via `PGBR_ENCRYPTED_ORACLE=1` and skips
//! when the reference binary is absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::restore::restore_from_repo;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CIPHER_TYPE_AES_256_CBC;
use crate_info::info_backup::{info_backup_cipher_spec_manifest, info_backup_load_file};

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-65a32af7";
const STANZA: &str = "test";
const REPO_FORMAT: u32 = 6;
const CIPHER_PASS: &str = "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-backup-encrypted-oracle-{name}-{}-{}",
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

#[test]
fn oracle_restores_a_pgbackrust_encrypted_backup() {
    if std::env::var("PGBR_ENCRYPTED_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_ENCRYPTED_ORACLE=1 to run the encrypted oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_ENCRYPTED_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let pg = pgdata();
    assert!(
        !pg.is_empty() && Path::new(&pg).join("global/pg_control").exists(),
        "PGBR_ENCRYPTED_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    let root = temp_root("run");
    let repo = root.join("repo");
    let log = root.join("log");
    let oracle_dir = root.join("oracle");
    let our_dir = root.join("ours");
    for dir in [&repo, &log, &oracle_dir, &our_dir] {
        std::fs::create_dir_all(dir).expect("create test dir");
    }

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher {
            cipher_type: CIPHER_TYPE_AES_256_CBC,
            pass: CIPHER_PASS.to_string(),
        },
    )
    .expect("stanza-create");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={}\n\
             log-path={}\nlog-level-console=off\n\n[test]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            CIPHER_PASS,
            log.display(),
            pgdata(),
            pgport(),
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
    cmd_backup().expect("encrypted backup must succeed");

    let backup_root = repo.join("backup/test");
    let label = std::fs::read_link(backup_root.join("latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string();

    // ── reference binary restores our backup ────────────────────────────────
    let output = Command::new(ORACLE)
        .arg("--stanza")
        .arg(STANZA)
        .arg("--repo1-path")
        .arg(&repo)
        .arg("--repo1-cipher-type=aes-256-cbc")
        .arg("--pg1-path")
        .arg(&oracle_dir)
        .arg("--log-path")
        .arg(&log)
        .arg("--log-level-console=off")
        .arg("--type=none")
        .arg("--set")
        .arg(&label)
        .arg("--allow-root")
        .env("PGBACKREST_REPO1_CIPHER_PASS", CIPHER_PASS)
        .arg("restore")
        .output()
        .expect("run oracle restore");
    assert!(
        output.status.success(),
        "the oracle could not restore our encrypted backup:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // ── our restore of the same backup ──────────────────────────────────────
    let info = info_backup_load_file(
        backup_root.join("backup.info").to_str().unwrap(),
        Some(CIPHER_PASS.as_bytes()),
    )
    .expect("load backup.info");
    let manifest_key = info_backup_cipher_spec_manifest(&info, &label).expect("manifest set key");

    restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        &label,
        our_dir.to_str().unwrap(),
        &manifest_key,
    )
    .expect("our restore");

    // ── the trees must match ────────────────────────────────────────────────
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
        "the oracle and PgBackRust restored different trees:\n{}",
        String::from_utf8_lossy(&diff.stdout)
    );
}
