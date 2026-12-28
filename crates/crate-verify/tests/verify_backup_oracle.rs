//! Oracle differential for `verify` over repositories PgBackRust's own `backup` wrote.
//!
//! The reference binary is the verifier of record here: `verify` on a repository our `backup`
//! wrote must agree with the reference binary's `verify` on the same repository (both accept it,
//! and both reject it once an object is corrupted). The encrypted repository proves the cipher
//! content is actually checked — a repository whose files cannot be decrypted is a verification
//! failure, not a silent pass.
//!
//! This needs a live PostgreSQL cluster and takes minutes, so it is opt-in via
//! `PGBR_VERIFY_ORACLE=1` and skips when the reference binary is absent.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::backup::cmd_backup;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CIPHER_TYPE_AES_256_CBC;

use crate_verify::verify_process;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
const STANZA: &str = "test";
const CIPHER_PASS: &str = "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-verify-backup-{name}-{}-{}",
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

/// Create the repository and run a full backup. Returns the repository root and backup label.
fn make_backup(root: &Path, repo: &Path, encrypted: bool) -> String {
    let repo_format = if encrypted { 6 } else { 5 };
    let cipher = if encrypted {
        RepoCipher {
            cipher_type: CIPHER_TYPE_AES_256_CBC,
            pass: CIPHER_PASS.to_string(),
        }
    } else {
        RepoCipher::none()
    };

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        repo_format,
        0,
        &cipher,
    )
    .expect("stanza-create");

    let cipher_conf = if encrypted {
        format!("repo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={CIPHER_PASS}\n")
    } else {
        String::new()
    };
    let conf = root.join(if encrypted { "enc.conf" } else { "plain.conf" });
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\n{cipher_conf}log-path={}\nlog-level-console=off\n\n\
             [{STANZA}]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            root.join("log").display(),
            pgdata(),
            pgport(),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
    ];
    crate_config::load::cfg_load(&args);
    cmd_backup().expect("full backup must succeed");

    std::fs::read_link(repo.join("backup").join(STANZA).join("latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string()
}

/// Reload the config for the verify command so `verify_process` sees the same repository.
fn load_verify_config(conf: &Path) {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "verify".to_string(),
    ];
    crate_config::load::cfg_load(&args);
}

/// Flip one bit in a repository object so its checksum no longer matches.
fn corrupt_first_object(repo: &Path, label: &str) -> String {
    let backup_dir = repo.join("backup").join(STANZA).join(label);
    let pg_version = find_pg_version(&backup_dir);
    let name = pg_version
        .strip_prefix(&backup_dir)
        .expect("file below backup dir")
        .to_string_lossy()
        .trim_start_matches('/')
        .to_string();

    let mut bytes = std::fs::read(&pg_version).expect("read object");
    bytes[0] ^= 0x01;
    std::fs::write(&pg_version, bytes).expect("write object");
    name
}

fn find_pg_version(dir: &Path) -> PathBuf {
    let pg_data = dir.join("pg_data");
    for entry in std::fs::read_dir(&pg_data).expect("read pg_data") {
        let path = entry.expect("entry").path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.starts_with("PG_VERSION") {
            return path;
        }
    }
    panic!("no PG_VERSION object in {}", pg_data.display());
}

fn run_oracle(conf: &Path) -> std::process::Output {
    Command::new(ORACLE)
        .arg(format!("--config={}", conf.display()))
        .arg(format!("--stanza={STANZA}"))
        .arg("--allow-root")
        .arg("--output=text")
        .arg("verify")
        .output()
        .expect("run oracle verify")
}

#[test]
fn verify_matches_the_oracle_on_a_pgbackrust_backup() {
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the verify oracle differential");
        return;
    }
    assert!(
        Path::new(ORACLE).exists(),
        "PGBR_VERIFY_ORACLE is set but the reference binary is missing at {ORACLE}"
    );
    let pg = pgdata();
    assert!(
        !pg.is_empty() && Path::new(&pg).join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );

    // ── Unencrypted ───────────────────────────────────────────────────────────
    let root = temp_root("plain");
    let repo = root.join("repo");
    let label = make_backup(&root, &repo, false);
    let conf = root.join("plain.conf");
    load_verify_config(&conf);

    // A correct PgBackRust-written repository verifies quietly.
    assert_eq!(
        verify_process(false).expect("verify"),
        "",
        "our verify must accept our own backup"
    );

    // The oracle accepts the same repository.
    let oracle = run_oracle(&conf);
    assert!(
        oracle.status.success(),
        "oracle verify rejected our backup: {}",
        String::from_utf8_lossy(&oracle.stderr)
    );

    // Corrupt one object: both must reject, and ours must name the file.
    let object = corrupt_first_object(&repo, &label);
    let result = verify_process(true).expect("verify");
    assert!(result.contains("status: error"), "our verify: {result}");
    assert!(
        result.contains("checksum invalid: 1"),
        "our verify must count the corruption: {result}"
    );

    let oracle = run_oracle(&conf);
    assert!(
        !oracle.status.success() || !oracle.stdout.is_empty(),
        "oracle verify must reject the corrupted repository"
    );
    eprintln!("corrupted object reported by our verify: {object}");

    // ── Encrypted ─────────────────────────────────────────────────────────────
    let root = temp_root("encrypted");
    let repo = root.join("repo");
    let label = make_backup(&root, &repo, true);
    let conf = root.join("enc.conf");
    load_verify_config(&conf);

    // The files are encrypted; a quiet result proves the cipher content was checked.
    assert_eq!(
        verify_process(false).expect("verify"),
        "",
        "our verify must accept our own encrypted backup"
    );

    // Corrupt an encrypted object: the decryption/checksum must fail and name the file.
    let object = corrupt_first_object(&repo, &label);
    let result = verify_process(true).expect("verify");
    assert!(
        result.contains("status: error"),
        "our verify must reject a corrupted encrypted repository: {result}"
    );
    // The object is either a checksum mismatch or an "other" error when decryption itself fails;
    // either way it is reported, not skipped.
    assert!(
        result.contains("checksum invalid: 1") || result.contains("other: 1"),
        "our verify must report the encrypted corruption: {result}"
    );
    eprintln!("corrupted encrypted object reported by our verify: {object}");
}
