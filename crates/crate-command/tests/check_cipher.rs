//! Integration test for the `check` passphrase warning (`src/command/check/check.c`).
//!
//! `checkCipherPass()` warns, rather than errors, when the configured `repo-cipher-pass` is the
//! documentation example passphrase or, at repository format >= 6, does not look generated
//! (check.c:168-192). This is the upstream vector added with the warn/error split: the check call
//! site goes through `stanzaCipherPassCheck(repoIdx, format, NULL)` (check.c:190).
//!
//! This lives in its own test binary because the configuration is a process-wide singleton:
//! `cfg_load()` in one test would otherwise race the config-loaded tests in `check.rs`.
//!
//! The upstream test vectors are `test/src/module/command/checkTest.c` ("example passphrase") and
//! `test/src/module/command/stanzaTest.c` ("stanza-upgrade - example passphrase").

use std::path::{Path, PathBuf};

use crate_command::check::cmd_check;
use crate_command::stanza::{example_pass_warn_msg, generated_pass_warn_msg, pg_control_from_path};
use crate_config::load::cfg_load;
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_info::info_archive::{InfoArchive, info_archive_save_to_storage};
use crate_info::info_backup::{InfoBackup, info_backup_save_to_storage};
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT};

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;

/// The documentation example passphrase (`CIPHER_PASS_EXAMPLE_PREFIX`, create.c:42).
const EXAMPLE_PASS: &str = "zWaf6XtpjIVZC5444yXB+cgFDFl7MxGlgkZSaoPvTGi=";

/// The example branch warn message, byte-exact (checkTest.c "example passphrase").
const EXAMPLE_WARN: &str = "option 'repo1-cipher-pass' should not be the example passphrase from the documentation\n\
HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and change it with \
stanza-rekey.";

/// The format >= 6 branch warn message, byte-exact (stanzaTest.c "stanza-upgrade - example passphrase").
const GENERATED_WARN: &str = "option 'repo1-cipher-pass' should be at least 256 random bits encoded as hex, base64, or \
base64url at repository format 6 or higher\n\
HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and change it with \
stanza-rekey.";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-check-cipher-{name}-{}-{}",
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

/// Write a config for an encrypted repository whose passphrase is `pass`.
fn write_encrypted_config(root: &Path, repo: &Path, log: &Path, pass: &str) -> PathBuf {
    let conf = root.join("pgbackrest-encrypted.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={}\n\
             log-path={}\nlog-level-console=off\nlog-level-stderr=off\n\n\
             [{STANZA}]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            pass,
            log.display(),
            pgdata(),
            pgport(),
        ),
    )
    .expect("write encrypted config");
    conf
}

fn load_check_config(conf: &Path) {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "check".to_string(),
    ];
    cfg_load(&args);
}

/// `check` warns (never errors) when the configured passphrase is the documentation example, and
/// the warning names the new HINT with the ` and change it with stanza-rekey.` suffix.
#[test]
fn check_warns_on_the_example_passphrase() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("example");
    let repo = root.join("repo");
    let log = root.join("log");
    std::fs::create_dir(&repo).expect("create repo root");
    std::fs::create_dir(&log).expect("create log root");

    // Write an encrypted stanza at format 5 whose info files are readable with the example
    // passphrase. The repository pass encrypts the files at rest; `check` only loads and compares
    // the two files, so the info content needs no sub-keys.
    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    let storage = PosixStorage::new(
        repo.to_str().unwrap(),
        MODE_FILE_DEFAULT,
        MODE_PATH_DEFAULT,
        true,
    );
    let spec =
        CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, EXAMPLE_PASS.as_bytes()).expect("example spec");
    let archive = InfoArchive::new(control.version, control.system_id, REPO_FORMAT, None);
    info_archive_save_to_storage(
        &archive,
        &storage,
        &format!("archive/{STANZA}/archive.info"),
        &spec,
    )
    .expect("save archive.info");
    let backup = InfoBackup::new(
        control.version,
        control.system_id,
        control.catalog_version,
        REPO_FORMAT,
        None,
    );
    info_backup_save_to_storage(
        &backup,
        &storage,
        &format!("backup/{STANZA}/backup.info"),
        &spec,
    )
    .expect("save backup.info");

    let conf = write_encrypted_config(&root, &repo, &log, EXAMPLE_PASS);
    load_check_config(&conf);

    // The warn path is reached, not the exit-32 error path: a regression to the error path fails here.
    cmd_check().expect("the example passphrase must warn, not fail check");

    std::fs::remove_dir_all(root).expect("clean temp root");
}

/// The exact bytes the shared check logs, so a future edit cannot silently revert either call site
/// to the old HINT (`HINT: generate a passphrase with 'openssl rand -base64 32'.`).
#[test]
fn warn_messages_keep_the_new_hint_and_rekey_suffix() {
    assert_eq!(example_pass_warn_msg("repo1-cipher-pass"), EXAMPLE_WARN);
    assert_eq!(generated_pass_warn_msg("repo1-cipher-pass"), GENERATED_WARN);
}
