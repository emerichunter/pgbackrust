//! `stanza-delete` and `stanza-upgrade` (`src/command/stanza/delete.c`, `upgrade.c`).
//!
//! These drive the real command entry points with a loaded configuration, so the option reads the
//! commands make (`--force`, `--repo-format`, `repo-cipher-*`, `pg1-path`) are exercised rather
//! than only the per-repository helpers. The configuration is a process-wide singleton, so every
//! test that loads one holds [`TEST_LOCK`].
//!
//! The delete cases assert the on-disk surface (info files, `.copy`, directories, stop file) and
//! prove a second stanza survives. The upgrade cases move a stanza's info files to the current
//! database, rotate the archive key at the format-6 migration, repair an interrupted upgrade, and
//! refuse a downgrade. Two cases ask the reference binary to read our repository afterwards.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use crate_command::stanza::{
    RepoCipher, cmd_stanza_create, cmd_stanza_delete, cmd_stanza_upgrade, stanza_create_repo,
};
use crate_config::load::cfg_load;
use crate_crypto::hash::{HASH_TYPE_SHA1, HASH_TYPE_SHA256};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_error::error_type;
use crate_format::cipher_spec_map::{CIPHER_SPEC_MAP_ID_DEFAULT, cipher_spec_map_size};
use crate_info::info_archive::{info_archive_load_file, info_archive_save_file};
use crate_info::info_backup::{info_backup_load_file, info_backup_save_file};

const STANZA: &str = "test";
const OTHER_STANZA: &str = "other";
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";

/// Serialises the tests that publish a global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-stanza-du-{name}-{}-{}",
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

/// A configuration with a repo, log and lock path under `root` and the stanza sections named.
fn write_conf(root: &Path, stanzas: &[&str], global_extra: &str) -> PathBuf {
    let conf = root.join("pgbackrest.conf");
    let mut sections = std::string::String::new();
    for stanza in stanzas {
        sections.push_str(&format!(
            "\n[{stanza}]\npg1-path={}\npg1-port={}\n",
            pgdata(),
            pgport()
        ));
    }

    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlock-path={}\n\
             log-level-console=off\nlog-level-file=off\nlog-level-stderr=off\n{global_extra}\n{sections}",
            root.join("repo").display(),
            root.join("log").display(),
            root.join("lock").display(),
        ),
    )
    .expect("write config");
    conf
}

fn create_dirs(root: &Path) {
    std::fs::create_dir_all(root.join("repo")).expect("repo dir");
    std::fs::create_dir_all(root.join("log")).expect("log dir");
    std::fs::create_dir_all(root.join("lock")).expect("lock dir");
}

/// Load `command` with the configuration and extra arguments (before the command name).
fn load(_root: &Path, conf: &Path, command: &str, extra: &[&str]) {
    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    args.push(command.to_string());
    cfg_load(&args);
}

fn stanza_path(root: &Path, kind: &str, stanza: &str, name: &str) -> PathBuf {
    root.join("repo").join(kind).join(stanza).join(name)
}

fn stop_file(root: &Path, stanza: &str) -> PathBuf {
    root.join("lock").join(format!("{stanza}.stop"))
}

/// Build a stanza (with a valid info pair for the current cluster) directly through the helper.
fn create_stanza(root: &Path, stanza: &str, cipher: &RepoCipher) {
    let control = crate_command::stanza::pg_control_from_path(&pgdata()).expect("read pg_control");
    let repo = root.join("repo");
    stanza_create_repo(
        stanza,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        5,
        0,
        cipher,
    )
    .expect("stanza-create");
}

fn current_control() -> crate_postgres::control::PgControl {
    crate_command::stanza::pg_control_from_path(&pgdata()).expect("read pg_control")
}

// ── stanza-delete ─────────────────────────────────────────────────────────────────────────────────

/// With content in either directory the stop file is required, and `--force` does not bypass it.
#[test]
fn delete_requires_stop_file_even_with_force() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("del-stop");
    create_dirs(&root);
    std::fs::create_dir_all(stanza_path(&root, "archive", STANZA, "")).expect("archive dir");
    std::fs::write(stanza_path(&root, "archive", STANZA, "archive.info"), b"x")
        .expect("archive info");

    let conf = write_conf(&root, &[STANZA], "");
    load(&root, &conf, "stanza-delete", &["--stanza=test"]);
    let error = cmd_stanza_delete().expect_err("content without a stop file must fail");
    assert_eq!(error.error_type(), error_type("file-missing"));
    assert_eq!(
        error.message(),
        "stop file does not exist for stanza 'test'\n\
         HINT: has the pgbackrest stop command been run on this server for this stanza?"
    );

    // --force must not bypass the stop-file requirement.
    load(&root, &conf, "stanza-delete", &["--stanza=test", "--force"]);
    let error = cmd_stanza_delete().expect_err("--force must not bypass the stop file");
    assert_eq!(error.error_type(), error_type("file-missing"));
}

/// With a stop file and `postmaster.pid` present the delete is refused, then `--force` succeeds.
#[test]
fn delete_errors_when_postgres_running_then_force_succeeds() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("del-pg");
    create_dirs(&root);
    std::fs::create_dir_all(stanza_path(&root, "backup", STANZA, "")).expect("backup dir");
    std::fs::write(stanza_path(&root, "backup", STANZA, "backup.info"), b"x").expect("backup info");
    std::fs::write(stop_file(&root, STANZA), b"").expect("stop file");

    // The default pg path is the frozen cluster, which has a postmaster.pid.
    if !Path::new(&pgdata()).join("postmaster.pid").exists() {
        std::fs::write(Path::new(&pgdata()).join("postmaster.pid"), b"1\n").expect("pg pid");
    }

    let conf = write_conf(&root, &[STANZA], "");
    load(&root, &conf, "stanza-delete", &["--stanza=test"]);
    let error = cmd_stanza_delete().expect_err("postmaster.pid must refuse the delete");
    assert_eq!(error.error_type(), error_type("pg-running"));
    assert_eq!(
        error.message(),
        "postmaster.pid exists - looks like PostgreSQL is running. \
         To delete stanza 'test' on repo1, shut down PostgreSQL for stanza 'test' and try again, or use --force."
    );

    load(&root, &conf, "stanza-delete", &["--stanza=test", "--force"]);
    cmd_stanza_delete().expect("--force must delete while postmaster.pid exists");
    assert!(
        !stanza_path(&root, "backup", STANZA, "").exists(),
        "the stanza backup path must be gone after --force"
    );
}

/// An empty stanza is not an error and nothing is removed that was not asked for.
#[test]
fn delete_empty_stanza_is_not_an_error() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("del-empty");
    create_dirs(&root);
    std::fs::create_dir_all(stanza_path(&root, "archive", STANZA, "")).expect("archive dir");
    std::fs::create_dir_all(stanza_path(&root, "backup", STANZA, "")).expect("backup dir");

    let conf = write_conf(&root, &[STANZA], "");
    load(&root, &conf, "stanza-delete", &["--stanza=test"]);
    cmd_stanza_delete().expect("an empty stanza must not be an error");

    assert!(!stanza_path(&root, "archive", STANZA, "").exists());
    assert!(!stanza_path(&root, "backup", STANZA, "").exists());
}

/// The removed surface: both info files and their `.copy`, both directories and the stop file.
#[test]
fn delete_removes_exactly_the_stanza_surface() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("del-surface");
    create_dirs(&root);
    std::fs::create_dir_all(stanza_path(&root, "archive", STANZA, "")).expect("archive dir");
    std::fs::create_dir_all(stanza_path(&root, "backup", STANZA, "")).expect("backup dir");
    for (kind, info, extra) in [
        ("archive", "archive.info", "archive.info.copy"),
        ("backup", "backup.info", "backup.info.copy"),
    ] {
        std::fs::write(stanza_path(&root, kind, STANZA, info), b"x").expect("info");
        std::fs::write(stanza_path(&root, kind, STANZA, extra), b"x").expect("copy");
    }
    std::fs::write(stop_file(&root, STANZA), b"").expect("stop file");

    let conf = write_conf(&root, &[STANZA], "");
    load(&root, &conf, "stanza-delete", &["--stanza=test", "--force"]);
    cmd_stanza_delete().expect("delete");

    for path in [
        stanza_path(&root, "archive", STANZA, ""),
        stanza_path(&root, "backup", STANZA, ""),
        stanza_path(&root, "archive", STANZA, "archive.info"),
        stanza_path(&root, "archive", STANZA, "archive.info.copy"),
        stanza_path(&root, "backup", STANZA, "backup.info"),
        stanza_path(&root, "backup", STANZA, "backup.info.copy"),
        stop_file(&root, STANZA),
    ] {
        assert!(!path.exists(), "{} must be removed", path.display());
    }
}

/// Deleting one stanza must not touch a second stanza, and the repository stays readable.
#[test]
fn delete_leaves_other_stanza_readable_by_oracle() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("del-other");
    create_dirs(&root);
    create_stanza(&root, STANZA, &RepoCipher::none());
    create_stanza(&root, OTHER_STANZA, &RepoCipher::none());
    std::fs::write(stop_file(&root, STANZA), b"").expect("stop file");

    // A foreign path outside the stanza that must survive every removal.
    std::fs::write(root.join("repo/foreign.txt"), b"keep").expect("foreign file");

    let conf = write_conf(&root, &[STANZA, OTHER_STANZA], "");
    load(&root, &conf, "stanza-delete", &["--stanza=test", "--force"]);
    cmd_stanza_delete().expect("delete one stanza");

    assert!(
        stanza_path(&root, "archive", OTHER_STANZA, "archive.info").exists(),
        "the other stanza must survive"
    );
    assert!(
        stanza_path(&root, "backup", OTHER_STANZA, "backup.info").exists(),
        "the other stanza must survive"
    );
    assert!(
        root.join("repo/foreign.txt").exists(),
        "foreign path survives"
    );

    if Path::new(ORACLE).exists() {
        let output = std::process::Command::new(ORACLE)
            .args([
                format!("--config={}", conf.display()),
                format!("--stanza={OTHER_STANZA}"),
                "--allow-root".to_string(),
                "info".to_string(),
            ])
            .output()
            .expect("run oracle info");
        assert!(
            output.status.success(),
            "the oracle must still read the surviving stanza: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

// ── stanza-upgrade ────────────────────────────────────────────────────────────────────────────────

/// A version/system-id change updates both info files; an unchanged control file is a no-op.
#[test]
fn upgrade_brings_info_files_to_the_current_database() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("upg-version");
    create_dirs(&root);
    create_stanza(&root, STANZA, &RepoCipher::none());

    let conf = write_conf(&root, &[STANZA], "");
    let none = CipherSpec::none();

    // Put both info files at an older database identity.
    let archive_path = stanza_path(&root, "archive", STANZA, "archive.info");
    let backup_path = stanza_path(&root, "backup", STANZA, "backup.info");
    let mut archive =
        info_archive_load_file(archive_path.to_str().unwrap(), None).expect("archive");
    let mut backup = info_backup_load_file(backup_path.to_str().unwrap(), None).expect("backup");
    archive.pg_set(10, 1);
    backup.set_pg(10, 1, 201707211);
    info_archive_save_file(&archive, archive_path.to_str().unwrap(), &none)
        .expect("save stale archive");
    info_backup_save_file(&mut backup, backup_path.to_str().unwrap(), &none)
        .expect("save stale backup");

    // The current cluster identity the upgrade must write.
    let control = current_control();

    load(
        &root,
        &conf,
        "stanza-upgrade",
        &["--stanza=test", "--no-online"],
    );
    cmd_stanza_upgrade().expect("upgrade");

    let archive = info_archive_load_file(archive_path.to_str().unwrap(), None).expect("archive");
    let backup = info_backup_load_file(backup_path.to_str().unwrap(), None).expect("backup");
    assert_eq!(archive.current_data().version, control.version);
    assert_eq!(archive.current_data().system_id, control.system_id);
    assert_eq!(backup.current_pg_data().version, control.version);
    assert_eq!(backup.current_pg_data().system_id, control.system_id);

    // A second run must be a no-op: the files are unchanged and no error is raised.
    let before = std::fs::read(&archive_path).expect("read archive");
    let before_backup = std::fs::read(&backup_path).expect("read backup");
    load(
        &root,
        &conf,
        "stanza-upgrade",
        &["--stanza=test", "--no-online"],
    );
    cmd_stanza_upgrade().expect("second upgrade");
    assert_eq!(std::fs::read(&archive_path).expect("read archive"), before);
    assert_eq!(
        std::fs::read(&backup_path).expect("read backup"),
        before_backup
    );
}

/// The format move to 6 keeps the existing key as id 0 and adds the rotated WAL key at id 1.
#[test]
fn upgrade_to_format_6_rotates_the_key() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("upg-format6");
    create_dirs(&root);

    // An encrypted stanza created at the pre-6 format.
    create_stanza(
        &root,
        STANZA,
        &RepoCipher {
            cipher_type: CIPHER_TYPE_AES_256_CBC,
            pass: "12345678".to_string(),
        },
    );

    let conf = write_conf(
        &root,
        &[STANZA],
        "repo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass=12345678",
    );

    // The stanza starts at the default format.
    let archive_path = stanza_path(&root, "archive", STANZA, "archive.info");
    let archive = info_archive_load_file(archive_path.to_str().unwrap(), Some(b"12345678"))
        .expect("archive before");
    assert_eq!(archive.format, 5, "pre-upgrade format");
    assert_eq!(cipher_spec_map_size(&archive.cipher_spec_map), 1);

    load(
        &root,
        &conf,
        "stanza-upgrade",
        &["--stanza=test", "--no-online", "--repo1-format=6"],
    );
    cmd_stanza_upgrade().expect("upgrade to format 6");

    let archive = info_archive_load_file(archive_path.to_str().unwrap(), Some(b"12345678"))
        .expect("archive after");
    assert_eq!(archive.format, 6);
    assert_eq!(
        cipher_spec_map_size(&archive.cipher_spec_map),
        2,
        "migrated + new key"
    );

    // The migrated key derives with sha1 (the format-5 digest) and stays at id 0; the new key is
    // current at id 1 and derives with sha256.
    let migrated = archive
        .cipher_spec_map
        .get(CIPHER_SPEC_MAP_ID_DEFAULT)
        .expect("migrated key");
    assert_eq!(migrated.digest(), HASH_TYPE_SHA1);
    let new_key = archive.cipher_spec_map.get("1").expect("new key");
    assert_eq!(new_key.digest(), HASH_TYPE_SHA256);
    assert_eq!(archive.cipher_spec_map.id_current(), Some("1"));
}

/// An interrupted upgrade (the two files at different formats) is repaired.
#[test]
fn upgrade_repairs_an_interrupted_format_mismatch() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("upg-interrupted");
    create_dirs(&root);
    create_stanza(&root, STANZA, &RepoCipher::none());

    let conf = write_conf(&root, &[STANZA], "");
    let none = CipherSpec::none();
    let archive_path = stanza_path(&root, "archive", STANZA, "archive.info");
    let backup_path = stanza_path(&root, "backup", STANZA, "backup.info");

    // archive at 6, backup still at 5.
    let mut archive =
        info_archive_load_file(archive_path.to_str().unwrap(), None).expect("archive");
    archive.format_set(6);
    info_archive_save_file(&archive, archive_path.to_str().unwrap(), &none).expect("save archive");
    let backup = info_backup_load_file(backup_path.to_str().unwrap(), None).expect("backup");
    assert_eq!(backup.format, 5);

    load(
        &root,
        &conf,
        "stanza-upgrade",
        &["--stanza=test", "--no-online"],
    );
    cmd_stanza_upgrade().expect("repair interrupted upgrade");

    let backup = info_backup_load_file(backup_path.to_str().unwrap(), None).expect("backup after");
    assert_eq!(backup.format, 6, "lagging file brought forward");
    let archive =
        info_archive_load_file(archive_path.to_str().unwrap(), None).expect("archive after");
    assert_eq!(archive.format, 6);
}

/// A requested format below the current one is refused with the exact message.
#[test]
fn upgrade_refuses_to_downgrade() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("upg-downgrade");
    create_dirs(&root);
    create_stanza(&root, STANZA, &RepoCipher::none());

    let conf = write_conf(&root, &[STANZA], "");
    let none = CipherSpec::none();
    let archive_path = stanza_path(&root, "archive", STANZA, "archive.info");
    let backup_path = stanza_path(&root, "backup", STANZA, "backup.info");
    let mut archive =
        info_archive_load_file(archive_path.to_str().unwrap(), None).expect("archive");
    archive.format_set(6);
    info_archive_save_file(&archive, archive_path.to_str().unwrap(), &none).expect("save archive");
    let mut backup = info_backup_load_file(backup_path.to_str().unwrap(), None).expect("backup");
    backup.format_set(6);
    info_backup_save_file(&mut backup, backup_path.to_str().unwrap(), &none).expect("save backup");

    load(
        &root,
        &conf,
        "stanza-upgrade",
        &["--stanza=test", "--no-online", "--repo1-format=5"],
    );
    let error = cmd_stanza_upgrade().expect_err("downgrade must fail");
    assert_eq!(error.error_type(), error_type("format"));
    assert_eq!(
        error.message(),
        "unable to downgrade repository format from 6 to 5\n\
         HINT: backups and archives already written at format 6 would not be readable by a version that only supports format 5."
    );
}

/// A repository upgraded by us is read by the reference binary (`info` and `verify`).
#[test]
fn upgrade_repository_is_readable_by_oracle() {
    if require_pgdata().is_none() {
        return;
    }
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let _guard = lock();
    let root = temp_root("upg-oracle");
    create_dirs(&root);
    create_stanza(&root, STANZA, &RepoCipher::none());

    let conf = write_conf(&root, &[STANZA], "");
    let none = CipherSpec::none();
    let archive_path = stanza_path(&root, "archive", STANZA, "archive.info");
    let backup_path = stanza_path(&root, "backup", STANZA, "backup.info");
    let mut archive =
        info_archive_load_file(archive_path.to_str().unwrap(), None).expect("archive");
    let mut backup = info_backup_load_file(backup_path.to_str().unwrap(), None).expect("backup");
    archive.format_set(6);
    info_archive_save_file(&archive, archive_path.to_str().unwrap(), &none).expect("save archive");
    backup.format_set(6);
    info_backup_save_file(&mut backup, backup_path.to_str().unwrap(), &none).expect("save backup");

    load(
        &root,
        &conf,
        "stanza-upgrade",
        &["--stanza=test", "--no-online"],
    );
    cmd_stanza_upgrade().expect("upgrade");

    for command in ["info", "verify"] {
        let output = std::process::Command::new(ORACLE)
            .args([
                format!("--config={}", conf.display()),
                format!("--stanza={STANZA}"),
                "--allow-root".to_string(),
                command.to_string(),
            ])
            .output()
            .expect("run oracle");
        assert!(
            output.status.success(),
            "oracle {command} must read the upgraded repository: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// `cmd_stanza_create` is used by the setup helpers; this keeps the link explicit for the linter.
#[test]
fn create_helper_is_wired() {
    if require_pgdata().is_none() {
        return;
    }
    let _guard = lock();
    let root = temp_root("create-wired");
    create_dirs(&root);
    let conf = write_conf(&root, &[STANZA], "");
    load(
        &root,
        &conf,
        "stanza-create",
        &["--stanza=test", "--no-online"],
    );
    cmd_stanza_create().expect("stanza-create");
}
