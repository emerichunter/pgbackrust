//! Integration tests for the `manifest` and `annotate` commands
//! (`src/command/manifest/manifest.c`, `src/command/annotate/annotate.c`).
//!
//! A repository is built by hand: `backup.info` is written through the real info writer and
//! `backup.manifest` is a committed fixture (`tests/fixtures/manifest-basic.manifest`). The
//! commands are then driven through the real config loader, and their output is compared to
//! committed golden files (`manifest-basic.txt` / `manifest-basic.json`) so a dropped or reordered
//! field fails the test.

use std::path::{Path, PathBuf};

use crate_command::annotate::cmd_annotate;
use crate_command::backup::cmd_backup;
use crate_command::block_map::{BlockMap, BlockMapItem, block_map_write};
use crate_command::manifest::{cmd_manifest, manifest_render};
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_config::load::cfg_load;
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_info::info_backup::{
    BackupType, InfoBackup, InfoBackupData, info_backup_load_file, info_backup_save_file,
};
use crate_io::IoWrite as _;
use crate_types::String as PgString;

const STANZA: &str = "test";
const LABEL: &str = "20240101-000000F";
const BLOCK_LABEL: &str = "20240101-010000F";
const PG_VERSION: u32 = 160000;
const PG_CATALOG_VERSION: u32 = 202307071;
const PG_SYSTEM_ID: u64 = 7_291_000_000_000_000_001;

const MANIFEST_FIXTURE: &str = include_str!("fixtures/manifest-basic.manifest");
const MANIFEST_TEXT: &str = include_str!("fixtures/manifest-basic.txt");
const MANIFEST_JSON: &str = include_str!("fixtures/manifest-basic.json");
const MANIFEST_BLOCK_FIXTURE: &str = include_str!("fixtures/manifest-block.manifest");
const MANIFEST_BLOCK_TEXT: &str = include_str!("fixtures/manifest-block.txt");
const MANIFEST_BLOCK_JSON: &str = include_str!("fixtures/manifest-block.json");

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-manifest-{name}-{}-{}",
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

fn backup_data(label: &str) -> InfoBackupData {
    InfoBackupData {
        backup_label: PgString::from_bytes(label.as_bytes()),
        backrest_format: 6,
        backrest_version: PgString::from_bytes(b"2.60.0"),
        backup_annotation: None,
        backup_archive_start: None,
        backup_archive_stop: None,
        backup_info_repo_size: 0,
        backup_info_repo_size_delta: 0,
        backup_info_repo_size_map: None,
        backup_info_repo_size_map_delta: None,
        backup_info_size: 65536,
        backup_info_size_delta: 65536,
        backup_lsn_start: None,
        backup_lsn_stop: None,
        backup_pg_id: 1,
        backup_prior: None,
        backup_reference: None,
        backup_timestamp_start: 1_704_067_200,
        backup_timestamp_stop: 1_704_070_800,
        backup_type: BackupType::Full,
        backup_error: Some(false),
        option_archive_check: false,
        option_archive_copy: false,
        option_backup_standby: false,
        option_checksum_page: false,
        option_compress: false,
        option_hardlink: false,
        option_online: false,
    }
}

/// Build `repo/backup/<stanza>` with a manifest for `LABEL` and a `backup.info` that lists it.
fn build_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    let stanza_dir = repo.join("backup").join(STANZA);
    let backup_dir = stanza_dir.join(LABEL);
    std::fs::create_dir_all(&backup_dir).expect("create backup dir");

    std::fs::write(backup_dir.join("backup.manifest"), MANIFEST_FIXTURE).expect("write manifest");

    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 6, None);
    info.data_add(&backup_data(LABEL));
    info_backup_save_file(
        &mut info,
        stanza_dir.join("backup.info").to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("save backup.info");

    repo
}

/// Build `repo/backup/<stanza>` with a manifest for `BLOCK_LABEL`, its block map and backup.info.
fn build_block_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    let stanza_dir = repo.join("backup").join(STANZA);
    let backup_dir = stanza_dir.join(BLOCK_LABEL);
    let map_dir = backup_dir.join("pg_data/base/1");
    std::fs::create_dir_all(&map_dir).expect("create map dir");

    std::fs::write(backup_dir.join("backup.manifest"), MANIFEST_BLOCK_FIXTURE)
        .expect("write block manifest");
    std::fs::write(map_dir.join("2.pgbi"), block_map_bytes()).expect("write block map");

    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 6, None);
    info.data_add(&backup_data(BLOCK_LABEL));
    info_backup_save_file(
        &mut info,
        stanza_dir.join("backup.info").to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("save backup.info");

    repo
}

/// The block map the fixture assumes: two super blocks of four 8KB blocks each, six-byte
/// checksums, all in reference 0.
fn block_map_bytes() -> Vec<u8> {
    let mut map = BlockMap::new();
    for block in 0..8u64 {
        map.add(BlockMapItem {
            reference: 0,
            super_block_size: 32768,
            bundle_id: 0,
            offset: (block / 4) * 32768,
            size: 32768,
            block,
            checksum: vec![block as u8; 6],
        });
    }

    let mut buffer = crate_io::Buffer::new(0);
    {
        let mut writer =
            crate_io::buffer_write::BufferWrite::new_open(&mut buffer).expect("open writer");
        block_map_write(&map, &mut writer, 8192, 6).expect("write block map");
        writer.close().expect("close writer");
    }

    let bytes = buffer.bytes().to_vec();
    assert_eq!(bytes.len(), 57, "fixture map size must match the manifest");
    bytes
}

/// Load the global config for one command.
fn load_config(repo: &Path, log: &Path, command: &str, extra: &[&str]) {
    let conf = log.parent().expect("log parent").join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-stderr=off\n",
            repo.display(),
            log.display(),
        ),
    )
    .expect("write config");

    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_string()));
    args.push(command.to_string());
    cfg_load(&args);
}

/// Serialise the tests: `cfg_load` publishes a process-global configuration.
fn config_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn log_dir(root: &Path) -> PathBuf {
    let log = root.join("log");
    std::fs::create_dir_all(&log).expect("log dir");
    log
}

/// The tail of every log file in `log`, so a failed differential says *why* it failed.
///
/// The oracle runs with `log-level-console=off`, so its stderr is empty and the useful message is
/// only in the stanza log. Printing it here is what turns "oracle manifest failed:" into a
/// diagnosable failure.
fn log_tail(log: &Path) -> String {
    let mut out = String::new();

    let entries = match std::fs::read_dir(log) {
        Ok(entries) => entries,
        Err(_) => return out,
    };

    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("log"))
        .collect();
    files.sort();

    for path in files {
        let data = match std::fs::read_to_string(&path) {
            Ok(data) => data,
            Err(_) => continue,
        };
        let tail: Vec<&str> = data.lines().rev().take(15).collect();
        out.push_str(&format!("--- {} (tail) ---\n", path.display()));
        for line in tail.iter().rev() {
            out.push_str(line);
            out.push('\n');
        }
    }

    out
}

/// The reference pgBackRest binary, if it is installed.
fn oracle() -> Option<&'static str> {
    let path = "/root/.hermes/tools/pgbackrest-oracle-65a32af7";
    if Path::new(path).exists() {
        Some(path)
    } else {
        None
    }
}

/// Run the reference binary's `manifest` command and return its stdout.
fn oracle_manifest(repo: &Path, log: &Path, set: &str, extra: &[&str]) -> String {
    let mut command = std::process::Command::new(oracle().expect("oracle present"));
    command
        .arg("--stanza=test")
        .arg(format!("--repo1-path={}", repo.display()))
        .arg(format!("--log-path={}", log.display()))
        .arg("--log-level-console=off")
        .arg("--allow-root")
        .arg(format!("--set={set}"))
        .arg("manifest")
        .args(extra);

    let output = command.output().expect("run oracle manifest");
    assert!(
        output.status.success(),
        "oracle manifest failed:\nstderr:\n{}\nstanza log:\n{}",
        String::from_utf8_lossy(&output.stderr),
        log_tail(log)
    );

    String::from_utf8(output.stdout).expect("oracle stdout is utf-8")
}

// ── manifest ────────────────────────────────────────────────────────────────────────────────────

#[test]
fn manifest_text_matches_the_fixture() {
    let _guard = config_lock();
    let root = temp_root("manifest-text");
    let repo = build_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "manifest",
        &["--set=20240101-000000F"],
    );

    assert_eq!(manifest_render().expect("render"), MANIFEST_TEXT);
}

/// `cmdManifest` writes the same rendering to stdout and returns `Ok`.
#[test]
fn cmd_manifest_writes_the_rendering() {
    let _guard = config_lock();
    let root = temp_root("manifest-cmd");
    let repo = build_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "manifest",
        &["--set=20240101-000000F"],
    );

    cmd_manifest().expect("cmd_manifest");
}

#[test]
fn manifest_json_matches_the_fixture() {
    let _guard = config_lock();
    let root = temp_root("manifest-json");
    let repo = build_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "manifest",
        &["--set=20240101-000000F", "--output=json"],
    );

    assert_eq!(manifest_render().expect("render"), MANIFEST_JSON);
}

#[test]
fn manifest_latest_selects_the_newest_set() {
    let _guard = config_lock();
    let root = temp_root("manifest-latest");
    let repo = build_repo(&root);
    load_config(&repo, &log_dir(&root), "manifest", &[]);

    assert_eq!(manifest_render().expect("render"), MANIFEST_TEXT);
}

#[test]
fn manifest_missing_set_errors() {
    let _guard = config_lock();
    let root = temp_root("manifest-missing");
    let repo = root.join("repo");
    let stanza_dir = repo.join("backup").join(STANZA);
    std::fs::create_dir_all(&stanza_dir).expect("create stanza dir");

    // A stanza with an empty backup.info: `latest` must report that no set exists.
    let mut info = InfoBackup::new(PG_VERSION, PG_SYSTEM_ID, PG_CATALOG_VERSION, 6, None);
    info_backup_save_file(
        &mut info,
        stanza_dir.join("backup.info").to_str().unwrap(),
        &CipherSpec::none(),
    )
    .expect("save empty backup.info");

    load_config(&repo, &log_dir(&root), "manifest", &[]);

    let error = manifest_render().expect_err("empty repository must not render");
    assert_eq!(error.name(), "backup-set-invalid");
    assert_eq!(error.message(), "no backup set found");
}

#[test]
fn manifest_invalid_set_errors() {
    let _guard = config_lock();
    let root = temp_root("manifest-invalid");
    let repo = build_repo(&root);
    load_config(&repo, &log_dir(&root), "manifest", &["--set=bogus"]);

    let error = manifest_render().expect_err("invalid set must not render");
    assert_eq!(error.name(), "backup-set-invalid");
    assert_eq!(error.message(), "backup set bogus is not valid");
}

#[test]
fn manifest_unreadable_repository_errors() {
    let _guard = config_lock();
    let root = temp_root("manifest-unreadable");
    let repo = root.join("repo");
    // No backup.info at all: the load must fail, not panic.
    std::fs::create_dir_all(&repo).expect("create repo");
    load_config(
        &repo,
        &log_dir(&root),
        "manifest",
        &["--set=20240101-000000F"],
    );

    let error = manifest_render().expect_err("missing backup.info must error");
    assert_eq!(error.name(), "file-missing");
    assert!(
        error.message().contains("backup.info"),
        "{}",
        error.message()
    );
}

#[test]
fn manifest_reference_filter_keeps_only_the_referenced_file() {
    let _guard = config_lock();
    let root = temp_root("manifest-reference");
    let repo = build_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "manifest",
        &["--set=20240101-000000F", "--reference=latest"],
    );

    // The full backup's only file has no reference, so `latest` keeps it.
    assert_eq!(manifest_render().expect("render"), MANIFEST_TEXT);
}

// ── manifest block delta ──────────────────────────────────────────────────────────────────────

#[test]
fn manifest_block_delta_text_matches_the_fixture() {
    let _guard = config_lock();
    let root = temp_root("manifest-block-text");
    let repo = build_block_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "manifest",
        &["--set=20240101-010000F", "--filter=pg_data/base/1/2"],
    );

    assert_eq!(manifest_render().expect("render"), MANIFEST_BLOCK_TEXT);
}

#[test]
fn manifest_block_delta_json_matches_the_fixture() {
    let _guard = config_lock();
    let root = temp_root("manifest-block-json");
    let repo = build_block_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "manifest",
        &[
            "--set=20240101-010000F",
            "--filter=pg_data/base/1/2",
            "--output=json",
        ],
    );

    assert_eq!(manifest_render().expect("render"), MANIFEST_BLOCK_JSON);
}

/// The decisive read-compatibility check: our rendering of a repository must be byte-identical to
/// the reference binary's on the same set. The oracle is optional (skipped when absent).
#[test]
fn manifest_matches_the_oracle() {
    let _guard = config_lock();
    let Some(_oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };

    let root = temp_root("manifest-oracle");
    let repo = build_repo(&root);
    let log = log_dir(&root);

    load_config(&repo, &log, "manifest", &["--set=20240101-000000F"]);
    let ours_text = manifest_render().expect("render text");
    assert_eq!(
        oracle_manifest(&repo, &log, "20240101-000000F", &[]),
        ours_text,
        "text output must match the oracle"
    );

    load_config(
        &repo,
        &log,
        "manifest",
        &["--set=20240101-000000F", "--output=json"],
    );
    let ours_json = manifest_render().expect("render json");
    assert_eq!(
        oracle_manifest(&repo, &log, "20240101-000000F", &["--output=json"]),
        ours_json,
        "json output must match the oracle"
    );
}

/// The same differential for the block delta path, which reads the stored block map.
#[test]
fn manifest_block_delta_matches_the_oracle() {
    let _guard = config_lock();
    let Some(_oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };

    let root = temp_root("manifest-block-oracle");
    let repo = build_block_repo(&root);
    let log = log_dir(&root);
    let filter = "--filter=pg_data/base/1/2";

    load_config(&repo, &log, "manifest", &["--set=20240101-010000F", filter]);
    assert_eq!(
        oracle_manifest(&repo, &log, "20240101-010000F", &[filter]),
        manifest_render().expect("render text"),
        "block delta text must match the oracle"
    );

    load_config(
        &repo,
        &log,
        "manifest",
        &["--set=20240101-010000F", filter, "--output=json"],
    );
    assert_eq!(
        oracle_manifest(&repo, &log, "20240101-010000F", &[filter, "--output=json"]),
        manifest_render().expect("render json"),
        "block delta json must match the oracle"
    );
}

// ── annotate ───────────────────────────────────────────────────────────────────────────────────

fn annotation(repo: &Path) -> Option<String> {
    let info = info_backup_load_file(
        repo.join("backup")
            .join(STANZA)
            .join("backup.info")
            .to_str()
            .unwrap(),
        None,
    )
    .expect("load backup.info");
    let data = info.backup_data(0);
    data.backup_annotation.as_ref().map(|variant| {
        let kv = crate_types::variant::var_kv(variant);
        let mut out = String::new();
        for key in kv.key_list() {
            let value = kv.get(key).expect("value present");
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(&format!("{}={}", key.log_text(), value.log_text()));
        }
        out
    })
}

/// After annotating, the reference binary must still load `backup.info` (a wrong checksum update
/// would surface as a checksum error) and render the repository.
#[test]
fn annotate_keeps_backup_info_readable_by_the_oracle() {
    let _guard = config_lock();
    let Some(_oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };

    let root = temp_root("annotate-oracle");
    let repo = build_repo(&root);
    let log = log_dir(&root);

    load_config(
        &repo,
        &log,
        "annotate",
        &["--set=20240101-000000F", "--annotation=key1=value1"],
    );
    cmd_annotate().expect("annotate");

    // The oracle loads the annotated backup.info and the manifest; a checksum mismatch would fail.
    let rendered = oracle_manifest(&repo, &log, "20240101-000000F", &[]);
    assert!(
        rendered.contains("label: 20240101-000000F"),
        "oracle must render the set after annotation:\n{rendered}"
    );
}

/// The annotate + oracle-verify pair: after this port's `backup` writes a repository and its
/// `annotate` rewrites the selected set's `backup.info`, the reference binary's `verify` must
/// accept the whole repository. A wrong checksum updated for the annotation would surface here as
/// a checksum error, so this is the write-compatibility proof for the round's second command.
///
/// Needs a live cluster (the frozen fixture) and the reference binary, so it is opt-in via
/// `PGBR_VERIFY_ORACLE=1`.
#[test]
fn annotate_then_oracle_verify() {
    let _guard = config_lock();
    if std::env::var("PGBR_VERIFY_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_VERIFY_ORACLE=1 to run the annotate + oracle verify pair");
        return;
    }
    let Some(oracle) = oracle() else {
        panic!(
            "PGBR_VERIFY_ORACLE is set but the reference binary is missing at \
             /root/.hermes/tools/pgbackrest-oracle-65a32af7"
        );
    };

    let root = temp_root("annotate-verify-oracle");
    let repo = root.join("repo");
    let log = log_dir(&root);
    std::fs::create_dir_all(&repo).expect("create repo");

    // A real repository: an empty stanza, then a full backup read from the live cluster.
    let pg_path = pgdata();
    assert!(
        !pg_path.is_empty() && Path::new(&pg_path).join("global/pg_control").exists(),
        "PGBR_VERIFY_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );
    let control = pg_control_from_path(&pg_path).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");

    let conf = log.parent().expect("log parent").join("verify-backup.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n\
             [test]\npg1-path={pg_path}\npg1-port={}\n",
            repo.display(),
            log.display(),
            pgport(),
        ),
    )
    .expect("write config");
    cfg_load(&[
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
    ]);
    cmd_backup().expect("backup");

    let label = std::fs::read_link(repo.join("backup").join(STANZA).join("latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string();

    // Annotate that set, then have the reference binary verify the repository.
    load_config(
        &repo,
        &log,
        "annotate",
        &[&format!("--set={label}"), "--annotation=key1=value1"],
    );
    cmd_annotate().expect("annotate");

    let output = std::process::Command::new(oracle)
        .arg("--stanza=test")
        .arg(format!("--repo1-path={}", repo.display()))
        .arg(format!("--log-path={}", log.display()))
        .arg("--log-level-console=off")
        .arg("--allow-root")
        .arg("verify")
        .output()
        .expect("run oracle verify");
    assert!(
        output.status.success(),
        "oracle verify failed after annotation:\nstderr:\n{}\nstanza log:\n{}",
        String::from_utf8_lossy(&output.stderr),
        log_tail(&log)
    );
}

#[test]
fn annotate_writes_and_reloads_the_annotation() {
    let _guard = config_lock();
    let root = temp_root("annotate-write");
    let repo = build_repo(&root);
    let manifest_path = repo
        .join("backup")
        .join(STANZA)
        .join(LABEL)
        .join("backup.manifest");
    let manifest_before = std::fs::read(&manifest_path).expect("read manifest");

    load_config(
        &repo,
        &log_dir(&root),
        "annotate",
        &["--set=20240101-000000F", "--annotation=key1=value1"],
    );
    cmd_annotate().expect("annotate");

    assert_eq!(annotation(&repo), Some("key1=value1".to_string()));

    // The annotation lives in backup.info; the manifest must be byte-identical.
    assert_eq!(
        std::fs::read(&manifest_path).expect("read manifest"),
        manifest_before
    );

    // Annotate twice with the same key: the value is overwritten.
    load_config(
        &repo,
        &log_dir(&root),
        "annotate",
        &["--set=20240101-000000F", "--annotation=key1=value2"],
    );
    cmd_annotate().expect("annotate again");
    assert_eq!(annotation(&repo), Some("key1=value2".to_string()));

    // An empty value removes the key.
    load_config(
        &repo,
        &log_dir(&root),
        "annotate",
        &["--set=20240101-000000F", "--annotation=key1="],
    );
    cmd_annotate().expect("annotate remove");
    assert_eq!(annotation(&repo), None);
}

#[test]
fn annotate_invalid_backup_label_errors() {
    let _guard = config_lock();
    let root = temp_root("annotate-invalid");
    let repo = build_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "annotate",
        &["--set=backuplabel", "--annotation=key1=value1"],
    );

    let error = cmd_annotate().expect_err("invalid label must error");
    assert_eq!(error.name(), "option-invalid-value");
    assert_eq!(
        error.message(),
        "'backuplabel' is not a valid backup label format"
    );
}

#[test]
fn annotate_missing_set_errors() {
    let _guard = config_lock();
    let root = temp_root("annotate-missing");
    let repo = build_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "annotate",
        &["--set=20240101-000001F", "--annotation=key1=value1"],
    );

    let error = cmd_annotate().expect_err("missing set must error");
    assert_eq!(error.name(), "backup-set-invalid");
    assert_eq!(error.message(), "no backup set to annotate found");
}

#[test]
fn annotate_malformed_annotation_errors() {
    let _guard = config_lock();
    let root = temp_root("annotate-malformed");
    let repo = build_repo(&root);
    load_config(
        &repo,
        &log_dir(&root),
        "annotate",
        &["--set=20240101-000000F", "--annotation=key1"],
    );

    let error = cmd_annotate().expect_err("malformed annotation must error");
    assert_eq!(error.name(), "option-invalid");
    assert_eq!(
        error.message(),
        "key/value 'key1' not valid for 'annotation' option"
    );
}

#[test]
fn annotate_unreadable_repository_errors() {
    let _guard = config_lock();
    let root = temp_root("annotate-unreadable");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    load_config(
        &repo,
        &log_dir(&root),
        "annotate",
        &["--set=20240101-000000F", "--annotation=key1=value1"],
    );

    let error = cmd_annotate().expect_err("missing backup.info must error");
    assert_eq!(error.name(), "command");
    assert_eq!(
        error.message(),
        "annotate command encountered 1 error(s), check the log file for details"
    );
}

// ── encrypted repository (opt-in: needs a live PostgreSQL and the reference binary) ─────────────

const CIPHER_PASS: &str = "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=";
const REPO_FORMAT: u32 = 6;

fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

/// The port of the fixture cluster (`PGBR_PGPORT`, else the cluster's postmaster.pid).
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

/// Render our JSON manifest for an encrypted repository.
fn encrypted_manifest_json(repo: &Path, log: &Path, label: &str, pg_path: &str) -> String {
    let conf = log.parent().expect("log parent").join("encrypted.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={CIPHER_PASS}\n\
             log-path={}\nlog-level-console=off\nlog-level-stderr=off\n\n[test]\npg1-path={pg_path}\npg1-port={}\n",
            repo.display(),
            log.display(),
            pgport(),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        format!("--set={label}"),
        "--output=json".to_string(),
        "manifest".to_string(),
    ];
    cfg_load(&args);
    manifest_render().expect("render encrypted manifest")
}

/// Run the reference binary's `manifest` on an encrypted repository.
fn oracle_encrypted_manifest(repo: &Path, log: &Path, label: &str) -> String {
    let output = std::process::Command::new(oracle().expect("oracle present"))
        .arg("--stanza=test")
        .arg(format!("--repo1-path={}", repo.display()))
        .arg("--repo1-cipher-type=aes-256-cbc")
        .arg(format!("--log-path={}", log.display()))
        .arg("--log-level-console=off")
        .arg("--allow-root")
        .arg(format!("--set={label}"))
        .arg("--output=json")
        .arg("manifest")
        .env("PGBACKREST_REPO1_CIPHER_PASS", CIPHER_PASS)
        .output()
        .expect("run oracle manifest");
    assert!(
        output.status.success(),
        "oracle encrypted manifest failed:\nstderr:\n{}\nstanza log:\n{}",
        String::from_utf8_lossy(&output.stderr),
        log_tail(log)
    );
    String::from_utf8(output.stdout).expect("oracle stdout is utf-8")
}

/// The encrypted differential: our `manifest --output=json` must equal the reference binary's, both
/// on a repository this port wrote and on one the reference binary wrote. Opt-in via
/// `PGBR_ENCRYPTED_ORACLE=1`; skipped when the live cluster or the reference binary is absent.
#[test]
fn manifest_encrypted_matches_the_oracle() {
    let _guard = config_lock();
    if std::env::var("PGBR_ENCRYPTED_ORACLE").is_err() {
        eprintln!("skipping: set PGBR_ENCRYPTED_ORACLE=1 to run the encrypted oracle differential");
        return;
    }
    let Some(oracle) = oracle() else {
        panic!(
            "PGBR_ENCRYPTED_ORACLE is set but the reference binary is missing at \
             /root/.hermes/tools/pgbackrest-oracle-65a32af7"
        );
    };

    let root = temp_root("manifest-encrypted-oracle");
    let log = log_dir(&root);
    let pg_path = pgdata();
    assert!(
        !pg_path.is_empty() && Path::new(&pg_path).join("global/pg_control").exists(),
        "PGBR_ENCRYPTED_ORACLE is set but PGBR_PGDATA does not point at a PostgreSQL data directory"
    );
    let pg_port = pgport();
    let control = pg_control_from_path(&pg_path).expect("read pg_control");

    // ── our encrypted repository ────────────────────────────────────────────────────────────────
    let our_repo = root.join("our-repo");
    std::fs::create_dir_all(&our_repo).expect("create repo");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        our_repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &RepoCipher {
            cipher_type: CIPHER_TYPE_AES_256_CBC,
            pass: CIPHER_PASS.to_string(),
        },
    )
    .expect("stanza-create");

    let conf = log.parent().expect("log parent").join("our-backup.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={CIPHER_PASS}\n\
             log-path={}\nlog-level-console=off\n\n[test]\npg1-path={pg_path}\npg1-port={pg_port}\n",
            our_repo.display(),
            log.display(),
        ),
    )
    .expect("write config");
    cfg_load(&[
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
    ]);
    cmd_backup().expect("encrypted backup");

    let our_label = std::fs::read_link(our_repo.join("backup").join(STANZA).join("latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string();
    assert_eq!(
        encrypted_manifest_json(&our_repo, &log, &our_label, &pg_path),
        oracle_encrypted_manifest(&our_repo, &log, &our_label),
        "our encrypted manifest must match the oracle"
    );

    // ── an encrypted repository written by the reference binary ─────────────────────────────────
    let oracle_repo = root.join("oracle-repo");
    std::fs::create_dir_all(&oracle_repo).expect("create oracle repo");
    let oracle_backup_config = log.parent().expect("log parent").join("oracle-backup.conf");
    std::fs::write(
        &oracle_backup_config,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={CIPHER_PASS}\n\
             log-path={}\nlog-level-console=off\n\n[test]\npg1-path={pg_path}\npg1-port={pg_port}\n",
            oracle_repo.display(),
            log.display(),
        ),
    )
    .expect("write oracle config");

    for command in [
        vec![
            "--config",
            oracle_backup_config.to_str().unwrap(),
            "--stanza=test",
            "--allow-root",
            "stanza-create",
        ],
        vec![
            "--config",
            oracle_backup_config.to_str().unwrap(),
            "--stanza=test",
            "--allow-root",
            "backup",
            "--type=full",
            "--no-archive-check",
        ],
    ] {
        let output = std::process::Command::new(oracle)
            .args(&command)
            .env("PGBACKREST_REPO1_CIPHER_PASS", CIPHER_PASS)
            .output()
            .expect("run oracle");
        assert!(
            output.status.success(),
            "oracle command {command:?} failed:\nstderr:\n{}\nstanza log:\n{}",
            String::from_utf8_lossy(&output.stderr),
            log_tail(&log)
        );
    }

    let oracle_label = std::fs::read_link(oracle_repo.join("backup").join(STANZA).join("latest"))
        .expect("oracle latest symlink")
        .to_string_lossy()
        .to_string();
    assert_eq!(
        encrypted_manifest_json(&oracle_repo, &log, &oracle_label, &pg_path),
        oracle_encrypted_manifest(&oracle_repo, &log, &oracle_label),
        "the oracle's encrypted manifest must match ours"
    );
}
