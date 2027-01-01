//! Integration tests for the `verify` command over a repository this test builds by hand.
//!
//! The repository is written with `crate-info`'s own info/manifest writers, so `verify` reads the
//! same bytes a real repository holds: a usable `backup.info`/`archive.info`, a `backup.manifest`
//! with one checksummed file, and the file itself. The tests then exercise the four behaviours the
//! round asks for without a live PostgreSQL cluster:
//!
//! - a healthy repository verifies and reports upstream's counts;
//! - a corrupted object is reported by name, with upstream's message, not as a generic failure;
//! - a removed object is reported missing by name;
//! - the reference `pgbackrest verify` accepts the same repository (a read-compatibility
//!   differential), and the two agree on the corrupted one.

use std::path::{Path, PathBuf};

use crate_config::load::cfg_load;
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_info::info_archive::InfoArchive;
use crate_info::info_backup::InfoBackup;
use crate_info::manifest::{
    CompressType, Manifest, ManifestFile, ManifestTarget, ManifestTargetType, manifest_save,
};
use crate_types::string::String as PgString;

use crate_verify::verify_process;

/// The configuration and the process logger are global, so the tests serialise.
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const STANZA: &str = "test";
const REPO_FORMAT: u32 = 5;
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-verify-cmd-{name}-{}-{}",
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

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, bytes).expect("write file");
}

/// Build a repository with one full backup holding a single checksummed file.
///
/// Returns the repository root, the backup label and the path of the data file.
fn build_repository(root: &Path, corrupt: bool) -> (PathBuf, String, PathBuf) {
    let repo = root.join("repo");
    let label = "20240101-000000F".to_string();
    let content = b"10\n";

    // Info files. The backup and archive files must describe the same database.
    let backup = InfoBackup::new(100_000, 6_871_093_892_357_785_529, 0, REPO_FORMAT, None);
    let archive = InfoArchive::new(100_000, 6_871_093_892_357_785_529, REPO_FORMAT, None);

    let pg = backup.info_pg.data_current();
    let (pg_id, pg_version, pg_system_id) = (pg.id, pg.version, pg.system_id);
    write_file(
        &repo.join("backup").join(STANZA).join("backup.info"),
        backup.save_to_bytes().unwrap().bytes(),
    );
    write_file(
        &repo.join("archive").join(STANZA).join("archive.info"),
        archive.save_to_bytes().unwrap().bytes(),
    );

    // The manifest for the backup.
    let mut manifest = Manifest::new(REPO_FORMAT);
    manifest.data.pg_id = pg_id;
    manifest.data.pg_version = pg_version;
    manifest.data.pg_system_id = pg_system_id;
    manifest.data.backup_label = Some(PgString::from_str(&label));
    manifest.data.backup_option_compress_type = CompressType::None;
    manifest.target_add(&ManifestTarget {
        name: PgString::from_str("pg_data"),
        type_: ManifestTargetType::Path,
        path: PgString::from_str("."),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    });
    manifest.file_add(&ManifestFile {
        name: PgString::from_str("pg_data/PG_VERSION"),
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: 0o600,
        checksum_sha1: Some(hash_one(HASH_TYPE_SHA1, content).expect("sha1")),
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 0,
        block_incr_map_size: 0,
        size: content.len() as u64,
        size_original: content.len() as u64,
        size_repo: content.len() as u64,
        timestamp: 1_700_000_000,
    });

    let manifest_path = repo
        .join("backup")
        .join(STANZA)
        .join(&label)
        .join("backup.manifest");
    write_file(&manifest_path, manifest_save(&manifest).unwrap().bytes());

    // The data file, optionally corrupted.
    let data_path = repo
        .join("backup")
        .join(STANZA)
        .join(&label)
        .join("pg_data")
        .join("PG_VERSION");
    if corrupt {
        write_file(&data_path, b"11\n");
    } else {
        write_file(&data_path, content);
    }

    (repo, label, data_path)
}

fn pg1_path() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_else(|_| "/nonexistent/pgdata".to_string())
}

fn load_config(root: &Path, repo: &Path) {
    std::fs::create_dir_all(root.join("log")).expect("create log dir");
    crate_log::handler::init(
        crate_log::LogLevel::Off,
        crate_log::LogLevel::Off,
        crate_log::LogLevel::Detail,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(root.join("log").join("test-verify.log").to_str().unwrap())
        .expect("log file");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=detail\n\n\
             [{STANZA}]\npg1-path={}\n",
            repo.display(),
            root.join("log").display(),
            pg1_path(),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "verify".to_string(),
    ];
    cfg_load(&args);
}

fn log_text(root: &Path) -> String {
    std::fs::read_to_string(root.join("log").join("test-verify.log")).unwrap_or_default()
}

#[test]
fn healthy_repository_verifies_with_upstream_counts() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("healthy");
    let (repo, label, _data) = build_repository(&root, false);
    load_config(&root, &repo);

    let result = verify_process(true).expect("verify");

    assert_eq!(
        result,
        format!(
            "stanza: {STANZA}\nstatus: ok\n  archiveId: none found\n  backup: {label}, status: valid, \
             total files checked: 1, total valid files: 1\n    missing: 0, checksum invalid: 0, \
             size invalid: 0, other: 0"
        )
    );
}

#[test]
fn corrupt_object_is_reported_by_name() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("corrupt");
    let (repo, label, _data) = build_repository(&root, true);
    load_config(&root, &repo);

    let result = verify_process(true).expect("verify");

    assert_eq!(
        result,
        format!(
            "stanza: {STANZA}\nstatus: error\n  archiveId: none found\n  backup: {label}, status: invalid, \
             total files checked: 1, total valid files: 0\n    missing: 0, checksum invalid: 1, \
             size invalid: 0, other: 0"
        )
    );

    // The specific file is named in the log, with upstream's message.
    let log = log_text(&root);
    assert!(
        log.contains(&format!("invalid checksum '{label}/pg_data/PG_VERSION'")),
        "log must name the corrupt file, got:\n{log}"
    );
}

#[test]
fn removed_object_is_reported_missing_by_name() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("missing");
    let (repo, label, data) = build_repository(&root, false);
    std::fs::remove_file(&data).expect("remove data file");
    load_config(&root, &repo);

    let result = verify_process(true).expect("verify");

    assert_eq!(
        result,
        format!(
            "stanza: {STANZA}\nstatus: error\n  archiveId: none found\n  backup: {label}, status: invalid, \
             total files checked: 1, total valid files: 0\n    missing: 1, checksum invalid: 0, \
             size invalid: 0, other: 0"
        )
    );

    let log = log_text(&root);
    assert!(
        log.contains(&format!("file missing '{label}/pg_data/PG_VERSION'")),
        "log must name the missing file, got:\n{log}"
    );
}

#[test]
fn default_output_is_silent_on_a_healthy_repository() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("silent");
    let (repo, _label, _data) = build_repository(&root, false);
    load_config(&root, &repo);

    // With verbose off and no errors, upstream produces no output (the "quiet" promise).
    assert_eq!(verify_process(false).expect("verify"), "");

    // The command entry point runs the same process and returns without raising.
    crate_verify::cmd_verify().expect("cmdVerify on a healthy repository");
}

#[test]
fn oracle_and_pgbackrust_agree_on_the_same_repository() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    // A healthy hand-built repository: both binaries must accept it.
    let root = temp_root("oracle-ok");
    let (repo, _label, _data) = build_repository(&root, false);
    load_config(&root, &repo);
    let ours = verify_process(true).expect("verify");
    assert!(ours.contains("status: ok"), "our verify: {ours}");

    let oracle = run_oracle(&root, &repo, false);
    assert!(
        oracle.status.success() && String::from_utf8_lossy(&oracle.stdout).trim().is_empty(),
        "oracle verify must stay quiet on a correct repository: stdout={:?} stderr={:?}",
        oracle.stdout,
        oracle.stderr
    );

    // A corrupted repository: both must reject it.
    let root = temp_root("oracle-bad");
    let (repo, _label, _data) = build_repository(&root, true);
    load_config(&root, &repo);
    let ours = verify_process(true).expect("verify");
    assert!(ours.contains("status: error"), "our verify: {ours}");

    let oracle = run_oracle(&root, &repo, false);
    assert!(
        !oracle.status.success() || !String::from_utf8_lossy(&oracle.stdout).trim().is_empty(),
        "oracle verify must reject a corrupt repository: stdout={:?}",
        oracle.stdout
    );
}

/// Build a 1 MiB WAL segment (the smallest legal segment size) with the real
/// `XLogLongPageHeaderData` layout for PG 10, whose magic `D097` matches the archive version
/// `build_repository` writes. The system id sits at offset 24 and the segment size at offset 32 —
/// the offsets the C struct yields once `xlp_sysid`'s 8-byte alignment pads the 20-byte
/// `XLogPageHeaderData` up to 24.
fn build_wal_segment(system_id: u64) -> Vec<u8> {
    let segment_size = 1024 * 1024u32;
    let mut seg = vec![0u8; segment_size as usize];

    seg[0..2].copy_from_slice(&0xD097u16.to_le_bytes()); // XLOG_PAGE_MAGIC for PG 10
    seg[2..4].copy_from_slice(&0x0002u16.to_le_bytes()); // XLP_LONG_HEADER
    seg[4..8].copy_from_slice(&1u32.to_le_bytes()); // timeline id
    seg[24..32].copy_from_slice(&system_id.to_le_bytes()); // xlp_sysid
    seg[32..36].copy_from_slice(&segment_size.to_le_bytes()); // xlp_seg_size

    seg
}

fn sha1_hex(bytes: &[u8]) -> String {
    hash_one(HASH_TYPE_SHA1, bytes)
        .expect("sha1")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `verify` reads the WAL header at the correct offsets and matches the version from the WAL magic,
/// so a repository holding a real segment verifies instead of failing with an invalid-version
/// error. This is the read side of the archive/WAL defect: stanza-create + archive-push wrote the
/// segment, verify must accept it.
#[test]
fn verify_reads_a_wal_segment_with_a_real_header() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("wal");
    let (repo, label, _data) = build_repository(&root, false);

    let system_id = 6_871_093_892_357_785_529u64;
    let segment = build_wal_segment(system_id);
    let checksum = sha1_hex(&segment);

    // archive/<stanza>/<archive-id>/<16-hex timeline>/<24-hex segment>-<40-hex sha1>. The archive
    // id "10-1" is what `InfoArchive::new(100_000, ...)` derives for PG 10, db id 1.
    let segment_name = "000000010000000000000001";
    write_file(
        &repo
            .join("archive")
            .join(STANZA)
            .join("10-1")
            .join(&segment_name[..16])
            .join(format!("{segment_name}-{checksum}")),
        &segment,
    );

    load_config(&root, &repo);

    let result = verify_process(true).expect("verify on a repository holding WAL");
    assert!(
        result.contains("status: ok"),
        "verify must accept the repository, got: {result}"
    );
    assert!(
        result.contains("archiveId: 10-1, total WAL checked: 1, total valid WAL: 1"),
        "verify must read the WAL header and count the segment, got: {result}"
    );
    assert!(
        result.contains(&format!("backup: {label}, status: valid")),
        "the backup must still verify, got: {result}"
    );
}

/// Run the reference binary's `verify` against the hand-built repository.
fn run_oracle(root: &Path, repo: &Path, encrypted: bool) -> std::process::Output {
    let conf = root.join("oracle.conf");
    let cipher = if encrypted {
        "repo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass=SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=\n"
    } else {
        ""
    };
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\n{cipher}log-path={}\nlog-level-console=off\n\n\
             [{STANZA}]\npg1-path={}\n",
            repo.display(),
            root.join("oracle-log").display(),
            pg1_path(),
        ),
    )
    .expect("write oracle config");

    std::process::Command::new(ORACLE)
        .arg(format!("--config={}", conf.display()))
        .arg(format!("--stanza={STANZA}"))
        .arg("--allow-root")
        .arg("--output=text")
        .arg("verify")
        .output()
        .expect("run oracle verify")
}
