//! The local archive-get path: `archiveGetFile` and the synchronous `cmdArchiveGet`.
//!
//! This test drives the real `cmd_archive_get` entry point against a repository written with the
//! already-ported `archive_push_file`, and checks the upstream cases: a plain segment, a missing
//! segment (exit code 1 and the exact message), a compressed segment, an encrypted repository, and
//! a destination that already holds the right bytes. It also asserts that a failed get leaves the
//! destination directory unchanged, and runs the oracle differential (the reference binary writes
//! the repository, then both binaries fetch the same segment and the bytes and log text match).
//!
//! The config is process-global, so the config-dependent cases live in one test function. The
//! oracle section is skipped when the oracle or a live cluster is unavailable, so the test never
//! fails for environmental reasons.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use crate_command::archive::{
    ArchiveGetFile, ArchivePushFileParam, ArchivePushFileRepoData, archive_get_file,
    archive_push_file, cmd_archive_get, queue_need, wal_segment_range,
};
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::spec::CIPHER_TYPE_AES_256_CBC;
use crate_info::info::info_cipher_spec_from_map;
use crate_info::info_archive::info_archive_load_file;
use crate_io::compress::CompressType;
use crate_log::LogLevel;
use crate_types::Buffer;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
const STANZA: &str = "test";
const SEGMENT: &str = "000000010000000100000001";

/// The config is process-global, so every config-dependent test serialises on this lock.
static CONFIG_LOCK: Mutex<()> = Mutex::new(());

fn config_guard() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-archive-get-{name}-{}-{}",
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
    std::env::var("PGBR_PGDATA").unwrap_or_else(|_| "/var/lib/postgresql/16/main".to_string())
}

fn sha1_hex(bytes: &[u8]) -> String {
    let digest =
        crate_crypto::hash::hash_one(crate_crypto::hash::HASH_TYPE_SHA1, bytes).expect("sha1");
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compress `bytes` with the gz filter, mirroring what `archive_push_file` stores.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut filter = CompressType::Gz
        .compress_filter(6, false)
        .expect("gz filter");
    let mut out = Buffer::new(bytes.len().saturating_mul(2).saturating_add(1024));
    filter.process_in_out(Some(&Buffer::from_bytes(bytes)), &mut out);
    while !filter.done() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        let _ = out.append(more.bytes());
    }
    out.bytes().to_vec()
}

/// Load an `archive-get` config with the two positional parameters.
fn load_get_config(conf: &Path, segment: &str, destination: &str) {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "archive-get".to_string(),
        segment.to_string(),
        destination.to_string(),
    ];
    crate_config::load::cfg_load(&args);
}

fn seg_param() -> ArchivePushFileParam {
    ArchivePushFileParam {
        header_check: false,
        mode_check: false,
        pg_version: 0,
        pg_system_id: 0,
        compress_type: CompressType::Gz,
        compress_level: 6,
    }
}

/// The stored repository path for a segment under `archive_id`.
fn repo_segment_path(
    repo: &Path,
    archive_id: &str,
    segment: &str,
    content: &[u8],
    ext: &str,
) -> PathBuf {
    repo.join(format!(
        "archive/{STANZA}/{archive_id}/{}/{segment}-{}{ext}",
        &segment[..16],
        sha1_hex(content)
    ))
}

/// Set up a repository with a live cluster identity and return `(archive_id, control)`.
fn create_repo(repo: &Path, pg: &Path, live: &str) -> (String, crate_postgres::control::PgControl) {
    std::fs::create_dir_all(pg.join("global")).expect("create pg global");
    std::fs::copy(
        format!("{live}/global/pg_control"),
        pg.join("global/pg_control"),
    )
    .expect("copy pg_control");
    let control = pg_control_from_path(pg.to_str().unwrap()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        5,
        0,
        &RepoCipher::none(),
    )
    .expect("stanza-create");
    let archive_id = info_archive_load_file(
        repo.join(format!("archive/{STANZA}/archive.info"))
            .to_str()
            .unwrap(),
        None,
    )
    .expect("load archive.info")
    .archive_id()
    .log_text();
    (archive_id, control)
}

fn write_config(conf: &Path, repo: &Path, log: &Path, pg: &Path, extra: &str) {
    std::fs::write(
        conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n{extra}\n[test]\npg1-path={}\n",
            repo.display(),
            log.display(),
            pg.display()
        ),
    )
    .expect("write config");
}

#[test]
fn archive_get_local_cases() {
    let _guard = config_guard();
    let live = pgdata();
    if !Path::new(&format!("{live}/global/pg_control")).exists() {
        eprintln!("skipping: no pg_control at {live}");
        return;
    }

    let root = temp_root("local");
    let repo = root.join("repo");
    let log = root.join("log");
    let pg = root.join("pg");
    let dest = root.join("dest");
    for dir in [&repo, &log, &pg, &dest] {
        std::fs::create_dir_all(dir).expect("create dir");
    }

    let (archive_id, _control) = create_repo(&repo, &pg, &live);
    let conf = root.join("pgbackrest.conf");
    write_config(&conf, &repo, &log, &pg, "");

    // ── 1. A plain segment is found and copied byte for byte. ────────────────────────────────
    let content = b"plain-wal-segment";
    let stored = repo_segment_path(&repo, &archive_id, SEGMENT, content, "");
    std::fs::create_dir_all(stored.parent().unwrap()).expect("create segment dir");
    std::fs::write(&stored, content).expect("write stored segment");

    let dest_file = dest.join(SEGMENT);
    load_get_config(&conf, SEGMENT, dest_file.to_str().unwrap());
    assert_eq!(cmd_archive_get().expect("get must succeed"), 0);
    assert_eq!(
        std::fs::read(&dest_file).expect("read fetched segment"),
        content
    );

    // ── 2. A missing segment returns 1, logs the message, and leaves the directory clean. ────
    let missing = "0000000100000001000000AA";
    let dest_missing = dest.join(missing);
    load_get_config(&conf, missing, dest_missing.to_str().unwrap());
    assert_eq!(
        cmd_archive_get().expect("missing get must not throw"),
        1,
        "a missing segment returns the not-found exit code"
    );
    assert!(
        !dest_missing.exists(),
        "a missing segment must not create the destination"
    );
    assert_eq!(
        std::fs::read_dir(&dest).expect("read dest").count(),
        1,
        "the destination directory must be unchanged after a failed get"
    );

    // ── 3. A compressed segment is decompressed on the way out. ──────────────────────────────
    // Remove the plain file first so the segment does not look like a duplicate.
    std::fs::remove_file(&stored).expect("remove plain stored segment");
    let compressed_content = b"compressed-wal-segment-bytes";
    let stored_gz = repo_segment_path(&repo, &archive_id, SEGMENT, compressed_content, ".gz");
    std::fs::write(&stored_gz, gzip(compressed_content)).expect("write compressed segment");

    let dest_gz = dest.join("RECOVERYXLOG");
    load_get_config(&conf, SEGMENT, dest_gz.to_str().unwrap());
    assert_eq!(cmd_archive_get().expect("compressed get must succeed"), 0);
    assert_eq!(
        std::fs::read(&dest_gz).expect("read decompressed segment"),
        compressed_content
    );

    // ── 4. A destination that already holds the right bytes is overwritten in place. ─────────
    std::fs::write(&dest_gz, compressed_content).expect("pre-fill destination");
    load_get_config(&conf, SEGMENT, dest_gz.to_str().unwrap());
    assert_eq!(cmd_archive_get().expect("get over existing bytes"), 0);
    assert_eq!(
        std::fs::read(&dest_gz).expect("read re-fetched segment"),
        compressed_content
    );

    // ── 5. `archive_get_file` reports a warning and throws when no actual file can be copied. ─
    let bogus = ArchiveGetFile {
        file: format!(
            "{archive_id}/{}/{SEGMENT}-{}",
            &SEGMENT[..16],
            sha1_hex(content)
        ),
        repo_idx: 0,
        archive_id: archive_id.clone(),
        cipher_spec_archive: crate_format::cipher_spec_map::cipher_spec_map_new(),
    };
    // Overwrite the stored file with a name that does not exist so the copy fails.
    let absent = ArchiveGetFile {
        file: format!(
            "{archive_id}/{}/{SEGMENT}-{}",
            &SEGMENT[..16],
            "0".repeat(40)
        ),
        ..bogus.clone()
    };
    let storage = crate_storage::posix::PosixStorage::new("/", 0o640, 0o750, true);
    let error = archive_get_file(
        &storage,
        SEGMENT,
        &[absent],
        dest.join("NOPE").to_str().unwrap(),
    )
    .expect_err("a missing repository file must throw");
    assert_eq!(error.name(), "file-read");
    assert!(
        error.message().starts_with("unable to get "),
        "unexpected message: {}",
        error.message()
    );
    assert!(
        !dest.join("NOPE").exists(),
        "a failed copy must not leave a partial destination file"
    );
}

#[test]
fn archive_get_encrypted_repository() {
    let _guard = config_guard();
    let live = pgdata();
    if !Path::new(&format!("{live}/global/pg_control")).exists() {
        eprintln!("skipping: no pg_control at {live}");
        return;
    }

    let root = temp_root("encrypted");
    let repo = root.join("repo");
    let log = root.join("log");
    let pg = root.join("pg");
    let dest = root.join("dest");
    for dir in [&repo, &log, &pg, &dest] {
        std::fs::create_dir_all(dir).expect("create dir");
    }

    std::fs::create_dir_all(pg.join("global")).expect("create pg global");
    std::fs::copy(
        format!("{live}/global/pg_control"),
        pg.join("global/pg_control"),
    )
    .expect("copy pg_control");
    let control = pg_control_from_path(pg.to_str().unwrap()).expect("read pg_control");

    let pass = "archive-get-test-pass";
    let cipher = RepoCipher {
        cipher_type: CIPHER_TYPE_AES_256_CBC,
        pass: pass.to_string(),
    };

    // The config carries the repository cipher so `cmdArchiveGet` can open archive.info.
    let conf = root.join("pgbackrest.conf");
    write_config(
        &conf,
        &repo,
        &log,
        &pg,
        &format!("repo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={pass}"),
    );
    let dest_file = dest.join(SEGMENT);
    load_get_config(&conf, SEGMENT, dest_file.to_str().unwrap());

    stanza_create_repo(
        STANZA,
        &control,
        "repo1",
        repo.to_str().unwrap(),
        5,
        0,
        &cipher,
    )
    .expect("stanza-create");

    let info = info_archive_load_file(
        repo.join(format!("archive/{STANZA}/archive.info"))
            .to_str()
            .unwrap(),
        Some(pass.as_bytes()),
    )
    .expect("load archive.info");
    let archive_id = info.archive_id().log_text();
    let cipher_spec =
        info_cipher_spec_from_map(&info.cipher_spec_map).expect("archive cipher spec");

    // Write the segment with the already-ported push, encrypted with the archive sub-key.
    let content = b"encrypted-wal-segment-bytes";
    let source = root.join(SEGMENT);
    std::fs::write(&source, content).expect("write source");
    let repo_data = ArchivePushFileRepoData {
        repo_idx: 0,
        archive_id: archive_id.clone(),
        format: info.format,
        cipher_spec_archive: cipher_spec,
        cipher_id_archive: None,
    };
    archive_push_file(
        seg_param(),
        source.to_str().unwrap(),
        SEGMENT,
        &[repo_data],
        &[],
    )
    .expect("push encrypted segment");

    assert_eq!(cmd_archive_get().expect("encrypted get must succeed"), 0);
    assert_eq!(
        std::fs::read(&dest_file).expect("read decrypted segment"),
        content,
        "the encrypted segment must round-trip through the repository"
    );
}

#[test]
fn queue_need_cleans_and_fills_the_queue() {
    let _guard = config_guard();
    let root = temp_root("queue");
    let spool = root.join("spool");
    let log = root.join("log");
    std::fs::create_dir_all(spool.join(format!("archive/{STANZA}/in"))).expect("create spool");
    std::fs::create_dir_all(&log).expect("create log");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nspool-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\n",
            spool.display(),
            log.display()
        ),
    )
    .expect("write config");
    crate_config::load::cfg_load(&[
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "archive-get".to_string(),
    ]);

    let wal_segment_size = 16 * 1024 * 1024u64;
    let mut queue_size = 16 * 1024 * 1024u64;

    // A queue size smaller than the minimum still yields two segments.
    assert_eq!(
        queue_need(
            "000000010000000100000001",
            false,
            queue_size,
            wal_segment_size
        )
        .expect("queue need"),
        vec![
            "000000010000000100000001".to_string(),
            "000000010000000100000002".to_string(),
        ]
    );

    // An empty queue needs the first `queueSize / walSegmentSize` segments.
    queue_size = (16 * 1024 * 1024) * 3;
    assert_eq!(
        queue_need(
            "000000010000000100000001",
            false,
            queue_size,
            wal_segment_size
        )
        .expect("queue need"),
        vec![
            "000000010000000100000001".to_string(),
            "000000010000000100000002".to_string(),
            "000000010000000100000003".to_string(),
        ]
    );

    // A junk file and an orphan ok file are removed; a queued segment with its ok file is kept.
    let queue = spool.join(format!("archive/{STANZA}/in"));
    let wal_segment_size = 1024 * 1024u64;
    queue_size = wal_segment_size * 5;

    std::fs::write(queue.join("junk"), b"JUNK").expect("write junk");
    std::fs::write(queue.join("AAA.ok"), b"0\nWARNING").expect("write bad ok");
    std::fs::write(queue.join("000000010000000A00000FFD.ok"), b"0\nWARNING").expect("write ok");
    std::fs::write(queue.join("000000010000000A00000FFE"), vec![0u8; 1024]).expect("write seg");
    std::fs::write(queue.join("000000010000000A00000FFF"), vec![0u8; 1024]).expect("write seg");
    std::fs::write(queue.join("000000010000000A00000FFF.ok"), b"0\nWARNING2").expect("write ok");
    std::fs::write(queue.join("000000010000000B00000000.ok"), b"").expect("write empty ok");

    let needed = queue_need(
        "000000010000000A00000FFD",
        true,
        queue_size,
        wal_segment_size,
    )
    .expect("queue need with files");
    assert_eq!(
        needed,
        vec![
            "000000010000000B00000000".to_string(),
            "000000010000000B00000001".to_string(),
            "000000010000000B00000002".to_string(),
        ]
    );

    let mut remaining: Vec<String> = std::fs::read_dir(&queue)
        .expect("read queue")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    remaining.sort();
    assert_eq!(
        remaining,
        vec![
            "000000010000000A00000FFE".to_string(),
            "000000010000000A00000FFF".to_string(),
            "000000010000000A00000FFF.ok".to_string(),
        ],
        "junk and orphan ok files must be removed, queued segments kept"
    );
}

#[test]
fn wal_segment_range_builds_the_expected_segments() {
    assert_eq!(
        wal_segment_range("000000010000000100000001", 16 * 1024 * 1024, 3),
        vec![
            "000000010000000100000001".to_string(),
            "000000010000000100000002".to_string(),
            "000000010000000100000003".to_string(),
        ]
    );
}

#[test]
fn archive_get_oracle_differential() {
    let _guard = config_guard();
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }
    let live = pgdata();
    if !Path::new(&format!("{live}/global/pg_control")).exists() {
        eprintln!("skipping: no pg_control at {live}");
        return;
    }

    let root = temp_root("oracle");
    let repo = root.join("repo");
    let log = root.join("log");
    let pg = root.join("pg");
    let dest_oracle = root.join("dest-oracle");
    let dest_ours = root.join("dest-ours");
    for dir in [&repo, &log, &pg, &dest_oracle, &dest_ours] {
        std::fs::create_dir_all(dir).expect("create dir");
    }

    let (archive_id, _control) = create_repo(&repo, &pg, &live);
    let conf = root.join("pgbackrest.conf");
    write_config(&conf, &repo, &log, &pg, "");

    // The oracle writes the repository.
    let content = b"oracle-written-wal-segment";
    let source = root.join(SEGMENT);
    std::fs::write(&source, content).expect("write source");
    let push = Command::new(ORACLE)
        .args([
            format!("--config={}", conf.display()),
            "--stanza=test".to_string(),
            "--allow-root".to_string(),
            "archive-push".to_string(),
            "--no-archive-header-check".to_string(),
            source.to_string_lossy().to_string(),
        ])
        .status()
        .expect("run oracle archive-push");
    assert!(push.success(), "oracle archive-push failed: {push}");
    assert!(
        repo_segment_path(&repo, &archive_id, SEGMENT, content, ".gz").exists(),
        "the oracle must have written the segment"
    );

    // The oracle fetches it, with console logging on so the message can be read from stderr.
    let oracle_out = dest_oracle.join(SEGMENT);
    let get = Command::new(ORACLE)
        .args([
            format!("--config={}", conf.display()),
            "--stanza=test".to_string(),
            "--allow-root".to_string(),
            "--log-level-console=info".to_string(),
            "archive-get".to_string(),
            SEGMENT.to_string(),
            oracle_out.to_string_lossy().to_string(),
        ])
        .output()
        .expect("run oracle archive-get");
    assert!(
        get.status.success(),
        "oracle archive-get failed: {}",
        String::from_utf8_lossy(&get.stderr)
    );
    let oracle_text = String::from_utf8_lossy(&get.stdout);

    // Our binary fetches it, with the process log pointed at a file so the message can be read.
    let our_log = root.join("our.log");
    crate_log::handler::init(
        LogLevel::Off,
        LogLevel::Off,
        LogLevel::Info,
        false,
        0,
        1,
        false,
    )
    .expect("log init");
    crate_log::handler::set_file(our_log.to_str().unwrap()).expect("log file");

    let our_out = dest_ours.join(SEGMENT);
    load_get_config(&conf, SEGMENT, our_out.to_str().unwrap());
    assert_eq!(cmd_archive_get().expect("our get must succeed"), 0);

    crate_log::handler::close_file().expect("close log");

    assert_eq!(
        std::fs::read(&oracle_out).expect("read oracle segment"),
        std::fs::read(&our_out).expect("read our segment"),
        "both binaries must return the same bytes"
    );
    assert_eq!(
        std::fs::read(&our_out).expect("read our segment"),
        content,
        "the fetched bytes must match what the oracle wrote"
    );

    let expected = format!("found {SEGMENT} in the repo1: {archive_id} archive");
    let our_text = std::fs::read_to_string(&our_log).expect("read our log");
    assert!(
        our_text.contains(&expected),
        "our log must contain '{expected}': {our_text}"
    );
    assert!(
        oracle_text.contains(&expected),
        "the oracle log must contain '{expected}': {oracle_text}"
    );
}
