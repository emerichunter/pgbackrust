//! The WAL push core writes repository artifacts the reference implementation reads.
//!
//! This test drives `archive_push_file` against a two-repository config and checks the derived
//! path, the gz round-trip, duplicate detection, and the `4b63d3a3f9e7` rule that an error on one
//! repository must not stop the push to the healthy ones. It is a single test on purpose: the config
//! is process-global, so two tests loading different configs would race.
//!
//! It does not run a real `archive-push` (that needs a live `archive_status`); the oracle
//! differential lives in `archive_push_oracle.rs`.

use std::path::PathBuf;

use crate_command::archive::{
    ArchivePushFileParam, ArchivePushFileRepoData, archive_push_file, wal_segment_find_one,
};

/// The scalar arguments every push in this file uses (`archivePushFile()` takes them flat upstream).
fn seg_param() -> ArchivePushFileParam {
    ArchivePushFileParam {
        header_check: false,
        mode_check: true,
        pg_version: 110000,
        pg_system_id: 0,
        compress_type: CompressType::Gz,
        compress_level: 6,
    }
}

use crate_crypto::spec::CipherSpec;
use crate_io::compress::CompressType;
use crate_types::Buffer;

const STANZA: &str = "test";
const ARCHIVE_ID: &str = "11-1";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-archive-push-{name}-{}-{}",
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

fn sha1_hex(bytes: &[u8]) -> String {
    // Recompute with the independent `sha1` primitive used by tests, through crate-crypto's
    // one-shot helper, so the expected string is not produced by the function under test.
    let digest =
        crate_crypto::hash::hash_one(crate_crypto::hash::HASH_TYPE_SHA1, bytes).expect("sha1");
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut filter = CompressType::Gz
        .decompress_filter(false)
        .expect("gz decompressor");
    let input = Buffer::from_bytes(bytes);
    let mut output = Buffer::new(bytes.len().saturating_mul(4).max(1024));
    filter.process_in_out(Some(&input), &mut output);
    while !filter.done() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        let _ = output.append(more.bytes());
    }
    output.bytes().to_vec()
}

fn repo_data(repo_idx: u32) -> ArchivePushFileRepoData {
    ArchivePushFileRepoData {
        repo_idx,
        archive_id: ARCHIVE_ID.to_string(),
        format: 5,
        cipher_spec_archive: CipherSpec::none(),
        cipher_id_archive: None,
    }
}

#[test]
fn archive_push_file_writes_healthy_repos_and_reports_the_failed_one() {
    let root = temp_root("core");
    let repo1 = root.join("repo1");
    let repo2 = root.join("repo2");
    let log = root.join("log");
    for dir in [&repo1, &repo2, &log] {
        std::fs::create_dir(dir).expect("create dir");
    }
    let pg_wal = root.join("pg_wal");
    std::fs::create_dir(&pg_wal).expect("create pg_wal");
    let pg_path = root.join("pg");

    // The archive directories the push writes into.
    for repo in [&repo1, &repo2] {
        std::fs::create_dir_all(repo.join(format!("archive/{STANZA}/{ARCHIVE_ID}")))
            .expect("create archive dir");
    }

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo2-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\npg1-path={}\n",
            repo1.display(),
            repo2.display(),
            log.display(),
            pg_path.display()
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "archive-push".to_string(),
    ];
    crate_config::load::cfg_load(&args);

    let segment = "000000010000000100000001";
    let content = b"wal-segment-one-contents";
    let source = pg_wal.join(segment);
    std::fs::write(&source, content).expect("write source");
    let source = source.to_string_lossy().to_string();

    let repos = vec![repo_data(0), repo_data(1)];

    // 1. Push to both repos. The stored path is archive/<stanza>/<archive-id>/<segment>-<sha1>.gz.
    let result =
        archive_push_file(seg_param(), &source, segment, &repos, &[]).expect("push must succeed");
    assert!(
        result.error.is_none(),
        "no error expected: {:?}",
        result.error
    );

    let expected = format!(
        "archive/{STANZA}/{ARCHIVE_ID}/{}/{segment}-{}.gz",
        &segment[..16],
        sha1_hex(content)
    );
    for repo in [&repo1, &repo2] {
        let stored = repo.join(&expected);
        let bytes = std::fs::read(&stored)
            .unwrap_or_else(|e| panic!("missing repo file {}: {e}", stored.display()));
        assert_eq!(
            gunzip(&bytes),
            content,
            "gz round-trip in {}",
            repo.display()
        );
    }

    // 2. Push again with mode-check on: both repos already hold the same checksum.
    let result = archive_push_file(seg_param(), &source, segment, &repos, &[])
        .expect("second push must succeed");
    assert!(result.error.is_none());
    assert_eq!(result.warn_list.len(), 2, "one warning per repo");
    assert!(result.warn_list[0].contains("repo1"));
    assert!(result.warn_list[1].contains("repo2"));

    // 3. A different checksum in the repository is unrecoverable, not a repo error.
    std::fs::write(&source, b"different-contents").expect("rewrite source");
    let error = archive_push_file(seg_param(), &source, segment, &repos, &[])
        .expect_err("duplicate checksum must throw");
    assert_eq!(error.name(), "archive-duplicate");
    assert!(
        error
            .message()
            .contains("already exists in the repo1 archive with a different checksum")
    );

    // 4b. A timeline history file is not compressed and gets no prefix directory.
    let history = "00000001.history";
    let history_src = pg_wal.join(history);
    std::fs::write(&history_src, b"FAKEHISTORY").expect("write history source");
    let result = archive_push_file(
        seg_param(),
        history_src.to_str().unwrap(),
        history,
        &repos,
        &[],
    )
    .expect("history push must return a result");
    assert!(
        result.error.is_none(),
        "history push error: {:?}",
        result.error
    );
    let history_stored = repo2.join(format!("archive/{STANZA}/{ARCHIVE_ID}/{history}"));
    assert_eq!(
        std::fs::read(&history_stored).expect("read history"),
        b"FAKEHISTORY",
        "history files are stored uncompressed and without a prefix directory"
    );

    // 4. A failure on repo1 must not stop repo2 (the 4b63d3a3f9e7 requirement). Replace repo1's
    //    archive directory with a regular file so creating archive/<stanza>/... fails on repo1.
    std::fs::remove_dir_all(repo1.join("archive")).expect("remove repo1 archive");
    std::fs::write(repo1.join("archive"), b"not a directory").expect("block repo1");

    let segment2 = "000000010000000100000002";
    let source2 = pg_wal.join(segment2);
    std::fs::write(&source2, b"second-segment").expect("write source2");
    let source2 = source2.to_string_lossy().to_string();

    let result = archive_push_file(seg_param(), &source2, segment2, &repos, &[])
        .expect("the push itself must return a result");
    let error = result.error.expect("repo1 error must be reported");
    assert!(
        error.starts_with("archive-push command encountered error(s):\nrepo1: ["),
        "unexpected error text: {error}"
    );
    assert_eq!(result.repo_error_list.len(), 1);
    assert_eq!(result.repo_error_list[0].repo_idx, 0);

    // repo2 must have received the segment.
    let stored2 = repo2.join(format!(
        "archive/{STANZA}/{ARCHIVE_ID}/{}/{segment2}-{}.gz",
        &segment2[..16],
        sha1_hex(b"second-segment")
    ));
    assert!(stored2.exists(), "repo2 must still receive the segment");

    // 5. The segment lookup reports duplicates rather than picking one.
    let dup_dir = repo2.join(format!("archive/{STANZA}/{ARCHIVE_ID}/0000000100000001"));
    std::fs::write(
        dup_dir.join("000000010000000100000009-044ec0576dc4e59d460aa3a8ac796ba4874ddff3.gz"),
        b"x",
    )
    .expect("write dup a");
    std::fs::write(
        dup_dir.join("000000010000000100000009-858a9ef24b79468eb2a61543b58140addfede0fc"),
        b"y",
    )
    .expect("write dup b");
    let error = wal_segment_find_one(1, ARCHIVE_ID, "000000010000000100000009", 0)
        .expect_err("duplicate must throw");
    assert_eq!(error.name(), "archive-duplicate");
}
