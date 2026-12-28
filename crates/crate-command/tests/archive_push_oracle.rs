//! Oracle differential: our `archive-push` writes a WAL segment the reference binary reads.
//!
//! The reference implementation is run through `pgbackrest info` and `archive-get`; the latter
//! writes the segment back out, so the bytes round-trip proves both that the path/compression are
//! right and that the checksum name matches what the reference looks for.
//!
//! The test is skipped when the oracle or a live cluster is unavailable, so it never fails for
//! environmental reasons. It drives the real `cmd_archive_push` entry point (not just
//! `archive_push_file`), with `--no-archive-header-check` because the pushed file is synthetic.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate_command::archive::cmd_archive_push;
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_info::info_archive::info_archive_load_file;

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
const STANZA: &str = "test";
const SEGMENT: &str = "000000010000000100000001";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-archive-oracle-{name}-{}-{}",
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
fn oracle_reads_the_segment_our_archive_push_wrote() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }
    let pgdata = pgdata();
    if !Path::new(&format!("{pgdata}/global/pg_control")).exists() {
        eprintln!("skipping: no pg_control at {pgdata}");
        return;
    }

    let root = temp_root("write");
    let repo = root.join("repo");
    let log = root.join("log");
    let dest = root.join("dest");
    for dir in [&repo, &log, &dest] {
        std::fs::create_dir(dir).expect("create dir");
    }

    // A real stanza: archive.info/backup.info with the live cluster's identity.
    let control = pg_control_from_path(&pgdata).expect("read pg_control");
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

    // A synthetic source segment. Header check is disabled below, so the bytes can be anything.
    let content = b"synthetic-wal-segment-bytes";
    let source = root.join(SEGMENT);
    std::fs::write(&source, content).expect("write source");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            log.display(),
            pgdata,
            pgport(),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "archive-push".to_string(),
        "--no-archive-header-check".to_string(),
        source.to_string_lossy().to_string(),
    ];
    crate_config::load::cfg_load(&args);

    cmd_archive_push().expect("archive-push must write the segment");

    // The reference binary must find and return the segment byte for byte.
    let out = root.join("dest").join(SEGMENT);
    let status = Command::new(ORACLE)
        .args([
            format!("--config={}", conf.display()),
            "--stanza=test".to_string(),
            "--allow-root".to_string(),
            "archive-get".to_string(),
            SEGMENT.to_string(),
            out.to_string_lossy().to_string(),
        ])
        .status()
        .expect("run oracle archive-get");
    assert!(status.success(), "oracle archive-get failed: {status}");
    assert_eq!(
        std::fs::read(&out).expect("read fetched segment"),
        content,
        "the reference implementation must return the exact bytes we wrote"
    );

    // `info` must accept the repository too.
    let info = Command::new(ORACLE)
        .args([
            format!("--config={}", conf.display()),
            "--stanza=test".to_string(),
            "--allow-root".to_string(),
            "info".to_string(),
            "--output=json".to_string(),
        ])
        .output()
        .expect("run oracle info");
    assert!(
        info.status.success(),
        "oracle info failed: {}",
        String::from_utf8_lossy(&info.stderr)
    );

    // And the segment really is where the archive id says it should be.
    let stored = repo.join(format!(
        "archive/{STANZA}/{archive_id}/{}/{SEGMENT}-{}.gz",
        &SEGMENT[..16],
        {
            let digest = crate_crypto::hash::hash_one(crate_crypto::hash::HASH_TYPE_SHA1, content)
                .expect("sha1");
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        }
    ));
    assert!(
        stored.exists(),
        "missing stored segment {}",
        stored.display()
    );
}
