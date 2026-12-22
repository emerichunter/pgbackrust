//! The asynchronous archive-push path (`cmdArchivePushAsync`) over the local protocol pair.
//!
//! The async worker is the command that runs after `archive-push --archive-async` forks. It scans
//! the spool queue, packs a job per WAL file for the parallel executor, and writes the ok/error
//! status files the foreground waits on. This test drives the real entry point with a two-client
//! executor; the server half of the pair is a test shim that decodes the `archive-push-file`
//! parameters and calls the already-ported [`archive_push_file`] (upstream's
//! `archivePushFileProtocol`, which is round 31's surface).
//!
//! It exercises the four things the round asks for:
//! - several segments over two workers are all pushed, with the right checksums, and the spool is
//!   then empty of ready work (every segment has an `.ok`);
//! - a repeated push of the same segment is a duplicate (the same checksum is a warning, and the
//!   ok status then records it);
//! - a repository that fails leaves the segment's `.error` file in the spool;
//! - the oracle accepts the repository the async path wrote.
//!
//! The config is process-global, so this is deliberately one test. It skips (rather than fails) the
//! push sections when no live `pg_control` is available and the oracle section when the oracle is
//! missing, like the round-26 oracle differential.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use crate_command::archive::{
    ArchiveMode, ArchivePushFileParam, ArchivePushFileRepoData, archive_async_status,
    archive_async_status_error_write, archive_async_status_ok_write, archive_push_file,
    cmd_archive_push, cmd_archive_push_async,
};
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_config::config::cfg_command_set;
use crate_config::{ConfigCommand, ConfigCommandRole};
use crate_crypto::spec::CipherSpec;
use crate_error::Result;
use crate_info::info_archive::info_archive_load_file;
use crate_io::compress::CompressType;
use crate_io::{IoRead, IoWrite};
use crate_pack::{IdParam, PackRead, ReadParam, WriteParam};
use crate_protocol::server::{
    ProtocolServerCommandProcessHandler, ProtocolServerHandler, ProtocolServerResult,
    protocol_server_process, protocol_server_result_data,
};
use crate_protocol::{
    ProtocolLocalWorker, ProtocolSocketSession, protocol_free, protocol_local_worker_set,
    protocol_server,
};

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle";
const STANZA: &str = "test";
const PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE: u64 = 0x36e010;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-archive-async-{name}-{}-{}",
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

fn read_string(pack: &mut PackRead<'_>) -> Result<String> {
    Ok(pack
        .read_str(IdParam::Default)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default())
}

fn read_str_lst(pack: &mut PackRead<'_>) -> Result<Vec<String>> {
    if pack.read_null(IdParam::Default)? {
        return Ok(Vec::new());
    }

    pack.read_array_begin(IdParam::Default)?;
    let mut result = Vec::new();

    while !pack.read_null(IdParam::Default)? {
        result.push(read_string(pack)?);
    }

    pack.read_array_end()?;
    Ok(result)
}

/// The server-side handler for one `archive-push-file` request (upstream `archivePushFileProtocol`).
fn archive_push_file_handler(param: Option<PackRead<'_>>) -> Result<Option<ProtocolServerResult>> {
    let mut param = param.expect("archive-push-file parameter pack");

    let wal_source = read_string(&mut param)?;
    let header_check = param.read_bool(ReadParam::Default)?;
    let mode_check = param.read_bool(ReadParam::Default)?;
    let pg_version = param.read_u32(ReadParam::Default)?;
    let pg_system_id = param.read_u64(ReadParam::Default)?;
    let archive_file = read_string(&mut param)?;
    let compress_type = param.read_u32(ReadParam::Default)?;
    let compress_level = param.read_i32(ReadParam::Default)?;
    let prior_error_list = read_str_lst(&mut param)?;

    let mut repo_list = Vec::new();
    param.read_array_begin(IdParam::Default)?;

    while !param.read_null(IdParam::Default)? {
        param.read_obj_begin(IdParam::Default)?;

        let repo_idx = param.read_u32(ReadParam::Default)?;
        let archive_id = read_string(&mut param)?;
        let format = param.read_u32(ReadParam::Default)?;
        let cipher_spec_archive = CipherSpec::from_pack(&mut param)?;
        let cipher_id_archive = param
            .read_str(IdParam::Default)?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        param.read_obj_end()?;

        repo_list.push(ArchivePushFileRepoData {
            repo_idx,
            archive_id,
            format,
            cipher_spec_archive,
            cipher_id_archive,
        });
    }

    param.read_array_end()?;

    let compress_type =
        CompressType::from_id(u64::from(compress_type)).expect("known compress type");

    let file_result = archive_push_file(
        ArchivePushFileParam {
            header_check,
            mode_check,
            pg_version,
            pg_system_id,
            compress_type,
            compress_level,
        },
        &wal_source,
        &archive_file,
        &repo_list,
        &prior_error_list,
    )?;

    let mut result = ProtocolServerResult::new(0);
    {
        let pack = protocol_server_result_data(&mut result);
        let warns: Vec<Vec<u8>> = file_result
            .warn_list
            .iter()
            .map(|warning| warning.as_bytes().to_vec())
            .collect();
        pack.write_str_lst(Some(warns.as_slice()), IdParam::Default)?;
        pack.write_str(
            file_result.error.as_deref().map(str::as_bytes),
            WriteParam::Default,
        )?;
        pack.write_array_begin(IdParam::Default)?;
        for repo_error in &file_result.repo_error_list {
            pack.write_u32(repo_error.repo_idx, WriteParam::DefaultWrite)?;
        }
        pack.write_array_end()?;
    }

    Ok(Some(result))
}

/// The worker the local protocol pair runs for this test (the `local` command's server loop).
fn archive_push_worker() -> ProtocolLocalWorker {
    Arc::new(
        |read: Box<dyn IoRead + Send>, write: Box<dyn IoWrite + Send>| {
            let mut server = protocol_server(None, ProtocolSocketSession::new(read, write))?;

            let process: ProtocolServerCommandProcessHandler = Box::new(archive_push_file_handler);
            let handlers = vec![ProtocolServerHandler {
                command: PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE,
                open: None,
                process: Some(process),
                process_session: None,
                close: None,
            }];

            protocol_server_process(&mut server, None, &handlers)
        },
    )
}

fn segment_path(repo: &Path, archive_id: &str, segment: &str, content: &[u8]) -> PathBuf {
    repo.join(format!(
        "archive/{STANZA}/{archive_id}/{}/{segment}-{}",
        &segment[..16],
        sha1_hex(content)
    ))
}

/// Load the test config and switch to the async role (`HRN_CFG_LOAD(..., .role = cfgCmdRoleAsync)`).
///
/// `wal_path` is the single positional parameter upstream passes to `archive-push:async`: the
/// directory of the WAL file to push.
fn load_async_config(conf: &Path, wal_path: &str) {
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "archive-push".to_string(),
        wal_path.to_string(),
    ];
    crate_config::load::cfg_load(&args);
    cfg_command_set(ConfigCommand::ArchivePush, ConfigCommandRole::Async);
}

/// The queue-entry assertions: names and content are exactly upstream's.
fn assert_queue_entry_format(root: &Path) -> PathBuf {
    let spool = root.join("spool");
    std::fs::create_dir_all(spool.join(format!("archive/{STANZA}/out"))).expect("create spool");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nspool-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\npg1-path={}\n",
            spool.display(),
            root.join("log").display(),
            root.display()
        ),
    )
    .expect("write config");
    load_async_config(&conf, root.to_str().unwrap());

    // An ok file with a warning carries the upstream `0\n<warning>` content.
    archive_async_status_ok_write(
        ArchiveMode::Push,
        "000000010000000100000001",
        Some("a warning"),
    )
    .expect("write ok");
    assert_eq!(
        std::fs::read_to_string(
            spool.join(format!("archive/{STANZA}/out/000000010000000100000001.ok"))
        )
        .expect("read ok"),
        "0\na warning"
    );

    // An error file carries `<code>\n<message>`.
    archive_async_status_error_write(
        ArchiveMode::Push,
        Some("000000010000000100000002"),
        104,
        "could not push",
    )
    .expect("write error");
    assert_eq!(
        std::fs::read_to_string(spool.join(format!(
            "archive/{STANZA}/out/000000010000000100000002.error"
        )))
        .expect("read error"),
        "104\ncould not push"
    );

    // The global error file is named `global.error`.
    archive_async_status_error_write(ArchiveMode::Push, None, 25, "no WAL files to process")
        .expect("write global error");
    assert_eq!(
        std::fs::read_to_string(spool.join(format!("archive/{STANZA}/out/global.error")))
            .expect("read global error"),
        "25\nno WAL files to process"
    );

    // Ok is reported; an error status throws the stored code (file-specific, then global).
    assert!(
        archive_async_status(ArchiveMode::Push, "000000010000000100000001", false, false)
            .expect("ok status")
    );
    let thrown = archive_async_status(ArchiveMode::Push, "000000010000000100000002", true, false)
        .expect_err("error status must throw");
    assert_eq!(thrown.code(), 104);
    assert_eq!(thrown.message(), "could not push");
    let global = archive_async_status(ArchiveMode::Push, "000000010000000100000099", true, false)
        .expect_err("global error must throw");
    assert_eq!(global.code(), 25);

    spool
}

#[test]
fn async_push_spools_pushes_and_retains_failures() {
    // 1. Queue entry names and content.
    let queue_root = temp_root("queue");
    let _ = assert_queue_entry_format(&queue_root);

    let live = pgdata();
    if !Path::new(&format!("{live}/global/pg_control")).exists() {
        eprintln!("skipping push sections: no pg_control at {live}");
        return;
    }

    // 2. Several segments over two workers, all pushed.
    let root = temp_root("push");
    let pg = root.join("pg");
    let pg_wal = pg.join("pg_wal");
    let archive_status = pg_wal.join("archive_status");
    let spool = root.join("spool");
    let repo1 = root.join("repo1");
    let repo2 = root.join("repo2");
    let log = root.join("log");

    for dir in [
        pg.join("global"),
        pg_wal.clone(),
        archive_status.clone(),
        spool.join(format!("archive/{STANZA}/out")),
        repo1.clone(),
        repo2.clone(),
        log.clone(),
    ] {
        std::fs::create_dir_all(&dir).expect("create dir");
    }

    // A real pg_control copied in, so `archivePushCheck(true)` sees a live cluster identity.
    std::fs::copy(
        format!("{live}/global/pg_control"),
        pg.join("global/pg_control"),
    )
    .expect("copy pg_control");

    let control = pg_control_from_path(pg.to_str().unwrap()).expect("read pg_control");
    for (name, repo) in [("repo1", &repo1), ("repo2", &repo2)] {
        stanza_create_repo(
            STANZA,
            &control,
            name,
            repo.to_str().unwrap(),
            5,
            0,
            &RepoCipher::none(),
        )
        .expect("stanza-create");
    }

    let archive_id = info_archive_load_file(
        repo1
            .join(format!("archive/{STANZA}/archive.info"))
            .to_str()
            .unwrap(),
        None,
    )
    .expect("load archive.info")
    .archive_id()
    .log_text();

    let segments = [
        ("000000010000000100000001", b"segment-one".to_vec()),
        (
            "000000010000000100000002",
            b"segment-two-is-longer".to_vec(),
        ),
        ("000000010000000100000003", b"segment-three".to_vec()),
    ];

    for (segment, content) in &segments {
        std::fs::write(pg_wal.join(segment), content).expect("write segment");
        std::fs::write(archive_status.join(format!("{segment}.ready")), b"").expect("write ready");
    }

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\n\
             repo1-path={}\n\
             repo2-path={}\n\
             spool-path={}\n\
             log-path={}\n\
             log-level-console=off\n\
             process-max=2\n\
             compress-type=none\n\
             archive-async=y\n\
             archive-header-check=n\n\n\
             [test]\n\
             pg1-path={}\n",
            repo1.display(),
            repo2.display(),
            spool.display(),
            log.display(),
            pg.display()
        ),
    )
    .expect("write config");
    load_async_config(&conf, pg_wal.to_str().unwrap());

    protocol_free();
    protocol_local_worker_set(archive_push_worker());

    cmd_archive_push_async().expect("async push must succeed");

    for (segment, content) in &segments {
        for repo in [&repo1, &repo2] {
            let stored = segment_path(repo, &archive_id, segment, content);
            assert!(
                stored.exists(),
                "missing async-pushed segment {}",
                stored.display()
            );
            assert_eq!(
                std::fs::read(&stored).expect("read stored segment"),
                content.as_slice(),
                "stored bytes must match in {}",
                repo.display()
            );
        }

        let ok = spool.join(format!("archive/{STANZA}/out/{segment}.ok"));
        assert!(ok.exists(), "missing ok status {}", ok.display());
        assert_eq!(
            std::fs::read(&ok).expect("read ok"),
            Vec::<u8>::new(),
            "an ok file with no warning is empty"
        );
    }

    // The first segment is now a duplicate: the ok status reports it.
    assert!(
        archive_async_status(ArchiveMode::Push, segments[0].0, false, true).expect("status check"),
        "the first segment must already be pushed"
    );

    // 3. Re-push after removing the ok files: the same checksum on a second push is a warning, not
    //    an error, and the ok status records it.
    for (segment, _) in &segments {
        std::fs::remove_file(spool.join(format!("archive/{STANZA}/out/{segment}.ok")))
            .expect("remove ok");
    }

    cmd_archive_push_async().expect("re-push must succeed");

    let ok =
        std::fs::read_to_string(spool.join(format!("archive/{STANZA}/out/{}.ok", segments[0].0)))
            .expect("read re-push ok");
    assert!(
        ok.starts_with("0\n") && ok.contains("already exists") && ok.contains("same checksum"),
        "a duplicate push must record the warning: {ok}"
    );

    // 4. Failure retention: a segment that cannot be pushed stays in the spool with an `.error`.
    let fail_root = temp_root("fail");
    let fpg = fail_root.join("pg");
    let fpg_wal = fpg.join("pg_wal");
    let farchive_status = fpg_wal.join("archive_status");
    let fspool = fail_root.join("spool");
    let frepo1 = fail_root.join("repo1");
    let frepo2 = fail_root.join("repo2");
    let flog = fail_root.join("log");

    for dir in [
        fpg.join("global"),
        fpg_wal.clone(),
        farchive_status.clone(),
        fspool.join(format!("archive/{STANZA}/out")),
        frepo1.clone(),
        frepo2.clone(),
        flog.clone(),
    ] {
        std::fs::create_dir_all(&dir).expect("create dir");
    }

    std::fs::copy(
        format!("{live}/global/pg_control"),
        fpg.join("global/pg_control"),
    )
    .expect("copy pg_control");

    let fcontrol = pg_control_from_path(fpg.to_str().unwrap()).expect("read pg_control");
    for (name, repo) in [("repo1", &frepo1), ("repo2", &frepo2)] {
        stanza_create_repo(
            STANZA,
            &fcontrol,
            name,
            repo.to_str().unwrap(),
            5,
            0,
            &RepoCipher::none(),
        )
        .expect("stanza-create");
    }

    // repo1 fails the archive check (its `archive` is a regular file); repo2 passes the check but
    // cannot be written because its segment prefix directory is a regular file. This mirrors the
    // upstream "stop when the last remaining repo errors" case without needing permissions.
    std::fs::remove_dir_all(frepo1.join("archive")).expect("remove repo1 archive");
    std::fs::write(frepo1.join("archive"), b"blocked").expect("block repo1 archive");
    let frepo2_id_dir = frepo2.join(format!("archive/{STANZA}/{archive_id}"));
    std::fs::create_dir_all(&frepo2_id_dir).expect("create repo2 archive id dir");
    std::fs::write(frepo2_id_dir.join("0000000100000001"), b"blocked")
        .expect("block repo2 segment dir");

    let fseg = "000000010000000100000009";
    let fcontent = b"segment-that-will-fail";
    std::fs::write(fpg_wal.join(fseg), fcontent).expect("write segment");
    std::fs::write(farchive_status.join(format!("{fseg}.ready")), b"").expect("write ready");

    let fconf = fail_root.join("pgbackrest.conf");
    std::fs::write(
        &fconf,
        format!(
            "[global]\n\
             repo1-path={}\n\
             repo2-path={}\n\
             spool-path={}\n\
             log-path={}\n\
             log-level-console=off\n\
             compress-type=none\n\
             archive-async=y\n\
             archive-header-check=n\n\n\
             [test]\n\
             pg1-path={}\n",
            frepo1.display(),
            frepo2.display(),
            fspool.display(),
            flog.display(),
            fpg.display()
        ),
    )
    .expect("write config");
    load_async_config(&fconf, fpg_wal.to_str().unwrap());

    protocol_free();
    protocol_local_worker_set(archive_push_worker());

    // A failed push is a per-job error: the command writes the error status and returns Ok.
    cmd_archive_push_async().expect("a failed push is not a global command error");

    let error = fspool.join(format!("archive/{STANZA}/out/{fseg}.error"));
    assert!(error.exists(), "missing error status {}", error.display());
    let error_content = std::fs::read_to_string(&error).expect("read error status");
    assert!(
        error_content.starts_with("104\narchive-push command encountered error(s):"),
        "unexpected error status: {error_content}"
    );
    assert!(
        !fspool
            .join(format!("archive/{STANZA}/out/{fseg}.ok"))
            .exists(),
        "a segment that did not push must not have an ok status"
    );

    // 5. Oracle differential.
    if Path::new(ORACLE).exists() {
        let dest = temp_root("oracle-dest");
        let status = Command::new(ORACLE)
            .args([
                format!("--config={}", conf.display()),
                "--stanza=test".to_string(),
                "--allow-root".to_string(),
                "archive-get".to_string(),
                segments[0].0.to_string(),
                dest.join(segments[0].0).to_string_lossy().to_string(),
            ])
            .status()
            .expect("run oracle archive-get");
        assert!(status.success(), "oracle archive-get failed: {status}");
        assert_eq!(
            std::fs::read(dest.join(segments[0].0)).expect("read fetched segment"),
            segments[0].1,
            "the reference implementation must return the exact bytes the async path wrote"
        );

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
    } else {
        eprintln!("skipping oracle differential: oracle missing at {ORACLE}");
    }

    // 6. `cmdArchivePush` with `--archive-async` reaches the async branch instead of the old
    //    "not supported" refusal: with no pg1-path it is the async option requirement that fails,
    //    before any worker is forked.
    let branch_root = temp_root("branch");
    std::fs::create_dir_all(branch_root.join("spool")).expect("create spool");
    let branch_conf = branch_root.join("pgbackrest.conf");
    std::fs::write(
        &branch_conf,
        format!(
            "[global]\nspool-path={}\nlog-path={}\nlog-level-console=off\narchive-async=y\n\n[test]\n",
            branch_root.join("spool").display(),
            branch_root.join("log").display(),
        ),
    )
    .expect("write config");

    crate_config::load::cfg_load(&[
        "pgbackrust".to_string(),
        format!("--config={}", branch_conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "archive-push".to_string(),
        "/pg/pg_wal/000000010000000100000001".to_string(),
    ]);
    cfg_command_set(ConfigCommand::ArchivePush, ConfigCommandRole::Main);

    let error = cmd_archive_push().expect_err("async mode requires pg1-path");
    assert_eq!(error.name(), "option-required");
    assert!(
        error.message().contains("requires option 'pg1-path'"),
        "unexpected async-branch message: {}",
        error.message()
    );
}
