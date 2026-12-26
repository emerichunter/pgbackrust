//! Unit tests for the protocol helper (local half).
//!
//! These mirror the helper cases of the upstream `test/src/module/protocol/protocolTest.c`:
//! `repoIsLocal()`/`pgIsLocal()` and the `pgIsLocalVerify()` error, and the `protocolGet()` block's
//! local client — `protocolLocalGet()` returns the cached client for a triple and rebuilds it after
//! `protocolHelperFree()`, `protocolKeepAlive()` sends a noop only for an idle client, and
//! `protocolFree()` can be called repeatedly without a double free.
//!
//! The peer end is a real worker running the ported protocol server on its own thread over a
//! `UnixStream` pair, so a request written by the client reaches the server and the response bytes
//! come back, exactly as the exec'd local process does upstream.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate_config::config::{
    self, Config, ConfigOptionData, ConfigOptionGroupData, ConfigOptionValue, LockType, LogLevel,
};
use crate_config::parse::ConfigOptionDataType;
use crate_config::{CFG_OPTION_TOTAL, ConfigCommand, ConfigCommandRole, ConfigOption};
use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_io::{IoRead, IoWrite};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};

use crate::protocol::{
    PROTOCOL_CLIENT_TYPE_LOCAL, PROTOCOL_CLIENT_TYPE_REMOTE, PROTOCOL_COMMAND_EXIT,
    PROTOCOL_COMMAND_NOOP,
};
use crate::server::{
    ProtocolServerHandler, ProtocolServerResponseParam, ProtocolServerResult,
    protocol_server_process, protocol_server_request, protocol_server_response,
    protocol_server_result_data,
};

use super::*;

/// Serialises the tests that publish a global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Reset the thread-local helper state so a test does not depend on test scheduling.
fn reset() {
    protocol_free();
    LOCAL_WORKER.with(|slot| *slot.borrow_mut() = None);
}

// ---------------------------------------------------------------------------
// Config fixture
// ---------------------------------------------------------------------------

fn group(name: &str) -> ConfigOptionGroupData {
    ConfigOptionGroupData {
        name: name.to_string(),
        valid: true,
        index_total: 1,
        index_default_exists: true,
        index_default: 0,
        index_map: vec![0],
        index_name: vec![format!("{name}1")],
    }
}

fn grouped_option(name: &str, group_id: usize, set: bool) -> ConfigOptionData {
    ConfigOptionData {
        name: name.to_string(),
        valid: true,
        group: true,
        sequence: false,
        group_id,
        data_type: ConfigOptionDataType::String,
        index: vec![ConfigOptionValue {
            set,
            ..ConfigOptionValue::default()
        }],
        index_name: vec![],
    }
}

/// Publish a minimal config with `pg-host`/`repo-host` set as requested.
fn setup_config(command: ConfigCommand, pg_host: bool, repo_host: bool) {
    let mut config = Config {
        command,
        command_role: ConfigCommandRole::Main,
        bin: "/usr/bin/pgbackrust".to_string(),
        help: false,
        lock_required: false,
        lock_remote_required: false,
        lock_type: LockType::None,
        log_file: false,
        log_level_default: LogLevel::Info,
        param_list: vec![],
        option_groups: vec![group("pg"), group("repo")],
        options: (0..CFG_OPTION_TOTAL)
            .map(|_| ConfigOptionData {
                name: String::new(),
                valid: false,
                group: false,
                sequence: false,
                group_id: 0,
                data_type: ConfigOptionDataType::String,
                index: vec![ConfigOptionValue::default()],
                index_name: vec![],
            })
            .collect(),
    };

    config.options[ConfigOption::PgHost as usize] = grouped_option("pg-host", 0, pg_host);
    config.options[ConfigOption::RepoHost as usize] = grouped_option("repo-host", 1, repo_host);

    config::cfg_init(config);
}

// ---------------------------------------------------------------------------
// Workers
// ---------------------------------------------------------------------------

fn c_simple() -> u64 {
    str_id_from_zn(b"c-simple", 8, STRING_ID_SEQ_NONE)
}

/// A worker that runs the server loop with a `c-simple` handler and counts handled requests.
fn simple_worker(handled: Arc<AtomicUsize>) -> ProtocolLocalWorker {
    Arc::new(move |read, write| {
        let mut server = protocol_server(None, ProtocolSocketSession::new(read, write))?;

        let handled = Arc::clone(&handled);
        let handlers = vec![ProtocolServerHandler {
            command: c_simple(),
            open: None,
            process: Some(Box::new(move |param| {
                handled.fetch_add(1, Ordering::SeqCst);

                match param {
                    Some(mut param) => {
                        let number = param.read_u32(ReadParam::Default)?;
                        let mut result = ProtocolServerResult::new(0);
                        protocol_server_result_data(&mut result).write_str(
                            Some(format!("output{number}").as_bytes()),
                            WriteParam::Default,
                        )?;
                        Ok(Some(result))
                    }
                    None => Ok(None),
                }
            })),
            process_session: None,
            close: None,
        }];

        protocol_server_process(&mut server, None, &handlers)
    })
}

/// A worker that counts noop requests and answers every request with an empty response.
fn counting_worker(noops: Arc<AtomicUsize>) -> ProtocolLocalWorker {
    Arc::new(move |read, write| {
        let mut server = protocol_server(None, ProtocolSocketSession::new(read, write))?;

        loop {
            let request = protocol_server_request(&mut server)?;

            if request.id == PROTOCOL_COMMAND_EXIT {
                return Ok(());
            }

            if request.id == PROTOCOL_COMMAND_NOOP {
                noops.fetch_add(1, Ordering::SeqCst);
            }

            protocol_server_response(&mut server, ProtocolServerResponseParam::default())?;
        }
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn read_str_result(result: Option<Vec<u8>>) -> String {
    let bytes = result.expect("expected result");
    let mut reader = PackRead::new(&bytes);
    let value = reader
        .read_str(IdParam::Default)
        .expect("read string")
        .expect("string value");
    String::from_utf8(value).expect("utf8")
}

/// Read one newline-terminated line (a protocol greeting).
fn read_line(stream: &mut UnixStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];

    loop {
        let read = stream.read(&mut byte).expect("read greeting byte");
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }

    String::from_utf8(line).expect("greeting utf8")
}

fn simple_param(number: u32) -> PackWrite<'static> {
    let mut param = crate::client::pack_new();
    param
        .write_u32(number, WriteParam::Default)
        .expect("write param");
    param
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

#[test]
fn storage_type_ids_match_encoding() {
    assert_eq!(
        str_id_from_zn(b"pg", 2, STRING_ID_SEQ_NONE),
        ProtocolStorageType::Pg.str_id()
    );
    assert_eq!(
        str_id_from_zn(b"repo", 4, STRING_ID_SEQ_NONE),
        ProtocolStorageType::Repo.str_id()
    );
    assert_eq!(
        str_id_from_zn(b"local", 5, STRING_ID_SEQ_NONE),
        PROTOCOL_CLIENT_TYPE_LOCAL
    );
    assert_eq!(
        str_id_from_zn(b"remote", 6, STRING_ID_SEQ_NONE),
        PROTOCOL_CLIENT_TYPE_REMOTE
    );
    assert_eq!(ProtocolStorageType::Pg.name(), "pg");
    assert_eq!(ProtocolStorageType::Repo.name(), "repo");
    assert_eq!(PROTOCOL_SERVICE_LOCAL, "local");
}

// ---------------------------------------------------------------------------
// Locality predicates
// ---------------------------------------------------------------------------

#[test]
fn locality_predicates_and_verify_error() {
    let _guard = TEST_LOCK.lock().unwrap();

    setup_config(ConfigCommand::Backup, false, false);
    assert!(pg_is_local(0), "pg is local");
    assert!(repo_is_local(0), "repo is local");
    pg_is_local_verify().expect("verify pg is local");

    // pg1 is remote: the exact upstream error class and message.
    setup_config(ConfigCommand::Restore, true, false);
    assert!(!pg_is_local(0), "pg1 is remote");
    let error = pg_is_local_verify().expect_err("pg not local");
    assert_eq!(error.name(), "host-invalid");
    assert_eq!(
        error.message(),
        "restore command must be run on the PostgreSQL host"
    );

    // repo is remote.
    setup_config(ConfigCommand::Info, false, true);
    assert!(!repo_is_local(0), "repo is remote");
    assert!(pg_is_local(0), "pg is local");
}

// ---------------------------------------------------------------------------
// The local pair
// ---------------------------------------------------------------------------

#[test]
fn local_pair_round_trip_and_cache_identity() {
    reset();
    let handled = Arc::new(AtomicUsize::new(0));
    protocol_local_worker_set(simple_worker(Arc::clone(&handled)));

    // The same triple returns the same cached client.
    let client1 = protocol_local_get(ProtocolStorageType::Repo, 0, 1).expect("local get");
    let client2 = protocol_local_get(ProtocolStorageType::Repo, 0, 1).expect("local get cached");
    assert!(
        client1.shares_state(&client2),
        "same triple returns the cached client"
    );

    // A request reaches the server and returns the bytes it wrote.
    let result = client1
        .request(c_simple(), Some(simple_param(99)))
        .expect("request");
    assert_eq!(read_str_result(result), "output99");
    assert_eq!(
        handled.load(Ordering::SeqCst),
        1,
        "server handled the request"
    );

    // Freeing the client removes the cache entry; a second free is a no-op.
    protocol_helper_free(&client1);
    protocol_helper_free(&client1);

    // A new call rebuilds a fresh pair rather than returning the freed client.
    let client3 = protocol_local_get(ProtocolStorageType::Repo, 0, 1).expect("rebuild");
    assert!(
        !client3.shares_state(&client1),
        "a freed client is not returned from the cache"
    );
    let result = client3
        .request(c_simple(), Some(simple_param(7)))
        .expect("request on rebuilt pair");
    assert_eq!(read_str_result(result), "output7");

    protocol_free();
    drop(client1);
    drop(client2);
    drop(client3);
}

#[test]
fn local_get_without_worker_errors() {
    reset();

    let error =
        protocol_local_get(ProtocolStorageType::Pg, 0, 0).expect_err("no worker registered");
    assert_eq!(error.name(), "assert");
    assert_eq!(error.message(), "local protocol worker is not set");
}

#[test]
fn keep_alive_sends_noop_only_when_idle() {
    reset();
    let noops = Arc::new(AtomicUsize::new(0));
    protocol_local_worker_set(counting_worker(Arc::clone(&noops)));

    let client = protocol_local_get(ProtocolStorageType::Pg, 0, 0).expect("local get");

    // The initialization noop was the only noop so far.
    assert_eq!(noops.load(Ordering::SeqCst), 1, "initialization noop");

    // Fresh client: idle for less than PROTOCOL_KEEP_ALIVE_TIME, so no noop is sent.
    let keep_alive_time = client.keep_alive_time();
    client.keep_alive().expect("keep alive");
    assert_eq!(
        noops.load(Ordering::SeqCst),
        1,
        "no noop while the client is busy"
    );
    assert_eq!(
        client.keep_alive_time(),
        keep_alive_time,
        "keep-alive time unchanged when no noop is sent"
    );

    // Expire the keep-alive time; the next call sends a noop.
    client.keep_alive_time_set(0);
    client.keep_alive().expect("keep alive");
    assert_eq!(
        noops.load(Ordering::SeqCst),
        2,
        "noop sent once the client has been idle"
    );
    assert_ne!(
        client.keep_alive_time(),
        0,
        "noop updated the keep-alive time"
    );

    // A request updates the keep-alive time, so the next call is a no-op again.
    client.keep_alive_time_set(0);
    let _ = client
        .request(c_simple(), Some(simple_param(1)))
        .expect("request");
    client.keep_alive().expect("keep alive");
    assert_eq!(
        noops.load(Ordering::SeqCst),
        2,
        "a request resets the idle timer, so no keep-alive noop is sent"
    );

    // `protocolKeepAlive()` sends noops only to *remote* clients (`helper.c:866-885`); a local pair
    // is a thread in the same process, so a stale local client is never pinged.
    client.keep_alive_time_set(0);
    protocol_keep_alive();
    assert_eq!(
        noops.load(Ordering::SeqCst),
        2,
        "protocolKeepAlive ignores local clients"
    );

    protocol_free();
}

#[test]
fn protocol_free_frees_two_clients_and_is_idempotent() {
    reset();
    let handled = Arc::new(AtomicUsize::new(0));
    protocol_local_worker_set(simple_worker(Arc::clone(&handled)));

    let _client1 = protocol_local_get(ProtocolStorageType::Pg, 0, 1).expect("get 1");
    let _client2 = protocol_local_get(ProtocolStorageType::Repo, 0, 2).expect("get 2");

    // Freeing both cached clients and then an empty helper must not double-free.
    protocol_free();
    protocol_free();

    // The helper is empty again, so the triple is rebuilt.
    let client3 = protocol_local_get(ProtocolStorageType::Pg, 0, 1).expect("rebuild");
    protocol_free();
    drop(client3);
}

// ---------------------------------------------------------------------------
// protocol_server and the socket session
// ---------------------------------------------------------------------------

#[test]
fn protocol_server_writes_local_greeting() {
    let (mut client_stream, server_stream) = UnixStream::pair().expect("socketpair");
    let (read, write) = server_io(server_stream);

    // The plain socket server accepts the session unchanged.
    let mut socket_server = ProtocolSocketServer;
    let _server = protocol_server(
        Some(&mut socket_server),
        ProtocolSocketSession::new(read, write),
    )
    .expect("server");

    assert_eq!(
        read_line(&mut client_stream),
        format!(
            "{{\"name\":\"{PROJECT_NAME}\",\"service\":\"{PROTOCOL_SERVICE_LOCAL}\",\"version\":\"{PROJECT_VERSION}\"}}"
        )
    );
}

/// The `Send` boundary the threaded pair relies on.
#[test]
fn socket_session_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Box<dyn IoRead + Send>>();
    assert_send::<Box<dyn IoWrite + Send>>();
}
