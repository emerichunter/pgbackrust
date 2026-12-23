//! The local and remote role commands (`cmdLocal`/`cmdRemote`).
//!
//! These mirror the upstream cases in `remoteTest.c` and `localTest.c`: a valid handshake served
//! over a real transport, the stop-file error, the lock the remote takes when it is the main
//! remote process, and a request served by a ported handler. The transport is the same
//! `UnixStream` pair the protocol crate's helper uses; a spawned process on the same host is the
//! next slice, and the role commands are the server half, driven here directly.
//!
//! The malformed-handshake and missing-parameter cases assert the exact upstream error, and the
//! child-exits cases assert that a peer which dies before answering produces an error rather than
//! a hang, and that the child is gone afterwards.

use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate_command::local::cmd_local;
use crate_command::remote::cmd_remote;
use crate_command::restore::PROTOCOL_COMMAND_RESTORE_FILE;
use crate_crypto::spec::CipherSpec;
use crate_error::{Error, Result, error_type};
use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_io::compress::CompressType;
use crate_io::read::{IoReadDriver, Read};
use crate_io::write::{IoWriteDriver, Write};
use crate_io::{Buffer, IoRead, IoWrite};
use crate_pack::{IdParam, PackRead, WriteParam};
use crate_protocol::client::ProtocolClient;
use crate_protocol::pack_new;
use crate_protocol::protocol::PROTOCOL_COMMAND_EXIT;
use crate_protocol::server::protocol_server_new;

/// Serialises the tests that publish a global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// Read/write driver over one end of a socket pair (the plain local transport).
struct SocketDriver {
    stream: UnixStream,
    eof: bool,
}

impl IoReadDriver for SocketDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self.stream.read(&mut scratch).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                "unable to read from protocol socket",
            )
        })?;

        if read == 0 {
            self.eof = true;
        }

        let _ = buffer.append(&scratch[..read]);

        Ok(read)
    }
}

impl IoWriteDriver for SocketDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> Result<()> {
        self.stream.write_all(buffer.bytes()).map_err(|error| {
            Error::throw_sys(
                error_type("file-write"),
                error.raw_os_error().unwrap_or(0),
                "unable to write to protocol socket",
            )
        })
    }
}

/// Client-side IO over a socket end.
fn client_io(stream: UnixStream) -> (Box<dyn IoRead>, Box<dyn IoWrite>) {
    let read = Read::new_open(SocketDriver {
        stream: stream.try_clone().expect("clone client socket"),
        eof: false,
    })
    .expect("open client read");
    let write = Write::new_open(SocketDriver { stream, eof: false }).expect("open client write");

    (Box::new(read), Box::new(write))
}

/// Server-side IO over a socket end; the `Send` bound lets the server run on its own thread.
fn server_io(stream: UnixStream) -> (Box<dyn IoRead + Send>, Box<dyn IoWrite + Send>) {
    let read = Read::new_open(SocketDriver {
        stream: stream.try_clone().expect("clone server socket"),
        eof: false,
    })
    .expect("open server read");
    let write = Write::new_open(SocketDriver { stream, eof: false }).expect("open server write");

    (Box::new(read), Box::new(write))
}

/// Which role command the server thread runs.
#[derive(Clone, Copy)]
enum Role {
    Local,
    Remote,
}

/// Run `cmd_local`/`cmd_remote` on its own thread over the server end of a socket pair.
fn spawn_server(stream: UnixStream, service: &str, role: Role) -> JoinHandle<Result<()>> {
    let (read, write) = server_io(stream);
    let service = service.to_string();

    thread::spawn(move || {
        let mut server = protocol_server_new(&format!("{service}-1"), &service, read, write)?;

        match role {
            Role::Local => cmd_local(&mut server),
            Role::Remote => cmd_remote(&mut server),
        }
    })
}

/// Connect a client to the client end of a socket pair.
fn connect_client(stream: UnixStream, service: &str) -> Result<ProtocolClient> {
    let (read, write) = client_io(stream);
    ProtocolClient::new("test", service, read, write)
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// A unique temporary directory for one test.
fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-remote-local-{name}-{}-{}",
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

/// Load a config for a role command (`HRN_CFG_LOAD(..., .role = ...)`).
///
/// The command line carries the role as `command:role`, which is how the parser selects the role
/// the upstream harness sets directly.
fn load_conf(root: &Path, command_role: &str, extra: &[&str]) {
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nlog-path={}\nlog-level-console=off\n",
            root.join("log").display()
        ),
    )
    .expect("write config");

    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
    ];
    for value in extra {
        args.push((*value).to_string());
    }
    args.push(command_role.to_string());

    crate_config::load::cfg_load(&args);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `cmdRemote()` serves the noop handshake when it is not the main remote process.
#[test]
fn remote_noop_handshake_no_lock() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("remote-noop");
    load_conf(
        &root,
        "info:remote",
        &["--stanza=test1", "--process=1", "--remote-type=repo"],
    );

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "remote", Role::Remote);

    let client = connect_client(client_stream, "remote").expect("client");
    client.no_op().expect("noop");
    drop(client);

    server.join().expect("server thread").expect("server ok");
}

/// `cmdRemote()` reports the stop file the way upstream does.
#[test]
fn remote_stop_file_errors() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("remote-stop");
    let lock_path = root.join("lock");
    std::fs::create_dir_all(&lock_path).expect("create lock path");
    std::fs::write(lock_path.join("all.stop"), b"").expect("write stop file");

    load_conf(
        &root,
        "archive-push:remote",
        &[
            "--stanza=test",
            "--process=0",
            "--remote-type=repo",
            &format!("--lock-path={}", lock_path.display()),
        ],
    );

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "remote", Role::Remote);

    let client = connect_client(client_stream, "remote").expect("client");
    let error = client.no_op().expect_err("stop file must error");
    assert_eq!(error.name(), "stop");
    assert_eq!(
        error.message(),
        "raised from test: stop file exists for all stanzas"
    );

    client.no_exit();
    drop(client);

    server.join().expect("server thread").expect("server ok");
}

/// `cmdRemote()` takes the command lock when it is the main remote process and the command needs
/// one, and the lock file exists for the duration.
#[test]
fn remote_acquires_lock() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("remote-lock");
    let lock_path = root.join("lock");
    std::fs::create_dir_all(&lock_path).expect("create lock path");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    load_conf(
        &root,
        "archive-push:remote",
        &[
            "--stanza=test",
            "--process=0",
            "--remote-type=repo",
            "--repo=1",
            &format!("--lock-path={}", lock_path.display()),
            &format!("--repo1-path={}", repo.display()),
        ],
    );

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "remote", Role::Remote);

    let client = connect_client(client_stream, "remote").expect("client");
    client.no_op().expect("noop");

    assert!(
        lock_path.join("test-archive-1.lock").exists(),
        "lock file must exist while the remote holds it"
    );

    drop(client);
    server.join().expect("server thread").expect("server ok");
}

/// `cmdLocal()` serves the noop handshake.
#[test]
fn local_noop_handshake() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("local-noop");
    load_conf(
        &root,
        "archive-get:local",
        &[
            "--stanza=test1",
            "--pg-path=/path/to/pg",
            "--process=1",
            "--remote-type=repo",
        ],
    );

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "local", Role::Local);

    let client = connect_client(client_stream, "local").expect("client");
    client.no_op().expect("noop");
    drop(client);

    server.join().expect("server thread").expect("server ok");
}

/// A first request that is not `noop` fails the handshake with upstream's message.
#[test]
fn remote_malformed_handshake() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("remote-malformed");
    load_conf(
        &root,
        "info:remote",
        &["--stanza=test1", "--process=1", "--remote-type=repo"],
    );

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "remote", Role::Remote);

    let client = connect_client(client_stream, "remote").expect("client");

    // `exit` is a valid protocol command but not the noop the handshake requires.
    let error = client
        .request(PROTOCOL_COMMAND_EXIT, None)
        .expect_err("non-noop first request must fail");
    assert_eq!(error.name(), "format");
    assert_eq!(error.message(), "raised from test: noop expected");

    client.no_exit();
    drop(client);

    server.join().expect("server thread").expect("server ok");
}

/// A handler that requires a parameter pack reports the error when the request has none.
#[test]
fn local_missing_parameter_errors() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("local-missing");
    load_conf(
        &root,
        "restore:local",
        &[
            "--stanza=test1",
            "--process=1",
            "--remote-type=repo",
            "--job-retry=0",
        ],
    );

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "local", Role::Local);

    let client = connect_client(client_stream, "local").expect("client");

    // `rs-f` is the restore-file handler, which requires a parameter pack.
    let error = client
        .request(PROTOCOL_COMMAND_RESTORE_FILE, None)
        .expect_err("missing parameter must error");
    assert_eq!(error.name(), "format");
    assert!(
        error.message().contains("parameter pack"),
        "unexpected message: {}",
        error.message()
    );

    drop(client);

    server.join().expect("server thread").expect("server ok");
}

/// `cmdRemote()` serves a real handler request: the `opt-g` config-option handler returns the
/// requested option values as a JSON array.
#[test]
fn remote_serves_config_option_request() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("remote-opt");
    load_conf(
        &root,
        "info:remote",
        &["--stanza=test1", "--process=1", "--remote-type=repo"],
    );

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "remote", Role::Remote);

    let client = connect_client(client_stream, "remote").expect("client");
    client.no_op().expect("noop");

    // `PROTOCOL_COMMAND_CONFIG_OPTION` = STRID5("opt-g", 0x7dd20f0).
    let mut param = pack_new();
    param
        .write_str(Some(b"stanza"), WriteParam::Default)
        .expect("pack stanza");
    param
        .write_str(Some(b"process"), WriteParam::Default)
        .expect("pack process");

    let response = client
        .request(0x7dd20f0, Some(param))
        .expect("config-option request")
        .expect("config-option response");
    let mut pack = PackRead::new(&response);
    let json = pack
        .read_str(IdParam::Default)
        .expect("read json")
        .expect("json present");
    assert_eq!(String::from_utf8_lossy(&json), r#"["test1",1]"#);

    drop(client);
    server.join().expect("server thread").expect("server ok");
}

/// Hex SHA-1 of `bytes`, the checksum the push core appends to a segment name.
fn sha1_hex(bytes: &[u8]) -> String {
    let digest =
        crate_crypto::hash::hash_one(crate_crypto::hash::HASH_TYPE_SHA1, bytes).expect("sha1");
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// `cmdLocal()` serves an `archive-push-file` request end to end: the segment reaches the
/// repository through the protocol, not through a direct call to the push core.
#[test]
fn local_serves_archive_push_file_request() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("local-push");
    let repo = root.join("repo");
    let pg = root.join("pg");
    let pg_wal = pg.join("pg_wal");
    for dir in [
        repo.join("archive/test/11-1"),
        pg_wal.clone(),
        root.join("log"),
    ] {
        std::fs::create_dir_all(&dir).expect("create dir");
    }

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\ncompress-type=none\n\n[test]\npg1-path={}\n",
            repo.display(),
            root.join("log").display(),
            pg.display()
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "--pg-path=/path/to/pg".to_string(),
        "--process=1".to_string(),
        "--remote-type=repo".to_string(),
        "--job-retry=0".to_string(),
        "archive-push:local".to_string(),
    ];
    crate_config::load::cfg_load(&args);

    let segment = "000000010000000100000001";
    let content = b"wal-segment-through-protocol";
    let source = pg_wal.join(segment);
    std::fs::write(&source, content).expect("write source");

    // The `ap-f` request pack the async worker writes (`archivePushAsyncParam`).
    let mut param = pack_new();
    param
        .write_str(
            Some(source.to_string_lossy().as_bytes()),
            WriteParam::Default,
        )
        .expect("pack wal source");
    param
        .write_bool(false, WriteParam::Default)
        .expect("pack header check");
    param
        .write_bool(false, WriteParam::Default)
        .expect("pack mode check");
    param
        .write_u32(0, WriteParam::Default)
        .expect("pack version");
    param
        .write_u64(0, WriteParam::Default)
        .expect("pack system id");
    param
        .write_str(Some(segment.as_bytes()), WriteParam::Default)
        .expect("pack archive file");
    param
        .write_u32(CompressType::None.id() as u32, WriteParam::Default)
        .expect("pack compress type");
    param
        .write_i32(0, WriteParam::Default)
        .expect("pack compress level");
    param
        .write_str_lst(None, IdParam::Default)
        .expect("pack prior error list");
    param
        .write_array_begin(IdParam::Default)
        .expect("pack repo array begin");
    param
        .write_obj_begin(IdParam::Default)
        .expect("pack repo object begin");
    param
        .write_u32(0, WriteParam::Default)
        .expect("pack repo idx");
    param
        .write_str(Some(b"11-1"), WriteParam::Default)
        .expect("pack archive id");
    param
        .write_u32(5, WriteParam::Default)
        .expect("pack format");
    CipherSpec::none()
        .pack(&mut param)
        .expect("pack cipher spec");
    param
        .write_str(None, WriteParam::Default)
        .expect("pack cipher id");
    param.write_obj_end().expect("pack repo object end");
    param.write_array_end().expect("pack repo array end");

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_server(server_stream, "local", Role::Local);

    let client = connect_client(client_stream, "local").expect("client");
    client.no_op().expect("noop");

    // `PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE` = STRID5("ap-f", 0x36e010).
    client
        .request(0x36e010, Some(param))
        .expect("archive-push-file request");

    // The segment is in the repository, named exactly as the push core writes it.
    let checksum = sha1_hex(content);
    let stored = repo.join(format!(
        "archive/test/11-1/{}/{segment}-{checksum}",
        &segment[..16]
    ));
    assert!(
        stored.exists(),
        "segment must be pushed through the protocol: {}",
        stored.display()
    );
    assert_eq!(std::fs::read(&stored).expect("read stored"), content);

    drop(client);
    server.join().expect("server thread").expect("server ok");
}

// ---------------------------------------------------------------------------
// Spawned-child transport
// ---------------------------------------------------------------------------
/// A read/write driver over a `std::io::Read + std::io::Write + AsRawFd` value.
struct FdDriver<R> {
    reader: R,
    eof: bool,
}

impl<R: std::io::Read + AsRawFd> IoReadDriver for FdDriver<R> {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.reader.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self.reader.read(&mut scratch).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                "unable to read from child",
            )
        })?;

        if read == 0 {
            self.eof = true;
        }

        let _ = buffer.append(&scratch[..read]);

        Ok(read)
    }
}

impl<R: std::io::Write + AsRawFd> IoWriteDriver for FdDriver<R> {
    fn fd(&self) -> Option<i32> {
        Some(self.reader.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> Result<()> {
        self.reader.write_all(buffer.bytes()).map_err(|error| {
            Error::throw_sys(
                error_type("file-write"),
                error.raw_os_error().unwrap_or(0),
                "unable to write to child",
            )
        })
    }
}

/// A spawned child plus the pipes that speak to it, killed when the transport is dropped.
///
/// This is the plain local transport in test form: the process is spawned, the client speaks over
/// its pipes, and the child is cleaned up on every exit path — including the path where the child
/// dies before answering.
struct SpawnedChild {
    child: Child,
}

impl SpawnedChild {
    /// Spawn `program` with `args` and pipe stdin/stdout.
    fn spawn(program: &str, args: &[&str]) -> Self {
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");

        Self { child }
    }

    /// The child's process id.
    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// A client reading from the child's stdout and writing to its stdin.
    fn client(&mut self, service: &str) -> Result<ProtocolClient> {
        let stdout = self.child.stdout.take().expect("child stdout");
        let stdin = self.child.stdin.take().expect("child stdin");

        let read = Read::new_open(FdDriver {
            reader: stdout,
            eof: false,
        })
        .expect("open child read");
        let write = Write::new_open(FdDriver {
            reader: stdin,
            eof: false,
        })
        .expect("open child write");

        ProtocolClient::new("child", service, Box::new(read), Box::new(write))
    }

    /// Whether the child has already exited (polling briefly so a just-exited child is reaped).
    fn exited(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if self.child.try_wait().expect("try_wait").is_some() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for SpawnedChild {
    fn drop(&mut self) {
        // Every exit path cleans the child up.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A child that exits before answering produces an error, not a hang.
#[test]
fn child_exits_before_answering() {
    let mut child = SpawnedChild::spawn("/bin/true", &[]);

    let begin = Instant::now();
    let result = child.client("remote");
    let elapsed = begin.elapsed();

    assert!(result.is_err(), "a dead child must not hand back a client");
    assert!(
        elapsed < Duration::from_secs(5),
        "the client must not hang waiting for a dead child (took {elapsed:?})"
    );

    // The transport cleans the child up.
    assert!(child.exited(), "child must be gone after the failure");
}

/// A child that is still running when the parent is done is cleaned up, not left behind.
#[test]
fn child_is_cleaned_up_on_failure() {
    // A child that answers the greeting and then blocks, so it is still running when the parent
    // drops the transport.
    let greeting = format!(
        "{{\"name\":\"{PROJECT_NAME}\",\"service\":\"remote\",\"version\":\"{PROJECT_VERSION}\"}}\n"
    );
    let script = format!("printf '%s' '{greeting}'; sleep 30");
    let mut child = SpawnedChild::spawn("/bin/sh", &["-c", &script]);
    let pid = child.pid();

    let client = child.client("remote").expect("client handshake");
    drop(client);

    // The transport is dropped here, which must clean the child up.
    drop(child);

    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "child {pid} must be gone after the transport drops it"
    );
}
