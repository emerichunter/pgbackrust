//! Remote storage protocol round-trips (`storageRemoteTest.c` shapes, `protocolTest.c` framing).
//!
//! The remote process is a `ProtocolServer` running the storage handler list on its own thread over
//! a socket pair — the plain local transport. The proxy is [`crate_storage::remote::storage_remote_new`]
//! over a client connected to the same pair, so every operation below crosses the protocol.

use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use crate_config::load::cfg_load;
use crate_error::{Error, Result, error_type};
use crate_io::read::{IoReadDriver, Read};
use crate_io::write::{IoWriteDriver, Write};
use crate_io::{Buffer, IoRead, IoWrite};
use crate_pack::{IdParam, PackRead, ReadParam, WriteParam};
use crate_protocol::client::ProtocolClient;
use crate_protocol::server::{ProtocolServerHandler, protocol_server_new, protocol_server_process};
use crate_storage::remote::{RemoteStorage, storage_remote_handler_list, storage_remote_new};
use crate_storage::storage::Storage;

/// Serialises the tests that publish the global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// Transport (the plain local transport)
// ---------------------------------------------------------------------------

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

fn client_io(stream: UnixStream) -> (Box<dyn IoRead>, Box<dyn IoWrite>) {
    let read = Read::new_open(SocketDriver {
        stream: stream.try_clone().expect("clone client socket"),
        eof: false,
    })
    .expect("open client read");
    let write = Write::new_open(SocketDriver { stream, eof: false }).expect("open client write");

    (Box::new(read), Box::new(write))
}

fn server_io(stream: UnixStream) -> (Box<dyn IoRead + Send>, Box<dyn IoWrite + Send>) {
    let read = Read::new_open(SocketDriver {
        stream: stream.try_clone().expect("clone server socket"),
        eof: false,
    })
    .expect("open server read");
    let write = Write::new_open(SocketDriver { stream, eof: false }).expect("open server write");

    (Box::new(read), Box::new(write))
}

/// Run the storage handler list on the server end of a socket pair.
fn spawn_storage_server(stream: UnixStream) -> JoinHandle<Result<()>> {
    let (read, write) = server_io(stream);

    thread::spawn(move || {
        let mut server = protocol_server_new("remote-1", "remote", read, write)?;
        let handlers: Vec<ProtocolServerHandler> = storage_remote_handler_list();
        protocol_server_process(&mut server, None, &handlers)
    })
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-remote-{name}-{}-{}",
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

/// Load a remote-role config whose repository root is `repo`.
fn load_remote_conf(root: &Path, repo: &Path) {
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n",
            repo.display(),
            root.join("log").display()
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "--process=1".to_string(),
        "--remote-type=repo".to_string(),
        "archive-push:remote".to_string(),
    ];
    cfg_load(&args);
}

/// Connect a client to the test server and build the proxy.
fn proxy(root: &Path, repo: &Path) -> (RemoteStorage, JoinHandle<Result<()>>) {
    load_remote_conf(root, repo);

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_storage_server(server_stream);

    let (read, write) = client_io(client_stream);
    let client = ProtocolClient::new("test", "remote", read, write).expect("client");

    let storage = storage_remote_new(0o640, 0o750, true, 0, None, client, 0).expect("proxy");
    (storage, server)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The feature request reports the remote base path and feature bitmask (`storageRemoteFeatureProtocol`).
#[test]
fn proxy_reports_feature_and_path() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("feature");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    let (storage, server) = proxy(&root, &repo);

    assert_eq!(storage.base_path(), repo.to_string_lossy());
    // path(0) | pathSync(1) | hardLink(2) | symLink(3) | infoDetail(4) | fileRemoveMissing(7)
    assert!(storage.has_feature(0), "path feature");
    assert!(storage.has_feature(3), "sym link feature");
    assert!(storage.has_feature(4), "info detail feature");

    drop(storage);
    server.join().expect("server thread").expect("server ok");
}

/// A file written through the proxy is readable through the proxy and lives on the remote.
#[test]
fn proxy_write_read_remove_round_trip() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("round-trip");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    let (storage, server) = proxy(&root, &repo);

    storage
        .create_dir("archive", 0o750, false, false)
        .expect("create path");
    assert!(repo.join("archive").is_dir());

    let content = b"through-the-proxy";
    storage
        .write_file(
            "archive/000000010000000100000001",
            content,
            &crate_storage::storage::write_options_default(),
        )
        .expect("write file");

    // The file landed on the remote filesystem, exactly.
    let remote_file = repo.join("archive/000000010000000100000001");
    assert!(remote_file.exists(), "remote file must exist");
    assert_eq!(std::fs::read(&remote_file).expect("read remote"), content);

    // Read it back through the proxy.
    let read = storage
        .open_read("archive/000000010000000100000001", 0, None)
        .expect("read file");
    assert_eq!(read, content);

    // Info and list see it.
    let info = storage
        .info(
            "archive/000000010000000100000001",
            crate_storage::storage::InfoLevel::Basic,
            true,
        )
        .expect("info");
    assert!(info.exists);
    assert_eq!(info.size, content.len() as u64);

    let list = storage
        .info_list("archive", crate_storage::storage::InfoLevel::Basic)
        .expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name.as_deref(), Some("000000010000000100000001"));

    storage
        .remove_file("archive/000000010000000100000001", true)
        .expect("remove file");
    assert!(!remote_file.exists(), "remote file must be gone");

    storage.remove_dir("archive", false).expect("remove path");
    assert!(!repo.join("archive").exists());

    drop(storage);
    server.join().expect("server thread").expect("server ok");
}

/// A missing read fails the same way a local missing read does.
#[test]
fn proxy_read_missing_errors() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("read-missing");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    let (storage, server) = proxy(&root, &repo);

    let error = storage
        .open_read("BOGUS", 0, None)
        .expect_err("missing read must fail");
    assert_eq!(error.name(), "file-missing");
    assert!(
        error
            .message()
            .contains("unable to open missing file 'BOGUS' for read")
    );

    drop(storage);
    server.join().expect("server thread").expect("server ok");
}

/// A remote error surfaces locally with the remote's message, never a silent success.
#[test]
fn proxy_remote_error_surfaces() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("remote-error");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    let (storage, server) = proxy(&root, &repo);

    // The remote performs the remove against its storage and fails; the proxy must not turn that
    // into a success.
    let error = storage
        .remove_file("BOGUS", true)
        .expect_err("removing a missing file with error_on_missing must fail");
    assert_eq!(error.name(), "file-remove");
    assert!(
        error.message().contains("unable to remove file 'BOGUS'"),
        "unexpected message: {}",
        error.message()
    );

    // The same request without error_on_missing succeeds.
    storage
        .remove_file("BOGUS", false)
        .expect("remove missing without error");

    drop(storage);
    server.join().expect("server thread").expect("server ok");
}

/// A read larger than the protocol buffer is chunked like upstream: one response per buffer-sized
/// chunk, with the last chunk short and the end-of-stream result pack attached.
#[test]
fn oversized_read_is_chunked() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("chunked");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    load_remote_conf(&root, &repo);

    // A small protocol buffer makes the chunk boundaries visible.
    let previous = crate_io::io::io_buffer_size();
    crate_io::io::io_buffer_size_set(100);

    // 250 bytes → chunks of 100, 100, 50.
    let content: Vec<u8> = (0..250u32).map(|idx| (idx % 251) as u8).collect();
    std::fs::write(repo.join("big"), &content).expect("write big file");

    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let server = spawn_storage_server(server_stream);
    let (read, write) = client_io(client_stream);
    let client = ProtocolClient::new("test", "remote", read, write).expect("client");

    // Initialize the remote state the way the proxy does: `PROTOCOL_COMMAND_STORAGE_FEATURE`.
    client.request(0x1b730, None).expect("feature request");

    // `PROTOCOL_COMMAND_STORAGE_READ` = STRID5("s-rd", 0x24b730).
    let session = client.session_new(0x24b730, false);

    let mut param = crate_protocol::pack_new();
    param
        .write_str(Some(b"big"), WriteParam::Default)
        .expect("pack file");
    param
        .write_u64(0, WriteParam::Default)
        .expect("pack offset");
    param.write_null().expect("pack limit");
    param
        .write_str(None, WriteParam::Default)
        .expect("pack version");
    param
        .write_pack(None, IdParam::Default)
        .expect("pack filter");

    let response = session.session_open(Some(param)).expect("open read");
    let mut chunks: Vec<usize> = Vec::new();
    let mut collected = Vec::new();
    let mut data = response;
    let mut skip_exists = true;

    loop {
        let bytes = data.expect("response data");
        let mut reader = PackRead::new(&bytes);

        if skip_exists {
            let exists = reader
                .read_bool(ReadParam::Default)
                .expect("read exists flag");
            assert!(exists);
            skip_exists = false;
        }

        let empty = reader.read_bool(ReadParam::Default).expect("read eof flag");

        if !empty {
            let chunk = reader
                .read_bin(IdParam::Default)
                .expect("read chunk")
                .expect("chunk");
            chunks.push(chunk.len());
            collected.extend_from_slice(&chunk);
        }

        if session.closed() {
            // End-of-stream carries the filter result pack.
            let _ = reader.read_pack(IdParam::Default).expect("read results");
            break;
        }

        data = session.session_request(None).expect("next chunk");
    }

    crate_io::io::io_buffer_size_set(previous);

    assert_eq!(
        chunks,
        vec![100, 100, 50],
        "chunk sizes must follow the buffer"
    );
    assert_eq!(collected, content);

    drop(client);
    server.join().expect("server thread").expect("server ok");
}
