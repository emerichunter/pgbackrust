//! The protocol helper — the local client/server pair (`src/protocol/helper.c`, local half).
//!
//! Upstream `protocolLocalGet` execs the pgBackRest binary with the `local` command role and
//! connects a [`crate::client::ProtocolClient`] to it over pipes. PgBackRust drives workers as
//! threads over a `UnixStream` pair in the same process (AGENTS.md section 3: sync-first, threads
//! for local parallelism), so the helper spawns the peer end on its own thread using a registered
//! worker. The worker is the Rust equivalent of the exec'd command: it owns the server-side streams
//! and runs the protocol server loop for one connection.
//!
//! ## Ownership
//!
//! A cached entry owns its [`ProtocolClient`]; callers receive a non-owning handle
//! (`ProtocolClient::share`) exactly as upstream hands out a borrowed `ProtocolClient *`.
//! [`protocol_helper_free`] drops the owning value (which sends the exit request) and joins the
//! worker, then removes the cache entry, so a later [`protocol_local_get`] for the same triple
//! builds a fresh pair instead of returning a freed client.
//!
//! ## Scope
//!
//! The remote half — `protocolRemoteGet`, the remote branch of [`protocol_helper_free`], the
//! TLS/SSH transport and the remote config handshake in [`protocol_server`] — is a later slice.
//! The local half is complete and tested.

use std::cell::RefCell;
use std::fmt;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate_config::config::{cfg_command_name, cfg_option_group_idx_default, cfg_option_idx_test};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_error::{Error, error_type, name};
use crate_io::read::{IoReadDriver, Read as ReadObject};
use crate_io::write::{IoWriteDriver, Write as WriteObject};
use crate_io::{Buffer, IoRead, IoWrite};

use crate::client::ProtocolClient;
use crate::protocol::{PROTOCOL_SERVICE_LOCAL, ProtocolStorageType};
use crate::server::{ProtocolServer, protocol_server_new};

// ---------------------------------------------------------------------------
// Locality predicates
// ---------------------------------------------------------------------------

/// Is pg local? (`pgIsLocal`).
#[must_use]
pub fn pg_is_local(pg_idx: u32) -> bool {
    !cfg_option_idx_test(ConfigOption::PgHost, pg_idx as usize)
}

/// Error if PostgreSQL is not local, i.e. `pg-host` is set (`pgIsLocalVerify`).
///
/// # Errors
/// `host-invalid` when the default pg group has a `pg-host`, matching upstream's message.
pub fn pg_is_local_verify() -> crate_error::Result<()> {
    if !pg_is_local(cfg_option_group_idx_default(ConfigOptionGroup::Pg) as u32) {
        return Err(Error::throw(
            error_type(name::HOST_INVALID),
            format!(
                "{} command must be run on the PostgreSQL host",
                cfg_command_name()
            ),
        ));
    }

    Ok(())
}

/// Is the repository local? (`repoIsLocal`).
#[must_use]
pub fn repo_is_local(repo_idx: u32) -> bool {
    !cfg_option_idx_test(ConfigOption::RepoHost, repo_idx as usize)
}

// ---------------------------------------------------------------------------
// Socket IO driver
// ---------------------------------------------------------------------------

/// Read/write driver over one end of a socket pair (`socketRead`/`socketWrite`).
#[derive(Debug)]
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

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_error::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self.stream.read(&mut scratch).map_err(socket_read_error)?;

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

    fn write(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        self.stream
            .write_all(buffer.bytes())
            .map_err(socket_write_error)
    }
}

fn socket_read_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_READ),
        error.raw_os_error().unwrap_or(0),
        "unable to read from protocol socket",
    )
}

fn socket_write_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_WRITE),
        error.raw_os_error().unwrap_or(0),
        "unable to write to protocol socket",
    )
}

/// Client-side IO over a socket end.
fn client_io(stream: UnixStream) -> (Box<dyn IoRead>, Box<dyn IoWrite>) {
    let read = ReadObject::new_open(SocketDriver {
        stream: stream.try_clone().expect("clone client socket"),
        eof: false,
    })
    .expect("open client read");
    let write =
        WriteObject::new_open(SocketDriver { stream, eof: false }).expect("open client write");

    (Box::new(read), Box::new(write))
}

/// Server-side IO over a socket end. The `Send` bound lets the server run on its own thread.
fn server_io(stream: UnixStream) -> (Box<dyn IoRead + Send>, Box<dyn IoWrite + Send>) {
    let read = ReadObject::new_open(SocketDriver {
        stream: stream.try_clone().expect("clone server socket"),
        eof: false,
    })
    .expect("open server read");
    let write =
        WriteObject::new_open(SocketDriver { stream, eof: false }).expect("open server write");

    (Box::new(read), Box::new(write))
}

// ---------------------------------------------------------------------------
// Server session / server
// ---------------------------------------------------------------------------

/// Server-side socket session for a protocol pair (upstream `IoSession`).
///
/// Upstream carries a driver object plus `authenticated`/`peerName`; the local pair has no TLS, so
/// this is the socket half of that interface. The TLS driver is the remote slice.
pub struct ProtocolSocketSession {
    read: Box<dyn IoRead + Send>,
    write: Box<dyn IoWrite + Send>,
}

impl ProtocolSocketSession {
    /// Wrap the server end of a socket pair (`ioSessionIoRead`/`ioSessionIoWrite`).
    #[must_use]
    pub fn new(read: Box<dyn IoRead + Send>, write: Box<dyn IoWrite + Send>) -> Self {
        Self { read, write }
    }
}

impl fmt::Debug for ProtocolSocketSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtocolSocketSession")
            .finish_non_exhaustive()
    }
}

/// Server that creates sessions for a protocol pair (upstream `IoServer`).
///
/// The TLS accept is the remote slice; the plain socket server is the identity accept the local
/// pair uses.
pub trait ProtocolIoServer {
    /// Accept a session (`ioServerAccept`).
    ///
    /// # Errors
    /// Any error from the underlying transport.
    fn accept(
        &mut self,
        session: ProtocolSocketSession,
    ) -> crate_error::Result<ProtocolSocketSession>;
}

/// A plain (non-TLS) socket server (`socketServer`).
#[derive(Debug, Default)]
pub struct ProtocolSocketServer;

impl ProtocolIoServer for ProtocolSocketServer {
    fn accept(
        &mut self,
        session: ProtocolSocketSession,
    ) -> crate_error::Result<ProtocolSocketSession> {
        Ok(session)
    }
}

/// Build the server half of a protocol pair over a socket session (`protocolServer`).
///
/// The upstream function also performs the TLS accept and the remote config handshake; both belong
/// to the remote slice. The local pair has no TLS server, so the `None` path wraps the socket
/// session directly and constructs the server with the `local` service.
///
/// # Errors
/// Any error from accepting the session or writing the greeting.
pub fn protocol_server(
    tls_server: Option<&mut dyn ProtocolIoServer>,
    socket_session: ProtocolSocketSession,
) -> crate_error::Result<ProtocolServer> {
    let session = match tls_server {
        Some(server) => server.accept(socket_session)?,
        None => socket_session,
    };

    protocol_server_new(
        PROTOCOL_SERVICE_LOCAL,
        PROTOCOL_SERVICE_LOCAL,
        session.read,
        session.write,
    )
}

// ---------------------------------------------------------------------------
// Helper cache
// ---------------------------------------------------------------------------

/// One cached client (`ProtocolHelperClient`).
///
/// Upstream also carries a `ProtocolClientType` (`local`/`remote`); only local clients exist until
/// the remote slice lands, so the cache is keyed by storage type, host and process.
struct HelperClient {
    /// Storage type.
    storage_type: ProtocolStorageType,
    /// Host index.
    host_idx: u32,
    /// Process id.
    process_id: u32,
    /// The owning client.
    client: ProtocolClient,
    /// The peer thread running the server loop.
    worker: JoinHandle<crate_error::Result<()>>,
}

/// The helper's cached state (`protocolHelper`).
#[derive(Default)]
struct HelperState {
    /// Client list.
    client_list: Vec<HelperClient>,
}

/// The peer (server) half of a local protocol pair.
///
/// Upstream `protocolLocalExec` execs the binary with the `local` command role; the worker is the
/// Rust equivalent, run on its own thread with the server end of a socket pair. It returns when the
/// client sends the exit request.
pub type ProtocolLocalWorker = Arc<
    dyn Fn(Box<dyn IoRead + Send>, Box<dyn IoWrite + Send>) -> crate_error::Result<()>
        + Send
        + Sync,
>;

thread_local! {
    /// Cached clients (`protocolHelper.clientList`). Thread-local because `ProtocolClient` is
    /// `!Send`; a command drives the helper from one thread.
    static HELPER: RefCell<HelperState> = const { RefCell::new(HelperState { client_list: Vec::new() }) };

    /// Worker used to spawn the peer end of a local pair (`protocolLocalExec` shim).
    static LOCAL_WORKER: RefCell<Option<ProtocolLocalWorker>> = const { RefCell::new(None) };
}

/// Register the worker used by [`protocol_local_get`] (`protocolLocalExec` shim).
pub fn protocol_local_worker_set(worker: ProtocolLocalWorker) {
    LOCAL_WORKER.with(|slot| *slot.borrow_mut() = Some(worker));
}

/// Find a cached client (`protocolHelperClientGet`), returning a handle to it.
fn helper_client_get(
    storage_type: ProtocolStorageType,
    host_idx: u32,
    process_id: u32,
) -> Option<ProtocolClient> {
    HELPER.with(|state| {
        state
            .borrow()
            .client_list
            .iter()
            .find(|entry| {
                entry.storage_type == storage_type
                    && entry.host_idx == host_idx
                    && entry.process_id == process_id
            })
            .map(|entry| entry.client.share())
    })
}

/// Get a local protocol client (`protocolLocalGet`).
///
/// The client for a `(storage type, host, process)` triple is created once and cached. The peer end
/// is spawned on its own thread with the registered [`protocol_local_worker_set`] worker, and a noop
/// is sent to catch initialization errors, exactly as upstream does after `protocolLocalExec`.
///
/// # Errors
/// `assert` when no local worker is registered, any error creating the socket pair or the client,
/// and any error from the initialization noop.
pub fn protocol_local_get(
    storage_type: ProtocolStorageType,
    host_idx: u32,
    process_id: u32,
) -> crate_error::Result<ProtocolClient> {
    if let Some(client) = helper_client_get(storage_type, host_idx, process_id) {
        return Ok(client);
    }

    let worker = LOCAL_WORKER
        .with(|slot| slot.borrow().clone())
        .ok_or_else(|| {
            Error::throw(error_type(name::ASSERT), "local protocol worker is not set")
        })?;

    let (client_stream, server_stream) = UnixStream::pair().map_err(|error| {
        Error::throw_sys(
            error_type(name::FILE_OPEN),
            error.raw_os_error().unwrap_or(0),
            "unable to create local protocol socket pair",
        )
    })?;

    let (client_read, client_write) = client_io(client_stream);
    let (server_read, server_write) = server_io(server_stream);

    let worker_thread = thread::spawn(move || worker(server_read, server_write));

    let name = format!("{PROTOCOL_SERVICE_LOCAL}-{process_id} protocol");
    let client = ProtocolClient::new(&name, PROTOCOL_SERVICE_LOCAL, client_read, client_write)?;

    // The cache owns the client; the caller gets a handle.
    let handle = client.share();
    HELPER.with(|state| {
        state.borrow_mut().client_list.push(HelperClient {
            storage_type,
            host_idx,
            process_id,
            client,
            worker: worker_thread,
        });
    });

    // Send noop to catch initialization errors.
    handle.no_op()?;

    Ok(handle)
}

/// Shut down a local client (`protocolHelperFree`).
///
/// Drops the owning client (which sends the exit request and frees the streams) and joins the
/// worker, then removes the cache entry so a later [`protocol_local_get`] rebuilds the pair. A
/// handle that is not cached is ignored, matching upstream.
pub fn protocol_helper_free(client: &ProtocolClient) {
    let entry = HELPER.with(|state| {
        let mut state = state.borrow_mut();
        let idx = state
            .client_list
            .iter()
            .position(|entry| entry.client.shares_state(client))?;
        Some(state.client_list.remove(idx))
    });

    if let Some(entry) = entry {
        free_entry(entry);
    }
}

/// Drop the owning client, then join the worker.
fn free_entry(entry: HelperClient) {
    // Drop the client first: its free resource sends the exit request the worker is waiting for.
    drop(entry.client);
    let _ = entry.worker.join();
}

/// Send keepalives to cached clients (`protocolKeepAlive`).
///
/// Only local clients exist until the remote slice lands, so every cached client is kept alive: a
/// noop is sent when the client has been idle past `PROTOCOL_KEEP_ALIVE_TIME`.
pub fn protocol_keep_alive() {
    let clients: Vec<ProtocolClient> = HELPER.with(|state| {
        state
            .borrow()
            .client_list
            .iter()
            .map(|entry| entry.client.share())
            .collect()
    });

    for client in clients {
        let _ = client.keep_alive();
    }
}

/// Free every cached client and the helper's own state (`protocolFree`).
pub fn protocol_free() {
    let entries: Vec<HelperClient> =
        HELPER.with(|state| std::mem::take(&mut state.borrow_mut().client_list));

    for entry in entries {
        free_entry(entry);
    }
}

#[cfg(test)]
mod tests;
