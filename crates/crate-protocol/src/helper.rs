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
//! The local half — [`protocol_local_get`], the local branch of [`protocol_helper_free`] and the
//! local worker pair — is complete and tested. The remote half (`protocolRemoteGet`, the remote
//! branch of the free and keep-alive paths, and the SSH/TLS transport in `src/protocol/helper.c`)
//! is ported here too: [`protocol_remote_get`] builds the SSH invocation upstream builds, hands it
//! to a registered [`RemoteTransportSpawner`] (process execution belongs to the command layer;
//! upstream's `protocolRemoteExec` is "a separate function solely so that it can be shimmed during
//! testing"), drives the protocol over the child's standard input/output, and caches one client per
//! `(storage type, host, process)`. The remote process is a real child process (upstream `ssh`
//! running the same binary in the `remote` command role), so a repository on another host works
//! exactly as it does upstream.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout};
use std::rc::Rc;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate_config::OPTION_BY_IDX;
use crate_config::config::{
    ConfigSource, LockType, cfg_bin, cfg_command, cfg_command_name, cfg_lock_remote_required,
    cfg_lock_type, cfg_option_bool, cfg_option_display, cfg_option_group_idx_default,
    cfg_option_group_idx_to_key, cfg_option_group_idx_total, cfg_option_idx_bool,
    cfg_option_idx_display, cfg_option_idx_name, cfg_option_idx_negate, cfg_option_idx_reset,
    cfg_option_idx_set, cfg_option_idx_source, cfg_option_idx_str, cfg_option_idx_str_id,
    cfg_option_idx_test, cfg_option_idx_total, cfg_option_idx_uint, cfg_option_name,
    cfg_option_str, cfg_option_test, cfg_option_uint, cfg_option_valid,
};
use crate_config::parse::{
    cfg_parse_command_role_name, cfg_parse_option_group, cfg_parse_option_group_id,
    cfg_parse_option_secure, cfg_parse_option_type, cfg_parse_option_valid,
};
use crate_config::{
    ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup, ConfigOptionType,
};
use crate_error::{Error, error_type, error_type_from_code, name};
use crate_io::read::{IoReadDriver, Read as ReadObject};
use crate_io::write::{IoWriteDriver, Write as WriteObject};
use crate_io::{Buffer, IoRead, IoWrite};
use crate_types::json::json_to_var;
use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};
use crate_types::variant::{VariantType, var_type, var_uint64, var_var_lst};

use crate::client::ProtocolClient;
use crate::protocol::{
    PROTOCOL_COMMAND_CONFIG_OPTION, PROTOCOL_SERVICE_LOCAL, PROTOCOL_SERVICE_REMOTE,
    ProtocolStorageType,
};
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

/// The client type (`ProtocolClientType`, `helper.c:33-37`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientType {
    /// `protocolClientLocal` (`STRID5("local", 0xc08dec0)`).
    Local,
    /// `protocolClientRemote` (`STRID5("remote", 0xb47b4b20)`).
    Remote,
}

/// The peer end of a cached client.
enum HelperPeer {
    /// A local pair: the peer runs the server loop on its own thread, joined on free.
    Local(JoinHandle<crate_error::Result<()>>),
    /// A remote pair: the peer is the transport child process, reaped on free.
    Remote(Rc<RefCell<RemoteChild>>),
}

/// One cached client (`ProtocolHelperClient`).
struct HelperClient {
    /// Client type (`local`/`remote`).
    client_type: ClientType,
    /// Storage type.
    storage_type: ProtocolStorageType,
    /// Host index.
    host_idx: u32,
    /// Process id.
    process_id: u32,
    /// The owning client.
    client: ProtocolClient,
    /// The peer end, freed with the client.
    peer: HelperPeer,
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
    client_type: ClientType,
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
                entry.client_type == client_type
                    && entry.storage_type == storage_type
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
    if let Some(client) = helper_client_get(ClientType::Local, storage_type, host_idx, process_id) {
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
            client_type: ClientType::Local,
            storage_type,
            host_idx,
            process_id,
            client,
            peer: HelperPeer::Local(worker_thread),
        });
    });

    // Send noop to catch initialization errors.
    handle.no_op()?;

    Ok(handle)
}

/// Shut down a cached client (`protocolHelperFree`).
///
/// Drops the owning client (which sends the exit request and frees the streams) and frees the peer
/// (joins the worker for a local pair, reaps the child for a remote pair), then removes the cache
/// entry so a later get rebuilds the pair. A handle that is not cached is ignored, matching
/// upstream.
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

/// Drop the owning client, then free the peer.
fn free_entry(entry: HelperClient) {
    let HelperClient { client, peer, .. } = entry;

    // Drop the client first: its free resource sends the exit request the peer is waiting for.
    drop(client);

    match peer {
        HelperPeer::Local(worker) => {
            let _ = worker.join();
        }
        HelperPeer::Remote(child) => {
            // Reap the transport child. `protocolHelperClientFree` logs a warning rather than
            // terminating when closing a client whose work is done; this crate has no logger, so a
            // slow exit is swallowed here the same way a warning would not change the outcome.
            let _ = child.borrow_mut().free();
        }
    }
}

/// Send keepalives to remote clients (`protocolKeepAlive`).
///
/// Upstream sends a noop only to `remote` clients (`helper.c:866-885`): a local pair is a thread in
/// the same process and does not idle out.
pub fn protocol_keep_alive() {
    let clients: Vec<ProtocolClient> = HELPER.with(|state| {
        state
            .borrow()
            .client_list
            .iter()
            .filter(|entry| entry.client_type == ClientType::Remote)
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

// ---------------------------------------------------------------------------
// Remote transport
// ---------------------------------------------------------------------------

/// The remote transport type (`repo-host-type` / `pg-host-type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteHostType {
    /// The transport is the `ssh` command (`repo-host-type=ssh`).
    Ssh,
    /// The transport is a direct TLS connection (`repo-host-type=tls`).
    Tls,
}

impl RemoteHostType {
    /// The transport name as it appears in `repo-host-type`/`pg-host-type`.
    fn name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Tls => "tls",
        }
    }

    /// Resolve the transport from its configured name.
    fn from_name(name: &str) -> Self {
        if name == "tls" { Self::Tls } else { Self::Ssh }
    }
}

/// The description of the transport process the helper wants executed (`execNew()`).
///
/// Upstream `protocolRemoteExec` builds this — the executable and its parameter list — and hands it
/// to `execOpen()`. PgBackRust keeps the description here and hands it to a registered
/// [`RemoteTransportSpawner`], because process execution belongs to the command layer (AGENTS.md
/// round 76-repair): this crate speaks the protocol, it does not spawn. The pipes are always the
/// child's standard input, output and error, exactly the descriptors `execOpen()` opens
/// (`exec.c:333-382`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    /// The executable to run (`cmd-ssh` for the SSH remote).
    pub command: String,
    /// The argument list (`protocolRemoteParamSsh` for the SSH remote).
    pub param: Vec<String>,
}

/// A live transport process and the pipes the protocol runs over (`Exec` after `execOpen()`).
#[derive(Debug)]
pub struct TransportProcess {
    /// The spawned child process.
    pub child: Child,
    /// The child's standard input (the client writes the protocol here).
    pub stdin: ChildStdin,
    /// The child's standard output (the client reads the protocol here).
    pub stdout: ChildStdout,
    /// The child's standard error, read for the error text when it exits.
    pub stderr: Option<ChildStderr>,
}

/// Spawn the transport described by a [`CommandSpec`].
///
/// The real implementation lives in the command layer (`crate_command::async_exec`), the one place
/// process execution is permitted; tests register a double. This is the Rust equivalent of upstream
/// `protocolRemoteExec`, which is "a separate function solely so that it can be shimmed during
/// testing" (`src/protocol/helper.c:655`).
pub type RemoteTransportSpawner =
    dyn Fn(&CommandSpec) -> std::io::Result<TransportProcess> + Send + Sync;

thread_local! {
    /// Spawner used to start a remote transport (`protocolRemoteExec` shim). Thread-local for the
    /// same reason the client cache is: a command drives the helper from one thread.
    static REMOTE_SPAWNER: RefCell<Option<Arc<RemoteTransportSpawner>>> = const { RefCell::new(None) };
}

/// Register the spawner used by [`protocol_remote_get`] to start a remote transport
/// (`protocolRemoteExec` shim).
pub fn remote_transport_spawner_set(spawner: Arc<RemoteTransportSpawner>) {
    REMOTE_SPAWNER.with(|slot| *slot.borrow_mut() = Some(spawner));
}

/// A value placed in the option replacement map (`cfgExecParam`'s `optionReplace`).
#[derive(Clone, Debug)]
enum ReplaceValue {
    /// Remove the option from the remote command line.
    Null,
    /// A boolean flag, rendered `--<name>` (true) or `--no-<name>` (false).
    Bool(bool),
    /// A single value, rendered `--<name>=<value>`.
    Text(String),
    /// A list value, rendered as one `--<name>=<value>` per element.
    List(Vec<String>),
}

/// A live transport child process (`Exec` for the SSH remote).
struct RemoteChild {
    /// The spawned transport process.
    child: Child,
    /// The child's standard error, read for the error text when it exits.
    stderr: Option<ChildStderr>,
    /// Display name (`protocolRemoteExec`), used in the status error.
    name: String,
}

impl RemoteChild {
    /// Check the process status on eof or a failed read, as upstream `execCheck()` does.
    ///
    /// # Errors
    /// The status error when the child has exited (any code, including 0, which upstream treats as
    /// `terminated unexpectedly`), or the signal error when it was killed.
    fn check(&mut self) -> crate_error::Result<()> {
        match self.child.try_wait() {
            Ok(Some(status)) => Err(self.status_error(status)),
            Ok(None) => Ok(()),
            Err(error) => Err(Error::throw_sys(
                error_type("execute"),
                error.raw_os_error().unwrap_or(0),
                "unable to wait on child process",
            )),
        }
    }

    /// Build the upstream `execCheckStatusError`/`execCheckSignalError` text for a status.
    fn status_error(&mut self, status: std::process::ExitStatus) -> Error {
        use std::os::unix::process::ExitStatusExt;

        if let Some(code) = status.code() {
            let output = self.read_stderr();
            let sep = if output.is_empty() { "" } else { ": " };
            Error::throw(
                error_type_from_code(code),
                format!(
                    "{} terminated unexpectedly [{code}]{sep}{output}",
                    self.name
                ),
            )
        } else {
            let signal = status.signal().unwrap_or(0);
            Error::throw(
                error_type("execute"),
                format!("{} terminated unexpectedly on signal {signal}", self.name),
            )
        }
    }

    /// Read and trim everything the child wrote to standard error.
    fn read_stderr(&mut self) -> String {
        use std::io::Read as _;

        let Some(mut stderr) = self.stderr.take() else {
            return String::new();
        };

        let mut output = String::new();
        let _ = stderr.read_to_string(&mut output);
        output.trim().to_string()
    }

    /// Wait for the child to exit, killing it if it does not, so no orphan survives a run.
    fn free(&mut self) -> crate_error::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);

        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Ok(());
                }
                Err(error) => {
                    return Err(Error::throw_sys(
                        error_type("execute"),
                        error.raw_os_error().unwrap_or(0),
                        "unable to wait on child process",
                    ));
                }
            }
        }
    }
}

/// Read driver over the transport child's standard output (`execRead`).
struct RemoteReadDriver {
    process: Rc<RefCell<RemoteChild>>,
    stdout: ChildStdout,
    eof: bool,
}

impl IoReadDriver for RemoteReadDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.stdout.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_error::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];

        match self.stdout.read(&mut scratch) {
            Ok(0) => {
                self.eof = true;
                // Upstream checks the process on eof (`execEof`) and rethrows its status; a child
                // that never wrote a greeting surfaces as `terminated unexpectedly` rather than a
                // bare EOF.
                self.process.borrow_mut().check()?;
                Ok(0)
            }
            Ok(read) => {
                let _ = buffer.append(&scratch[..read]);
                Ok(read)
            }
            Err(error) => {
                self.process.borrow_mut().check()?;
                Err(Error::throw_sys(
                    error_type(name::FILE_READ),
                    error.raw_os_error().unwrap_or(0),
                    "unable to read from protocol process",
                ))
            }
        }
    }
}

/// Write driver over the transport child's standard input (`execWrite`).
struct RemoteWriteDriver {
    process: Rc<RefCell<RemoteChild>>,
    stdin: ChildStdin,
}

impl IoWriteDriver for RemoteWriteDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.stdin.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        match self.stdin.write_all(buffer.bytes()) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.process.borrow_mut().check()?;
                Err(Error::throw_sys(
                    error_type(name::FILE_WRITE),
                    error.raw_os_error().unwrap_or(0),
                    "unable to write to protocol process",
                ))
            }
        }
    }
}

/// Reproduce libc `strerror()` text for an errno.
///
/// std appends ` (os error N)`, which `strerror()` does not; the suffix is stripped so the error
/// text matches the C. (The crate-error docs record the same std-suffix deviation.)
fn strerror_text(errno: i32) -> String {
    let text = std::io::Error::from_raw_os_error(errno).to_string();

    match text.find(" (os error ") {
        Some(pos) => text[..pos].to_string(),
        None => text,
    }
}

/// The child handle plus the protocol read/write pair a remote transport returns.
type RemoteIo = (Rc<RefCell<RemoteChild>>, Box<dyn IoRead>, Box<dyn IoWrite>);

/// Spawn the SSH transport and wrap its pipes as IO (`execNew`/`execOpen` for the SSH remote).
///
/// The command is `cmd-ssh` (`ssh` by default) with the option list from
/// [`protocol_remote_param_ssh`]; the protocol runs over the child's standard input/output exactly
/// as upstream runs it over the exec'd process. The command description is handed to the registered
/// [`RemoteTransportSpawner`]; this crate builds it but does not execute it.
///
/// # Errors
/// `assert` when no spawner is registered, and the upstream execute/102 error when the transport
/// cannot be executed.
fn remote_ssh_open(command: &str, param: &[String], name: &str) -> crate_error::Result<RemoteIo> {
    let spawner = REMOTE_SPAWNER
        .with(|slot| slot.borrow().clone())
        .ok_or_else(|| {
            Error::throw(
                error_type(name::ASSERT),
                "remote transport spawner is not set",
            )
        })?;

    let spec = CommandSpec {
        command: command.to_string(),
        param: param.to_vec(),
    };

    let TransportProcess {
        child,
        stdin,
        stdout,
        stderr,
    } = spawner(&spec).map_err(|error| {
        // Upstream forks and execs; a failed exec prints to stderr and exits with the execute
        // error code. Reproduce both halves without a fork.
        let errno = error.raw_os_error().unwrap_or(0);
        Error::throw(
            error_type_from_code(102),
            format!(
                "{name} terminated unexpectedly [102]: unable to execute '{command}': [{errno}] {}",
                strerror_text(errno)
            ),
        )
    })?;

    let process = Rc::new(RefCell::new(RemoteChild {
        child,
        stderr,
        name: name.to_string(),
    }));

    let read: Box<dyn IoRead> = Box::new(
        ReadObject::new_open(RemoteReadDriver {
            process: Rc::clone(&process),
            stdout,
            eof: false,
        })
        .expect("open remote read"),
    );
    let write: Box<dyn IoWrite> = Box::new(
        WriteObject::new_open(RemoteWriteDriver {
            process: Rc::clone(&process),
            stdin,
        })
        .expect("open remote write"),
    );

    Ok((process, read, write))
}

/// Build the list of options passed to the remote process (`protocolRemoteParam`).
///
/// This is the Rust port of `cfgExecParam()` restricted to what `helper.c` builds: the option
/// replacement map removes options the remote must not inherit (the local `config`, `log-path`,
/// `lock-path`, and every repo/pg option that belongs to another index), moves pg options to host
/// index 0, and sets the remote-only options (`process`, `repo`, `remote-type`, the log levels and
/// the `lock` list). The result ends with the `command:remote` role the remote parses.
///
/// # Panics
/// When `cfg_exec_param`'s contract is violated (an invalid option index); the inputs come from the
/// loaded configuration, so this mirrors the upstream asserts.
#[must_use]
pub fn protocol_remote_param(storage_type: ProtocolStorageType, host_idx: u32) -> Vec<String> {
    let is_repo = storage_type == ProtocolStorageType::Repo;
    let mut replace: HashMap<String, ReplaceValue> = HashMap::new();

    // `config`/`config-include-path`/`config-path`: replace with the host variant or remove so the
    // remote never reads the local host's config path.
    let (opt_config, opt_config_include, opt_config_path) = if is_repo {
        (
            ConfigOption::RepoHostConfig,
            ConfigOption::RepoHostConfigIncludePath,
            ConfigOption::RepoHostConfigPath,
        )
    } else {
        (
            ConfigOption::PgHostConfig,
            ConfigOption::PgHostConfigIncludePath,
            ConfigOption::PgHostConfigPath,
        )
    };

    for (src_opt, target) in [
        (opt_config, ConfigOption::Config),
        (opt_config_include, ConfigOption::ConfigIncludePath),
        (opt_config_path, ConfigOption::ConfigPath),
    ] {
        let value = if cfg_option_idx_source(src_opt, host_idx as usize) != ConfigSource::Default {
            ReplaceValue::Text(cfg_option_idx_str(src_opt, host_idx as usize))
        } else {
            ReplaceValue::Null
        };
        replace.insert(cfg_option_name(target), value);
    }

    // Update/remove repo/pg options that would be sent to the remote.
    for &opt in OPTION_BY_IDX.iter() {
        if !cfg_parse_option_group(opt) {
            continue;
        }

        let group_id = cfg_parse_option_group_id(opt);
        let mut remove = false;
        let mut skip_host_zero = false;

        if group_id == ConfigOptionGroup::Repo as u32 {
            if storage_type == ProtocolStorageType::Pg {
                // A pg remote has no repository, so remove every repo option.
                remove = true;
            } else {
                // Remove repo options for indexes that are not being passed, so the remote does
                // not see partial repository information.
                for idx in 0..cfg_option_idx_total(opt) {
                    if cfg_option_idx_test(opt, idx) && idx != host_idx as usize {
                        replace.insert(cfg_option_idx_name(opt, idx), ReplaceValue::Null);
                    }
                }
            }
        } else {
            // Move pg options to host index 0 so they land on the default index on the remote.
            if storage_type != ProtocolStorageType::Repo {
                if host_idx != 0 {
                    let value =
                        if cfg_option_idx_source(opt, host_idx as usize) != ConfigSource::Default {
                            option_replace_value(opt, host_idx as usize)
                        } else {
                            ReplaceValue::Null
                        };
                    replace.insert(cfg_option_idx_name(opt, 0), value);
                }

                remove = true;
                skip_host_zero = true;
            }
        }

        if remove {
            for idx in 0..cfg_option_idx_total(opt) {
                if cfg_option_idx_test(opt, idx) && !(skip_host_zero && idx == 0) {
                    replace.insert(cfg_option_idx_name(opt, idx), ReplaceValue::Null);
                }
            }
        }
    }

    // The remote only operates on a single repository; a pg remote has no repo selection.
    if is_repo {
        replace.insert(
            cfg_option_name(ConfigOption::Repo),
            ReplaceValue::Text(
                cfg_option_group_idx_to_key(ConfigOptionGroup::Repo, host_idx as usize).to_string(),
            ),
        );
    } else {
        replace.insert(cfg_option_name(ConfigOption::Repo), ReplaceValue::Null);
    }

    // A remote started from the main process always gets process id 0.
    if !cfg_option_test(ConfigOption::Process) {
        replace.insert(
            cfg_option_name(ConfigOption::Process),
            ReplaceValue::Text("0".to_string()),
        );
    }

    // log-path and lock-path are host specific.
    replace.insert(cfg_option_name(ConfigOption::LogPath), ReplaceValue::Null);
    replace.insert(cfg_option_name(ConfigOption::LockPath), ReplaceValue::Null);

    // Only enable file logging on the remote when requested; errors always go to stderr; stdout
    // carries the protocol so the console is off.
    let log_level_file = if cfg_option_bool(ConfigOption::LogSubprocess) {
        cfg_option_display(ConfigOption::LogLevelFile)
    } else {
        "off".to_string()
    };
    replace.insert(
        cfg_option_name(ConfigOption::LogLevelFile),
        ReplaceValue::Text(log_level_file),
    );
    replace.insert(
        cfg_option_name(ConfigOption::LogLevelStderr),
        ReplaceValue::Text("error".to_string()),
    );
    replace.insert(
        cfg_option_name(ConfigOption::LogLevelConsole),
        ReplaceValue::Text("off".to_string()),
    );

    // The storage type the remote serves.
    replace.insert(
        cfg_option_name(ConfigOption::RemoteType),
        ReplaceValue::Text(storage_type.name().to_string()),
    );

    // The lock the remote must take, when the command requires one on the remote host.
    if cfg_lock_remote_required() {
        replace.insert(
            cfg_option_name(ConfigOption::Lock),
            ReplaceValue::List(remote_lock_list()),
        );
    }

    remote_exec_param(
        cfg_command(),
        ConfigCommandRole::Remote,
        &replace,
        false,
        true,
    )
}

/// The replacement value for an option read from the loaded config (used to move a pg option to
/// host index 0).
fn option_replace_value(opt: ConfigOption, idx: usize) -> ReplaceValue {
    match cfg_parse_option_type(opt) {
        ConfigOptionType::Boolean => ReplaceValue::Bool(cfg_option_idx_bool(opt, idx)),
        _ => ReplaceValue::Text(cfg_option_idx_display(opt, idx)),
    }
}

/// The lock file names the remote must take (`cmdLockList()`, `command/lock.c:55-88`).
///
/// Upstream calls this from `helper.c`; it lives here because `crate-command` (which owns the
/// command lock) depends on this crate, not the other way around.
///
/// # Panics
/// When the command requires no lock (`cfgLockType() == lockTypeNone`), matching the upstream
/// assert.
#[must_use]
fn remote_lock_list() -> Vec<String> {
    let lock_type = cfg_lock_type();
    assert!(
        lock_type != LockType::None,
        "assertion 'cfgLockType() != lockTypeNone' failed"
    );

    let lock_name = |lock_type: LockType| -> &'static str {
        match lock_type {
            LockType::Archive => "archive",
            LockType::Backup => "backup",
            LockType::Restore => "restore",
            LockType::All | LockType::None => panic!("lock type has no name"),
        }
    };
    let lock_value = |lock_type: LockType| -> u8 {
        match lock_type {
            LockType::Archive => 0,
            LockType::Backup => 1,
            LockType::Restore => 2,
            LockType::All => 3,
            LockType::None => 4,
        }
    };
    let lock_from_value = |value: u8| -> LockType {
        match value {
            0 => LockType::Archive,
            1 => LockType::Backup,
            2 => LockType::Restore,
            _ => LockType::None,
        }
    };

    let lock_min = if lock_type == LockType::All {
        LockType::Archive
    } else {
        lock_type
    };
    let lock_max = if lock_type == LockType::All {
        LockType::Restore
    } else {
        lock_type
    };

    let repo_set = cfg_option_test(ConfigOption::Repo);
    let repo_min = if repo_set {
        cfg_option_group_idx_default(ConfigOptionGroup::Repo)
    } else {
        0
    };
    let repo_max = if repo_set {
        repo_min
    } else {
        cfg_option_group_idx_total(ConfigOptionGroup::Repo) - 1
    };

    let stanza = cfg_option_str(ConfigOption::Stanza);
    let mut result = Vec::new();

    for lock_value_idx in lock_value(lock_min)..=lock_value(lock_max) {
        let lock_idx = lock_from_value(lock_value_idx);

        for repo_idx in repo_min..=repo_max {
            let repo_key = cfg_option_group_idx_to_key(ConfigOptionGroup::Repo, repo_idx) as u32;
            result.push(format!("{stanza}-{}-{repo_key}.lock", lock_name(lock_idx)));
        }
    }

    result
}

/// Build the `ssh` command line that reaches the remote (`protocolRemoteParamSsh`).
///
/// The options are the three fixed `ssh -o` settings upstream passes, the optional `-p <port>`,
/// the `user@host` target, and the joined remote command (`repo-host-cmd`/`pg-host-cmd` followed by
/// [`protocol_remote_param`]).
#[must_use]
pub fn protocol_remote_param_ssh(storage_type: ProtocolStorageType, host_idx: u32) -> Vec<String> {
    let is_repo = storage_type == ProtocolStorageType::Repo;
    let mut result = vec![
        "-o".to_string(),
        "LogLevel=error".to_string(),
        "-o".to_string(),
        "Compression=no".to_string(),
        "-o".to_string(),
        "PasswordAuthentication=no".to_string(),
    ];

    let opt_host_port = if is_repo {
        ConfigOption::RepoHostPort
    } else {
        ConfigOption::PgHostPort
    };

    if cfg_option_idx_test(opt_host_port, host_idx as usize) {
        result.push("-p".to_string());
        result.push(cfg_option_idx_uint(opt_host_port, host_idx as usize).to_string());
    }

    let (opt_user, opt_host) = if is_repo {
        (ConfigOption::RepoHostUser, ConfigOption::RepoHost)
    } else {
        (ConfigOption::PgHostUser, ConfigOption::PgHost)
    };
    result.push(format!(
        "{}@{}",
        cfg_option_idx_str(opt_user, host_idx as usize),
        cfg_option_idx_str(opt_host, host_idx as usize)
    ));

    let mut param = protocol_remote_param(storage_type, host_idx);
    let opt_host_cmd = if is_repo {
        ConfigOption::RepoHostCmd
    } else {
        ConfigOption::PgHostCmd
    };
    param.insert(0, host_command(opt_host_cmd, host_idx as usize));
    result.push(param.join(" "));

    result
}

/// The binary the remote runs (`repo-host-cmd`/`pg-host-cmd`).
///
/// The upstream default is dynamic (`default-type: dynamic`, `default: bin`) and resolves to the
/// running binary (`cfgParseOptionDefault`, `parse.c:1188-1201`); this port substitutes
/// [`cfg_bin`] for that default, the same value the option would carry after resolution.
fn host_command(opt: ConfigOption, host_idx: usize) -> String {
    if cfg_option_idx_source(opt, host_idx) == ConfigSource::Default {
        cfg_bin()
    } else {
        cfg_option_idx_str(opt, host_idx)
    }
}

/// Reproduce `cfgExecParam()` (`config/exec.c:23-140`) for the remote parameter list.
///
/// Returns the `--option=value` strings followed by the `command:role` role name. `local=false`
/// means every option (including those sourced from the command line) is emitted; `quote=true`
/// quotes values containing a space because the whole list is joined into one `ssh` argument.
fn remote_exec_param(
    command: ConfigCommand,
    role: ConfigCommandRole,
    replace: &HashMap<String, ReplaceValue>,
    local: bool,
    quote: bool,
) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();

    for &opt in OPTION_BY_IDX.iter() {
        if !cfg_parse_option_valid(command, role, opt)
            || cfg_parse_option_secure(opt)
            || opt == ConfigOption::RepoCipherType
        {
            continue;
        }

        let idx_total = if cfg_parse_option_group(opt) {
            cfg_option_group_idx_total(group_from_id(cfg_parse_option_group_id(opt)))
        } else {
            1
        };

        for idx in 0..idx_total {
            let option_name = cfg_option_idx_name(opt, idx);
            let exists = replace.contains_key(&option_name);

            let mut value = if exists {
                match replace.get(&option_name) {
                    Some(ReplaceValue::Null) | None => None,
                    Some(other) => Some(other.clone()),
                }
            } else {
                None
            };

            if exists && value.is_none() {
                continue;
            }

            if value.is_none() && cfg_option_valid(opt) {
                if cfg_option_idx_negate(opt, idx) {
                    value = Some(ReplaceValue::Bool(false));
                } else if cfg_option_idx_source(opt, idx) != ConfigSource::Default {
                    value = Some(option_replace_value(opt, idx));
                }
            }

            if value.is_none() && cfg_option_valid(opt) && cfg_option_idx_reset(opt, idx) {
                result.push(format!("--reset-{option_name}"));
            } else if let Some(value) = value {
                if !local || exists || cfg_option_idx_source(opt, idx) == ConfigSource::Param {
                    match value {
                        ReplaceValue::Null => {}
                        ReplaceValue::Bool(flag) => {
                            result.push(format!("--{}{option_name}", if flag { "" } else { "no-" }))
                        }
                        ReplaceValue::Text(text) => {
                            let text = quote_value(text, quote);
                            result.push(format!("--{option_name}={text}"));
                        }
                        ReplaceValue::List(items) => {
                            for item in items {
                                let item = quote_value(item, quote);
                                result.push(format!("--{option_name}={item}"));
                            }
                        }
                    }
                }
            }
        }
    }

    let role_name = cfg_parse_command_role_name(command, role);
    result.push(
        std::str::from_utf8(role_name.bytes())
            .unwrap_or("")
            .to_string(),
    );

    result
}

/// Quote a value that contains a space, matching `cfgExecParam()`'s `quote` handling.
fn quote_value(value: String, quote: bool) -> String {
    if quote && value.contains(' ') {
        format!("\"{value}\"")
    } else {
        value
    }
}

/// Map a group id to its [`ConfigOptionGroup`] (`cfgParseOptionGroupId` is 0 for pg, 1 for repo).
fn group_from_id(group_id: u32) -> ConfigOptionGroup {
    if group_id == 0 {
        ConfigOptionGroup::Pg
    } else {
        ConfigOptionGroup::Repo
    }
}

/// Spawn the transport for a remote and build the protocol client (`protocolRemoteExec`).
///
/// The SSH transport execs `cmd-ssh` with the option list from [`protocol_remote_param_ssh`] and
/// drives the protocol over the child's standard input/output. The result is the client plus the
/// child handle the cache reaps on free.
///
/// The TLS remote (`repo-host-type=tls`) is a named boundary: the TLS transport itself is ported
/// (`crate-io::tls`, round 43), but the client here consumes an owned read/write pair and the port's
/// TLS session hands out a borrowed pair, so the remote config handshake over TLS is the remaining
/// slice. The SSH path — the one the round closes — is complete.
///
/// # Errors
/// Any error executing the transport, reading its greeting, or building the client.
fn protocol_remote_exec(
    storage_type: ProtocolStorageType,
    host_idx: u32,
    process_id: u32,
) -> crate_error::Result<(ProtocolClient, Rc<RefCell<RemoteChild>>)> {
    let is_repo = storage_type == ProtocolStorageType::Repo;
    let opt_host = if is_repo {
        ConfigOption::RepoHost
    } else {
        ConfigOption::PgHost
    };
    let opt_host_type = if is_repo {
        ConfigOption::RepoHostType
    } else {
        ConfigOption::PgHostType
    };

    let host = cfg_option_idx_str(opt_host, host_idx as usize);
    let remote_type =
        RemoteHostType::from_name(&cfg_option_idx_display(opt_host_type, host_idx as usize));

    match remote_type {
        RemoteHostType::Ssh => {
            let process_name = format!("remote-{process_id} process on '{host}'");
            let param = protocol_remote_param_ssh(storage_type, host_idx);
            let command = cfg_option_str(ConfigOption::CmdSsh);

            let (child, read, write) = remote_ssh_open(&command, &param, &process_name)?;

            let client_name = format!(
                "remote-{process_id} {} protocol on '{host}'",
                remote_type.name()
            );
            match ProtocolClient::new(&client_name, PROTOCOL_SERVICE_REMOTE, read, write) {
                Ok(client) => Ok((client, child)),
                Err(error) => {
                    // A client that fails its greeting handshake must not leave the transport
                    // child behind; reap it before the error propagates.
                    let _ = child.borrow_mut().free();
                    Err(error)
                }
            }
        }
        RemoteHostType::Tls => Err(Error::throw(
            error_type(name::PROTOCOL),
            format!(
                "unable to start remote TLS transport for '{host}'\n\
                 HINT: the TLS transport is ported but the remote config handshake has no owned \
                 IO pair yet; use repo-host-type=ssh"
            ),
        )),
    }
}

/// Get a remote protocol client (`protocolRemoteGet`).
///
/// The client for a `(storage type, host, process)` triple is created once and cached. `create`
/// mirrors upstream's `create` flag: when it is `false` and no client is cached, `None` is
/// returned so a caller can probe without starting a remote. For a repository remote whose cipher
/// is not configured locally, the cipher type and passphrase are learned from the remote so the
/// local process can read repository artifacts.
///
/// # Errors
/// Any error executing the transport, any error from the initialization noop, and any config
/// error from the cipher-option exchange.
pub fn protocol_remote_get(
    storage_type: ProtocolStorageType,
    host_idx: u32,
    create: bool,
) -> crate_error::Result<Option<ProtocolClient>> {
    let is_repo = storage_type == ProtocolStorageType::Repo;

    // The remote protocol id matches the local one when a process id is set, else 0 (there is only
    // one remote per host when started from a main process).
    let process_id = if cfg_option_test(ConfigOption::Process) {
        cfg_option_uint(ConfigOption::Process)
    } else {
        0
    };

    if let Some(client) = helper_client_get(ClientType::Remote, storage_type, host_idx, process_id)
    {
        return Ok(Some(client));
    }

    if !create {
        return Ok(None);
    }

    let (client, child) = protocol_remote_exec(storage_type, host_idx, process_id)?;

    let handle = client.share();
    HELPER.with(|state| {
        state.borrow_mut().client_list.push(HelperClient {
            client_type: ClientType::Remote,
            storage_type,
            host_idx,
            process_id,
            client,
            peer: HelperPeer::Remote(Rc::clone(&child)),
        });
    });

    // Send noop to catch initialization errors. Remove the cache entry and reap the child on the
    // error path so no orphan survives a failed remote start.
    if let Err(error) = handle.no_op() {
        remove_entry(&handle);
        return Err(error);
    }

    // Learn the repository cipher from the remote when it is not configured locally. The local
    // `repo-cipher-type` is deliberately left unset by the parse layer when it carries its default
    // (`none`), so an unset option is treated as `none` here.
    let cipher_type_none = str_id_from_zn(b"none", 4, STRING_ID_SEQ_NONE);
    let local_cipher_type = if cfg_option_idx_test(ConfigOption::RepoCipherType, host_idx as usize)
    {
        cfg_option_idx_str_id(ConfigOption::RepoCipherType, host_idx as usize)
    } else {
        cipher_type_none
    };

    if is_repo && local_cipher_type == cipher_type_none {
        let param = vec![
            cfg_option_idx_name(ConfigOption::RepoCipherType, host_idx as usize),
            cfg_option_idx_name(ConfigOption::RepoCipherPass, host_idx as usize),
        ];
        let option_list = config_option_remote(&handle, &param)?;

        if var_uint64(option_list.get(0)) != cipher_type_none {
            cfg_option_idx_set(
                ConfigOption::RepoCipherType,
                host_idx as usize,
                ConfigSource::Config,
                Some(crate_config::config::CfgValue::StringId(var_uint64(
                    option_list.get(0),
                ))),
            );
            cfg_option_idx_set(
                ConfigOption::RepoCipherPass,
                host_idx as usize,
                ConfigSource::Config,
                Some(crate_config::config::CfgValue::Str(
                    std::str::from_utf8(crate_types::variant::var_str(option_list.get(1)).bytes())
                        .unwrap_or("")
                        .to_string(),
                )),
            );
        }
    }

    Ok(Some(handle))
}

/// Remove a cached client by handle and free its peer (`protocolHelperFree` lookup by identity).
fn remove_entry(client: &ProtocolClient) {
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

/// Query option values from a remote (`configOptionRemote()`, `config/config.protocol.c`).
///
/// The request is a pack of option names; the response is a JSON array of their values in the same
/// order.
///
/// # Errors
/// Any error from the request, a malformed response, or a response that is not a JSON array.
fn config_option_remote(
    client: &ProtocolClient,
    param: &[String],
) -> crate_error::Result<crate_types::variant::VariantList> {
    let mut pack = crate::client::pack_new();

    for name in param {
        pack.write_str(Some(name.as_bytes()), crate_pack::WriteParam::Default)?;
    }

    let response = client.request(PROTOCOL_COMMAND_CONFIG_OPTION, Some(pack))?;
    let bytes = response.ok_or_else(|| {
        Error::throw(
            error_type(name::PROTOCOL),
            "config option response is missing",
        )
    })?;

    let mut reader = crate_pack::PackRead::new(&bytes);
    let json_bytes = reader
        .read_str(crate_pack::IdParam::Default)?
        .ok_or_else(|| {
            Error::throw(
                error_type(name::PROTOCOL),
                "config option response is not a string",
            )
        })?;

    let json = crate_types::String::from_bytes(&json_bytes);
    let value = json_to_var(&json).ok_or_else(|| {
        Error::throw(
            error_type(name::PROTOCOL),
            "config option response is not JSON",
        )
    })?;

    if var_type(&value) != VariantType::VariantList {
        return Err(Error::throw(
            error_type(name::PROTOCOL),
            "config option response is not a list",
        ));
    }

    Ok(var_var_lst(&value).clone())
}

#[cfg(test)]
mod tests;
