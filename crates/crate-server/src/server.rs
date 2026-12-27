//! The server command, upstream `src/command/server/server.c`.
//!
//! `cmdServer()` builds the plain socket server and the TLS server from configuration, installs
//! the `SIGHUP`/`SIGTERM`/`SIGCHLD` handlers, then accepts connections in a loop. Each connection
//! is handled by a forked child; the child frees the listening socket so it does not hold the
//! port, closes the log, builds the protocol server over the accepted session and runs
//! `cmdRemote()`. `SIGHUP` reloads the configuration and rebuilds the servers; `SIGTERM` stops
//! the loop and sends `SIGTERM` to every remaining child, logging
//! `terminate child process %d`.
//!
//! ## Signal responsiveness
//!
//! Upstream blocks in `accept(2)`; its `sigaction` handlers are installed without `SA_RESTART`, so
//! a signal makes accept return `EINTR` and the loop checks its flags. `std`'s `TcpListener::accept`
//! restarts on `EINTR`, so the port instead polls the listening descriptor with
//! [`crate_system::os::select_read`] for a short interval and checks the flags between polls. The
//! observable behaviour — a signal is noticed and acted on, no busy wait — is the same.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate_command::remote::cmd_remote;
use crate_config::ConfigOption;
use crate_config::config::{
    cfg_option_str, cfg_option_str_null, cfg_option_uint, cfg_option_uint64,
};
use crate_config::load::cfg_load;
use crate_error::{Error, Result, error_type, name};
use crate_io::socket::server::{SocketServer, sck_server_new};
use crate_io::socket::session::{IoSession, SocketSession};
use crate_io::tls::server::{TlsServer, tls_server_new};
use crate_log::{log_detail, log_warn};
use crate_protocol::protocol::PROTOCOL_SERVICE_REMOTE;
use crate_protocol::server::protocol_server_new;
use crate_system::os;

use crate::exit::exit_init;
use crate::io::stream_io;

/// How long the accept loop waits for a connection before checking the signal flags.
const ACCEPT_POLL_MS: u64 = 250;

/// `SIGHUP` was caught (`serverLocal.sigHup`).
static SIG_HUP: AtomicBool = AtomicBool::new(false);
/// `SIGTERM` was caught (`serverLocal.sigTerm`).
static SIG_TERM: AtomicBool = AtomicBool::new(false);
/// A child may have exited and needs reaping (`cmdServerSigChild`).
static SIG_CHILD: AtomicBool = AtomicBool::new(false);

/// The server's process-local state (`serverLocal`).
#[derive(Default)]
struct ServerLocal {
    /// Argument list used for reload.
    arg_list: Vec<String>,
    /// List of child processes.
    process_list: Vec<i32>,
    /// Socket server.
    socket_server: Option<SocketServer>,
    /// TLS server.
    tls_server: Option<TlsServer>,
}

/// `serverLocal`.
static SERVER: Mutex<Option<ServerLocal>> = Mutex::new(None);

/// `cmdServerSigHup()` — set the reload flag.
extern "C" fn cmd_server_sig_hup(_signal: i32) {
    SIG_HUP.store(true, Ordering::SeqCst);
}

/// `cmdServerSigTerm()` — set the stop flag.
extern "C" fn cmd_server_sig_term(_signal: i32) {
    SIG_TERM.store(true, Ordering::SeqCst);
}

/// `cmdServerSigChild()` — mark that a child may need reaping.
///
/// A signal handler must be async-signal-safe, so it only sets a flag; the loop reaps with
/// `waitpid(WNOHANG)` and removes each reaped pid from the list, matching upstream's
/// `cmdServerSigChild()`.
extern "C" fn cmd_server_sig_child(_signal: i32) {
    SIG_CHILD.store(true, Ordering::SeqCst);
}

/// Turn a syscall error into the upstream `KernelError`.
fn kernel_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::KERNEL),
        error.raw_os_error().unwrap_or(0),
        "server syscall failed",
    )
}

/// Build both servers from configuration (`cmdServerInit()`), freeing the old ones.
///
/// # Errors
/// Any bind/resolve error from the socket server, and any certificate/key/CA error from the TLS
/// server.
fn cmd_server_init() -> Result<()> {
    let address = cfg_option_str(ConfigOption::TlsServerAddress);
    let port = cfg_option_uint(ConfigOption::TlsServerPort);
    let timeout = cfg_option_uint64(ConfigOption::ProtocolTimeout);
    let ca_file =
        cfg_option_str_null(ConfigOption::TlsServerCaFile).filter(|value| !value.is_empty());
    let key_file = cfg_option_str(ConfigOption::TlsServerKeyFile);
    let cert_file = cfg_option_str(ConfigOption::TlsServerCertFile);

    // Create the new servers before taking the lock so a failure leaves the state untouched.
    let socket_server = sck_server_new(&address, port, timeout)?;
    let tls_server = tls_server_new(&address, ca_file.as_deref(), &key_file, &cert_file, timeout)?;

    let mut guard = SERVER.lock().expect("server state lock poisoned");
    let local = guard.get_or_insert_with(ServerLocal::default);

    // Free the old servers (dropping them releases the port) and install the new ones.
    local.socket_server = Some(socket_server);
    local.tls_server = Some(tls_server);

    Ok(())
}

/// Reap any exited children and drop their pids from the list (`cmdServerSigChild()` body).
fn reap_children() {
    if !SIG_CHILD.swap(false, Ordering::SeqCst) {
        return;
    }

    while let Ok(Some(pid)) = os::wait_nohang() {
        let mut guard = SERVER.lock().expect("server state lock poisoned");

        if let Some(local) = guard.as_mut() {
            local.process_list.retain(|entry| *entry != pid);
        }
    }
}

/// Run the remote protocol loop for one accepted connection in the forked child.
///
/// The accepted session's connected stream is cloned into an owned read/write pair, the protocol
/// server is built over it with the `remote` service and `cmdRemote()` serves the repository.
///
/// # Errors
/// Any error building the protocol server or serving requests.
fn run_connection(session: SocketSession) -> Result<()> {
    let read_stream = session.try_clone_stream().ok_or_else(|| {
        Error::throw(
            error_type(name::ASSERT),
            "accepted session has no connected stream",
        )
    })?;
    let write_stream = session.try_clone_stream().ok_or_else(|| {
        Error::throw(
            error_type(name::ASSERT),
            "accepted session has no connected stream",
        )
    })?;

    let (read, write) = stream_io(read_stream, write_stream)?;
    let mut server = protocol_server_new(
        PROTOCOL_SERVICE_REMOTE,
        PROTOCOL_SERVICE_REMOTE,
        Box::new(read),
        Box::new(write),
    )?;

    cmd_remote(&mut server)
}

/// Accept connections and fork a child per connection (`cmdServer()`).
///
/// # Errors
/// `KernelError` when a syscall (`fork`, `kill`, `signal`, `waitpid`) fails, any server error from
/// `cmdServerInit()`, and any error serving a child connection.
pub fn cmd_server(arg_list: &[String]) -> Result<()> {
    // Install the signal handlers BEFORE the listening socket exists. `cmd_server_init()` binds and
    // listens, so the port becomes observable the moment it returns; a SIGHUP delivered between
    // `bind()` and the handler install would take the default action (terminate) instead of setting
    // the reload flag. `server_reloads_on_sighup` observes the first port and signals immediately,
    // which is exactly that window.
    os::signal_set_handler(os::SIGHUP, cmd_server_sig_hup).map_err(kernel_error)?;
    os::signal_set_handler(os::SIGTERM, cmd_server_sig_term).map_err(kernel_error)?;
    os::signal_set_handler(os::SIGCHLD, cmd_server_sig_child).map_err(kernel_error)?;

    // Set arguments used for reload. Recorded before the listener exists so a reload triggered by a
    // signal that arrived during initialization still has the argument list.
    {
        let mut guard = SERVER.lock().expect("server state lock poisoned");
        guard.get_or_insert_with(ServerLocal::default).arg_list = arg_list.to_vec();
    }

    // Initialize server.
    cmd_server_init()?;

    // Accept connections until a signal stops the loop.
    while !SIG_TERM.load(Ordering::SeqCst) {
        let fd = {
            let guard = SERVER.lock().expect("server state lock poisoned");
            guard
                .as_ref()
                .and_then(|local| local.socket_server.as_ref())
                .map(SocketServer::fd)
        };

        // No server means the child freed it; only the parent loops here.
        let Some(fd) = fd else { break };

        let ready = match os::select_read(&[fd], ACCEPT_POLL_MS) {
            Ok(ready) => ready,
            // A signal interrupted the wait; loop so the handlers are checked.
            Err(error) if error.raw_os_error() == Some(4) => Vec::new(),
            Err(error) => return Err(kernel_error(error)),
        };

        if !ready.is_empty() {
            let session = {
                let mut guard = SERVER.lock().expect("server state lock poisoned");
                let local = guard.as_mut().expect("server state is initialized");
                local
                    .socket_server
                    .as_mut()
                    .expect("socket server is initialized")
                    .accept_session()?
            };

            // Fork off the child process.
            match os::fork().map_err(kernel_error)? {
                os::ForkResult::Child => {
                    // Reset SIGCHLD to default.
                    os::signal_set_default(os::SIGCHLD).map_err(kernel_error)?;

                    // Set standard signal handlers.
                    exit_init();

                    // Close the server socket so we do not hold the port open if the parent exits
                    // first.
                    {
                        let mut guard = SERVER.lock().expect("server state lock poisoned");
                        if let Some(local) = guard.as_mut() {
                            local.socket_server = None;
                        }
                    }

                    // Disable logging and close the log file.
                    crate_log::handler::close()?;

                    // Start standard remote processing and exit this process afterwards.
                    run_connection(session)?;

                    return Ok(());
                }
                os::ForkResult::Parent(pid) => {
                    let mut guard = SERVER.lock().expect("server state lock poisoned");
                    guard
                        .as_mut()
                        .expect("server state is initialized")
                        .process_list
                        .push(pid);
                }
            }
        }

        // Reap any children that exited this iteration.
        reap_children();

        // Reload configuration.
        if SIG_HUP.swap(false, Ordering::SeqCst) {
            log_detail("command/server", "cmdServer", "configuration reload begin")?;

            let args = {
                let guard = SERVER.lock().expect("server state lock poisoned");
                guard
                    .as_ref()
                    .map(|local| local.arg_list.clone())
                    .unwrap_or_default()
            };
            cfg_load(&args);

            // Reinitialize server.
            cmd_server_init()?;

            log_detail("command/server", "cmdServer", "configuration reload end")?;
        }
    }

    // Terminate any remaining children on SIGTERM. Disable the callback first so it does not fire
    // in the middle of the loop.
    if SIG_TERM.load(Ordering::SeqCst) {
        os::signal_set_ignore(os::SIGCHLD).map_err(kernel_error)?;

        let pids = {
            let guard = SERVER.lock().expect("server state lock poisoned");
            guard
                .as_ref()
                .map(|local| local.process_list.clone())
                .unwrap_or_default()
        };

        for pid in pids {
            log_warn(
                "command/server",
                "cmdServer",
                &format!("terminate child process {pid}"),
            )?;
            let _ = os::kill(pid, os::SIGTERM);
        }
    }

    Ok(())
}
