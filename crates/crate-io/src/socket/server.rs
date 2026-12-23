//! Socket server, upstream `src/common/io/socket/server.c`.
//!
//! [`sck_server_new`] resolves the listen address, binds a TCP listener with the address made
//! reusable and retries the bind until the timeout, then listens. [`SocketServer::accept_session`]
//! accepts a connection and wraps it in a server session. `IoServer::accept` is the transport
//! trait TLS wraps.
//!
//! The listen backlog is fixed: upstream passes 100, `std::net::TcpListener` uses 128. The value
//! is not observable through the API and is recorded here rather than worked around.

use std::net::TcpListener;
use std::os::fd::AsRawFd;

use crate::socket::address::{Address, addr_info_new, addr_info_to_name};
use crate::socket::common::{Wait, sck_init};
use crate::socket::session::{
    IoSession, IoSessionRole, SocketSession, SocketStream, sck_session_new,
};
use crate_error::Error;
use crate_error::error_type;
use crate_error::name;

/// The server contract every transport exposes, upstream `IoServerInterface`/`IoServer`.
///
/// The TLS server implements the same trait and wraps the session it is handed.
pub trait IoServer {
    /// Name that identifies the server (`ioServerName`).
    fn name(&self) -> &str;
    /// Accept a session (`ioServerAccept`). `session` is the session to wrap, `None` for a plain
    /// socket server.
    ///
    /// # Errors
    /// Any transport error.
    fn accept(
        &mut self,
        session: Option<Box<dyn IoSession>>,
    ) -> crate::Result<Option<Box<dyn IoSession>>>;
}

/// A TCP socket server, upstream `SocketServer`.
#[derive(Debug)]
pub struct SocketServer {
    address: String,
    port: u32,
    name: String,
    timeout: u64,
    listener: TcpListener,
}

impl SocketServer {
    /// The server name (`ioServerName`), `address:port` or `address:port (resolved)`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The server debug form, upstream `sckServerToLog()`
    /// `{address: <address>, port: <port>, timeout: <timeout>}`.
    #[must_use]
    pub fn to_log(&self) -> String {
        format!(
            "{{address: {}, port: {}, timeout: {}}}",
            self.address, self.port, self.timeout
        )
    }

    /// The port the listener actually bound (useful when the caller asked for the OS to choose).
    ///
    /// Upstream's `SocketServer` exposes no such accessor, so this stays crate-private and exists
    /// for the bind test rather than as public surface.
    ///
    /// # Errors
    /// `file-open` when the local address cannot be read.
    #[cfg(test)]
    pub(crate) fn local_port(&self) -> crate::Result<u16> {
        self.listener
            .local_addr()
            .map(|addr| addr.port())
            .map_err(|error| {
                Error::throw_sys(
                    error_type(name::FILE_OPEN),
                    error.raw_os_error().unwrap_or(0),
                    "unable to get local address",
                )
            })
    }

    /// The listening socket's file descriptor.
    ///
    /// Upstream's `SocketServer` keeps a raw descriptor and `sckServerAccept()` returns `NULL`
    /// when `accept(2)` is interrupted (`errno == EINTR`), which is how `cmdServer` notices a
    /// signal while blocked in accept. `std::net::TcpListener::accept` restarts on `EINTR`, so the
    /// server command polls this descriptor through `crate_system::os::select_read` instead. The
    /// accessor mirrors `IoSession::fd()`: it exposes the descriptor for readiness polling only.
    #[must_use]
    pub fn fd(&self) -> i32 {
        self.listener.as_raw_fd()
    }

    /// Accept a connection, upstream `sckServerAccept()`.
    ///
    /// # Errors
    /// `file-open` when the accept fails.
    pub fn accept_session(&mut self) -> crate::Result<SocketSession> {
        let (stream, _peer) = self.listener.accept().map_err(|error| {
            Error::throw_sys(
                error_type(name::FILE_OPEN),
                error.raw_os_error().unwrap_or(0),
                "unable to accept socket",
            )
        })?;

        sck_session_new(
            IoSessionRole::Server,
            SocketStream::Tcp(stream),
            &self.address,
            self.port,
            self.timeout,
        )
    }
}

impl IoServer for SocketServer {
    fn name(&self) -> &str {
        SocketServer::name(self)
    }

    fn accept(
        &mut self,
        _session: Option<Box<dyn IoSession>>,
    ) -> crate::Result<Option<Box<dyn IoSession>>> {
        // A plain socket server ignores the session it is handed (upstream passes NULL) and
        // creates a new one from the accepted connection.
        Ok(Some(Box::new(self.accept_session()?)))
    }
}

/// Build a TCP socket server, upstream `sckServerNew()`.
///
/// # Errors
/// `host-connect` when the address cannot be resolved, `file-open` when the socket cannot bind
/// within the timeout.
pub fn sck_server_new(address: &str, port: u32, timeout: u64) -> crate::Result<SocketServer> {
    assert!(!address.is_empty(), "address must not be empty");
    assert!(port > 0, "port must be greater than zero");

    // Upstream initializes the TCP settings in cfgLoad() (src/config/load.c:509) so they are in
    // place before any socket is created; initializing here is the equivalent point, before a
    // session is built. crate-io does not depend on crate-config, so the option defaults from
    // build/config.yaml are applied: sck-block false, sck-keep-alive true, tcp-keep-alive-* unset.
    sck_init(false, true, 0, 0, 0);

    let addr_info = addr_info_new(address, port)?;
    let address_found = addr_info.get(0).info.clone();

    let Address::Inet(bind_address) = &address_found else {
        return Err(Error::throw(
            error_type(name::FILE_OPEN),
            "unable to create socket for Unix address",
        ));
    };

    // Bind the address, retrying until the timeout. `std::net::TcpListener::bind` sets
    // SO_REUSEADDR on Unix, which is the reusable behaviour upstream sets explicitly, and
    // listens with its fixed backlog.
    let mut wait = Wait::new(timeout);

    let listener = loop {
        match TcpListener::bind(bind_address) {
            Ok(listener) => break listener,
            Err(error) => {
                if !wait.more() {
                    return Err(Error::throw_sys(
                        error_type(name::FILE_OPEN),
                        error.raw_os_error().unwrap_or(0),
                        "unable to bind socket",
                    ));
                }
            }
        }
    };

    Ok(SocketServer {
        address: address.to_string(),
        port,
        name: addr_info_to_name(address, port, &address_found),
        timeout,
        listener,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `local_port` reports the port the OS chose when the listener was bound to port 0.
    ///
    /// `sck_server_new` asserts `port > 0` (upstream `sckServerNew`), so the ephemeral-port case
    /// is exercised by binding the listener directly and reading the bound port back through the
    /// accessor.
    #[test]
    fn local_port_reports_os_chosen_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = u32::from(listener.local_addr().expect("local addr").port());

        let server = SocketServer {
            address: "127.0.0.1".to_string(),
            port,
            name: format!("127.0.0.1:{port}"),
            timeout: 5000,
            listener,
        };

        assert_eq!(u32::from(server.local_port().expect("local port")), port);
    }
}
