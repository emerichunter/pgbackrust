//! Socket client, upstream `src/common/io/socket/client.c`.
//!
//! [`sck_client_new`] builds a client for a host and port. [`SocketClient::open`] resolves the
//! host, sorts the addresses with [`crate::socket::address::addr_info_sort`], and connects to
//! them in order, retrying within the connect timeout. The first address that accepts wins and is
//! recorded as preferred; when every address fails the caller gets upstream's error — the first
//! `unable to connect to '...'` for a refused connection, or `timeout connecting to '...'` when
//! the connect timed out.
//!
//! Upstream's "happy eyeballs" loop (RFC 8305) starts several non-blocking connects and polls
//! them. A std-only port cannot `connect(2)` non-blocking without libc, so the port tries one
//! address at a time with [`std::net::TcpStream::connect_timeout`]. The observable result — the
//! first working address wins and the error text on total failure — is the same; the interleaving
//! of parallel attempts is not.

use std::fmt;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::socket::address::{
    Address, addr_info_new, addr_info_prefer, addr_info_sort, addr_info_to_name,
};
use crate::socket::common::{Wait, sck_init};
use crate::socket::session::{
    IoSession, IoSessionRole, SocketSession, SocketStream, sck_session_new,
};
use crate_error::Error;
use crate_error::error_type;
use crate_error::name;

/// The client contract every transport exposes, upstream `IoClientInterface`/`IoClient`.
///
/// The TLS client implements the same trait around an inner client.
pub trait IoClient {
    /// Name that identifies the client (`ioClientName`).
    fn name(&self) -> &str;
    /// Open a session (`ioClientOpen`).
    ///
    /// # Errors
    /// Any transport error.
    fn open(&mut self) -> crate::Result<Box<dyn IoSession>>;
}

/// A socket client, upstream `SocketClient`.
#[derive(Debug)]
pub struct SocketClient {
    host: String,
    port: u32,
    name: String,
    timeout_connect: u64,
    timeout_session: u64,
}

/// A failed connection attempt.
enum ConnectAttempt {
    /// The peer refused the connection (or another immediate error); carries the errno.
    Refused(i32),
    /// The connect did not complete before the timeout.
    Timeout,
}

impl ConnectAttempt {
    /// The error message upstream emits for this attempt, with its errno.
    fn error(self, name: &str) -> (i32, String) {
        match self {
            ConnectAttempt::Refused(errno) => (errno, format!("unable to connect to '{name}'")),
            ConnectAttempt::Timeout => (0, format!("timeout connecting to '{name}'")),
        }
    }
}

/// The client debug form, upstream `sckClientToLog()`
/// `{host: <host>, port: <port>, timeoutConnect: <n>, timeoutSession: <n>}`.
impl fmt::Display for SocketClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{{host: {}, port: {}, timeoutConnect: {}, timeoutSession: {}}}",
            self.host, self.port, self.timeout_connect, self.timeout_session
        )
    }
}

/// Build a socket client, upstream `sckClientNew()`.
#[must_use]
pub fn sck_client_new(
    host: &str,
    port: u32,
    timeout_connect: u64,
    timeout_session: u64,
) -> SocketClient {
    assert!(!host.is_empty(), "host must not be empty");

    // Upstream initializes the TCP settings in cfgLoad() (src/config/load.c:509) so they are in
    // place before any socket is created; initializing here is the equivalent point, before a
    // session is built. crate-io does not depend on crate-config, so the option defaults from
    // build/config.yaml are applied: sck-block false, sck-keep-alive true, tcp-keep-alive-* unset.
    sck_init(false, true, 0, 0, 0);

    SocketClient {
        host: host.to_string(),
        port,
        name: format!("{host}:{port}"),
        timeout_connect,
        timeout_session,
    }
}

impl SocketClient {
    /// The client name (`ioClientName`), e.g. `host:port` before the first connect and
    /// `host:port (address)` after a successful one.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Open a session, upstream `sckClientOpen()`.
    ///
    /// # Errors
    /// `host-connect` when the host cannot be resolved, when every address fails, or when the
    /// connect times out.
    pub fn open(&mut self) -> crate::Result<SocketSession> {
        let mut addr_info = addr_info_new(&self.host, self.port)?;
        addr_info_sort(&mut addr_info);

        let size = addr_info.size();

        if size == 0 {
            return Err(Error::throw(
                error_type(name::HOST_CONNECT),
                format!("timeout connecting to '{}'", self.name),
            ));
        }

        let mut wait = Wait::new(self.timeout_connect);
        let deadline = Instant::now() + Duration::from_millis(self.timeout_connect);
        let mut first_error: Option<(i32, String)> = None;
        let mut index = 0usize;

        loop {
            let address = addr_info.get(index).info.clone();
            let name = addr_info_to_name(&self.host, self.port, &address);
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout = if remaining.is_zero() {
                Duration::from_millis(1)
            } else {
                remaining
            };

            match connect_stream(&address, timeout) {
                Ok(stream) => {
                    let session = sck_session_new(
                        IoSessionRole::Client,
                        stream,
                        &self.host,
                        self.port,
                        self.timeout_session,
                    )?;

                    // Update client name to include the address and set the preferred address.
                    self.name = name;
                    addr_info_prefer(&addr_info, index);

                    return Ok(session);
                }
                Err(attempt) => {
                    if first_error.is_none() {
                        first_error = Some(attempt.error(&name));
                    }
                }
            }

            // Move to the next address; when the end is reached retry if the connect wait allows.
            index += 1;

            if index >= size {
                index = 0;

                if !wait.more() {
                    break;
                }
            }
        }

        match first_error {
            Some((errno, message)) => Err(Error::throw_sys(
                error_type(name::HOST_CONNECT),
                errno,
                message,
            )),
            None => Err(Error::throw(
                error_type(name::HOST_CONNECT),
                format!("timeout connecting to '{}'", self.name),
            )),
        }
    }
}

impl IoClient for SocketClient {
    fn name(&self) -> &str {
        SocketClient::name(self)
    }

    fn open(&mut self) -> crate::Result<Box<dyn IoSession>> {
        Ok(Box::new(SocketClient::open(self)?))
    }
}

/// Connect one address, with the given timeout for an internet address.
fn connect_stream(address: &Address, timeout: Duration) -> Result<SocketStream, ConnectAttempt> {
    match address {
        Address::Inet(addr) => match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => Ok(SocketStream::Tcp(stream)),
            Err(error) => Err(classify(error)),
        },
        Address::Unix(path) => match UnixStream::connect(path) {
            Ok(stream) => Ok(SocketStream::Unix(stream)),
            Err(error) => Err(classify(error)),
        },
    }
}

/// Classify a connect error into an attempt result.
fn classify(error: std::io::Error) -> ConnectAttempt {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ConnectAttempt::Timeout,
        _ => ConnectAttempt::Refused(error.raw_os_error().unwrap_or(0)),
    }
}
