//! Socket sessions, upstream `src/common/io/socket/session.c`.
//!
//! [`sck_session_new`] wraps an already-connected stream in a session exposing the read/write
//! pair, the role, the file descriptor and the peer name, which is what every other transport
//! (TLS included) wraps or delegates to.
//!
//! # Stream ownership
//!
//! Upstream stores one raw `fd` and builds an `IoRead`/`IoWrite` over it; `close()` calls
//! `close(2)`. A std-only port cannot own a raw descriptor without libc, so the session owns a
//! [`SocketStream`] and gives the read driver a `try_clone` of it. Closing the session shuts the
//! socket down; dropping the session releases both handles and therefore the descriptor.
//!
//! # Timeout: tracked gap
//!
//! Upstream polls the descriptor with the session timeout before each read/write and throws
//! `file-read`/`file-write` `timeout after <n>ms ...` on expiry. Blocking std I/O cannot poll, so
//! the timeout is stored and exposed on the session but the drivers report ready immediately,
//! matching the tracked gap already documented for the fd drivers.

use std::fmt;
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;

use crate::read::{IoReadDriver, Read};
use crate::socket::common::sck_option_set;
use crate::write::{IoWriteDriver, Write};
use crate::{Buffer, IoRead, IoWrite};
use crate_error::Error;
use crate_error::error_type;
use crate_error::name;

/// Session role, upstream `IoSessionRole`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoSessionRole {
    /// Client session (`ioSessionRoleClient`).
    Client,
    /// Server session (`ioSessionRoleServer`).
    Server,
}

/// A connected byte stream: a TCP socket or a Unix domain socket.
#[derive(Debug)]
pub enum SocketStream {
    /// TCP socket.
    Tcp(TcpStream),
    /// Unix domain socket.
    Unix(UnixStream),
}

impl SocketStream {
    /// Duplicate the handle (a `dup(2)`), so read and write can each own the stream.
    pub(crate) fn try_clone(&self) -> std::io::Result<Self> {
        match self {
            SocketStream::Tcp(stream) => stream.try_clone().map(SocketStream::Tcp),
            SocketStream::Unix(stream) => stream.try_clone().map(SocketStream::Unix),
        }
    }

    /// Shut the stream down in both directions (`shutdown(2)`).
    fn shutdown(&self) {
        let _ = match self {
            SocketStream::Tcp(stream) => stream.shutdown(Shutdown::Both),
            SocketStream::Unix(stream) => stream.shutdown(Shutdown::Both),
        };
    }

    /// Set the options upstream applies in `sckOptionSet()`.
    fn option_set(&self) {
        sck_option_set(self);
    }
}

impl AsRawFd for SocketStream {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            SocketStream::Tcp(stream) => stream.as_raw_fd(),
            SocketStream::Unix(stream) => stream.as_raw_fd(),
        }
    }
}

impl std::io::Read for SocketStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            SocketStream::Tcp(stream) => stream.read(buf),
            SocketStream::Unix(stream) => stream.read(buf),
        }
    }
}

impl std::io::Write for SocketStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            SocketStream::Tcp(stream) => stream.write(buf),
            SocketStream::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            SocketStream::Tcp(stream) => stream.flush(),
            SocketStream::Unix(stream) => stream.flush(),
        }
    }
}

/// Read/write driver over one end of a connected socket.
#[derive(Debug)]
struct SocketDriver {
    stream: SocketStream,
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

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read =
            std::io::Read::read(&mut self.stream, &mut scratch).map_err(socket_read_error)?;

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

    fn write(&mut self, buffer: &Buffer) -> crate::Result<()> {
        std::io::Write::write_all(&mut self.stream, buffer.bytes()).map_err(socket_write_error)
    }
}

fn socket_read_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_READ),
        error.raw_os_error().unwrap_or(0),
        "unable to read from socket",
    )
}

fn socket_write_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_WRITE),
        error.raw_os_error().unwrap_or(0),
        "unable to write to socket",
    )
}

/// The session contract every transport exposes, upstream `IoSessionInterface`/`IoSession`.
///
/// TLS wraps a socket session by building a [`crate::socket::session::IoSession`] over its own
/// driver; the socket driver is the plain connected stream.
pub trait IoSession {
    /// Session role (`ioSessionRole`).
    fn role(&self) -> IoSessionRole;
    /// Session file descriptor, `-1` after close (`ioSessionFd`).
    fn fd(&self) -> i32;
    /// Is the session authenticated (`ioSessionAuthenticated`)? The exact meaning depends on the
    /// driver; TLS sets it from the client/server certificate.
    fn authenticated(&self) -> bool {
        false
    }
    /// Peer name, if the driver set one (`ioSessionPeerName`).
    fn peer_name(&self) -> Option<&str>;
    /// Read interface (`ioSessionIoReadP`).
    fn io_read(&mut self, ignore_unexpected_eof: bool) -> &mut dyn IoRead;
    /// Write interface (`ioSessionIoWrite`).
    fn io_write(&mut self) -> &mut dyn IoWrite;
    /// Duplicate the connected byte stream, if the session is socket-backed.
    ///
    /// Upstream TLS binds the raw descriptor with `SSL_set_fd()` and reads/writes the socket
    /// directly, so it needs a stream whose `read` returns available bytes. The buffered
    /// [`IoRead`] interface fills its whole destination before returning, which would stall a TLS
    /// record read; this accessor provides the raw stream instead. `None` for non-socket sessions.
    fn try_clone_stream(&self) -> Option<SocketStream> {
        None
    }
    /// Close the session (`ioSessionClose`), idempotent.
    fn close(&mut self);
}

/// A session over a connected socket, upstream `SocketSession`.
pub struct SocketSession {
    role: IoSessionRole,
    host: String,
    port: u32,
    timeout: u64,
    fd: i32,
    stream: SocketStream,
    read: Read<SocketDriver>,
    write: Write<SocketDriver>,
    peer_name: Option<String>,
    closed: bool,
}

impl fmt::Debug for SocketSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocketSession")
            .field("role", &self.role)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("timeout", &self.timeout)
            .field("fd", &self.fd)
            .finish_non_exhaustive()
    }
}

impl SocketSession {
    /// The session debug form, upstream `sckSessionToLog()`
    /// `{host: <host>, port: <port>, fd: <fd>, timeout: <timeout>}`.
    #[must_use]
    pub fn to_log(&self) -> String {
        format!(
            "{{host: {}, port: {}, fd: {}, timeout: {}}}",
            self.host, self.port, self.fd, self.timeout
        )
    }

    /// The configured session timeout in milliseconds.
    #[must_use]
    pub fn timeout(&self) -> u64 {
        self.timeout
    }
}

impl IoSession for SocketSession {
    fn role(&self) -> IoSessionRole {
        self.role
    }

    fn fd(&self) -> i32 {
        self.fd
    }

    fn peer_name(&self) -> Option<&str> {
        self.peer_name.as_deref()
    }

    fn try_clone_stream(&self) -> Option<SocketStream> {
        self.stream.try_clone().ok()
    }

    fn io_read(&mut self, _ignore_unexpected_eof: bool) -> &mut dyn IoRead {
        &mut self.read
    }

    fn io_write(&mut self) -> &mut dyn IoWrite {
        &mut self.write
    }

    fn close(&mut self) {
        // If not already closed
        if !self.closed {
            self.read.driver().stream.shutdown();
            self.write.driver().stream.shutdown();
            self.closed = true;
            self.fd = -1;
        }
    }
}

/// Build a session over an already-connected socket, upstream `sckSessionNew()`.
///
/// The stream is taken by value: the session owns it (the std-only replacement for the raw `fd`
/// the C owns), and the read driver gets a `try_clone` of it.
///
/// # Errors
/// Any error creating the read/write objects over the stream.
pub fn sck_session_new(
    role: IoSessionRole,
    stream: SocketStream,
    host: &str,
    port: u32,
    timeout: u64,
) -> crate::Result<SocketSession> {
    assert!(!host.is_empty(), "host must not be empty");

    let fd = stream.as_raw_fd();

    stream.option_set();

    let read_stream = stream.try_clone().map_err(socket_write_error)?;
    let write_stream = stream.try_clone().map_err(socket_write_error)?;

    let read = Read::new_open(SocketDriver {
        stream: read_stream,
        eof: false,
    })?;
    let write = Write::new_open(SocketDriver {
        stream: write_stream,
        eof: false,
    })?;

    Ok(SocketSession {
        role,
        host: host.to_string(),
        port,
        timeout,
        fd,
        stream,
        read,
        write,
        peer_name: None,
        closed: false,
    })
}
