//! TLS sessions, upstream `src/common/io/tls/session.c`.
//!
//! [`tls_session_new`] takes the OpenSSL session created by the client or server, performs the
//! handshake and wraps the record layer in a [`crate::socket::session::IoSession`]. The client and
//! server call it, then authenticate the peer through the [`TlsSession`] accessors.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use openssl::ssl::{Error as SslError, Ssl, SslStream};
use openssl::x509::{X509, X509VerifyResult};

use crate::read::{IoReadDriver, Read};
use crate::socket::session::{IoSession, IoSessionRole, SocketStream};
use crate::write::{IoWriteDriver, Write};
use crate::{Buffer, IoRead, IoWrite};

use crate::tls::common::{crypto_error, crypto_error_stack, protocol_error, service_error};

/// `SSL_ERROR_WANT_READ`.
const SSL_ERROR_WANT_READ: i32 = 2;
/// `SSL_ERROR_WANT_WRITE`.
const SSL_ERROR_WANT_WRITE: i32 = 3;
/// `SSL_ERROR_ZERO_RETURN`.
const SSL_ERROR_ZERO_RETURN: i32 = 6;

/// The state every read and write call shares.
///
/// Upstream keeps one `TlsSession` and has both drivers call back into it; the port keeps the
/// shared state behind [`Rc<RefCell>`] so the read driver, the write driver and the session itself
/// all reach the same SSL stream.
struct TlsStreamState {
    /// The TLS record layer over a cloned socket stream.
    stream: SslStream<SocketStream>,
    /// The wrapped session, closed when the TLS session closes.
    inner: Box<dyn IoSession>,
    /// Ignore an unexpected EOF when requested (`ioRead` `ignoreUnexpectedEof`).
    ignore_unexpected_eof: bool,
    /// Shut the TLS connection down when closing the session.
    shutdown_on_close: bool,
    /// The TLS session has been closed (upstream `session == NULL`).
    session_closed: bool,
}

/// Read driver over the TLS record layer, upstream `tlsSessionRead()`.
struct TlsReadDriver {
    state: Rc<RefCell<TlsStreamState>>,
}

/// Write driver over the TLS record layer, upstream `tlsSessionWrite()`.
struct TlsWriteDriver {
    state: Rc<RefCell<TlsStreamState>>,
}

/// A session over a TLS connection, upstream `TlsSession`.
pub struct TlsSession {
    state: Rc<RefCell<TlsStreamState>>,
    role: IoSessionRole,
    peer_name: Option<String>,
    authenticated: bool,
    read: Read<TlsReadDriver>,
    write: Write<TlsWriteDriver>,
    closed: bool,
}

impl fmt::Debug for TlsSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsSession")
            .field("role", &self.role)
            .field("peer_name", &self.peer_name)
            .field("authenticated", &self.authenticated)
            .finish_non_exhaustive()
    }
}

impl TlsSession {
    /// Set whether the peer was authenticated, upstream `ioSessionAuthenticatedSet()`.
    pub(crate) fn set_authenticated(&mut self, authenticated: bool) {
        self.authenticated = authenticated;
    }

    /// Set the peer name, upstream `ioSessionPeerNameSet()`.
    pub(crate) fn set_peer_name(&mut self, peer_name: String) {
        self.peer_name = Some(peer_name);
    }

    /// The result of verifying the peer certificate chain, upstream `SSL_get_verify_result()`.
    pub(crate) fn verify_result(&self) -> X509VerifyResult {
        self.state.borrow().stream.ssl().verify_result()
    }

    /// The peer certificate, upstream `SSL_get_peer_certificate()`.
    pub(crate) fn peer_certificate(&self) -> Option<X509> {
        self.state.borrow().stream.ssl().peer_certificate()
    }
}

impl IoSession for TlsSession {
    fn role(&self) -> IoSessionRole {
        self.role
    }

    fn fd(&self) -> i32 {
        -1
    }

    fn authenticated(&self) -> bool {
        self.authenticated
    }

    fn peer_name(&self) -> Option<&str> {
        self.peer_name.as_deref()
    }

    fn io_read(&mut self, ignore_unexpected_eof: bool) -> &mut dyn IoRead {
        self.state.borrow_mut().ignore_unexpected_eof = ignore_unexpected_eof;
        &mut self.read
    }

    fn io_write(&mut self) -> &mut dyn IoWrite {
        &mut self.write
    }

    fn close(&mut self) {
        if !self.closed {
            tls_session_close(&mut self.state.borrow_mut());
            self.closed = true;
        }
    }
}

/// Close the underlying TLS session and the wrapped IO session, upstream `tlsSessionClose()`.
fn tls_session_close(state: &mut TlsStreamState) {
    if !state.session_closed {
        // Shutdown on request
        if state.shutdown_on_close {
            let _ = state.stream.shutdown();
        }

        // Close the io session
        state.inner.close();

        state.session_closed = true;
    }
}

/// Process an SSL error from the read, write or handshake calls, upstream `tlsSessionResultProcess()`.
///
/// Returns `0` when the operation should be retried, `-1` when the connection was closed
/// gracefully, and the byte count when the operation completed.
fn tls_session_result_process(
    error_tls: i32,
    error_tls_detail: u64,
    reason: Option<&str>,
    close_ok: bool,
    state: &mut TlsStreamState,
) -> crate::Result<i32> {
    match error_tls {
        // Try again after waiting for read ready
        SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => Ok(0),

        // Handle graceful termination by the server or unexpected EOF/error
        _ => {
            // Close the connection on graceful termination or an unexpected EOF when allowed
            if error_tls == SSL_ERROR_ZERO_RETURN || state.ignore_unexpected_eof {
                if !close_ok {
                    return Err(protocol_error("unexpected TLS eof"));
                }

                state.shutdown_on_close = false;
                tls_session_close(state);
            }
            // Else error
            else {
                return Err(service_error(format!(
                    "TLS error [{error_tls}:{error_tls_detail}] {}",
                    reason.unwrap_or("no details available")
                )));
            }

            Ok(-1)
        }
    }
}

/// Process an [`openssl::ssl::Error`], extracting the code and reason upstream reads from the
/// OpenSSL error queue.
fn tls_session_result_error(
    error: &SslError,
    close_ok: bool,
    state: &mut TlsStreamState,
) -> crate::Result<i32> {
    let error_tls = error.code().as_raw();
    let detail = error.ssl_error().and_then(|stack| stack.errors().first());
    let error_tls_detail = detail.map_or(0, |error| error.code());
    let reason = detail.and_then(|error| error.reason());

    tls_session_result_process(error_tls, error_tls_detail, reason, close_ok, state)
}

impl IoReadDriver for TlsReadDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.state.borrow().session_closed
    }

    fn read(&mut self, buffer: &mut Buffer, block: bool) -> crate::Result<usize> {
        let mut state = self.state.borrow_mut();
        let mut result: i64 = 0;

        // If blocking read keep reading until the buffer is full
        loop {
            if buffer.remains() == 0 {
                break;
            }

            let mut scratch = vec![0u8; buffer.remains()];

            // Read and handle errors. The error queue was cleared by the SSL read.
            let read_result = state.stream.ssl_read(&mut scratch);

            match read_result {
                Ok(read) => {
                    let _ = buffer.append(&scratch[..read]);
                    result = read as i64;

                    if !(block && buffer.remains() > 0) {
                        break;
                    }
                }
                Err(error) => {
                    let processed = tls_session_result_error(&error, true, &mut state)?;

                    // A graceful close ends the read; a zero result means retry.
                    if processed == -1 {
                        result = -1;
                        break;
                    }
                }
            }
        }

        Ok(if result < 0 { 0 } else { result as usize })
    }
}

impl IoWriteDriver for TlsWriteDriver {
    fn write(&mut self, buffer: &Buffer) -> crate::Result<()> {
        let mut state = self.state.borrow_mut();
        let mut result: i64 = 0;

        while result == 0 {
            let write_result = state.stream.ssl_write(buffer.bytes());

            result = match write_result {
                Ok(written) => written as i64,
                Err(error) => i64::from(tls_session_result_error(&error, false, &mut state)?),
            };

            if result > 0 && result as usize != buffer.used() {
                return Err(service_error("expected retry or complete write"));
            }
        }

        Ok(())
    }
}

/// Build a TLS session over an already-created SSL session, upstream `tlsSessionNew()`.
///
/// The session role decides whether the handshake is a client connect or a server accept. The
/// underlying socket stream is cloned from `io_session` (upstream binds the raw descriptor with
/// `SSL_set_fd()`); [`TlsStreamState::inner`] keeps the session itself so it is closed with TLS.
///
/// # Errors
/// `CryptoError` when the SSL session cannot be bound to the stream, and the handshake's own
/// errors (`ServiceError` `TLS error ...` or `ProtocolError` `unexpected TLS eof`).
pub fn tls_session_new(
    ssl: Ssl,
    io_session: Box<dyn IoSession>,
    _timeout: u64,
) -> crate::Result<TlsSession> {
    let role = io_session.role();
    let stream = io_session
        .try_clone_stream()
        .ok_or_else(|| crypto_error("unable to add fd to TLS session"))?;

    let ssl_stream = SslStream::new(ssl, stream)
        .map_err(|error| crypto_error_stack("unable to add fd to TLS session", &error))?;

    let mut state = TlsStreamState {
        stream: ssl_stream,
        inner: io_session,
        ignore_unexpected_eof: false,
        shutdown_on_close: true,
        session_closed: false,
    };

    // Negotiate the TLS session.
    loop {
        let handshake = match role {
            IoSessionRole::Client => state.stream.connect(),
            IoSessionRole::Server => state.stream.accept(),
        };

        match handshake {
            Ok(()) => break,
            Err(error) => {
                let processed = tls_session_result_error(&error, false, &mut state)?;

                if processed != 0 {
                    break;
                }
            }
        }
    }

    let state = Rc::new(RefCell::new(state));
    let read = Read::new_open(TlsReadDriver {
        state: Rc::clone(&state),
    })?;
    let write = Write::new_open(TlsWriteDriver {
        state: Rc::clone(&state),
    })?;

    Ok(TlsSession {
        state,
        role,
        peer_name: None,
        authenticated: false,
        read,
        write,
        closed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::session::{IoSessionRole, sck_session_new};
    use openssl::ssl::{SslContextBuilder, SslMethod};
    use std::os::unix::net::UnixStream;

    /// A stream state with a real (unhandshaked) SSL stream over a Unix socket pair. Only the
    /// error-processing paths are exercised, so no certificate is needed.
    fn test_state() -> TlsStreamState {
        let (tls_stream, peer_stream) = UnixStream::pair().expect("socket pair");

        let inner = sck_session_new(
            IoSessionRole::Client,
            SocketStream::Unix(peer_stream),
            "test",
            0,
            5000,
        )
        .expect("inner session");

        let context = SslContextBuilder::new(SslMethod::tls())
            .expect("context")
            .build();
        let ssl = Ssl::new(&context).expect("ssl");
        let stream = SslStream::new(ssl, SocketStream::Unix(tls_stream)).expect("ssl stream");

        TlsStreamState {
            stream,
            inner: Box::new(inner),
            ignore_unexpected_eof: false,
            shutdown_on_close: true,
            session_closed: false,
        }
    }

    /// The error-processing vectors from upstream `tlsSessionResultProcess()`.
    #[test]
    fn result_process_matches_upstream_vectors() {
        let mut state = test_state();

        // WANT_WRITE retries; WANT_READ retries too.
        assert_eq!(
            tls_session_result_process(SSL_ERROR_WANT_WRITE, 0, None, false, &mut state).unwrap(),
            0
        );
        assert_eq!(
            tls_session_result_process(SSL_ERROR_WANT_READ, 0, None, false, &mut state).unwrap(),
            0
        );

        // An error with an OpenSSL detail renders the detail, or "no details available" when the
        // reason string is absent (OpenSSL 3 returns none for an unknown code and for a system
        // error).
        let error = tls_session_result_process(4, 336031996, None, false, &mut state).unwrap_err();
        assert_eq!(
            error.message(),
            "TLS error [4:336031996] no details available"
        );

        let error = tls_session_result_process(4, 0, None, false, &mut state).unwrap_err();
        assert_eq!(error.message(), "TLS error [4:0] no details available");

        // A graceful return is an error when a close is not allowed.
        let error = tls_session_result_process(SSL_ERROR_ZERO_RETURN, 0, None, false, &mut state)
            .unwrap_err();
        assert_eq!(
            error.error_type(),
            crate_error::error_type(crate_error::name::PROTOCOL)
        );
        assert_eq!(error.message(), "unexpected TLS eof");
    }
}
