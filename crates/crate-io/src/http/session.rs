//! HTTP session, upstream `src/common/io/http/session.c`.
//!
//! A session wraps one [`IoSession`] (socket or TLS) with the read/write interfaces and a weak
//! handle to the owning [`HttpClient`] so a cleanly finished request can be returned for reuse.

use std::cell::RefCell;
use std::fmt;
use std::rc::{Rc, Weak};

use crate::IoRead;
use crate::IoWrite;
use crate::http::client::{HttpClient, http_client_reuse};
use crate::socket::session::IoSession;

/// One request/response over an IO session, upstream `HttpSession`.
pub struct HttpSession {
    /// Owning client, weak to avoid a reference cycle with the reuse list.
    client: Weak<RefCell<HttpClient>>,
    /// The underlying IO session, upstream `ioSession`.
    io_session: Box<dyn IoSession>,
}

impl fmt::Debug for HttpSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpSession")
            .field("client_alive", &self.client.strong_count())
            .finish_non_exhaustive()
    }
}

/// Create a session, upstream `httpSessionNew()`.
#[must_use]
pub fn http_session_new(
    client: &Rc<RefCell<HttpClient>>,
    io_session: Box<dyn IoSession>,
) -> HttpSession {
    HttpSession {
        client: Rc::downgrade(client),
        io_session,
    }
}

/// Return the session to the client for reuse, upstream `httpSessionDone()`.
///
/// Consumes the session: it is moved into the client's reuse list, or dropped when the client is
/// gone.
pub fn http_session_done(this: HttpSession) {
    if let Some(client) = this.client.upgrade() {
        http_client_reuse(&client, this);
    }
}

/// Read interface, upstream `httpSessionIoRead()`.
pub fn http_session_io_read(
    this: &mut HttpSession,
    ignore_unexpected_eof: bool,
) -> &mut dyn IoRead {
    this.io_session.io_read(ignore_unexpected_eof)
}

/// Write interface, upstream `httpSessionIoWrite()`.
pub fn http_session_io_write(this: &mut HttpSession) -> &mut dyn IoWrite {
    this.io_session.io_write()
}
