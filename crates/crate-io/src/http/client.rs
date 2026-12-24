//! HTTP client, upstream `src/common/io/http/client.c`.
//!
//! A client owns an [`IoClient`] (the socket or TLS transport) and a list of sessions that can be
//! reused. [`http_client_open`] pops a reusable session or opens a new one;
//! [`http_client_reuse`] returns a cleanly finished session to the list. The client is shared
//! through an `Rc<RefCell<..>>` so a request and its session can both reach it without an
//! ownership cycle.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use crate::http::session::{HttpSession, http_session_new};
use crate::socket::client::IoClient;

/// An HTTP client with connection reuse, upstream `HttpClient`.
pub struct HttpClient {
    /// Request timeout in milliseconds, upstream `pub.timeout`.
    pub timeout: u64,
    /// Underlying IO client, upstream `ioClient`.
    io_client: Box<dyn IoClient>,
    /// Sessions that may be reused, upstream `sessionReuseList`.
    session_reuse_list: Vec<HttpSession>,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpClient")
            .field("timeout", &self.timeout)
            .field("reusable", &self.session_reuse_list.len())
            .finish_non_exhaustive()
    }
}

impl HttpClient {
    /// The request timeout, upstream `httpClientTimeout()`.
    #[must_use]
    pub fn http_client_timeout(&self) -> u64 {
        self.timeout
    }

    /// Push a cleanly finished session onto the reuse list, upstream `httpClientReuse()`.
    pub(crate) fn push_reuse(&mut self, session: HttpSession) {
        self.session_reuse_list.push(session);
    }
}

/// Create a client, upstream `httpClientNew()`.
#[must_use]
pub fn http_client_new(io_client: Box<dyn IoClient>, timeout: u64) -> Rc<RefCell<HttpClient>> {
    Rc::new(RefCell::new(HttpClient {
        timeout,
        io_client,
        session_reuse_list: Vec::new(),
    }))
}

/// Open a session, reusing one when possible, upstream `httpClientOpen()`.
///
/// # Errors
/// The transport's connect error when no reusable session is available and a new one cannot be
/// opened.
pub fn http_client_open(client: &Rc<RefCell<HttpClient>>) -> crate::Result<HttpSession> {
    let reusable = {
        let mut client_mut = client.borrow_mut();
        client_mut.session_reuse_list.pop()
    };

    if let Some(session) = reusable {
        return Ok(session);
    }

    let io_session = client.borrow_mut().io_client.open()?;
    Ok(http_session_new(client, io_session))
}

/// Return a cleanly finished session to the client, upstream `httpClientReuse()`.
pub fn http_client_reuse(client: &Rc<RefCell<HttpClient>>, session: HttpSession) {
    client.borrow_mut().push_reuse(session);
}

/// Render the client for logging, upstream `httpClientToLog()`.
pub fn http_client_to_log(this: &HttpClient, debug_log: &mut std::string::String) {
    debug_log.push_str(&format!(
        "{{ioClient: {}, reusable: {}, timeout: {}}}",
        this.io_client.name(),
        this.session_reuse_list.len(),
        this.timeout
    ));
}
