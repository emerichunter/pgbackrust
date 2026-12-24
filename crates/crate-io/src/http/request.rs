//! HTTP request builder and renderings, upstream `src/common/io/http/request.c`.
//!
//! [`http_request_new`] sends the request and returns the object; [`http_request_response`] waits
//! for the response, so the two can be used synchronously or asynchronously exactly as upstream.
//! The multipart helpers build an Azure-style `multipart/mixed` body and parse it back.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use crate::Buffer;
use crate::http::client::{HttpClient, http_client_open};
use crate::http::header::{
    HttpHeader, http_header_add, http_header_dup, http_header_get, http_header_list,
    http_header_new, http_header_redact, http_header_to_log,
};
use crate::http::query::{HttpQuery, http_query_dup, http_query_render, http_query_to_log};
use crate::http::response::{
    HttpResponse, http_response_code, http_response_code_retry, http_response_content,
    http_response_new, http_response_reason,
};
use crate::http::session::{HttpSession, http_session_io_write};
use crate::socket::common::Wait;
use crate_error::Error;
use crate_error::error_type;
use crate_error::name::{ASSERT, PROTOCOL, SERVICE};
use crate_types::String;

/// Upstream `HTTP_VERSION`.
pub const HTTP_VERSION: &str = "HTTP/1.1";
/// Upstream `HTTP_VERSION_10`.
pub const HTTP_VERSION_10: &str = "HTTP/1.0";

/// Upstream `HTTP_VERB_GET`.
pub const HTTP_VERB_GET: &str = "GET";
/// Upstream `HTTP_VERB_HEAD`.
pub const HTTP_VERB_HEAD: &str = "HEAD";
/// Upstream `HTTP_VERB_POST`.
pub const HTTP_VERB_POST: &str = "POST";

/// Upstream `HTTP_HEADER_CONTENT_ID`.
pub const HTTP_HEADER_CONTENT_ID: &str = "content-id";
/// Upstream `HTTP_HEADER_CONTENT_LENGTH`.
pub const HTTP_HEADER_CONTENT_LENGTH: &str = "content-length";
/// Upstream `HTTP_HEADER_CONTENT_TYPE`.
pub const HTTP_HEADER_CONTENT_TYPE: &str = "content-type";
/// Upstream `HTTP_HEADER_CONTENT_TYPE_HTTP`.
pub const HTTP_HEADER_CONTENT_TYPE_HTTP: &str = "application/http";
/// Upstream `HTTP_HEADER_CONTENT_TYPE_JSON`.
pub const HTTP_HEADER_CONTENT_TYPE_JSON: &str = "application/json";
/// Upstream `HTTP_HEADER_CONTENT_TYPE_MULTIPART`.
pub const HTTP_HEADER_CONTENT_TYPE_MULTIPART: &str = "multipart/mixed; boundary=";
/// Upstream `HTTP_HEADER_CONTENT_TYPE_XML`.
pub const HTTP_HEADER_CONTENT_TYPE_XML: &str = "application/xml";
/// Upstream `HTTP_HEADER_RANGE`.
pub const HTTP_HEADER_RANGE: &str = "range";

/// Upstream `HTTP_HEADER_USER_AGENT` (`request.c` local define).
const HTTP_HEADER_USER_AGENT: &str = "user-agent";
/// Upstream `PROJECT_NAME` (`src/version.h`).
const PROJECT_NAME: &str = "pgBackRest";
/// Upstream `PROJECT_VERSION` (`src/version.h` at the synced tip).
const PROJECT_VERSION: &str = "2.61.0dev";

/// Upstream `HTTP_MULTIPART_BOUNDARY_INIT`.
pub const HTTP_MULTIPART_BOUNDARY_INIT: &str = "QKX4EYg4";
/// Upstream `HTTP_MULTIPART_BOUNDARY_NEXT`.
pub const HTTP_MULTIPART_BOUNDARY_NEXT: usize = 4;
/// Upstream `HTTP_MULTIPART_BOUNDARY_EXTRA`.
pub const HTTP_MULTIPART_BOUNDARY_EXTRA: &str =
    "LARJ52gF4F239iNVrrC5w5aYskcGrWCXIFlMp5IxswggIhcX2A0gF9nrgN8q";
/// Upstream `HTTP_MULTIPART_BOUNDARY_OPEN`.
pub const HTTP_MULTIPART_BOUNDARY_OPEN: &str = "--";
/// Upstream `HTTP_MULTIPART_BOUNDARY_PRE`.
pub const HTTP_MULTIPART_BOUNDARY_PRE: &str = "\r\n--";
/// Upstream `HTTP_MULTIPART_BOUNDARY_POST`.
pub const HTTP_MULTIPART_BOUNDARY_POST: &str = "\r\n";
/// Upstream `HTTP_MULTIPART_BOUNDARY_POST_LAST`.
pub const HTTP_MULTIPART_BOUNDARY_POST_LAST: &str = "--\r\n";

/// An HTTP request, upstream `HttpRequest`.
pub struct HttpRequest {
    /// HTTP verb, upstream `pub.verb`.
    verb: String,
    /// HTTP path, upstream `pub.path`.
    path: String,
    /// HTTP query, upstream `pub.query`.
    query: Option<HttpQuery>,
    /// HTTP headers, upstream `pub.header`.
    header: HttpHeader,
    /// Owning client, upstream `client`.
    client: Rc<RefCell<HttpClient>>,
    /// Request body, upstream `content`.
    content: Option<Buffer>,
    /// Session held for an asynchronous request, upstream `session`.
    session: Option<HttpSession>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut log = std::string::String::new();
        http_request_to_log(self, &mut log);
        formatter.write_str(&log)
    }
}

/// An HTTP multipart request body builder, upstream `HttpRequestMulti`.
#[derive(Debug)]
pub struct HttpRequestMulti {
    /// Multipart content parts, upstream `contentList`.
    content_list: Vec<Buffer>,
    /// Size of all content excluding boundaries, upstream `contentSize`.
    content_size: usize,
    /// Multipart boundary not yet formatted for output, upstream `boundaryRaw`.
    boundary_raw: Buffer,
}

/// Format a request excluding content, upstream `httpRequestFmt()`.
///
/// The `header_space` flag emits the canonical `Name: value` form used by multipart sub-requests.
#[must_use]
pub fn http_request_fmt(
    verb: &String,
    path: &String,
    query: Option<&HttpQuery>,
    header: &HttpHeader,
    agent: bool,
    header_space: bool,
) -> String {
    let mut result = String::new();

    let query_render = query
        .and_then(|query| http_query_render(query, false))
        .map_or_else(std::string::String::new, |q| q.log_text());

    result.cat_z(
        format!(
            "{} {}{}{} {HTTP_VERSION}\r\n",
            verb.log_text(),
            path.log_text(),
            if query.is_some() { "?" } else { "" },
            query_render
        )
        .as_bytes(),
    );

    if agent {
        result.cat_z(
            format!("{HTTP_HEADER_USER_AGENT}:{PROJECT_NAME}/{PROJECT_VERSION}\r\n").as_bytes(),
        );
    }

    let header_list = http_header_list(header);

    for header_idx in 0..header_list.size() {
        let header_key = header_list.get(header_idx);
        let header_value = http_header_get(header, header_key)
            .map_or_else(std::string::String::new, crate_types::String::log_text);

        result.cat_z(
            format!(
                "{}{}{}\r\n",
                header_key.log_text(),
                if header_space { ": " } else { ":" },
                header_value
            )
            .as_bytes(),
        );
    }

    result.cat_z(b"\r\n");
    result
}

/// Write the rendered request and body to the session, upstream the write half of
/// `httpRequestProcess()`.
fn http_request_send(session: &mut HttpSession, this: &HttpRequest) -> crate::Result<()> {
    let rendered = http_request_fmt(
        http_request_verb(this),
        http_request_path(this),
        http_request_query(this),
        http_request_header(this),
        true,
        false,
    );

    let write = http_session_io_write(session);
    write.write(&Buffer::from_bytes(rendered.bytes()))?;

    if let Some(content) = &this.content {
        write.write(content)?;
    }

    write.flush()?;

    Ok(())
}

/// Process a request, sending it and optionally waiting for the response, upstream
/// `httpRequestProcess()`.
fn http_request_process(
    this: &mut HttpRequest,
    wait_for_response: bool,
    content_cache: bool,
) -> crate::Result<Option<HttpResponse>> {
    let mut result: Option<HttpResponse> = None;
    let mut wait = Wait::new(this.client.borrow().http_client_timeout());
    let mut first_error: Option<Error> = None;

    loop {
        // Take the saved session for a response wait, else open a new one.
        let (mut session, send) = match this.session.take() {
            Some(session) => (session, false),
            None => (http_client_open(&this.client)?, true),
        };

        let mut retry = false;
        let mut attempt_error: Option<Error> = None;

        if send {
            match http_request_send(&mut session, this) {
                Ok(()) => {
                    if !wait_for_response {
                        this.session = Some(session);
                        return Ok(None);
                    }
                }
                Err(error) => attempt_error = Some(error),
            }
        }

        if attempt_error.is_none() && wait_for_response {
            match http_response_new(session, http_request_verb(this), content_cache) {
                Ok(response) => {
                    if http_response_code_retry(&response) {
                        attempt_error = Some(Error::throw(
                            error_type(SERVICE),
                            format!(
                                "[{}] {}",
                                http_response_code(&response),
                                http_response_reason(&response).log_text()
                            ),
                        ));
                    } else {
                        result = Some(response);
                    }
                }
                Err(error) => attempt_error = Some(error),
            }
        }

        if let Some(error) = attempt_error {
            if first_error.is_none() {
                first_error = Some(error);
            }
            if wait.more() {
                retry = true;
            } else {
                return Err(first_error.unwrap());
            }
        }

        if !retry {
            break;
        }
    }

    Ok(result)
}

/// Create and send a request, upstream `httpRequestNew()`.
///
/// # Errors
/// The transport error, or a service error for a response code that must be retried.
pub fn http_request_new(
    client: &Rc<RefCell<HttpClient>>,
    verb: &String,
    path: &String,
    query: Option<&HttpQuery>,
    header: Option<&HttpHeader>,
    content: Option<&Buffer>,
) -> crate::Result<HttpRequest> {
    let mut this = HttpRequest {
        verb: verb.dup(),
        path: path.dup(),
        query: http_query_dup(query, None),
        header: match header {
            Some(header) => http_header_dup(Some(header), None).unwrap(),
            None => http_header_new(None),
        },
        client: Rc::clone(client),
        content: content.map(|content| Buffer::from_bytes(content.bytes())),
        session: None,
    };

    let _ = http_request_process(&mut this, false, false)?;

    Ok(this)
}

/// Wait for a response, upstream `httpRequestResponse()`.
///
/// # Errors
/// The transport error, or a service error for a response code that must be retried.
pub fn http_request_response(
    this: &mut HttpRequest,
    content_cache: bool,
) -> crate::Result<HttpResponse> {
    Ok(http_request_process(this, true, content_cache)?.expect("response expected"))
}

/// Build the error for a failed request, upstream `httpRequestError()`.
///
/// # Errors
/// Always returns a `protocol` error carrying the status, headers and body.
pub fn http_request_error(this: &HttpRequest, response: &mut HttpResponse) -> Error {
    let mut error = std::string::String::new();
    error.push_str(&format!(
        "HTTP request failed with {}",
        http_response_code(response)
    ));

    let reason = http_response_reason(response).log_text();
    if !reason.is_empty() {
        error.push_str(&format!(" ({reason})"));
    }

    error.push_str(":\n*** Path/Query ***:");
    error.push_str(&format!(
        "\n{} {}",
        http_request_verb(this).log_text(),
        http_request_path(this).log_text()
    ));

    if let Some(query) = http_request_query(this) {
        if let Some(render) = http_query_render(query, true) {
            error.push_str(&format!("?{}", render.log_text()));
        }
    }

    let request_header_list = http_header_list(http_request_header(this));

    if !request_header_list.is_empty() {
        error.push_str("\n*** Request Headers ***:");

        for idx in 0..request_header_list.size() {
            let key = request_header_list.get(idx);

            let value = if http_header_redact(http_request_header(this), key) {
                "<redacted>".to_string()
            } else {
                http_header_get(http_request_header(this), key)
                    .map_or_else(std::string::String::new, crate_types::String::log_text)
            };

            error.push_str(&format!("\n{}: {value}", key.log_text()));
        }
    }

    let response_header = &response.header;
    let response_header_list = http_header_list(response_header);

    if !response_header_list.is_empty() {
        error.push_str("\n*** Response Headers ***:");

        for idx in 0..response_header_list.size() {
            let key = response_header_list.get(idx);
            let value = http_header_get(response_header, key)
                .map_or_else(std::string::String::new, crate_types::String::log_text);
            error.push_str(&format!("\n{}: {value}", key.log_text()));
        }
    }

    let empty_content = Buffer::new(0);
    let content = http_response_content(response).unwrap_or(&empty_content);
    if !content.is_empty() {
        error.push_str("\n*** Response Content ***:\n");
        error.push_str(&content.to_string_lossy());
    }

    Error::throw(error_type(PROTOCOL), error)
}

/// Create a multipart request body builder, upstream `httpRequestMultiNew()`.
#[must_use]
pub fn http_request_multi_new() -> HttpRequestMulti {
    HttpRequestMulti {
        content_list: Vec::new(),
        content_size: 0,
        boundary_raw: Buffer::from_bytes(HTTP_MULTIPART_BOUNDARY_INIT.as_bytes()),
    }
}

/// Add a request to multipart content, upstream `httpRequestMultiAdd()`.
///
/// # Errors
/// An `assert` error when a unique boundary cannot be constructed.
pub fn http_request_multi_add(
    this: &mut HttpRequestMulti,
    content_id: &String,
    verb: &String,
    path: &String,
    query: Option<&HttpQuery>,
    header: Option<&HttpHeader>,
    content: Option<&Buffer>,
) -> crate::Result<()> {
    let empty_header = http_header_new(None);
    let header = header.unwrap_or(&empty_header);

    let mut request = String::new();
    request.cat_z(b"Content-Type: application/http\r\n");
    request.cat_z(b"Content-Transfer-Encoding: binary\r\n");
    request.cat_z(format!("Content-ID: {}\r\n\r\n", content_id.log_text()).as_bytes());
    request.cat(&http_request_fmt(verb, path, query, header, false, true));

    let mut part = Buffer::from_bytes(request.bytes());
    if let Some(content) = content {
        let _ = part.append(content.bytes());
    }

    // Find a boundary that is not used in the content.
    while find_subslice(part.bytes(), this.boundary_raw.bytes()).is_some() {
        if this.boundary_raw.used()
            == HTTP_MULTIPART_BOUNDARY_INIT.len() + HTTP_MULTIPART_BOUNDARY_EXTRA.len()
        {
            return Err(Error::throw(
                error_type(ASSERT),
                "unable to construct unique boundary",
            ));
        }

        let start = this.boundary_raw.used() - HTTP_MULTIPART_BOUNDARY_INIT.len();
        let chunk =
            &HTTP_MULTIPART_BOUNDARY_EXTRA.as_bytes()[start..start + HTTP_MULTIPART_BOUNDARY_NEXT];
        let mut extended = this.boundary_raw.bytes().to_vec();
        extended.extend_from_slice(chunk);
        this.boundary_raw = Buffer::from_bytes(&extended);
    }

    this.content_size += part.used();
    this.content_list.push(part);

    Ok(())
}

/// Concatenate multipart content, upstream `httpRequestMultiContent()`.
#[must_use]
pub fn http_request_multi_content(this: &mut HttpRequestMulti) -> Buffer {
    assert!(
        !this.content_list.is_empty(),
        "assertion '!lstEmpty' failed"
    );

    let boundary_size = this.boundary_raw.used() + HTTP_MULTIPART_BOUNDARY_PRE.len();

    let mut result = Buffer::new(
        this.content_size
            + (this.content_list.len() * (boundary_size + HTTP_MULTIPART_BOUNDARY_POST.len()))
            + HTTP_MULTIPART_BOUNDARY_POST_LAST.len(),
    );

    // Boundary including its leading CRLF.
    let mut boundary = Buffer::from_bytes(HTTP_MULTIPART_BOUNDARY_PRE.as_bytes());
    let _ = boundary.append(this.boundary_raw.bytes());

    // First boundary without the leading CRLF.
    let _ = result.append(HTTP_MULTIPART_BOUNDARY_OPEN.as_bytes());
    let _ = result.append(this.boundary_raw.bytes());
    let _ = result.append(HTTP_MULTIPART_BOUNDARY_POST.as_bytes());

    for content_idx in 0..this.content_list.len() {
        let _ = result.append(this.content_list[content_idx].bytes());
        let _ = result.append(boundary.bytes());

        if content_idx < this.content_list.len() - 1 {
            let _ = result.append(HTTP_MULTIPART_BOUNDARY_POST.as_bytes());
        } else {
            let _ = result.append(HTTP_MULTIPART_BOUNDARY_POST_LAST.as_bytes());
        }
    }

    result
}

/// Add the multipart `content-type` header, upstream `httpRequestMultiHeaderAdd()`.
pub fn http_request_multi_header_add<'a>(
    this: &HttpRequestMulti,
    header: &'a mut HttpHeader,
) -> &'a mut HttpHeader {
    let value = String::from_std_str(&format!(
        "{}{}",
        HTTP_HEADER_CONTENT_TYPE_MULTIPART,
        this.boundary_raw.to_string_lossy()
    ));
    let key = String::from_str(HTTP_HEADER_CONTENT_TYPE);
    http_header_add(header, &key, &value);
    header
}

/// Render the request for logging, upstream `httpRequestToLog()`.
pub fn http_request_to_log(this: &HttpRequest, debug_log: &mut std::string::String) {
    debug_log.push_str(&format!(
        "{{verb: {}, path: {}, contentSize: {}, query: ",
        http_request_verb(this).log_text(),
        http_request_path(this).log_text(),
        this.content.as_ref().map_or(0, Buffer::used)
    ));

    match http_request_query(this) {
        Some(query) => http_query_to_log(query, debug_log),
        None => debug_log.push_str("null"),
    }

    debug_log.push_str(", header: ");
    http_header_to_log(http_request_header(this), debug_log);
    debug_log.push('}');
}

/// Find `needle` in `haystack`, returning its offset.
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }

    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The HTTP verb, upstream `httpRequestVerb()`.
#[must_use]
pub fn http_request_verb(this: &HttpRequest) -> &String {
    &this.verb
}

/// The HTTP path, upstream `httpRequestPath()`.
#[must_use]
pub fn http_request_path(this: &HttpRequest) -> &String {
    &this.path
}

/// The HTTP query, upstream `httpRequestQuery()`.
#[must_use]
pub fn http_request_query(this: &HttpRequest) -> Option<&HttpQuery> {
    this.query.as_ref()
}

/// The HTTP headers, upstream `httpRequestHeader()`.
#[must_use]
pub fn http_request_header(this: &HttpRequest) -> &HttpHeader {
    &this.header
}
