//! HTTP response parser, upstream `src/common/io/http/response.c`.
//!
//! The response reads the status line, the headers, and then the body (by `content-length`,
//! `transfer-encoding: chunked`, or to EOF when the server closes the connection). It is itself an
//! [`IoRead`], so a caller can stream a body without holding it in memory. A 4xx/5xx is not a
//! transport error: [`http_request_error`](crate::http::request::http_request_error) turns it into
//! a `protocol` error carrying the status and body.

use std::fmt;

use crate::Buffer;
use crate::IoRead;
use crate::IoWrite;
use crate::buffer_read::BufferRead;
use crate::buffer_write::BufferWrite;
use crate::http::header::{
    HttpHeader, http_header_add, http_header_get, http_header_new, http_header_to_log,
};
use crate::http::request::{
    HTTP_HEADER_CONTENT_TYPE, HTTP_HEADER_CONTENT_TYPE_HTTP, HTTP_HEADER_CONTENT_TYPE_JSON,
    HTTP_HEADER_CONTENT_TYPE_MULTIPART, HTTP_HEADER_CONTENT_TYPE_XML, HTTP_VERSION,
    HTTP_VERSION_10, find_subslice,
};
use crate::http::session::{HttpSession, http_session_done, http_session_io_read};
use crate::io::{io_buffer_size, io_copy};
use crate_error::Error;
use crate_error::error_type;
use crate_error::name::{FILE_READ, FORMAT};
use crate_types::String;

/// Upstream `HTTP_HEADER_CONNECTION`.
const HTTP_HEADER_CONNECTION: &str = "connection";
/// Upstream `HTTP_HEADER_TRANSFER_ENCODING`.
const HTTP_HEADER_TRANSFER_ENCODING: &str = "transfer-encoding";
/// Upstream `HTTP_VALUE_CONNECTION_CLOSE`.
const HTTP_VALUE_CONNECTION_CLOSE: &str = "close";
/// Upstream `HTTP_VALUE_TRANSFER_ENCODING_CHUNKED`.
const HTTP_VALUE_TRANSFER_ENCODING_CHUNKED: &str = "chunked";

/// Upstream `HTTP_RESPONSE_CODE_REQUEST_TIMEOUT`.
pub const HTTP_RESPONSE_CODE_REQUEST_TIMEOUT: u32 = 408;
/// Upstream `HTTP_RESPONSE_CODE_TOO_MANY_REQUESTS`.
pub const HTTP_RESPONSE_CODE_TOO_MANY_REQUESTS: u32 = 429;
/// Upstream `HTTP_RESPONSE_CODE_CLASS_OK`.
const HTTP_RESPONSE_CODE_CLASS_OK: u32 = 2;
/// Upstream `HTTP_RESPONSE_CODE_CLASS_RETRY`.
const HTTP_RESPONSE_CODE_CLASS_RETRY: u32 = 5;

/// An HTTP response, upstream `HttpResponse`.
pub struct HttpResponse {
    /// Response code, upstream `pub.code`.
    pub code: u32,
    /// Response headers, upstream `pub.header`.
    pub header: HttpHeader,
    /// Response reason, upstream `pub.reason`.
    pub reason: String,
    /// The session, upstream `session`.
    session: Option<HttpSession>,
    /// Is the content chunked? upstream `contentChunked`.
    content_chunked: bool,
    /// Was the content size specified? upstream `contentSizeSet`.
    content_size_set: bool,
    /// Content size (ignored for chunked), upstream `contentSize`.
    content_size: u64,
    /// Content remaining (per chunk if chunked), upstream `contentRemaining`.
    content_remaining: u64,
    /// Will the server close after content is sent? upstream `closeOnContentEof`.
    close_on_content_eof: bool,
    /// Does content exist? upstream `contentExists`.
    content_exists: bool,
    /// Has all content been read? upstream `contentEof`.
    content_eof: bool,
    /// Cached content, upstream `content`.
    content: Option<Buffer>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut log = std::string::String::new();
        http_response_to_log(self, &mut log);
        formatter.write_str(&log)
    }
}

/// An HTTP multipart response, upstream `HttpResponseMulti`.
#[derive(Debug)]
pub struct HttpResponseMulti<'a> {
    /// Response content, upstream `content`.
    content: &'a Buffer,
    /// Multipart boundary including the leading CRLF, upstream `boundary`.
    boundary: Buffer,
    /// Offset of the last boundary, upstream `boundaryLast`.
    boundary_last: Option<usize>,
}

impl HttpResponse {
    /// Should the request be retried? upstream `httpResponseCodeRetry()`.
    #[must_use]
    pub fn http_response_code_retry(&self) -> bool {
        self.code / 100 == HTTP_RESPONSE_CODE_CLASS_RETRY
            || self.code == HTTP_RESPONSE_CODE_REQUEST_TIMEOUT
            || self.code == HTTP_RESPONSE_CODE_TOO_MANY_REQUESTS
    }

    /// Is this response code OK (2xx)? upstream `httpResponseCodeOk()`.
    #[must_use]
    pub fn http_response_code_ok(&self) -> bool {
        self.code / 100 == HTTP_RESPONSE_CODE_CLASS_OK
    }

    /// Read interface for the response content, upstream `httpResponseIoRead()`.
    pub fn http_response_io_read(&mut self) -> &mut dyn IoRead {
        self
    }

    /// When the response is done, close or reuse the connection, upstream `httpResponseDone()`.
    fn done(&mut self) {
        if let Some(session) = self.session.take() {
            if self.close_on_content_eof {
                drop(session);
            } else {
                http_session_done(session);
            }
        }
    }

    /// Whether an unexpected EOF may be ignored for this response, upstream
    /// `httpResponseReadIgnoreUnexpectedEof()`.
    fn read_ignore_unexpected_eof(&self) -> bool {
        let content_type =
            http_header_get(&self.header, &String::from_str(HTTP_HEADER_CONTENT_TYPE));
        content_type.is_some_and(|content_type| {
            content_type.eq_z(HTTP_HEADER_CONTENT_TYPE_XML.as_bytes())
                || content_type.eq_z(HTTP_HEADER_CONTENT_TYPE_JSON.as_bytes())
        })
    }

    /// Read the encoded content into `buffer`, upstream the `else` branch of `httpResponseRead()`.
    fn read_encoded(
        &mut self,
        session: &mut HttpSession,
        buffer: &mut Buffer,
    ) -> crate::Result<()> {
        loop {
            // If chunked content and no content remaining, read the length of the next chunk.
            if self.content_chunked && self.content_remaining == 0 {
                let line = http_session_io_read(session, false).read_line(false)?;
                let chunk_header = line.trim().to_string();
                let chunk_header = match chunk_header.find(';') {
                    Some(pos) => chunk_header[..pos].trim().to_string(),
                    None => chunk_header,
                };

                self.content_remaining = cvt_hex(&chunk_header)?;

                if self.content_remaining == 0 {
                    // Consume chunk trailers and the blank line that terminates them.
                    loop {
                        let trailer = http_session_io_read(session, false).read_line(false)?;
                        if trailer.trim().is_empty() {
                            break;
                        }
                    }
                    self.content_eof = true;
                }
            }

            // Read if there is content remaining.
            if self.content_remaining > 0 {
                let original_size = buffer.size();

                if buffer.remains() > self.content_remaining as usize {
                    buffer.shrink(
                        buffer.size() - (buffer.remains() - self.content_remaining as usize),
                    );
                }

                let read = http_session_io_read(session, false).read(buffer)?;
                self.content_remaining -= read as u64;

                if http_session_io_read(session, false).eof() {
                    return Err(Error::throw(
                        error_type(FILE_READ),
                        "unexpected EOF reading HTTP content",
                    ));
                }

                buffer.shrink(original_size);
            }

            // If no content remaining.
            if self.content_remaining == 0 {
                if self.content_chunked && !self.content_eof {
                    http_session_io_read(session, false).read_line(false)?;
                } else {
                    self.content_eof = true;
                }
            }

            if buffer.is_full() || self.content_eof {
                break;
            }
        }

        Ok(())
    }
}

impl IoRead for HttpResponse {
    fn open(&mut self) -> crate::Result<bool> {
        Ok(true)
    }

    fn is_blocking(&self) -> bool {
        false
    }

    fn eof(&self) -> bool {
        self.content_eof
    }

    fn fd(&self) -> Option<i32> {
        None
    }

    fn ready(&mut self, _error: bool) -> crate::Result<bool> {
        Ok(true)
    }

    fn read(&mut self, buffer: &mut Buffer) -> crate::Result<usize> {
        assert!(!buffer.is_full(), "assertion '!bufFull(buffer)' failed");
        assert!(
            self.content_eof || self.session.is_some(),
            "assertion 'contentEof || session != NULL' failed"
        );

        let mut actual_bytes = 0usize;

        if !self.content_eof {
            if self.close_on_content_eof && !self.content_chunked && self.content_size == 0 {
                let ignore = self.read_ignore_unexpected_eof();
                let mut session = self.session.take().expect("session");
                let eof;
                {
                    let raw_read = http_session_io_read(&mut session, ignore);
                    raw_read.read(buffer)?;
                    eof = raw_read.eof();
                }
                self.session = Some(session);
                self.content_eof = eof;
            } else {
                let mut session = self.session.take().expect("session");
                let outcome = self.read_encoded(&mut session, buffer);
                self.session = Some(session);
                outcome?;
                actual_bytes = buffer.used();
            }

            if self.content_eof {
                self.done();
            }
        }

        Ok(actual_bytes)
    }

    fn read_small(&mut self, buffer: &mut Buffer) -> crate::Result<usize> {
        self.read(buffer)
    }

    fn read_line(&mut self, allow_eof: bool) -> crate::Result<std::string::String> {
        let mut result: Vec<u8> = Vec::new();

        loop {
            let mut byte = Buffer::new(1);
            self.read(&mut byte)?;

            if byte.is_empty() {
                if allow_eof {
                    break;
                }
                return Err(Error::throw(
                    error_type(FILE_READ),
                    "unexpected eof while reading line",
                ));
            }

            let value = byte.bytes()[0];
            if value == b'\n' {
                break;
            }
            result.push(value);
        }

        Ok(std::string::String::from_utf8_lossy(&result).into_owned())
    }

    fn read_var_int_u64(&mut self) -> crate::Result<u64> {
        let mut result = 0u64;

        for idx in 0..10 {
            let mut byte = Buffer::new(1);
            self.read(&mut byte)?;

            if byte.is_empty() {
                return Err(Error::throw(error_type(FILE_READ), "unexpected eof"));
            }

            let value = byte.bytes()[0];
            result |= u64::from(value & 0x7f) << (7 * idx);

            if value < 0x80 {
                return Ok(result);
            }
        }

        Err(Error::throw(
            error_type(FORMAT),
            "unterminated base-128 integer",
        ))
    }

    fn flush(&mut self, error_on_bytes: bool) -> crate::Result<u64> {
        let mut result = 0u64;

        if !self.content_eof {
            let mut buffer = Buffer::new(io_buffer_size());

            loop {
                result += self.read(&mut buffer)? as u64;
                buffer.set_used(0);

                if self.content_eof {
                    break;
                }
            }
        }

        if result != 0 && error_on_bytes {
            return Err(Error::throw(
                error_type(FILE_READ),
                format!("expected EOF but flushed {result} byte(s)"),
            ));
        }

        Ok(result)
    }

    fn close(&mut self) -> crate::Result<()> {
        Ok(())
    }
}

/// Parse a base-16 integer, reproducing `cvtZToUInt64Base`'s message as a `format` error.
fn cvt_hex(value: &str) -> crate::Result<u64> {
    let fail = || {
        Error::throw(
            error_type(FORMAT),
            format!("unable to convert base 16 string '{value}' to uint64"),
        )
    };

    if value.is_empty() {
        return Err(fail());
    }

    let mut result = 0u64;
    for byte in value.bytes() {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a') + 10,
            b'A'..=b'F' => u64::from(byte - b'A') + 10,
            _ => return Err(fail()),
        };
        result = result
            .checked_mul(16)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(fail)?;
    }

    Ok(result)
}

/// Create an empty response object, upstream `httpResponseNewInternal()`.
fn http_response_new_internal() -> HttpResponse {
    HttpResponse {
        code: 0,
        header: http_header_new(None),
        reason: String::new(),
        session: None,
        content_chunked: false,
        content_size_set: false,
        content_size: 0,
        content_remaining: 0,
        close_on_content_eof: false,
        content_exists: false,
        content_eof: false,
        content: None,
    }
}

/// Read the response status line, upstream `httpResponseStatusRead()`.
fn http_response_status_read(this: &mut HttpResponse, read: &mut dyn IoRead) -> crate::Result<()> {
    let mut status = read.read_line(false)?;

    if !status.ends_with('\r') {
        return Err(Error::throw(
            error_type(FORMAT),
            format!("HTTP response status '{status}' should be CR-terminated"),
        ));
    }

    status.pop();

    if status.len() < HTTP_VERSION.len() + 1 + 4 {
        return Err(Error::throw(
            error_type(FORMAT),
            format!("HTTP response '{}' has invalid length", status.trim()),
        ));
    }

    if status.starts_with(HTTP_VERSION_10) {
        this.close_on_content_eof = true;
    } else if !status.starts_with(HTTP_VERSION) {
        return Err(Error::throw(
            error_type(FORMAT),
            format!(
                "HTTP version of response '{status}' must be {HTTP_VERSION} or {HTTP_VERSION_10}"
            ),
        ));
    }

    let status = &status[HTTP_VERSION.len() + 1..];

    let space_pos = status.find(' ').map(|pos| pos as i32).unwrap_or(-1);

    if space_pos != 3 {
        return Err(Error::throw(
            error_type(FORMAT),
            format!("response status '{status}' must have a space after the status code"),
        ));
    }

    this.code = cvt_uint_sub(status.as_bytes(), 0, 3)?;
    this.reason = String::from_std_str(&status[4..]);

    Ok(())
}

/// Read the response headers, upstream `httpResponseHeaderRead()`.
fn http_response_header_read(
    this: &mut HttpResponse,
    read: &mut dyn IoRead,
    allow_eof: bool,
) -> crate::Result<()> {
    loop {
        let header = read.read_line(allow_eof)?.trim().to_string();

        if header.is_empty() {
            break;
        }

        let colon_pos = header.find(':').map(|pos| pos as i32).unwrap_or(-1);

        if colon_pos < 0 {
            return Err(Error::throw(
                error_type(FORMAT),
                format!("header '{}' missing colon", header.trim()),
            ));
        }

        let colon_pos = colon_pos as usize;
        let header_key = header[..colon_pos].trim().to_lowercase();
        let header_value = header[colon_pos + 1..].trim().to_string();

        if header_key == HTTP_HEADER_TRANSFER_ENCODING {
            if header_value.to_lowercase() != HTTP_VALUE_TRANSFER_ENCODING_CHUNKED {
                return Err(Error::throw(
                    error_type(FORMAT),
                    format!(
                        "only '{HTTP_VALUE_TRANSFER_ENCODING_CHUNKED}' is supported for '{HTTP_HEADER_TRANSFER_ENCODING}' header"
                    ),
                ));
            }

            this.content_chunked = true;
        }

        if header_key == "content-length" {
            this.content_size_set = true;
            this.content_size = cvt_uint_dec(&header_value)?;
            this.content_remaining = this.content_size;
        }

        if header_key == HTTP_HEADER_CONNECTION
            && header_value.to_lowercase() == HTTP_VALUE_CONNECTION_CLOSE
        {
            this.close_on_content_eof = true;
        }

        let key = String::from_std_str(&header_key);
        let value = String::from_std_str(&header_value);
        http_header_add(&mut this.header, &key, &value);
    }

    if this.content_chunked && this.content_size_set {
        return Err(Error::throw(
            error_type(FORMAT),
            format!("'{HTTP_HEADER_TRANSFER_ENCODING}' and 'content-length' headers are both set"),
        ));
    }

    Ok(())
}

/// Parse a base-10 integer, reproducing `cvtZToUInt64`'s message as a `format` error.
fn cvt_uint_dec(value: &str) -> crate::Result<u64> {
    let fail = || {
        Error::throw(
            error_type(FORMAT),
            format!("unable to convert base 10 string '{value}' to uint64"),
        )
    };

    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(fail());
    }

    value.parse::<u64>().map_err(|_| fail())
}

/// Parse a base-10 unsigned int from a substring, reproducing `cvtZSubNToUInt`'s message.
fn cvt_uint_sub(value: &[u8], offset: usize, size: usize) -> crate::Result<u32> {
    let sub = value.get(offset..offset + size).unwrap_or(b"");
    let text = std::string::String::from_utf8_lossy(sub).into_owned();

    let fail = || {
        Error::throw(
            error_type(FORMAT),
            format!("unable to convert base 10 string '{text}' to unsigned int"),
        )
    };

    if sub.is_empty() || !sub.iter().all(u8::is_ascii_digit) {
        return Err(fail());
    }

    let mut result: u32 = 0;
    for &byte in sub {
        result = result
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(byte - b'0')))
            .ok_or_else(fail)?;
    }

    Ok(result)
}

/// Create a response from a session, upstream `httpResponseNew()`.
///
/// # Errors
/// A `format` error for a malformed status line or header, or a transport error.
pub fn http_response_new(
    session: HttpSession,
    verb: &String,
    content_cache: bool,
) -> crate::Result<HttpResponse> {
    let mut this = http_response_new_internal();
    this.session = Some(session);

    // Read status.
    {
        let mut session = this.session.take().expect("session");
        let outcome = {
            let read = http_session_io_read(&mut session, false);
            http_response_status_read(&mut this, read)
        };
        this.session = Some(session);
        outcome?;
    }

    // Read headers.
    {
        let mut session = this.session.take().expect("session");
        let outcome = {
            let read = http_session_io_read(&mut session, false);
            http_response_header_read(&mut this, read, false)
        };
        this.session = Some(session);
        outcome?;
    }

    // Was content returned in the response? HEAD reports content but does not return any.
    let verb_head = verb.eq_z(b"HEAD");
    this.content_exists =
        (this.content_chunked || this.content_size > 0 || this.close_on_content_eof) && !verb_head;
    this.content_eof = !this.content_exists;

    if !this.content_exists {
        this.done();
    } else if content_cache || !this.http_response_code_ok() {
        let _ = http_response_content(&mut this)?;
    }

    Ok(this)
}

/// Fetch all response content, caching it, upstream `httpResponseContent()`.
///
/// # Errors
/// A transport error or `unexpected EOF reading HTTP content` on a short body.
pub fn http_response_content(this: &mut HttpResponse) -> crate::Result<&Buffer> {
    if this.content.is_none() {
        let mut content = Buffer::new(0);

        if this.content_exists {
            loop {
                content.shrink(content.size() + io_buffer_size());
                this.read(&mut content)?;

                if this.eof() {
                    break;
                }
            }

            content.shrink(content.used());
        }

        this.content = Some(content);
    }

    Ok(this.content.as_ref().expect("content"))
}

/// Create a multipart response, upstream `httpResponseMultiNew()`.
///
/// # Errors
/// A `format` error when the content type is not multipart or the boundary is missing.
pub fn http_response_multi_new<'a>(
    content: &'a Buffer,
    content_type: Option<&String>,
) -> crate::Result<HttpResponseMulti<'a>> {
    let content_type = match content_type {
        Some(content_type)
            if content_type.begins_with_z(HTTP_HEADER_CONTENT_TYPE_MULTIPART.as_bytes()) =>
        {
            content_type
        }
        _ => {
            return Err(Error::throw(
                error_type(FORMAT),
                "expected multipart content type",
            ));
        }
    };

    let mut boundary = content_type.sub(HTTP_HEADER_CONTENT_TYPE_MULTIPART.len());

    if boundary.bytes().first() == Some(&b'"') {
        boundary = boundary.sub_n(1, boundary.size() - 2);
    }

    let boundary_next = String::from_std_str(&format!(
        "\r\n--{}",
        std::string::String::from_utf8_lossy(boundary.bytes())
    ));

    let boundary_first = String::from_std_str(&format!(
        "--{}\r\n",
        std::string::String::from_utf8_lossy(boundary.bytes())
    ));

    let boundary_last = find_subslice(content.bytes(), boundary_first.bytes());

    let boundary_last = match boundary_last {
        Some(boundary_last) => boundary_last,
        None => {
            return Err(Error::throw(
                error_type(FORMAT),
                format!(
                    "multipart boundary '{}' not found",
                    std::string::String::from_utf8_lossy(boundary.bytes())
                ),
            ));
        }
    };

    Ok(HttpResponseMulti {
        content,
        boundary: Buffer::from_bytes(boundary_next.bytes()),
        boundary_last: Some(boundary_last),
    })
}

/// Get the next multipart response, upstream `httpResponseMultiNext()`.
///
/// # Errors
/// A `format` error for a malformed embedded response.
pub fn http_response_multi_next(
    this: &mut HttpResponseMulti<'_>,
) -> crate::Result<Option<HttpResponse>> {
    let boundary_last = match this.boundary_last {
        Some(boundary_last) => boundary_last,
        None => return Ok(None),
    };

    let search_start = boundary_last + this.boundary.size();

    let boundary_next = find_subslice(&this.content.bytes()[search_start..], this.boundary.bytes())
        .map(|pos| pos + search_start);

    match boundary_next {
        Some(boundary_next) => {
            let mut result = http_response_new_internal();

            let response_bytes = &this.content.bytes()[search_start..boundary_next];
            let response_buf = Buffer::from_bytes(response_bytes);
            let mut read = BufferRead::new_open(&response_buf)?;

            // Read multipart headers.
            http_response_header_read(&mut result, &mut read, true)?;

            let content_type =
                http_header_get(&result.header, &String::from_str(HTTP_HEADER_CONTENT_TYPE));

            if content_type.map(|ct| ct.eq_z(HTTP_HEADER_CONTENT_TYPE_HTTP.as_bytes()))
                != Some(true)
            {
                return Err(Error::throw(
                    error_type(FORMAT),
                    format!(
                        "expected '{HTTP_HEADER_CONTENT_TYPE}:{HTTP_HEADER_CONTENT_TYPE_HTTP}'"
                    ),
                ));
            }

            // Read status and headers (eof allowed since the boundary may terminate them).
            http_response_status_read(&mut result, &mut read)?;
            http_response_header_read(&mut result, &mut read, true)?;

            if result.content_chunked {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "chunked encoding not supported in multipart",
                ));
            }

            let mut content = Buffer::new(result.content_size as usize);
            {
                let mut write = BufferWrite::new_open(&mut content)?;
                io_copy(&mut read, &mut write, None)?;
                write.close()?;
            }

            result.content = Some(content);
            this.boundary_last = Some(boundary_next + 2);

            Ok(Some(result))
        }
        None => {
            this.boundary_last = None;
            Ok(None)
        }
    }
}

/// Render the response for logging, upstream `httpResponseToLog()`.
pub fn http_response_to_log(this: &HttpResponse, debug_log: &mut std::string::String) {
    debug_log.push_str(&format!(
        "{{code: {}, reason: {}, contentChunked: {}, contentSize: {}, contentRemaining: {}, closeOnContentEof: {}, contentExists: {}, contentEof: {}, contentCached: {}}}",
        this.code,
        this.reason.log_text(),
        this.content_chunked,
        this.content_size,
        this.content_remaining,
        this.close_on_content_eof,
        this.content_exists,
        this.content_eof,
        this.content.is_some(),
    ));

    debug_log.push_str(", header: ");
    http_header_to_log(&this.header, debug_log);
    debug_log.push('}');
}

/// The response code, upstream `httpResponseCode()`.
#[must_use]
pub fn http_response_code(this: &HttpResponse) -> u32 {
    this.code
}

/// The response headers, upstream `httpResponseHeader()`.
#[must_use]
pub fn http_response_header(this: &HttpResponse) -> &HttpHeader {
    &this.header
}

/// The response reason, upstream `httpResponseReason()`.
#[must_use]
pub fn http_response_reason(this: &HttpResponse) -> &String {
    &this.reason
}

/// Should the request be retried? upstream `httpResponseCodeRetry()`.
#[must_use]
pub fn http_response_code_retry(this: &HttpResponse) -> bool {
    this.http_response_code_retry()
}
