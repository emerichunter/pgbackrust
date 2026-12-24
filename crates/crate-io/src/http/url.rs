//! HTTP URL parsing, upstream `src/common/io/http/url.c`.
//!
//! A URL is split into protocol, host, port and path. The upstream syntax check is a regular
//! expression; because the crate's regex subset cannot express it, the same accept/reject language
//! is reproduced directly by [`http_url_regexp_match`]. The errors are byte-identical to
//! upstream's.

use std::fmt;

use crate_error::Error;
use crate_error::error_type;
use crate_error::name::FORMAT;
use crate_types::String;
use crate_types::StringList;

/// HTTP protocol type, upstream `HttpProtocolType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpProtocolType {
    /// Any protocol (no expectation), upstream `httpProtocolTypeAny`.
    Any,
    /// HTTP, upstream `httpProtocolTypeHttp`.
    Http,
    /// HTTPS, upstream `httpProtocolTypeHttps`.
    Https,
}

/// Convert a protocol type to its string form, upstream `httpProtocolTypeStr()`.
#[must_use]
pub fn http_protocol_type_str(protocol_type: HttpProtocolType) -> Option<&'static str> {
    match protocol_type {
        HttpProtocolType::Http => Some("http"),
        HttpProtocolType::Https => Some("https"),
        HttpProtocolType::Any => None,
    }
}

/// A parsed HTTP URL, upstream `HttpUrl`.
pub struct HttpUrl {
    /// Original URL, upstream `pub.url`.
    url: String,
    /// Protocol type, upstream `pub.type`.
    protocol_type: HttpProtocolType,
    /// Host, upstream `pub.host`.
    host: String,
    /// Port, upstream `pub.port`.
    port: u32,
    /// Path, upstream `pub.path`.
    path: String,
}

impl fmt::Debug for HttpUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpUrl")
            .field("url", &self.url.log_text())
            .field("type", &self.protocol_type)
            .field("host", &self.host.log_text())
            .field("port", &self.port)
            .field("path", &self.path.log_text())
            .finish()
    }
}

impl fmt::Display for HttpUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut log = std::string::String::new();
        http_url_to_log(self, &mut log);
        formatter.write_str(&log)
    }
}

/// Reproduce the accept/reject language of the upstream URL regular expression
/// (`HTTP_URL_REGEXP_STR`).
///
/// `^(http[s]{0,1}:\/\/){0,1}([^\[\:\/?]+|\[[a-fA-F0-9:]+\])(:[1-9][0-9]{0,4}){0,1}(\/[^?\/]*)*$`
#[must_use]
pub fn http_url_regexp_match(url: &[u8]) -> bool {
    let len = url.len();
    let mut pos = 0usize;

    // Optional protocol.
    if url[pos..].starts_with(b"https://") {
        pos += 8;
    } else if url[pos..].starts_with(b"http://") {
        pos += 7;
    }

    // Host: a bracketed IPv6 literal or a run of characters excluding `[`, `:`, `/`, `?`.
    if pos < len && url[pos] == b'[' {
        let mut idx = pos + 1;
        let mut closed = false;

        while idx < len {
            let byte = url[idx];
            if byte == b']' {
                closed = true;
                break;
            }
            if !(byte.is_ascii_hexdigit() || byte == b':') {
                return false;
            }
            idx += 1;
        }

        if !closed || idx == pos + 1 {
            return false;
        }

        pos = idx + 1;
    } else {
        let start = pos;
        while pos < len {
            let byte = url[pos];
            if byte == b'[' || byte == b':' || byte == b'/' || byte == b'?' {
                break;
            }
            pos += 1;
        }
        if pos == start {
            return false;
        }
    }

    // Optional port `:[1-9][0-9]{0,4}`.
    if pos < len && url[pos] == b':' {
        let mut idx = pos + 1;

        if idx < len && (b'1'..=b'9').contains(&url[idx]) {
            idx += 1;
            let mut digits = 0;
            while idx < len && digits < 4 && url[idx].is_ascii_digit() {
                idx += 1;
                digits += 1;
            }
            pos = idx;
        }
    }

    // Optional path: zero or more `/`-led segments of characters excluding `?` and `/`.
    while pos < len && url[pos] == b'/' {
        pos += 1;
        while pos < len && url[pos] != b'?' && url[pos] != b'/' {
            pos += 1;
        }
    }

    pos == len
}

/// Parse a URL, upstream `httpUrlNewParse()`.
///
/// # Errors
/// A `format` error when the URL is malformed or its protocol does not match the expectation.
pub fn http_url_new_parse(
    url: &String,
    protocol_type: HttpProtocolType,
    default_type: HttpProtocolType,
) -> crate::Result<HttpUrl> {
    if !http_url_regexp_match(url.bytes()) {
        return Err(Error::throw(
            error_type(FORMAT),
            format!("invalid URL '{}'", url.log_text()),
        ));
    }

    let mut split_url = StringList::from_split(url, b"/");

    let mut parsed_type = HttpProtocolType::Any;

    if split_url.get(0).eq_z(b"http:") {
        parsed_type = HttpProtocolType::Http;
    } else if split_url.get(0).eq_z(b"https:") {
        parsed_type = HttpProtocolType::Https;
    }

    if parsed_type == HttpProtocolType::Any {
        assert!(
            protocol_type != HttpProtocolType::Any || default_type != HttpProtocolType::Any,
            "assertion 'protocolType != any || defaultType != any' failed"
        );

        parsed_type = if protocol_type != HttpProtocolType::Any {
            protocol_type
        } else {
            default_type
        };
    } else {
        if protocol_type != HttpProtocolType::Any && parsed_type != protocol_type {
            return Err(Error::throw(
                error_type(FORMAT),
                format!(
                    "expected protocol '{}' in URL '{}'",
                    http_protocol_type_str(protocol_type).unwrap(),
                    url.log_text()
                ),
            ));
        }

        split_url.remove_idx(0);
        split_url.remove_idx(0);
    }

    let mut host = split_url.get(0).dup();
    let mut port: Option<String> = None;

    if host.begins_with_z(b"[") {
        let split_host = StringList::from_split(&host, b"]");
        assert!(split_host.size() == 2, "assertion failed");

        host = split_host.get(0).sub(1);

        if !split_host.get(1).empty() {
            port = Some(split_host.get(1).sub(1));
        }
    } else {
        let split_host = StringList::from_split(&host, b":");
        assert!(!split_host.is_empty(), "assertion failed");

        host = split_host.get(0).dup();

        if split_host.size() > 1 {
            assert!(split_host.size() == 2, "assertion failed");
            port = Some(split_host.get(1).dup());
        }
    }

    let port = match port {
        Some(port) => cvt_uint(&port)?,
        None => {
            assert!(
                parsed_type != HttpProtocolType::Any,
                "assertion 'type != any' failed"
            );
            if parsed_type == HttpProtocolType::Http {
                80
            } else {
                443
            }
        }
    };

    let path = if split_url.size() > 1 {
        split_url.remove_idx(0);
        let path = split_url.join(b"/");
        String::from_std_str(&format!("/{}", path.log_text()))
    } else {
        String::from_str("/")
    };

    Ok(HttpUrl {
        url: url.dup(),
        protocol_type: parsed_type,
        host,
        port,
        path,
    })
}

/// Parse an unsigned integer, reproducing `cvtZToUInt`'s message as a `format` error.
fn cvt_uint(value: &String) -> crate::Result<u32> {
    let bytes = value.bytes();
    let text = value.log_text();

    let fail = || {
        Error::throw(
            error_type(FORMAT),
            format!("unable to convert base 10 string '{text}' to unsigned int"),
        )
    };

    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(fail());
    }

    let mut result: u32 = 0;
    for &byte in bytes {
        result = result
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(byte - b'0')))
            .ok_or_else(fail)?;
    }

    Ok(result)
}

/// The original URL, upstream `httpUrl()`.
#[must_use]
pub fn http_url(this: &HttpUrl) -> &String {
    &this.url
}

/// The protocol type, upstream `httpUrlProtocolType()`.
#[must_use]
pub fn http_url_protocol_type(this: &HttpUrl) -> HttpProtocolType {
    this.protocol_type
}

/// The host, upstream `httpUrlHost()`.
#[must_use]
pub fn http_url_host(this: &HttpUrl) -> &String {
    &this.host
}

/// The path, upstream `httpUrlPath()`.
#[must_use]
pub fn http_url_path(this: &HttpUrl) -> &String {
    &this.path
}

/// The port, upstream `httpUrlPort()`.
#[must_use]
pub fn http_url_port(this: &HttpUrl) -> u32 {
    this.port
}

/// Render the URL for logging, upstream `httpUrlToLog()`.
pub fn http_url_to_log(this: &HttpUrl, debug_log: &mut std::string::String) {
    let ipv6 = this.host.chr(b':') != -1;

    debug_log.push_str(&format!(
        "{{{}://{}{}{}:{}{}}}",
        http_protocol_type_str(this.protocol_type).unwrap_or(""),
        if ipv6 { "[" } else { "" },
        this.host.log_text(),
        if ipv6 { "]" } else { "" },
        this.port,
        this.path.log_text()
    ));
}
