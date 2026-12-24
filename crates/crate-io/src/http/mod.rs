//! HTTP layer, upstream `src/common/io/http/`.
//!
//! This is the port's own HTTP/1.1 client — the layer the cloud storage drivers stand on. It is
//! written against the same [`crate::socket`] and [`crate::tls`] transports the rest of the crate
//! uses, with no HTTP crate and no async runtime (AGENTS.md section 3).
//!
//! | module | upstream source |
//! | --- | --- |
//! | [`common`] | `src/common/io/http/common.c` — HTTP dates and URI encode/decode |
//! | [`header`] | `src/common/io/http/header.c` — ordered, redactable header map |
//! | [`query`] | `src/common/io/http/query.c` — ordered, redactable query-string builder |
//! | [`url`] | `src/common/io/http/url.c` — URL parse/render |
//! | [`session`] | `src/common/io/http/session.c` — one request/response over an IO session |
//! | [`client`] | `src/common/io/http/client.c` — connection reuse and retries |
//! | [`request`] | `src/common/io/http/request.c` — request builder, multipart, renderings |
//! | [`response`] | `src/common/io/http/response.c` — status/header/chunked-body parser |
//!
//! # Redaction
//!
//! Header and query values marked sensitive are replaced by `<redacted>` in every logged or
//! stringified form ([`header::HttpHeader::to_log`], [`query::http_query_render`] with
//! `redact = true`, and the request error body). The lists are carried on the objects exactly as
//! upstream stores them so a credential never reaches the log.

pub mod client;
pub mod common;
pub mod header;
pub mod query;
pub mod request;
pub mod response;
pub mod session;
pub mod url;
