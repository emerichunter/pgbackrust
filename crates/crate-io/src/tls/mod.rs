//! The TLS transport, upstream `src/common/io/tls/`.
//!
//! This module is the TLS driver under the IO client/server/session interfaces: [`common`] owns
//! the context, certificate and ASN.1 helpers, [`client`] and [`server`] build the two sides of a
//! connection, and [`session`] wraps the handshake and the record layer.
//!
//! # OpenSSL binding (approved dependency, AGENTS.md section 3)
//!
//! Upstream is written directly against OpenSSL (`SSL_CTX_*`, `SSL_*`, `X509_*`). PgBackRust uses
//! the `openssl` crate, the same stack, so the wire behaviour, the certificate handling and the
//! error strings stay identical. The parts that decide compatibility — the context options, the
//! cipher/minimum-version selection, the certificate-name matching and the exact error text — are
//! our own code; the crate only carries the primitives.
//!
//! # Raw socket, not the buffered IO interfaces
//!
//! Upstream binds the session descriptor with `SSL_set_fd()` and lets OpenSSL read and write the
//! socket directly. The buffered [`crate::io::IoRead`] fills its whole destination before
//! returning, which would stall a TLS record read, so [`session`] drives a cloned
//! [`crate::socket::session::SocketStream`] instead (see `IoSession::try_clone_stream`). The
//! observable record framing is the same.

pub mod client;
pub mod common;
pub mod server;
pub mod session;
