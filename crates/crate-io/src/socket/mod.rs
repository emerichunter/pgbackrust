//! The socket transport, upstream `src/common/io/socket/`.
//!
//! This module is the plain-socket driver under the IO client/server/session interfaces: it
//! resolves and orders addresses ([`address`]), opens client connections ([`client`]), binds and
//! accepts server connections ([`server`]), and wraps a connected stream in a session
//! ([`session`]). TLS and SSH wrap these same traits in later slices.
//!
//! # Synchronous POSIX sockets over std
//!
//! Upstream drives raw `socket(2)`/`connect(2)`/`bind(2)`/`accept(2)` with `poll(2)` for
//! timeouts. PgBackRust uses `std::net` (`TcpStream`/`TcpListener`/`UnixStream`) so there is no
//! `unsafe`, no libc, and no raw descriptor to own. The observable behaviour is preserved:
//! address ordering and preference, the connect timeout and its error text, the reusable bind
//! with retry, and the read/write pair a session exposes. Two things `std` cannot express are
//! recorded rather than faked: non-blocking sockets with `poll()`, and the TCP keep-alive timers.
//!
//! # Unix domain sockets
//!
//! A host that is an absolute path is treated as a Unix domain socket (see [`address`]). This is
//! what the local protocol pair already uses; it is additive on inputs upstream's `getaddrinfo`
//! would reject.

pub mod address;
pub mod client;
pub mod common;
pub mod server;
pub mod session;
