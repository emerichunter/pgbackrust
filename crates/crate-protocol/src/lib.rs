//! # crate-protocol — PgBackRust protocol client
//!
//! Faithful reimplementation of the pgBackRest protocol *client* (`src/protocol/client.h` and
//! `src/protocol/client.c`). The server, helper and parallel executor are later rounds; this crate
//! currently ships the client and its session state machine.
//!
//! ## Scope
//!
//! The client speaks the pgBackRest protocol over a pair of [`crate_io::IoRead`]/[`crate_io::IoWrite`]
//! streams. Three request styles are supported, exactly as upstream documents them in `client.h`:
//!
//! 1. **Synchronous** — [`ProtocolClient::request`] (upstream `protocolClientRequestP()`).
//! 2. **Session** — [`ProtocolClient::session_new`]/[`ProtocolClientSession::session_open`] and
//!    [`ProtocolClientSession::session_request`] (upstream `protocolClientSessionNewP()` etc.).
//! 3. **Asynchronous session** — [`ProtocolClientSession::session_request_async`] followed by
//!    [`ProtocolClientSession::session_response`].
//!
//! ## Ownership adaptation
//!
//! Upstream returns a `PackRead *` backed by a memory context and frees objects through
//! `memContextCallback`. Rust has neither, so this crate owns the response payload as bytes and
//! hands the caller `Option<Vec<u8>>`; a `crate_pack::PackRead` is built over those bytes with
//! [`crate_pack::PackRead::new`]. Session cleanup that upstream runs through the free callback is
//! run from `Drop` (and from the explicit [`ProtocolClientSession::free`]).
//!
//! ## Security fix `5ea2bf58c748` (mandatory)
//!
//! [`ProtocolClientSession`] cleanup removes the session from the client's session list **before**
//! any other cleanup, and only reads a queued result or sends a cancel when the client state is
//! `idle`. Freeing a session after a protocol error therefore never masks the original error and
//! never leaves a dangling entry for the client free to walk. This is asserted by
//! `session_free_after_error_removes_from_list` in `client.rs`.

pub mod client;
pub mod protocol;

pub use client::{ProtocolClient, ProtocolClientSession, pack_new};
pub use protocol::{
    PROTOCOL_MESSAGE_TYPE_ERROR, PROTOCOL_MESSAGE_TYPE_REQUEST, PROTOCOL_MESSAGE_TYPE_RESPONSE,
    ProtocolCommandType, ProtocolMessageType,
};
