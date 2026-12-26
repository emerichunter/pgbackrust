//! # crate-protocol — PgBackRust protocol client and server
//!
//! Faithful reimplementation of the pgBackRest protocol (`src/protocol/client.h`/`client.c` and
//! `src/protocol/server.h`/`server.c`). The helper and parallel executor are later rounds; this
//! crate ships the client and the server, which can be wired to each other over a pair of streams.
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
//! The server ([`ProtocolServer`]) sends the greeting the client checks, then loops reading
//! requests, dispatching each to a [`ProtocolServerHandler`], and writing the response or an error.
//! [`protocol_server_process`] is the loop; [`protocol_server_request`]/[`protocol_server_response`]
//! are the pieces for callers that need to process the first request before starting the loop.
//!
//! ## Ownership adaptation
//!
//! Upstream returns a `PackRead *` backed by a memory context and frees objects through
//! `memContextCallback`. Rust has neither, so this crate owns the response payload as bytes and
//! hands the caller `Option<Vec<u8>>`; a `crate_pack::PackRead` is built over those bytes with
//! [`crate_pack::PackRead::new`]. Session cleanup that upstream runs through the free callback is
//! run from `Drop` (and from the explicit [`ProtocolClientSession::free`]).
//!
//! On the server side the upstream `void *sessionData` becomes a `Box<dyn Any + Send>` held by the
//! server's session list; the `Send` bound is what lets the server run on its own thread in the
//! tests, mirroring the upstream child process.
//!
//! ## Security fix `5ea2bf58c748` (mandatory)
//!
//! [`ProtocolClientSession`] cleanup removes the session from the client's session list **before**
//! any other cleanup, and only reads a queued result or sends a cancel when the client state is
//! `idle`. Freeing a session after a protocol error therefore never masks the original error and
//! never leaves a dangling entry for the client free to walk. This is asserted by
//! `session_free_after_error_removes_from_list` in `client.rs`.

pub mod client;
pub mod helper;
pub mod parallel;
pub mod parallel_job;
pub mod protocol;
pub mod server;

pub use client::{ProtocolClient, ProtocolClientSession, pack_new};
pub use helper::{
    CommandSpec, ProtocolIoServer, ProtocolLocalWorker, ProtocolSocketServer,
    ProtocolSocketSession, RemoteTransportSpawner, TransportProcess, pg_is_local,
    pg_is_local_verify, protocol_free, protocol_helper_free, protocol_keep_alive,
    protocol_local_get, protocol_local_worker_set, protocol_remote_get, protocol_remote_param,
    protocol_remote_param_ssh, protocol_server, remote_transport_spawner_set, repo_is_local,
};
pub use parallel::{
    ProtocolParallel, ProtocolParallelJobProvider, protocol_parallel_client_add,
    protocol_parallel_done, protocol_parallel_new, protocol_parallel_process,
    protocol_parallel_result, protocol_parallel_to_log,
};
pub use parallel_job::{
    ProtocolParallelJob, ProtocolParallelJobState, protocol_parallel_job_error_set,
    protocol_parallel_job_new, protocol_parallel_job_process_id_set,
    protocol_parallel_job_result_set, protocol_parallel_job_state_set,
    protocol_parallel_job_to_log,
};
pub use protocol::{
    PROTOCOL_MESSAGE_TYPE_ERROR, PROTOCOL_MESSAGE_TYPE_REQUEST, PROTOCOL_MESSAGE_TYPE_RESPONSE,
    PROTOCOL_SERVICE_LOCAL, PROTOCOL_SERVICE_REMOTE, ProtocolCommandType, ProtocolMessageType,
    ProtocolStorageType,
};
pub use server::{
    ProtocolServer, ProtocolServerHandler, ProtocolServerRequestResult,
    ProtocolServerResponseParam, ProtocolServerResult, protocol_server_error, protocol_server_new,
    protocol_server_process, protocol_server_request, protocol_server_response,
    protocol_server_result_close_set, protocol_server_result_data, protocol_server_result_new,
    protocol_server_result_session_data_set, protocol_server_result_to_log, protocol_server_to_log,
};
