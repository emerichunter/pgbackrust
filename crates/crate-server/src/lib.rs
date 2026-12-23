//! PgBackRust port of pgBackRest `src/command/server/`.
//!
//! This crate ports the two commands in the server module:
//!
//! - [`server::cmd_server`] — `cmdServer()` (`server.c`): listen, fork a remote-processing child
//!   per connection, reload on `SIGHUP` and terminate children on `SIGTERM`.
//! - [`ping::cmd_server_ping`] — `cmdServerPing()` (`ping.c`): connect a no-op protocol client to
//!   a running server without certificate verification and report the result.
//!
//! ## Process model
//!
//! Upstream is fork-based: `cmdServer` blocks in `accept(2)` and forks one child per connection,
//! and the child runs `cmdRemote` over the accepted (TLS) session. The Rust port keeps the fork
//! model — the child is a real process, not a thread — and the `fork(2)`/`kill(2)`/`signal(2)`/
//! `waitpid(2)` syscalls live in the one designated `unsafe` module,
//! [`crate_system::os`] (AGENTS.md section 3, `docs/DECISION_LEDGER.md` D1). The accept loop
//! polls the listening descriptor through [`crate_system::os::select_read`] so a signal is noticed
//! without a connection, since `std`'s `accept` restarts on `EINTR`.
//!
//! ## Scope
//!
//! The per-connection child runs `cmdRemote` over the accepted socket with the `remote` protocol
//! service. The TLS upgrade and the remote configuration handshake that upstream's
//! `protocolServer()` performs (`src/protocol/helper.c`, the "remote half" of the protocol helper)
//! are a later slice; the TLS server is still built from configuration so the option surface is
//! complete.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod exit;
mod io;
pub mod ping;
pub mod server;

pub use ping::cmd_server_ping;
pub use server::cmd_server;
