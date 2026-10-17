//! File descriptor readiness helpers, upstream `src/common/io/fd.c`.
//!
//! The only upstream export is `fdReady()`, a `poll(2)` wrapper used by the fd read/write
//! drivers to wait for readiness with a timeout. It is ported for API parity.
//!
//! # Tracked gap
//!
//! `std` cannot `poll()` a raw descriptor without libc (which is not approved, AGENTS.md R8),
//! so [`fd_ready`] cannot implement the wait. It returns `Ok(true)` (ready) unconditionally
//! and the [`crate::fd_read::FdRead`]/[`crate::fd_write::FdWrite`] drivers short-circuit
//! through it. This is recorded in the crate docs; a real implementation lands with the
//! transport/socket round, which can use `std::net` timeouts instead of raw polling.

/// Whether the descriptor is ready for reading/writing, upstream `fdReady()`.
///
/// # Tracked gap
///
/// Always returns `Ok(true)`: there is no `poll()` in std without libc. The arguments are
/// accepted for signature parity with upstream and ignored.
pub fn fd_ready(_fd: i32, _read: bool, _write: bool, _timeout_ms: u64) -> crate::Result<bool> {
    Ok(true)
}
