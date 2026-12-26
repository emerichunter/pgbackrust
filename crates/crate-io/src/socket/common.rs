//! Shared socket initialization, options and the connect/bind wait, upstream the socket common
//! helpers plus the `Wait` backoff they use.
//!
//! Upstream `sckInit()` stores the connection defaults once at start-up and `sckOptionSet()`
//! applies them to a socket: `TCP_NODELAY`, non-blocking mode when configured, `FD_CLOEXEC`,
//! and the TCP keep-alive timers. A std-only port can set `TCP_NODELAY`; the rest need raw
//! `fcntl(2)`/`setsockopt(2)` and are not expressible without libc (AGENTS.md R8), so they are
//! recorded here rather than silently dropped.
//!
//! `Wait` is the shared `common/wait.c` port in `crate-common` (`waitNew()`/`waitRemains()`/
//! `waitMore()`) that both connecting and binding use to retry until their timeout expires; it is
//! re-exported here so the socket driver keeps its local name.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::socket::session::SocketStream;

/// The retry wait, upstream `Wait` (`waitNew`/`waitRemains`/`waitMore`), from `crate-common`.
pub(crate) use crate_common::wait::Wait;

/// Whether [`sck_init`] has run, upstream `socketLocal.init`.
static INIT: AtomicBool = AtomicBool::new(false);
/// Use blocking-mode sockets, upstream `socketLocal.block`.
static BLOCK: AtomicBool = AtomicBool::new(false);
/// Enable TCP keep-alive, upstream `socketLocal.keepAlive`.
static KEEP_ALIVE: AtomicBool = AtomicBool::new(false);
/// TCP keep-alive count, upstream `socketLocal.tcpKeepAliveCount`.
static TCP_KEEP_ALIVE_COUNT: AtomicI32 = AtomicI32::new(0);
/// TCP keep-alive idle, upstream `socketLocal.tcpKeepAliveIdle`.
static TCP_KEEP_ALIVE_IDLE: AtomicI32 = AtomicI32::new(0);
/// TCP keep-alive interval, upstream `socketLocal.tcpKeepAliveInterval`.
static TCP_KEEP_ALIVE_INTERVAL: AtomicI32 = AtomicI32::new(0);

/// Initialize connection defaults, upstream `sckInit()`.
pub fn sck_init(
    block: bool,
    keep_alive: bool,
    tcp_keep_alive_count: i32,
    tcp_keep_alive_idle: i32,
    tcp_keep_alive_interval: i32,
) {
    assert!(tcp_keep_alive_count >= 0);
    assert!(tcp_keep_alive_idle >= 0);
    assert!(tcp_keep_alive_interval >= 0);

    BLOCK.store(block, Ordering::Relaxed);
    KEEP_ALIVE.store(keep_alive, Ordering::Relaxed);
    TCP_KEEP_ALIVE_COUNT.store(tcp_keep_alive_count, Ordering::Relaxed);
    TCP_KEEP_ALIVE_IDLE.store(tcp_keep_alive_idle, Ordering::Relaxed);
    TCP_KEEP_ALIVE_INTERVAL.store(tcp_keep_alive_interval, Ordering::Relaxed);
    INIT.store(true, Ordering::Relaxed);
}

/// Apply the socket options upstream sets in `sckOptionSet()`.
///
/// `TCP_NODELAY` is applied to a TCP stream (upstream disables the Nagle algorithm). Non-blocking
/// mode, `FD_CLOEXEC` and the keep-alive timers need raw `fcntl(2)`/`setsockopt(2)` and cannot be
/// expressed in std, so they are the documented gap of this module. Upstream asserts `sckInit()`
/// has run before `sckOptionSet()`; the socket client and server constructors initialize the
/// defaults so that holds for every session they build.
pub fn sck_option_set(stream: &SocketStream) {
    if let SocketStream::Tcp(tcp) = stream {
        let _ = tcp.set_nodelay(true);
    }
}
