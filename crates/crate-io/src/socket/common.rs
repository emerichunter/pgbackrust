//! Shared socket initialization, options and the connect/bind wait, upstream the socket common
//! helpers plus the `Wait` backoff they use.
//!
//! Upstream `sckInit()` stores the connection defaults once at start-up and `sckOptionSet()`
//! applies them to a socket: `TCP_NODELAY`, non-blocking mode when configured, `FD_CLOEXEC`,
//! and the TCP keep-alive timers. A std-only port can set `TCP_NODELAY`; the rest need raw
//! `fcntl(2)`/`setsockopt(2)` and are not expressible without libc (AGENTS.md R8), so they are
//! recorded here rather than silently dropped.
//!
//! `Wait` reproduces the Fibonacci backoff of upstream `waitNew()`/`waitRemains()`/`waitMore()`
//! that both connecting and binding use to retry until their timeout expires.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use crate::socket::session::SocketStream;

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

/// Whether [`sck_init`] has run, upstream `socketLocal.init`.
#[must_use]
pub fn sck_init_done() -> bool {
    INIT.load(Ordering::Relaxed)
}

/// The stored connection defaults, upstream `socketLocal` (`block`, `keepAlive`, and the
/// keep-alive count/idle/interval).
#[must_use]
pub fn sck_settings() -> (bool, bool, i32, i32, i32) {
    (
        BLOCK.load(Ordering::Relaxed),
        KEEP_ALIVE.load(Ordering::Relaxed),
        TCP_KEEP_ALIVE_COUNT.load(Ordering::Relaxed),
        TCP_KEEP_ALIVE_IDLE.load(Ordering::Relaxed),
        TCP_KEEP_ALIVE_INTERVAL.load(Ordering::Relaxed),
    )
}

/// Apply the socket options upstream sets in `sckOptionSet()`.
///
/// `TCP_NODELAY` is applied to a TCP stream (upstream disables the Nagle algorithm). Non-blocking
/// mode, `FD_CLOEXEC` and the keep-alive timers need raw `fcntl(2)`/`setsockopt(2)` and cannot be
/// expressed in std, so they are the documented gap of this module. Upstream asserts `sckInit()`
/// has run; the port applies `TCP_NODELAY` regardless so the transport is usable standalone, and
/// [`sck_init_done`] reports whether the defaults were set.
pub fn sck_option_set(stream: &SocketStream) {
    if let SocketStream::Tcp(tcp) = stream {
        let _ = tcp.set_nodelay(true);
    }
}

/// The retry wait, upstream `Wait` (`waitNew`/`waitRemains`/`waitMore`).
///
/// Fibonacci backoff over the timeout, with the two extra retries upstream allows after the time
/// has elapsed so a slow operation still gets a chance to complete.
pub(crate) struct Wait {
    wait_time: u64,
    sleep_time: u64,
    sleep_prev_time: u64,
    begin_time: Instant,
    retry: u32,
}

impl Wait {
    /// Create a wait over `wait_time` milliseconds, upstream `waitNew()`.
    pub(crate) fn new(wait_time: u64) -> Self {
        Self {
            wait_time,
            sleep_time: if wait_time >= 1000 {
                100
            } else {
                wait_time / 10
            },
            sleep_prev_time: 0,
            begin_time: Instant::now(),
            retry: 2,
        }
    }

    /// Remaining time in milliseconds, upstream `waitRemains()`.
    pub(crate) fn remains(&mut self) -> u64 {
        let mut result = 0;

        if self.sleep_time > 0 {
            let elapsed = self.begin_time.elapsed().as_millis() as u64;

            if elapsed < self.wait_time {
                result = self.wait_time - elapsed;

                let mut sleep_time = self.sleep_time + self.sleep_prev_time;

                if sleep_time > result {
                    sleep_time = result;
                }

                self.sleep_prev_time = self.sleep_time;
                self.sleep_time = sleep_time;
            } else if self.retry != 0 {
                result = self.sleep_time;
            } else {
                self.sleep_time = 0;
            }

            if self.retry > 0 {
                self.retry -= 1;
            }
        }

        result
    }

    /// Sleep and report whether another attempt may be made, upstream `waitMore()`.
    pub(crate) fn more(&mut self) -> bool {
        if self.remains() > 0 {
            std::thread::sleep(Duration::from_millis(self.sleep_time));
            true
        } else {
            false
        }
    }
}
