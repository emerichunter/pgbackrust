//! POSIX syscall layer, ported from the syscall subset `std` cannot express.
//!
//! This is the one module in the workspace allowed to carry `unsafe` (AGENTS.md R7 and section 3,
//! `docs/DECISION_LEDGER.md` D1). It exposes a **safe** interface so every other crate keeps
//! `unsafe_code = forbid` and stays free of platform branching. The syscalls come from `rustix`
//! (raw syscalls on Linux, no C compiled); the only hand-written `unsafe` is turning a raw
//! descriptor back into a [`BorrowedFd`] for the duration of a `poll(2)` call.
//!
//! ## Scope
//!
//! The module exposes the readiness wait the protocol parallel executor needs ([`select_read`],
//! the `select(2)`/`poll(2)` surface of `protocolParallelProcess`) and the process/signal
//! primitives the server command needs ([`fork`], [`kill`], [`signal_set_handler`],
//! [`wait_nohang`], the `fork(2)`/`kill(2)`/`signal(2)`/`waitpid(2)` surface of `cmdServer`).
//! The file layer (`flock`, `utimensat`, `fchmod`, `fchown`, xattr, `fadvise`, `O_DIRECT`,
//! `statx`) is the storage round that D1 was written for and lands with it.

use std::os::fd::{BorrowedFd, RawFd};

use rustix::event::{PollFd, Timespec, poll};

/// The `poll(2)` event flags, re-exported so callers of [`poll_read`] can inspect `revents`
/// (`POLLIN`, `POLLHUP`, `POLLNVAL`, ...) without depending on `rustix` themselves.
pub use rustix::event::PollFlags;

// ---------------------------------------------------------------------------
// Process and signal syscalls (`cmdServer`, `src/command/server/server.c`)
// ---------------------------------------------------------------------------
//
// `std` has no `fork(2)`, `kill(2)`, `signal(2)` or `waitpid(2)`, and the workspace forbids
// `unsafe` outside this module. The functions below declare the libc symbols directly rather than
// pulling in the `libc` crate: the C runtime is linked into every Rust binary, so the extern block
// adds no dependency and the argument types are simple integers. Every call is wrapped in a safe
// function, so callers never see `unsafe`.

/// `struct tm` as glibc lays it out, including the `tm_gmtoff`/`tm_zone` extensions.
///
/// `localtime_r(3)` writes the broken-down local time into this struct. Only `tm_gmtoff` — the
/// seconds the local zone is ahead of UTC, DST already applied — is read back; the other fields
/// exist so the layout matches the C struct the libc writes. `tm_gmtoff` is a `long` (8 bytes on
/// the 64-bit targets this workspace builds for) and `tm_zone` is a `const char *`.
#[repr(C)]
struct CTm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: i64,
    tm_zone: *const std::os::raw::c_char,
}

unsafe extern "C" {
    /// `fork(2)` — returns 0 in the child, the child pid in the parent, -1 on error.
    #[link_name = "fork"]
    fn c_fork() -> i32;
    /// `kill(2)` — send `sig` to `pid`.
    #[link_name = "kill"]
    fn c_kill(pid: i32, sig: i32) -> i32;
    /// `waitpid(2)` — wait for a child. `options` carries `WNOHANG`.
    #[link_name = "waitpid"]
    fn c_waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    /// `signal(2)` — install a handler (`void (*)(int)`, passed as a plain pointer).
    #[link_name = "signal"]
    fn c_signal(signum: i32, handler: usize) -> usize;
    /// `flock(2)` — apply or remove an advisory lock on an open descriptor.
    #[link_name = "flock"]
    fn c_flock(fd: i32, operation: i32) -> i32;
    /// `close(2)` — close a descriptor. The return value is ignored by the callers here.
    #[link_name = "close"]
    fn c_close(fd: i32) -> i32;
    /// `syncfs(2)` — flush a filesystem by any descriptor on it (Linux).
    #[link_name = "syncfs"]
    fn c_syncfs(fd: i32) -> i32;
    /// `tzset(3)` — (re)read `TZ` and `/etc/localtime` into the process zone state.
    #[link_name = "tzset"]
    fn c_tzset();
    /// `localtime_r(3)` — convert a `time_t` to a broken-down local time in the caller's `struct tm`.
    #[link_name = "localtime_r"]
    fn c_localtime_r(timep: *const i64, result: *mut CTm) -> *mut CTm;
}

/// `SIGHUP` (`signal.h`).
pub const SIGHUP: i32 = 1;
/// `SIGINT` (`signal.h`).
pub const SIGINT: i32 = 2;
/// `SIGPIPE` (`signal.h`).
pub const SIGPIPE: i32 = 13;
/// `SIGTERM` (`signal.h`).
pub const SIGTERM: i32 = 15;
/// `SIGCHLD` (`signal.h`).
pub const SIGCHLD: i32 = 17;

/// `SIG_DFL` — restore the default disposition.
pub const SIG_DFL: usize = 0;
/// `SIG_IGN` — ignore the signal.
pub const SIG_IGN: usize = 1;

/// `WNOHANG` — return immediately when no child has exited.
const WNOHANG: i32 = 1;

/// The result of [`fork`], mirroring the C convention (`pid == 0` is the child).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkResult {
    /// Running in the child process.
    Child,
    /// Running in the parent process, which owns the child's pid.
    Parent(i32),
}

/// Fork the process (`fork(2)`).
///
/// Returns [`ForkResult::Child`] in the new process and [`ForkResult::Parent`] with the child pid
/// in the caller.
///
/// # Errors
/// The raw `fork(2)` error (`EAGAIN`, `ENOMEM`).
pub fn fork() -> Result<ForkResult, std::io::Error> {
    // SAFETY: `fork(2)` has no arguments or memory preconditions. The child inherits the memory
    // image of the caller; the caller (the accept loop) handles the two return paths explicitly.
    let pid = unsafe { c_fork() };

    if pid < 0 {
        Err(std::io::Error::last_os_error())
    } else if pid == 0 {
        Ok(ForkResult::Child)
    } else {
        Ok(ForkResult::Parent(pid))
    }
}

/// Send a signal to a process (`kill(2)`).
///
/// # Errors
/// The raw `kill(2)` error (`ESRCH`, `EPERM`).
pub fn kill(pid: i32, sig: i32) -> Result<(), std::io::Error> {
    // SAFETY: `kill(2)` takes plain integers and has no memory preconditions.
    let result = unsafe { c_kill(pid, sig) };

    if result != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Install a signal handler (`signal(2)`).
///
/// The handler must be async-signal-safe: it runs in the signal context and may interrupt any
/// thread, so it should only set an atomic flag.
///
/// # Errors
/// The raw `signal(2)` error (`EINVAL`).
pub fn signal_set_handler(signal: i32, handler: extern "C" fn(i32)) -> Result<(), std::io::Error> {
    // SAFETY: `signal(2)` stores the function pointer as the disposition. `handler` is a Rust
    // `extern "C"` function, which is ABI-compatible with the C `void (*)(int)` the kernel
    // expects.
    let previous = unsafe { c_signal(signal, handler as usize) };

    if previous == usize::MAX {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Ignore a signal (`signal(sig, SIG_IGN)`).
///
/// # Errors
/// The raw `signal(2)` error (`EINVAL`).
pub fn signal_set_ignore(signal: i32) -> Result<(), std::io::Error> {
    // SAFETY: installing `SIG_IGN` is a plain store of a constant disposition.
    let previous = unsafe { c_signal(signal, SIG_IGN) };

    if previous == usize::MAX {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Restore a signal's default disposition (`signal(sig, SIG_DFL)`).
///
/// # Errors
/// The raw `signal(2)` error (`EINVAL`).
pub fn signal_set_default(signal: i32) -> Result<(), std::io::Error> {
    // SAFETY: installing `SIG_DFL` is a plain store of a constant disposition.
    let previous = unsafe { c_signal(signal, SIG_DFL) };

    if previous == usize::MAX {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Reap one exited child without blocking (`waitpid(-1, WNOHANG)`).
///
/// Returns `Ok(Some(pid))` for a reaped child, `Ok(None)` when no child has exited, and an error
/// for anything else.
///
/// # Errors
/// The raw `waitpid(2)` error (`ECHILD` when there are no children left).
pub fn wait_nohang() -> Result<Option<i32>, std::io::Error> {
    let mut status: i32 = 0;

    // SAFETY: `waitpid(2)` writes the exit status into `status`, which is a live local for the
    // duration of the call, and takes `-1` (any child) plus `WNOHANG`.
    let pid = unsafe { c_waitpid(-1, &mut status, WNOHANG) };

    if pid < 0 {
        Err(std::io::Error::last_os_error())
    } else if pid == 0 {
        Ok(None)
    } else {
        Ok(Some(pid))
    }
}

// ---------------------------------------------------------------------------
// File locking (`flock(2)`) — the `lockRead()`/`lockAcquire()` primitive (`src/common/lock.c`)
// ---------------------------------------------------------------------------
//
// `std` exposes no advisory file lock, and the `stop` command's `lockRead()` must ask whether a
// lock file is currently held before it reads it (`common/lock.c:317`). Like the process/signal
// syscalls above, `flock(2)` is declared directly against the C runtime the binary already links,
// so the call sites stay free of `unsafe` and no crate is added (AGENTS.md R8, D1).

/// `LOCK_EX` — exclusive lock (`sys/file.h`).
pub const LOCK_EX: i32 = 2;
/// `LOCK_NB` — do not block (`sys/file.h`).
pub const LOCK_NB: i32 = 4;

/// Try to take an exclusive advisory lock without blocking (`flock(fd, LOCK_EX | LOCK_NB)`).
///
/// This is the `flock(fd, LOCK_EX | LOCK_NB)` of `lockAcquire()`/`lockRead()`. It succeeds only
/// when no other process (or open file description) holds a lock on the file, which is how
/// `lockRead()` distinguishes a file held by a live process (`lockReadStatusValid`/`Invalid`) from
/// a stale one (`lockReadStatusUnlocked`).
///
/// # Errors
/// The raw `flock(2)` error; in the contended case `EWOULDBLOCK`, which the caller reads as "the
/// file is locked".
pub fn flock_exclusive_nonblock(fd: RawFd) -> Result<(), std::io::Error> {
    // SAFETY: `flock(2)` takes a live file descriptor and plain integer flags; it has no memory
    // preconditions. The descriptor is borrowed from a `File`/`OwnedFd` the caller keeps alive for
    // the duration of the call, so it cannot be closed underneath it.
    let result = unsafe { c_flock(fd, LOCK_EX | LOCK_NB) };

    if result != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Restore filesystem barrier (`sync.c.inc`) — `open(2)`, `fstat(2)`, `syncfs(2)`, `close(2)`
// ---------------------------------------------------------------------------
//
// `restoreSyncPathAdd()` opens the destination directory read-only with `O_CLOEXEC | O_DIRECTORY`,
// takes the device from `fstat()` of that same descriptor, and `restoreFileSystemSync()` calls
// `syncfs(2)` on it. `std::fs::OpenOptions` can request the `O_DIRECTORY` flag and its `Metadata`
// is the `fstat(2)` result, so open/fstat need no new dependency; `syncfs(2)` and `close(2)` are
// declared against the C runtime the binary already links, as `flock` above. The descriptors are
// plain integers here because the restore module retains them until it has deduplicated by device;
// ownership is explicit in that module.

/// `O_DIRECTORY` (`fcntl.h`, Linux): fail unless the path is a directory.
const O_DIRECTORY: i32 = 0o200000;

/// Open a directory read-only with `O_CLOEXEC | O_DIRECTORY` (`open(2)`).
///
/// This is the `open(strZ(path), O_RDONLY | O_CLOEXEC | O_DIRECTORY, 0)` of `restoreSyncPathAdd()`.
/// `std::fs::OpenOptions` opens `O_RDONLY | O_CLOEXEC` (Rust sets `O_CLOEXEC` on every open) and
/// `custom_flags` adds `O_DIRECTORY`. The returned descriptor is owned by the caller and must be
/// released with [`close_fd`].
///
/// # Errors
/// The raw `open(2)` error (`ENOENT`, `ENOTDIR`, `EMFILE`, ...).
pub fn open_dir_cloexec(path: &str) -> Result<RawFd, std::io::Error> {
    use std::os::fd::IntoRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECTORY)
        .open(path)?;

    Ok(file.into_raw_fd())
}

/// `fstat(2)` a descriptor and return its device (`st_dev`).
///
/// This is the `fstat(fd, &info)` of `restoreSyncPathAdd()`: `File::metadata()` is the `fstat(2)`
/// of the descriptor, and `MetadataExt::dev()` is its `st_dev`. The device must come from the open
/// descriptor rather than a separate `stat(2)` of the path: that is the time-of-check/time-of-use
/// race upstream closed in `69da77df493f`.
///
/// # Errors
/// The raw `fstat(2)` error (`EBADF`, `EIO`, ...).
pub fn fstat_device(fd: RawFd) -> Result<u64, std::io::Error> {
    use std::os::fd::FromRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    // SAFETY: `fd` is a live descriptor the caller opened and has not closed. `ManuallyDrop` keeps
    // the temporary `File` from closing it on drop, so ownership stays with the caller.
    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });

    Ok(file.metadata()?.dev())
}

/// `syncfs(2)` — flush a filesystem by any descriptor on it.
///
/// This is the `syncfs(fd)` of `restoreFileSystemSync()`. `syncfs` is Linux-specific; upstream
/// gates the whole barrier on `HAVE_SYNCFS` and rejects `--restore-sync-method=syncfs` when it is
/// absent, so a platform without the symbol fails at the config layer rather than here.
///
/// # Errors
/// The raw `syncfs(2)` error (`EBADF`, `EIO`, `ENOSPC`, ...).
pub fn syncfs(fd: RawFd) -> Result<(), std::io::Error> {
    // SAFETY: `syncfs(2)` takes a live descriptor and plain integers; it has no memory
    // preconditions. The caller keeps ownership of `fd` and closes it itself.
    let result = unsafe { c_syncfs(fd) };

    if result != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `close(2)`, with the return value ignored (upstream `(void)close(fd)`).
pub fn close_fd(fd: RawFd) {
    // SAFETY: `close(2)` takes a live descriptor and has no memory preconditions. The caller passes
    // a descriptor it owns and will not use again; the result is intentionally discarded, matching
    // the `(void)close()` in `restoreSyncFreeResource()`.
    let _ = unsafe { c_close(fd) };
}

// ---------------------------------------------------------------------------
// Local time zone (`localtime_r(3)`) — the zone source for log and label timestamps
// ---------------------------------------------------------------------------
//
// Upstream derives every log timestamp and backup label from `localtime_r()` (`convert.c:572`),
// which reads `TZ` and `/etc/localtime` through the libc zone database, daylight-saving changes
// included. `std` has no equivalent, so this module declares `localtime_r` directly against the C
// runtime the binary already links (no new dependency, AGENTS.md R8) and exposes the one value the
// log layer needs: the seconds the local zone is ahead of UTC at a given instant. The log layer
// installs this as its zone provider via `crate_log::time::set_local_offset_hook`.

/// Seconds the local zone is ahead of UTC at `unix_sec`, DST already applied.
///
/// This is `localtime_r(&unix_sec, &tm).tm_gmtoff`, the same value `strftime("%z")` would print.
/// `localtime_r` consults the libc zone database (re-reading `TZ`/`/etc/localtime` when they
/// change), so a zone with daylight saving returns a different offset inside and outside summer
/// time. `0` is returned only when the conversion fails (an out-of-range `time_t`), which is the
/// UTC default the log layer already had.
#[must_use]
pub fn local_offset_seconds(unix_sec: i64) -> i32 {
    // SAFETY: `tzset` takes no arguments and has no memory preconditions; it (re)reads `TZ` and
    // `/etc/localtime` into the process zone state, so a zone set after process start is observed.
    unsafe { c_tzset() };

    // SAFETY: `localtime_r` writes the broken-down time into `tm`, a live local of the correct
    // `#[repr(C)]` layout for the duration of the call, and reads `unix_sec` (a `time_t`, `i64` on
    // 64-bit targets). The returned pointer is either `&tm` or null; only `tm.tm_gmtoff` is read
    // back, and only after a non-null result. No memory is retained past the call.
    let mut tm: CTm = unsafe { std::mem::zeroed() };
    let result = unsafe { c_localtime_r(&unix_sec, &mut tm) };

    if result.is_null() {
        0
    } else {
        tm.tm_gmtoff as i32
    }
}

/// The zone provider the log layer installs: [`local_offset_seconds`] as a plain function.
///
/// `crate_log::time::set_local_offset_hook` takes a `&'static dyn Fn(i64) -> i32`, and a
/// `&'static fn(i64) -> i32` coerces to it. Exposed as a function (not a closure) so the binary's
/// `main` can install it with a single static reference.
#[must_use]
pub fn local_offset_hook(unix_sec: i64) -> i32 {
    local_offset_seconds(unix_sec)
}

/// Milliseconds in one second, for the `timeval`/`timespec` split.
const MSEC_PER_SEC: u64 = 1000;
/// Nanoseconds in one millisecond.
const NSEC_PER_MSEC: i64 = 1_000_000;

/// Wait up to `timeout_ms` for any of `fds` to become readable.
///
/// This is the readiness wait of upstream `protocolParallelProcess()` — its `select(fdMax + 1,
/// &selectSet, NULL, NULL, &timeoutSelect)` — expressed over `poll(2)`. The returned vector holds
/// the **indexes** into `fds` that are ready, so the caller can map a readiness back to its client
/// slot without a second lookup.
///
/// A descriptor is reported ready when it has data to read, when the peer closed it (`POLLHUP`),
/// or on an error (`POLLERR`), matching `select(2)`'s read-set semantics: upstream's `FD_ISSET`
/// is true on EOF and the subsequent read then observes end-of-stream.
///
/// `timeout_ms == 0` polls without blocking; a large value blocks until readiness.
///
/// # Errors
/// The raw `poll(2)` error (`EINTR`, `EINVAL`, ...) with the kernel's errno. The caller maps it to
/// the upstream `AssertError`.
pub fn select_read(fds: &[RawFd], timeout_ms: u64) -> Result<Vec<usize>, std::io::Error> {
    if fds.is_empty() {
        return Ok(Vec::new());
    }

    let mut poll_fds: Vec<PollFd<'_>> = Vec::with_capacity(fds.len());
    for &fd in fds {
        // SAFETY: each `fd` is a live descriptor owned by a protocol client whose read interface
        // reports it via `protocolClientIoReadFd()`. `BorrowedFd::borrow_raw` only borrows the
        // descriptor for the `PollFd` below; the `BorrowedFd` is never dropped (dropping a
        // `BorrowedFd` is a no-op), the descriptor is never closed through it, and it does not
        // outlive `poll_fds`, which is local to this call. The caller's descriptors stay valid for
        // the whole call because the client list outlives it.
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        poll_fds.push(PollFd::from_borrowed_fd(borrowed, PollFlags::IN));
    }

    let timeout = Timespec {
        tv_sec: (timeout_ms / MSEC_PER_SEC) as i64,
        tv_nsec: ((timeout_ms % MSEC_PER_SEC) as i64) * NSEC_PER_MSEC,
    };

    poll(&mut poll_fds, Some(&timeout)).map_err(std::io::Error::from)?;

    let mut ready = Vec::new();
    for (idx, poll_fd) in poll_fds.iter().enumerate() {
        if poll_fd
            .revents()
            .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
        {
            ready.push(idx);
        }
    }

    Ok(ready)
}

/// The raw readiness events `poll(2)` reported for one descriptor.
///
/// This is the `struct pollfd.revents` of upstream `protocolParallelProcess()` after its `poll(2)`
/// call, exposed so the parallel executor can distinguish the events `select(2)` folded together:
/// a closed connection (`POLLHUP` without `POLLIN`) must still be read, and an invalid descriptor
/// (`POLLNVAL`) must throw rather than be treated as readable. [`select_read`] folds all of these
/// into "ready" and is the accept loop's view; this sibling keeps the raw flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollEvent {
    /// Index into the descriptor slice passed to [`poll_read`].
    pub index: usize,
    /// The `revents` flags `poll(2)` set for that descriptor.
    pub flags: PollFlags,
}

/// Wait up to `timeout_ms` for any of `fds` to become ready, returning the raw `revents` per
/// descriptor.
///
/// This is the `poll(2)` of upstream `protocolParallelProcess()` — `poll(this->pollList,
/// lstSize(this->clientList), (int)this->timeout)` — with the `revents` preserved so the caller can
/// apply upstream's per-event logic: read the result on *any* event (a closed connection may be
/// reported as `POLLHUP` without `POLLIN`), and throw on `POLLNVAL`. A descriptor with `revents ==
/// 0` is not returned.
///
/// `timeout_ms == 0` polls without blocking; a large value blocks until readiness.
///
/// # Errors
/// The raw `poll(2)` error (`EINTR`, `EINVAL`, ...) with the kernel's errno. The caller maps it to
/// the upstream `AssertError`.
pub fn poll_read(fds: &[RawFd], timeout_ms: u64) -> Result<Vec<PollEvent>, std::io::Error> {
    if fds.is_empty() {
        return Ok(Vec::new());
    }

    let mut poll_fds: Vec<PollFd<'_>> = Vec::with_capacity(fds.len());
    for &fd in fds {
        // SAFETY: each `fd` is a live descriptor owned by a protocol client whose read interface
        // reports it via `protocolClientIoReadFd()`. `BorrowedFd::borrow_raw` only borrows the
        // descriptor for the `PollFd` below; the `BorrowedFd` is never dropped (dropping a
        // `BorrowedFd` is a no-op), the descriptor is never closed through it, and it does not
        // outlive `poll_fds`, which is local to this call. The caller's descriptors stay valid for
        // the whole call because the client list outlives it.
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        poll_fds.push(PollFd::from_borrowed_fd(borrowed, PollFlags::IN));
    }

    let timeout = Timespec {
        tv_sec: (timeout_ms / MSEC_PER_SEC) as i64,
        tv_nsec: ((timeout_ms % MSEC_PER_SEC) as i64) * NSEC_PER_MSEC,
    };

    poll(&mut poll_fds, Some(&timeout)).map_err(std::io::Error::from)?;

    let mut ready = Vec::new();
    for (idx, poll_fd) in poll_fds.iter().enumerate() {
        let flags = poll_fd.revents();
        if !flags.is_empty() {
            ready.push(PollEvent { index: idx, flags });
        }
    }

    Ok(ready)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    use super::select_read;

    /// `select_read` reports a descriptor exactly when the peer has written to it, and waits for
    /// the timeout when it has not.
    #[test]
    fn select_read_reports_writable_readiness_and_times_out() {
        let (mut writer, reader) = UnixStream::pair().expect("socket pair");
        let fd = reader.as_raw_fd();

        // Nothing written yet: the wait must time out rather than spin or report ready.
        let ready = select_read(&[fd], 20).expect("poll timeout");
        assert!(ready.is_empty(), "no data means no readiness");

        // Write a byte: the same descriptor is now readable.
        writer.write_all(b"x").expect("write");
        let ready = select_read(&[fd], 1000).expect("poll ready");
        assert_eq!(ready, vec![0], "the descriptor with data is ready");
    }

    /// Closing the peer makes the descriptor ready (EOF is a readable event), matching
    /// `select(2)`'s read set and upstream's `FD_ISSET` on EOF.
    #[test]
    fn select_read_reports_peer_eof() {
        let (writer, reader) = UnixStream::pair().expect("socket pair");
        let fd = reader.as_raw_fd();

        drop(writer);

        let ready = select_read(&[fd], 1000).expect("poll eof");
        assert_eq!(ready, vec![0], "eof is reported as readable");
    }

    /// Indexes, not descriptors, are returned, so a caller can map readiness to its client slot.
    #[test]
    fn select_read_returns_indexes() {
        let (mut writer, reader) = UnixStream::pair().expect("socket pair");
        let (_idle_writer, idle) = UnixStream::pair().expect("idle pair");

        writer.write_all(b"x").expect("write");

        let fds = [idle.as_raw_fd(), reader.as_raw_fd()];
        let ready = select_read(&fds, 1000).expect("poll ready");
        assert_eq!(ready, vec![1], "the second descriptor is ready");
    }

    /// An empty descriptor list is a no-op, not a block until timeout.
    #[test]
    fn select_read_empty_is_immediate() {
        assert!(select_read(&[], 100_000).expect("empty").is_empty());
    }

    /// `poll_read` reports the raw `revents`: a closed peer sets `POLLHUP`, which is the event the
    /// parallel executor must still read (upstream "read the result on any event" — `poll` may
    /// report a closed connection as `POLLHUP` without `POLLIN`).
    #[test]
    fn poll_read_reports_hup_without_in() {
        use super::{PollFlags, poll_read};

        let (writer, reader) = UnixStream::pair().expect("socket pair");
        let fd = reader.as_raw_fd();

        drop(writer);

        let ready = poll_read(&[fd], 1000).expect("poll eof");
        assert_eq!(ready.len(), 1, "the closed peer is an event");
        assert_eq!(ready[0].index, 0);
        assert!(
            ready[0].flags.contains(PollFlags::HUP),
            "a closed peer sets POLLHUP: {:?}",
            ready[0].flags
        );
    }

    /// `poll_read` reports `POLLNVAL` for a closed descriptor, which the parallel executor turns
    /// into the upstream `invalid read descriptor` error rather than reading it.
    #[test]
    fn poll_read_reports_nval_for_a_closed_descriptor() {
        use super::{PollFlags, poll_read};

        let (writer, reader) = UnixStream::pair().expect("socket pair");
        let fd = reader.as_raw_fd();

        // Close the descriptor underneath the poll: the kernel reports POLLNVAL.
        drop(reader);
        drop(writer);

        let ready = poll_read(&[fd], 1000).expect("poll nval");
        assert_eq!(ready.len(), 1, "an invalid descriptor is an event");
        assert_eq!(ready[0].index, 0);
        assert!(
            ready[0].flags.contains(PollFlags::NVAL),
            "a closed descriptor sets POLLNVAL: {:?}",
            ready[0].flags
        );
    }

    /// `poll_read` reports a writable descriptor with `POLLIN`, and a descriptor with no event is
    /// absent from the result.
    #[test]
    fn poll_read_reports_in_and_omits_idle() {
        use super::{PollFlags, poll_read};

        let (mut writer, reader) = UnixStream::pair().expect("socket pair");
        let (_idle_writer, idle) = UnixStream::pair().expect("idle pair");

        writer.write_all(b"x").expect("write");

        let fds = [idle.as_raw_fd(), reader.as_raw_fd()];
        let ready = poll_read(&fds, 1000).expect("poll ready");
        assert_eq!(ready.len(), 1, "only the writable descriptor is ready");
        assert_eq!(ready[0].index, 1);
        assert!(
            ready[0].flags.contains(PollFlags::IN),
            "a writable descriptor sets POLLIN: {:?}",
            ready[0].flags
        );
    }

    /// `poll(2)` has no `FD_SETSIZE` ceiling: a descriptor duplicated to `>= FD_SETSIZE` (1024) is
    /// waited on and reported ready, proving the *absence* of the `select(2)` limit upstream fixed
    /// in `6aa6d2c45e09` (the port never had the ceiling because it always waited with `poll`).
    #[test]
    fn poll_read_waits_on_a_descriptor_at_or_above_fd_setsize() {
        use super::poll_read;

        const FD_SETSIZE: i32 = 1024;

        let (mut writer, reader) = UnixStream::pair().expect("socket pair");

        // Duplicate the read descriptor to a value >= FD_SETSIZE.
        let dup_fd = unsafe { fcntl_dupfd(reader.as_raw_fd(), FD_SETSIZE) };
        assert!(
            dup_fd >= FD_SETSIZE,
            "duplicated descriptor {dup_fd} is at or above FD_SETSIZE"
        );

        // Nothing written yet: the wait times out rather than erroring on the high descriptor.
        let ready = poll_read(&[dup_fd], 20).expect("poll timeout");
        assert!(ready.is_empty(), "no data means no readiness");

        // Write a byte: the high descriptor is reported ready.
        writer.write_all(b"x").expect("write");
        let ready = poll_read(&[dup_fd], 1000).expect("poll ready");
        assert_eq!(ready.len(), 1, "the high descriptor is ready");
        assert_eq!(ready[0].index, 0);

        // SAFETY: `dup_fd` is owned by this test and closed here.
        unsafe { libc_close(dup_fd) };
    }

    /// `fcntl(fd, F_DUPFD, min)` — duplicate `fd` to a descriptor `>= min` (the upstream test's
    /// `F_DUPFD` to `FD_SETSIZE`).
    ///
    /// # Safety
    /// `fd` must be a live descriptor; the returned descriptor is owned by the caller.
    unsafe fn fcntl_dupfd(fd: i32, min: i32) -> i32 {
        // SAFETY: `fcntl` is declared against the C runtime the binary already links; `F_DUPFD` is
        // the Linux value. The caller keeps `fd` alive and owns the returned descriptor.
        unsafe extern "C" {
            #[link_name = "fcntl"]
            fn c_fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        }

        const F_DUPFD: i32 = 0;

        let result = unsafe { c_fcntl(fd, F_DUPFD, min) };
        assert!(result >= 0, "fcntl(F_DUPFD) failed");
        result
    }

    /// `close(2)` a descriptor, for the descriptor-duplication test.
    ///
    /// # Safety
    /// `fd` must be a live descriptor the caller will not use again.
    unsafe fn libc_close(fd: i32) {
        // SAFETY: `close` is declared against the C runtime; the caller owns `fd` and drops it.
        unsafe extern "C" {
            #[link_name = "close"]
            fn c_close(fd: i32) -> i32;
        }

        let _ = unsafe { c_close(fd) };
    }

    /// The signal disposition helpers round-trip through the kernel: a signal can be ignored and
    /// then restored to its default without error.
    #[test]
    fn signal_disposition_round_trips() {
        use super::{SIGCHLD, signal_set_default, signal_set_ignore};

        signal_set_ignore(SIGCHLD).expect("ignore SIGCHLD");
        signal_set_default(SIGCHLD).expect("default SIGCHLD");
    }

    /// `kill(2)` reports the kernel error for a process that does not exist, rather than silently
    /// succeeding.
    #[test]
    fn kill_unknown_process_errors() {
        use super::kill;

        let error = kill(i32::MAX, 0).expect_err("a nonexistent pid must error");
        assert_eq!(error.raw_os_error(), Some(3), "ESRCH");
    }

    /// `wait_nohang()` reports having no children (`ECHILD`) or no exited child (`None`); it must
    /// never block or panic.
    #[test]
    fn wait_nohang_does_not_block() {
        use super::wait_nohang;

        match wait_nohang() {
            Ok(None) => {}
            Ok(Some(pid)) => panic!("reaped unexpected child {pid}"),
            Err(error) => assert_eq!(error.raw_os_error(), Some(10), "ECHILD"),
        }
    }

    /// The restore barrier syscalls round-trip on a real directory: open with `O_DIRECTORY`,
    /// `fstat` the descriptor to the same device `std` reports, `syncfs` it, and close it.
    #[test]
    fn open_fstat_syncfs_close_round_trip() {
        use std::os::unix::fs::MetadataExt as _;

        use super::{close_fd, fstat_device, open_dir_cloexec, syncfs};

        let dir = std::env::temp_dir();
        let expected = std::fs::metadata(&dir).expect("stat temp dir").dev();

        let fd = open_dir_cloexec(dir.to_str().expect("temp dir is utf-8")).expect("open temp dir");
        assert_eq!(
            fstat_device(fd).expect("fstat"),
            expected,
            "device from the descriptor"
        );
        syncfs(fd).expect("syncfs the temp filesystem");
        close_fd(fd);
    }

    /// `open_dir_cloexec` asks for `O_DIRECTORY`, so a regular file is rejected with `ENOTDIR`
    /// rather than being opened as a directory.
    #[test]
    fn open_dir_cloexec_rejects_a_file() {
        use super::open_dir_cloexec;

        let path = std::env::temp_dir().join(format!("pgbr-os-notdir-{}", std::process::id()));
        std::fs::write(&path, b"x").expect("write temp file");

        let error =
            open_dir_cloexec(path.to_str().expect("utf-8")).expect_err("a file is not a dir");
        assert_eq!(error.raw_os_error(), Some(20), "ENOTDIR");

        std::fs::remove_file(&path).expect("remove temp file");
    }

    /// `local_offset_seconds` consults the libc zone database: with `TZ=Europe/Paris` the offset is
    /// `+3600` in winter and `+7200` in summer (daylight saving), not the fixed `0` the log layer
    /// defaulted to before the zone provider was installed.
    #[test]
    fn local_offset_seconds_reads_tz_with_daylight_saving() {
        use super::local_offset_seconds;

        // SAFETY: this test is single-threaded and the process is not otherwise reading `TZ`, so
        // setting it here cannot race another reader. `localtime_r` re-reads the zone on the next
        // call, so the change is observed without a separate `tzset`.
        unsafe { std::env::set_var("TZ", "Europe/Paris") };

        // 2026-01-15 12:00:00 UTC — winter, CET (+0100).
        assert_eq!(local_offset_seconds(1_768_478_400), 3_600, "winter offset");
        // 2026-07-15 12:00:00 UTC — summer, CEST (+0200).
        assert_eq!(local_offset_seconds(1_784_116_800), 7_200, "summer offset");
    }
}
