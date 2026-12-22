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
//! Today the module exposes the readiness wait the protocol parallel executor needs
//! ([`select_read`], the `select(2)`/`poll(2)` surface of `protocolParallelProcess`). The file
//! layer (`flock`, `utimensat`, `fchmod`, `fchown`, xattr, `fadvise`, `O_DIRECT`, `statx`) is the
//! storage round that D1 was written for and lands with it.

use std::os::fd::{BorrowedFd, RawFd};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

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
}
