//! Read driver over a file descriptor (`std::os::fd`-capable type), upstream
//! `src/common/io/fdRead.c`.
//!
//! `ioFdReadNew()` of upstream wraps a raw `fd` and does not own it (the storage layer owns
//! and closes it). A std-only port cannot own a raw fd without libc, so [`FdRead`] owns the
//! `std::io::Read` value directly (typically `std::fs::File`) — closing the object closes
//! that value. The raw descriptor is still exposed through [`IoReadDriver::fd`].
//!
//! # Timeout: tracked gap
//!
//! Upstream `ioFdReadReady()`/`ioReadReadyP()` `poll()` the fd with the timeout and throw
//! `file-read` "timeout after %llums waiting for read from '%s'" when it expires. Blocking
//! std I/O has no `poll()` without libc, and regular files are always ready, so [`FdRead`]
//! stores the timeout (threaded from [`crate::io::io_timeout_ms`]) but `ready()` reports
//! ready unconditionally. Transport rounds (sockets over `std::net`) can honor the timeout
//! via `set_read_timeout`; this is recorded as a tracked gap until then.

use std::os::fd::AsRawFd;
use std::path::Path;

use crate::Buffer;
use crate::io::{OpenFlags, file_open_error};
use crate::read::{IoReadDriver, Read};

/// Scratch size for reading from the fd into a [`Buffer`] (which does not expose its spare
/// capacity). Matches the default `ioBufferSize`, so one syscall serves the common path.
const FD_READ_SCRATCH: usize = 64 * 1024;

/// A blocking read driver over a `std::io::Read` value that also exposes a raw fd.
#[derive(Debug)]
pub struct FdRead<R> {
    /// Name used in error messages (upstream passes the file path).
    name: String,
    reader: R,
    /// Timeout in milliseconds; see the module docs for the tracked gap.
    timeout_ms: u64,
    /// Set when the underlying read reports end-of-file.
    eof: bool,
}

impl<R> FdRead<R> {
    /// Create a driver over `reader`. Mirrors upstream `ioFdReadNew()`.
    pub fn new(name: String, reader: R, timeout_ms: u64) -> Self {
        Self {
            name,
            reader,
            timeout_ms,
            eof: false,
        }
    }
}

impl<R> FdRead<R> {
    /// The configured timeout in milliseconds.
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }
}

impl<R: std::io::Read + AsRawFd> IoReadDriver for FdRead<R> {
    // Raw fd reads block by nature.
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.reader.as_raw_fd())
    }

    // Tracked gap: see the module docs. Regular files are always ready and blocking std I/O
    // cannot poll; the timeout is recorded but not honored yet.
    fn ready(&mut self, error: bool) -> crate::Result<bool> {
        let _ = error;
        Ok(true)
    }

    fn read(&mut self, buffer: &mut Buffer, block: bool) -> crate::Result<usize> {
        let mut actual_bytes = 0;

        if !self.eof {
            let mut scratch = [0u8; FD_READ_SCRATCH];

            loop {
                let want = buffer.remains().min(scratch.len());
                if want == 0 {
                    break;
                }

                match self.reader.read(&mut scratch[..want]) {
                    Ok(0) => {
                        self.eof = true;
                        break;
                    }
                    Ok(read_bytes) => {
                        actual_bytes = read_bytes;
                        let _ = buffer.append(&scratch[..read_bytes]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(crate_error::Error::throw_sys(
                            crate_error::error_type(crate_error::name::FILE_READ),
                            e.raw_os_error().unwrap_or(0),
                            format!("unable to read from {}", self.name),
                        ));
                    }
                }

                if buffer.remains() == 0 || self.eof || !block {
                    break;
                }
            }
        }

        Ok(actual_bytes)
    }
}

/// Open a file for reading and wrap it in an open [`Read`].
///
/// This is the convenience the io layer offers before the storage layer exists; the message
/// mirrors upstream storage `"unable to open file '%s' for read"`.
///
/// If `flags` contains [`OpenFlags::O_DIRECT`], an explicit error is returned instead of
/// silently reading with caching (tracked gap, see the crate docs).
pub fn file_read_open(
    path: &Path,
    name: String,
    flags: OpenFlags,
    timeout_ms: u64,
) -> crate::Result<Read<FdRead<std::fs::File>>> {
    if flags.contains(OpenFlags::O_DIRECT) {
        return Err(crate_error::Error::throw(
            crate_error::error_type(crate_error::name::FILE_OPEN),
            format!(
                "O_DIRECT is not supported for '{}': std::fs cannot set it without libc (tracked gap, see crates/crate-io)",
                path.display()
            ),
        ));
    }

    let file = std::fs::File::open(path).map_err(|e| file_open_error(path, "read", e))?;

    Read::new_open(FdRead::new(name, file, timeout_ms))
}
