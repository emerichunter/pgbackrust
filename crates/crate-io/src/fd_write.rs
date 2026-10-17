//! Write driver over a file descriptor (`std::os::fd`-capable type), upstream
//! `src/common/io/fdWrite.c`.
//!
//! Like [`crate::fd_read::FdRead`], the port owns the `std::io::Write` value (typically
//! `std::fs::File`) rather than a raw fd. The raw descriptor is exposed through
//! [`IoWriteDriver::fd`]. Upstream fd writes never return a partial write count without an
//! error for regular files; the loop protects against partial writes anyway.
//!
//! # Timeout: tracked gap
//!
//! Upstream `ioFdWriteReady()` polls with the timeout. Blocking std I/O cannot poll without
//! libc, so `ready()` reports readiness unconditionally; `EAGAIN`/`WouldBlock` from a
//! non-blocking bigpipe/socket (future transport round) is routed back through `ready()`
//! exactly like upstream. See also the crate-io docs.

use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::Buffer;
use crate::io::{OpenFlags, file_open_error};
use crate::write::{IoWriteDriver, Write, file_write_error};

/// A write driver over a `std::io::Write + std::io::Seek` value that also exposes a raw fd.
#[derive(Debug)]
pub struct FdWrite<W> {
    /// Name used in error messages (upstream passes the file path).
    name: String,
    writer: W,
    /// Timeout in milliseconds; see the module docs for the tracked gap.
    timeout_ms: u64,
}

impl<W> FdWrite<W> {
    /// Create a driver over `writer`. Mirrors upstream `ioFdWriteNew()`.
    pub fn new(name: String, writer: W, timeout_ms: u64) -> Self {
        Self {
            name,
            writer,
            timeout_ms,
        }
    }
}

impl<W> FdWrite<W> {
    /// The configured timeout in milliseconds.
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }
}

impl<W: std::io::Write + Seek + AsRawFd> IoWriteDriver for FdWrite<W> {
    fn fd(&self) -> Option<i32> {
        Some(self.writer.as_raw_fd())
    }

    // Tracked gap: see the module docs. The timeout is recorded but not honored yet.
    fn ready(&mut self, error: bool) -> crate::Result<bool> {
        let _ = error;
        Ok(true)
    }

    fn seek(&mut self, position: u64) -> crate::Result<()> {
        self.writer
            .seek(SeekFrom::Start(position))
            .map_err(|e| {
                crate_error::Error::throw_sys(
                    crate_error::error_type(crate_error::name::FILE_OPEN),
                    e.raw_os_error().unwrap_or(0),
                    format!("unable to seek to {} in file '{}'", position, self.name),
                )
            })
            .map(|_| ())
    }

    fn write(&mut self, buffer: &Buffer) -> crate::Result<()> {
        let mut total_written: usize = 0;

        while total_written < buffer.used() {
            match self.writer.write(&buffer.bytes()[total_written..]) {
                Ok(0) => {
                    // Zero-byte write to a blocking sink is a driver bug; upstream would loop
                    // forever here. Return a clear error instead.
                    return Err(file_write_error(
                        &self.name,
                        total_written,
                        buffer.used(),
                        None,
                    ));
                }
                Ok(result) => {
                    total_written += result;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // The sink is not writable. Upstream calls `ioFdWriteReady(this, true)`
                    // which polls and, on timeout, throws `file-write`
                    // "timeout after %llums waiting for write to '%s'". Blocking std I/O
                    // cannot poll (tracked gap), so report the timeout immediately with the
                    // same message text.
                    let _ = e;
                    return Err(crate_error::Error::throw(
                        crate_error::error_type(crate_error::name::FILE_WRITE),
                        format!(
                            "timeout after {}ms waiting for write to '{}'",
                            self.timeout_ms, self.name
                        ),
                    ));
                }
                Err(e) => {
                    return Err(file_write_error(
                        &self.name,
                        total_written,
                        buffer.used(),
                        Some(&e),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Open a file for writing (create/truncate) and wrap it in an open [`Write`].
///
/// Mirrors upstream storage file-open semantics `"unable to open file '%s' for write"` and
/// rejects [`OpenFlags::O_DIRECT`] explicitly (tracked gap, see the crate docs).
pub fn file_write_open(
    path: &Path,
    name: String,
    flags: OpenFlags,
    timeout_ms: u64,
) -> crate::Result<Write<FdWrite<std::fs::File>>> {
    if flags.contains(OpenFlags::O_DIRECT) {
        return Err(crate_error::Error::throw(
            crate_error::error_type(crate_error::name::FILE_OPEN),
            format!(
                "O_DIRECT is not supported for '{}': std::fs cannot set it without libc (tracked gap, see crates/crate-io)",
                path.display()
            ),
        ));
    }

    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| file_open_error(path, "write", e))?;

    Write::new_open(FdWrite::new(name, file, timeout_ms))
}

/// Write a whole string to a raw sink, upstream `ioFdWriteOneStr()`.
///
/// A partial or failed outer write throws `file-write` "unable to write to fd" with the
/// system error text (via `crate_error` — note the documented ` (os error n)` suffix).
/// The test for this in upstream uses an invalid fd; the std-only port reproduces it with a
/// write that fails with `EBADF` (writing to a file opened read-only).
pub fn io_fd_write_one_str(
    writer: &mut (impl std::io::Write + ?Sized),
    string: &str,
) -> crate::Result<()> {
    match writer.write(string.as_bytes()) {
        Ok(written) if written == string.len() => Ok(()),
        Ok(_partial) => Err(crate_error::Error::throw(
            crate_error::error_type(crate_error::name::FILE_WRITE),
            "unable to write to fd",
        )),
        Err(e) => Err(crate_error::Error::throw_sys(
            crate_error::error_type(crate_error::name::FILE_WRITE),
            e.raw_os_error().unwrap_or(0),
            "unable to write to fd",
        )),
    }
}
