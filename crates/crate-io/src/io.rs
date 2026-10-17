//! Public IO interfaces, process-global IO parameters, and IO helper functions.
//!
//! Ports upstream `src/common/io/io.c` (the `ioTimeoutMs`/`ioBufferSize` parameters and the
//! `ioCopy`/`ioReadBuf`/`ioReadDrain` helpers) and the public interfaces from `io.h` together
//! with the `IoRead`/`IoWrite` contracts defined by `read.h`/`write.h`.
//!
//! # The traits vs the driver traits
//!
//! [`IoRead`] and [`IoWrite`] are the public contracts: future callers (storage, HTTP, ...)
//! write against these. The actual objects are [`crate::Read`] and [`crate::Write`], which are
//! generic over a driver implementing [`crate::read::IoReadDriver`]/[`crate::write::IoWriteDriver`].
//! Drivers represent a byte source/sink (memory buffer, file descriptor, and in round 5 a
//! filter chain). Because drivers slot in behind the traits, round-5 filters compose without
//! changing any public API here.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::Buffer;
use crate_error::Error;
use crate_error::error_type;
use crate_error::name::{FILE_OPEN, FILE_READ};

/// Upstream `IO_BUFFER_BLOCK_SIZE * 8` = the default `ioBufferSize`.
const IO_BUFFER_SIZE_DEFAULT: usize = 8 * 8192;

/// Upstream default `ioTimeoutMs` (in `ioTimeoutMsSet`).
const IO_TIMEOUT_MS_DEFAULT: u64 = 60000;

/// Newline bytes, upstream `LF_BUF`.
pub const LF_BUF: &[u8] = b"\n";

/// The size of IO buffers, upstream `ioBufferSize()`.
///
/// The C is a process-global static; this is an atomic so the value is well-defined under the
/// thread-based parallelism used by PgBackRust. Relaxed ordering is sufficient: like the C
/// there is exactly one writer per epoch (tests) and the value is read at object construction.
static IO_BUFFER_SIZE: AtomicUsize = AtomicUsize::new(IO_BUFFER_SIZE_DEFAULT);

/// The IO timeout in milliseconds, upstream `ioTimeoutMs()` (see the crate docs for the
/// tracked gap: blocking std I/O cannot honor it).
static IO_TIMEOUT_MS: AtomicU64 = AtomicU64::new(IO_TIMEOUT_MS_DEFAULT);

/// Get the IO buffer size.
///
/// Mirrors upstream `ioBufferSize()`.
pub fn io_buffer_size() -> usize {
    IO_BUFFER_SIZE.load(Ordering::Relaxed)
}

/// Set the IO buffer size.
///
/// Mirrors upstream `ioBufferSizeSet()`.
pub fn io_buffer_size_set(size: usize) {
    IO_BUFFER_SIZE.store(size, Ordering::Relaxed);
}

/// Get the IO timeout in milliseconds.
///
/// Mirrors upstream `ioTimeoutMs()`.
pub fn io_timeout_ms() -> u64 {
    IO_TIMEOUT_MS.load(Ordering::Relaxed)
}

/// Set the IO timeout in milliseconds.
///
/// Mirrors upstream `ioTimeoutMsSet()`. Upstream also asserts the timeout is > 0.
pub fn io_timeout_ms_set(timeout_ms: u64) {
    assert!(timeout_ms > 0, "timeout must be greater than zero");
    IO_TIMEOUT_MS.store(timeout_ms, Ordering::Relaxed);
}

/// The read-side public contract.
///
/// Mirrors the `ioRead*` function surface of upstream `IoRead`, translated to Result-returning
/// methods because upstream throws. See the crate docs for the panic contract on state
/// violations (read/close ordering, ...).
pub trait IoRead {
    /// Open the IO. Returns false if the driver chose not to open (e.g. missing file when
    /// the caller tolerates it). Mirrors `ioReadOpen()`.
    fn open(&mut self) -> crate::Result<bool>;

    /// Whether reads block when the destination buffer is larger than the available data.
    ///
    /// Mirrors `ioReadBlock()`: buffer reads and limit reads are non-blocking, file
    /// descriptor reads block.
    fn is_blocking(&self) -> bool;

    /// Is the IO at EOF?
    ///
    /// Mirrors `ioReadEof()`.
    fn eof(&self) -> bool;

    /// The file descriptor, if any. Mirrors `ioReadFd()`.
    fn fd(&self) -> Option<i32>;

    /// Whether the IO is ready (data available / error pending).
    ///
    /// Mirrors `ioReadReadyP()` (with the timeout variant of upstream `ioReadReady()` folded
    /// into the driver's `ready()`).
    fn ready(&mut self, error: bool) -> crate::Result<bool>;

    /// Read as much as possible into `buffer`, blocking until the buffer is full or EOF.
    ///
    /// Returns the number of bytes appended. Mirrors `ioRead()`.
    fn read(&mut self, buffer: &mut Buffer) -> crate::Result<usize>;

    /// Read at least one byte but do not block to refill a partially-filled destination.
    ///
    /// Returns the number of bytes appended. Mirrors `ioReadSmall()`.
    fn read_small(&mut self, buffer: &mut Buffer) -> crate::Result<usize>;

    /// Read a line (bytes up to and including the next `\n`, which is consumed but not
    /// returned). With `allow_eof` the final unterminated line is returned; otherwise EOF
    /// without a newline throws `file-read` "unexpected eof while reading line", and a line
    /// that fills the internal buffer throws `file-read` "unable to find line in N byte
    /// buffer". The result is UTF-8 lossy (upstream returns raw bytes).
    fn read_line(&mut self, allow_eof: bool) -> crate::Result<String>;

    /// Read a base-128 (LEB128) encoded u64.
    ///
    /// First byte is the least significant 7 bits with the high bit set on all but the last
    /// byte. Throws `file-read` "unexpected eof" on truncated data and `format`
    /// "unterminated base-128 integer" when more than 10 bytes are required.
    fn read_var_int_u64(&mut self) -> crate::Result<u64>;

    /// Flush any remaining data by reading to EOF.
    ///
    /// With `error_on_bytes`, throws `file-read`
    /// "expected EOF but flushed N byte(s)" when data was flushed. Returns the bytes flushed.
    /// Mirrors `ioReadFlush()`.
    fn flush(&mut self, error_on_bytes: bool) -> crate::Result<u64>;

    /// Close the IO. Mirrors `ioReadClose()`.
    fn close(&mut self) -> crate::Result<()>;
}

/// The write-side public contract.
///
/// Mirrors the `ioWrite*` function surface of upstream `IoWrite`. See [`IoRead`] for the
/// panic contract.
pub trait IoWrite {
    /// Open the IO. Mirrors `ioWriteOpen()`.
    fn open(&mut self) -> crate::Result<()>;

    /// The file descriptor, if any. Mirrors `ioWriteFd()`.
    fn fd(&self) -> Option<i32>;

    /// Whether the IO is ready (buffer space available / error pending).
    ///
    /// Mirrors `ioWriteReady()`.
    fn ready(&mut self, error: bool) -> crate::Result<bool>;

    /// Write `buffer`. Data is buffered in the internal output buffer and written when it is
    /// full (or on flush/close). Mirrors `ioWrite()`.
    fn write(&mut self, buffer: &Buffer) -> crate::Result<()>;

    /// Write `buffer` followed by a newline. Mirrors `ioWriteLine()`.
    fn write_line(&mut self, buffer: &Buffer) -> crate::Result<()>;

    /// Write a string. Convenience over [`IoWrite::write`].
    fn write_str(&mut self, string: &str) -> crate::Result<()>;

    /// Write a string followed by a newline.
    fn write_str_line(&mut self, string: &str) -> crate::Result<()>;

    /// Write `value` encoded as a base-128 (LEB128) integer. Mirrors `ioWriteVarIntU64()`.
    fn write_var_int_u64(&mut self, value: u64) -> crate::Result<()>;

    /// Flush buffered data. Mirrors `ioWriteFlush()`.
    fn flush(&mut self) -> crate::Result<()>;

    /// Seek (only allowed on a stream without a filter group, which is always true before
    /// round 5). Mirrors `ioWriteSeek()`.
    fn seek(&mut self, position: u64) -> crate::Result<()>;

    /// Close the IO, flushing buffered data. Mirrors `ioWriteClose()`.
    fn close(&mut self) -> crate::Result<()>;
}

/// Flags for opening a file through the fd drivers.
///
/// Upstream opens repository files with raw `open(2)` flags including `O_DIRECT`.
/// `std::fs::OpenOptions` cannot express `O_DIRECT` and libc is not approved, so the variant
/// exists to keep the API surface complete but the open helpers reject it with an explicit
/// error instead of silently ignoring it (documented gap, see the crate docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFlags(u32);

#[allow(missing_docs)]
impl OpenFlags {
    pub const NONE: OpenFlags = OpenFlags(0);
    pub const O_DIRECT: OpenFlags = OpenFlags(1);
}

impl OpenFlags {
    /// Whether `flag` is set in this flags value.
    pub const fn contains(self, flag: OpenFlags) -> bool {
        self.0 & flag.0 != 0
    }
}

/// Copy data from `source` to `destination`.
///
/// With `Some(limit)`, copies at most `limit` bytes then stops. Since the C copies in full
/// buffers and only caps the final partial buffer, an over-read of up to `ioBufferSize() - 1`
/// bytes past the limit is possible exactly as upstream. Mirrors `ioCopy()`.
pub fn io_copy<R: IoRead + ?Sized, W: IoWrite + ?Sized>(
    source: &mut R,
    destination: &mut W,
    limit: Option<u64>,
) -> crate::Result<()> {
    let mut buffer = Buffer::new(io_buffer_size());

    let mut copied: u64 = 0;
    let mut limit_reached = false;

    loop {
        if let Some(limit) = limit {
            let buffer_limit = limit - copied;

            if buffer_limit < buffer.size() as u64 {
                buffer.shrink(buffer_limit as usize);
                limit_reached = true;
            }
        }

        source.read(&mut buffer)?;
        destination.write(&buffer)?;

        copied += buffer.used() as u64;
        buffer.set_used(0);

        if limit_reached || source.eof() {
            break;
        }
    }

    Ok(())
}

/// Read all data from an open `read` into a new buffer.
///
/// Mirrors `ioReadBuf()`. The C grows the result buffer by `ioBufferSize()` before every read;
/// the port uses a same-sized scratch buffer and appends it to the result, which is
/// observably identical.
pub fn io_read_buf<R: IoRead + ?Sized>(read: &mut R) -> crate::Result<Buffer> {
    let mut result = Buffer::new(0);
    let mut scratch = Buffer::new(io_buffer_size());

    loop {
        scratch.set_used(0);
        read.read(&mut scratch)?;

        if !scratch.is_empty() {
            let _ = result.append(scratch.bytes());
        }

        if read.eof() {
            break;
        }
    }

    Ok(result)
}

/// Open `read` and read (and discard) all data until EOF.
///
/// Returns whether the open succeeded: a driver whose `open()` returns false (mirrored by
/// `storageFileReadP(.errorOnMissing = false)` style callers) yields `Ok(false)` and no
/// reading happens.
///
/// Deviation: upstream adds a sink filter so a single read drains the whole stream; the port
/// reads until EOF, which is the same observable result without a filter (filters are round 5).
pub fn io_read_drain<R: IoRead + ?Sized>(read: &mut R) -> crate::Result<bool> {
    if !read.open()? {
        return Ok(false);
    }

    let mut scratch = Buffer::new(1);
    loop {
        scratch.set_used(0);
        read.read(&mut scratch)?;
        if read.eof() {
            break;
        }
    }

    read.close()?;
    Ok(true)
}

/// Shared helper: building a `file-open` error, used by the fd file-open helpers.
pub(crate) fn file_open_error(
    path: &std::path::Path,
    action: &str,
    error: std::io::Error,
) -> Error {
    Error::throw_sys(
        error_type(FILE_OPEN),
        error.raw_os_error().unwrap_or(0),
        format!("unable to open file '{}' for {action}", path.display()),
    )
}

/// Tests and fd drivers use this to build the FileReadError without a format string.
pub(crate) fn unable_to_find_line_error(buffer_size: usize) -> Error {
    Error::throw(
        error_type(FILE_READ),
        format!("unable to find line in {buffer_size} byte buffer"),
    )
}
