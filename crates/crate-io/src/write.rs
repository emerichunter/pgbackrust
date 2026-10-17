//! The write interface: driver trait plus the [`Write`] object.
//!
//! Ports upstream `src/common/io/write.intern.h` (the `IoWriteInterface` driver contract)
//! and `src/common/io/write.c`. The object/public contract lives in [`crate::io::IoWrite`].
//!
//! # Filter extension point
//!
//! [`Write`] is generic over [`IoWriteDriver`], so round-5 filters plug in as a driver that
//! owns an inner [`Write`] and runs an upstream-compatible filter group. Data written to the
//! object is buffered in `ioBufferSize()`-sized chunks; with no filters, buffered input is
//! copied verbatim to the driver (upstream adds the copy filter to an empty group, which is
//! exactly this behavior).

use crate::Buffer;
use crate::io::{IoWrite, LF_BUF, io_buffer_size};
use crate_error::Error;
use crate_error::error_type;
use crate_error::name::FILE_WRITE;

/// The variable-int write bound, upstream `CVT_VARINT128_BUFFER_SIZE`.
const CVT_VARINT128_BUFFER_SIZE: usize = 10;

/// The write driver interface, upstream `IoWriteInterface`.
///
/// A driver is a byte sink: in-memory buffer ([`crate::buffer_write::BufferWrite`]), file
/// descriptor ([`crate::fd_write::FdWrite`]), or (round 5) a filter chain.
pub trait IoWriteDriver {
    /// Open the driver. Mirrors `IoWriteInterface.open`.
    fn open(&mut self) -> crate::Result<()> {
        Ok(())
    }

    /// Close the driver. Mirrors `IoWriteInterface.close`.
    fn close(&mut self) -> crate::Result<()> {
        Ok(())
    }

    /// The file descriptor, if any. Mirrors `IoWriteInterface.fd`.
    fn fd(&self) -> Option<i32> {
        None
    }

    /// Whether the driver can accept a write immediately. Mirrors `IoWriteInterface.ready`.
    fn ready(&mut self, _error: bool) -> crate::Result<bool> {
        Ok(true)
    }

    /// Seek to a position in the sink. Mirrors `IoWriteInterface.seek`.
    fn seek(&mut self, position: u64) -> crate::Result<()> {
        let _ = position;
        Ok(())
    }

    /// Write `buffer` to the sink. Mirrors `IoWriteInterface.write`.
    fn write(&mut self, buffer: &Buffer) -> crate::Result<()>;
}

/// A writable byte stream built on a [`IoWriteDriver`], upstream `IoWrite`.
///
/// Buffers output in chunks of `ioBufferSize()` and flushes them to the driver when full or
/// on flush/close, matching upstream `write.c` byte-for-byte.
#[derive(Debug)]
pub struct Write<D: IoWriteDriver> {
    driver: D,
    output: Buffer,
    /// Current write position, tracked as buffered data is flushed to the driver.
    position: u64,
    opened: bool,
    closed: bool,
}

impl<D: IoWriteDriver> Write<D> {
    /// Create a write object over `driver`, unopened. Mirrors `ioWriteNew()`.
    pub fn new(driver: D) -> Self {
        Self {
            driver,
            output: Buffer::new(io_buffer_size()),
            position: 0,
            opened: false,
            closed: false,
        }
    }

    /// Create the object and open it. Mirrors the upstream `...NewOpen()` helpers.
    pub fn new_open(driver: D) -> crate::Result<Self> {
        let mut write = Self::new(driver);
        write.open()?;
        Ok(write)
    }

    /// The underlying driver, mirroring `ioWriteDriver()`.
    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// Mutable access to the underlying driver.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Assert the object is open and not closed.
    fn assert_open(&self) {
        assert!(
            self.opened && !self.closed,
            "assertion 'opened && !closed' failed"
        );
    }

    /// Flush the internal output buffer to the driver and advance the position.
    ///
    /// This is the auto-flush that happens inside [`IoWrite::write`] when the buffer fills
    /// (upstream `ioWrite()` adds `bufUsed(output)` to `position` in that path).
    fn write_output(&mut self) -> crate::Result<()> {
        self.driver.write(&self.output)?;
        self.position += self.output.used() as u64;
        self.output.set_used(0);
        Ok(())
    }

    /// Flush the internal output buffer to the driver without touching `position`.
    ///
    /// Upstream `ioWriteFlush()` and the close-time flush do **not** update `position`; only
    /// the full-buffer auto-flush inside `ioWrite()` does. Keeping that split matters because
    /// [`IoWrite::seek`] compares the requested position against `this->position`, and a seek
    /// target after an explicit flush must not be skipped as a no-op.
    fn flush_output(&mut self) -> crate::Result<()> {
        self.driver.write(&self.output)?;
        self.output.set_used(0);
        Ok(())
    }
}

impl<D: IoWriteDriver> IoWrite for Write<D> {
    fn open(&mut self) -> crate::Result<()> {
        assert!(
            !self.opened && !self.closed,
            "assertion 'opened && !closed' failed"
        );
        self.driver.open()?;
        self.opened = true;
        Ok(())
    }

    fn fd(&self) -> Option<i32> {
        self.driver.fd()
    }

    fn ready(&mut self, error: bool) -> crate::Result<bool> {
        self.driver.ready(error)
    }

    fn write(&mut self, buffer: &Buffer) -> crate::Result<()> {
        self.assert_open();

        if !buffer.is_empty() {
            // Extension point (round 5 filters): upstream calls
            // `ioFilterGroupProcess(filterGroup, buffer, this->output)` in a loop and flushes
            // the output buffer whenever it is full, re-processing the retained input until it
            // is consumed. With no filters (the copy filter) the input is copied verbatim in
            // `ioBufferSize()`-sized chunks. The loop keeps the output buffer at a fixed
            // `ioBufferSize()` even when a single `write` exceeds it, exactly like upstream.
            let mut input_pos = 0;

            loop {
                let copy_size = (buffer.used() - input_pos).min(self.output.remains());
                let _ = self
                    .output
                    .append(&buffer.bytes()[input_pos..input_pos + copy_size]);
                input_pos += copy_size;

                if self.output.is_full() {
                    self.write_output()?;
                }

                if input_pos == buffer.used() {
                    break;
                }
            }
        }

        Ok(())
    }

    fn write_line(&mut self, buffer: &Buffer) -> crate::Result<()> {
        self.write(buffer)?;
        self.write(&Buffer::from_bytes(LF_BUF))
    }

    fn write_str(&mut self, string: &str) -> crate::Result<()> {
        self.write(&Buffer::from_str(string))
    }

    fn write_str_line(&mut self, string: &str) -> crate::Result<()> {
        self.write_str(string)?;
        self.write(&Buffer::from_bytes(LF_BUF))
    }

    fn write_var_int_u64(&mut self, value: u64) -> crate::Result<()> {
        let mut buffer = [0u8; CVT_VARINT128_BUFFER_SIZE];
        let mut buffer_pos: usize = 0;
        let mut remaining = value;

        while remaining >= 0x80 {
            buffer[buffer_pos] = (remaining as u8) | 0x80;
            remaining >>= 7;
            buffer_pos += 1;
        }

        buffer[buffer_pos] = remaining as u8;
        buffer_pos += 1;

        self.write(&Buffer::from_bytes(&buffer[..buffer_pos]))
    }

    fn flush(&mut self) -> crate::Result<()> {
        self.assert_open();

        if !self.output.is_empty() {
            self.flush_output()?;
        }

        Ok(())
    }

    fn seek(&mut self, position: u64) -> crate::Result<()> {
        self.assert_open();

        if position != self.position {
            self.flush()?;
            self.driver.seek(position)?;
            self.position = position;
        }

        Ok(())
    }

    fn close(&mut self) -> crate::Result<()> {
        self.assert_open();

        if !self.output.is_empty() {
            self.flush_output()?;
        }

        self.driver.close()?;
        self.closed = true;
        Ok(())
    }
}

/// Helper for building the `file-write` error on a partial or failed driver write, mirroring
/// upstream `"unable to finish write to %s (wrote %llu/%zu bytes)"`.
pub(crate) fn file_write_error(
    name: &str,
    total: usize,
    used: usize,
    error: Option<&std::io::Error>,
) -> Error {
    let message = format!("unable to finish write to {name} (wrote {total}/{used} bytes)");

    match error {
        Some(error) => Error::throw_sys(
            error_type(FILE_WRITE),
            error.raw_os_error().unwrap_or(0),
            message,
        ),
        None => Error::throw(error_type(FILE_WRITE), message),
    }
}
