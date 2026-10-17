//! The read interface: driver trait plus the [`Read`] object.
//!
//! Ports upstream `src/common/io/read.intern.h` (the `IoReadInterface` driver contract) and
//! `src/common/io/read.c`. The object/public contract lives in [`crate::io::IoRead`].
//!
//! # The driver trait — the round-5 filter extension point
//!
//! [`IoReadDriver`] corresponds to `IoReadInterface`. [`Read`] is generic over the driver, so
//! in round 5 a *filter driver* (a driver that owns an inner [`Read`] and runs the
//! `ioFilterGroup` machinery) can be inserted between the outer object and the raw source
//! without changing the public [`crate::io::IoRead`] API.
//!
//! The no-filter data path reproduces the upstream filter group with an empty list, where
//! `ioFilterGroupOpen()` appends the *copy* filter (`ioBufferFilter`): every input chunk is
//! copied at most into the remaining output space, and a partial copy keeps the rest of the
//! input for the next call (upstream `ioFilterGroupInputSame()`). The retained
//! input/position/`input_same` triple below is that copy filter, kept inline because the
//! filter crate does not exist yet.
//!
//! # Assumptions
//!
//! - **The copy filter is always "done".** An upstream empty filter group is done whenever
//!   input is fully consumed, so `eof_all = driver.eof() && !input_same` reproduces
//!   `ioReadEofDriver() && ioFilterGroupDone()`.
//! - **`process(None)` is a no-op.** When the driver reaches EOF upstream calls
//!   `ioFilterGroupProcess(group, NULL, output)`, but because `input_same` is false at that
//!   point the copy filter is done and the call is skipped. `eof_all` therefore becomes true
//!   on the same iteration, which is the observable upstream result.

use crate::Buffer;
use crate::io::{IoRead, io_buffer_size};
use crate_error::Error;
use crate_error::error_type;
use crate_error::name::FILE_READ;

/// The variable-int read loop bound, upstream `CVT_VARINT128_BUFFER_SIZE`.
const CVT_VARINT128_BUFFER_SIZE: usize = 10;

/// The read driver interface, upstream `IoReadInterface`.
///
/// A driver is a byte source: in-memory buffer ([`crate::buffer_read::BufferRead`]), file
/// descriptor ([`crate::fd_read::FdRead`]), or (round 5) a filter chain.
pub trait IoReadDriver {
    /// Whether reads block when the destination buffer is larger than the available data.
    ///
    /// Mirrors `IoReadInterface.block` (fd reads are blocking; buffer/limit reads are not).
    fn is_blocking(&self) -> bool {
        false
    }

    /// Is the driver at EOF? Mirrors `IoReadInterface.eof`.
    fn eof(&mut self) -> bool {
        false
    }

    /// Close the driver. Mirrors `IoReadInterface.close`.
    fn close(&mut self) -> crate::Result<()> {
        Ok(())
    }

    /// Open the driver, reporting whether it chose to open. Mirrors `IoReadInterface.open`.
    fn open(&mut self) -> crate::Result<bool> {
        Ok(true)
    }

    /// The file descriptor, if any. Mirrors `IoReadInterface.fd`.
    fn fd(&self) -> Option<i32> {
        None
    }

    /// Read up to `buffer.remains()` bytes into `buffer`, returning the bytes appended.
    ///
    /// Mirrors `IoReadInterface.read`. May throw (e.g. fd read syscall failure).
    fn read(&mut self, buffer: &mut Buffer, block: bool) -> crate::Result<usize>;

    /// Whether bytes are available immediately. Mirrors `IoReadInterface.ready`.
    fn ready(&mut self, _error: bool) -> crate::Result<bool> {
        Ok(true)
    }
}

/// A readable byte stream built on a [`IoReadDriver`], upstream `IoRead`.
///
/// Buffers input in chunks of `ioBufferSize()` and implements the EOF/read-small/read-line
/// semantics of upstream `read.c` byte-for-byte (see the crate docs for the tracked gaps).
#[derive(Debug)]
pub struct Read<D: IoReadDriver> {
    driver: D,

    /// Input buffer fed to the (implicit copy) filter group; `None` once the driver is EOF.
    input: Option<Buffer>,
    /// Unconsumed position in `input` (the copy filter's `inputPos`).
    input_pos: usize,
    /// Whether `input` must be reprocessed before new input is read (copy filter `inputSame`).
    input_same: bool,
    /// Internal output buffer used by read_small/read_line/read_var_int.
    output: Option<Buffer>,
    /// Unconsumed position in `output`.
    output_pos: usize,
    /// `eofAll`: driver at EOF and filter group done (no remaining buffered input).
    eof_all: bool,

    opened: bool,
    closed: bool,
}

impl<D: IoReadDriver> Read<D> {
    /// Create a read object over `driver`, unopened. Mirrors `ioReadNew()`.
    pub fn new(driver: D) -> Self {
        Self {
            driver,
            input: Some(Buffer::new(io_buffer_size())),
            input_pos: 0,
            input_same: false,
            output: None,
            output_pos: 0,
            eof_all: false,
            opened: false,
            closed: false,
        }
    }

    /// Create the object and open it. Mirrors the upstream `...NewOpen()` helpers.
    pub fn new_open(driver: D) -> crate::Result<Self> {
        let mut read = Self::new(driver);
        read.open()?;
        Ok(read)
    }

    /// The underlying driver, mirroring `ioReadDriver()`.
    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// Mutable access to the underlying driver.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Assert the object is open and not closed (mirrors upstream `ASSERT` state checks).
    fn assert_open(&self) {
        assert!(
            self.opened && !self.closed,
            "assertion 'opened && !closed' failed"
        );
    }

    /// Allocate the internal output buffer if it has not been allocated yet.
    fn ensure_output(&mut self) {
        if self.output.is_none() {
            self.output = Some(Buffer::new(io_buffer_size()));
        }
    }
}

impl<D: IoReadDriver> IoRead for Read<D> {
    fn open(&mut self) -> crate::Result<bool> {
        assert!(
            !self.opened && !self.closed,
            "assertion 'opened && !closed' failed"
        );
        let result = self.driver.open()?;
        if result {
            self.opened = true;
        }
        Ok(result)
    }

    fn is_blocking(&self) -> bool {
        self.driver.is_blocking()
    }

    fn eof(&self) -> bool {
        self.assert_open();
        self.eof_all
    }

    fn fd(&self) -> Option<i32> {
        self.driver.fd()
    }

    fn ready(&mut self, error: bool) -> crate::Result<bool> {
        self.driver.ready(error)
    }

    fn read(&mut self, buffer: &mut Buffer) -> crate::Result<usize> {
        self.assert_open();

        let output_remains = buffer.remains();

        // Copy any already-buffered data out of the internal output buffer first.
        if let Some(output) = &self.output {
            let output_internal_remains = output.used() - self.output_pos;

            if output_internal_remains > 0 && buffer.remains() > 0 {
                let size = output_internal_remains.min(buffer.remains());
                let data = output.bytes()[self.output_pos..self.output_pos + size].to_vec();
                let _ = buffer.append(&data);
                self.output_pos += size;
            }
        }

        read_internal(
            &mut self.driver,
            &mut self.input,
            &mut self.input_pos,
            &mut self.input_same,
            &mut self.eof_all,
            buffer,
            true,
        )?;

        Ok(output_remains - buffer.remains())
    }

    fn read_small(&mut self, buffer: &mut Buffer) -> crate::Result<usize> {
        self.assert_open();
        self.ensure_output();

        let output_remains = buffer.remains();

        loop {
            // Copy any buffered data out of the internal output buffer.
            let output_internal_remains = {
                let output = self.output.as_ref().unwrap();
                output.used() - self.output_pos
            };

            if output_internal_remains > 0 && buffer.remains() > 0 {
                let size = output_internal_remains.min(buffer.remains());
                let data = {
                    let output = self.output.as_ref().unwrap();
                    output.bytes()[self.output_pos..self.output_pos + size].to_vec()
                };
                let _ = buffer.append(&data);
                self.output_pos += size;
            }

            if !buffer.is_full() {
                let output_size = self.output.as_ref().unwrap().size();

                // Read directly into the external buffer when it has enough space.
                if buffer.remains() >= output_size {
                    read_internal(
                        &mut self.driver,
                        &mut self.input,
                        &mut self.input_pos,
                        &mut self.input_same,
                        &mut self.eof_all,
                        buffer,
                        true,
                    )?;
                }
                // Else read into the internal output buffer (which is cleared first because all
                // of its data was copied above) and loop to copy out of it.
                else {
                    let output = self.output.as_mut().unwrap();
                    output.set_used(0);
                    self.output_pos = 0;

                    read_internal(
                        &mut self.driver,
                        &mut self.input,
                        &mut self.input_pos,
                        &mut self.input_same,
                        &mut self.eof_all,
                        output,
                        false,
                    )?;
                }
            }

            if buffer.is_full() || self.eof() {
                break;
            }
        }

        Ok(output_remains - buffer.remains())
    }

    fn read_line(&mut self, allow_eof: bool) -> crate::Result<String> {
        self.assert_open();
        self.ensure_output();

        let result: String;

        loop {
            // Look for a linefeed in the unread part of the internal output buffer.
            let (output_internal_remains, result_end) = {
                let output = self.output.as_ref().unwrap();

                let remains = output.used() - self.output_pos;

                if remains > 0 {
                    let unread = &output.bytes()[self.output_pos..output.used()];
                    match unread.iter().position(|&byte| byte == b'\n') {
                        Some(rel) => {
                            let end = self.output_pos + rel;
                            let line =
                                String::from_utf8_lossy(&output.bytes()[self.output_pos..end])
                                    .into_owned();
                            (remains, Some((line, end)))
                        }
                        None => (remains, None),
                    }
                } else {
                    (0, None)
                }
            };

            if let Some((line, end)) = result_end {
                self.output_pos = end + 1;
                result = line;
                break;
            }

            // No linefeed found -- compact the unread bytes to the front of the buffer and
            // drop the consumed bytes (upstream `memmove` + `bufUsedSet`).
            if output_internal_remains > 0 {
                let unread = {
                    let output = self.output.as_ref().unwrap();
                    output.bytes()[self.output_pos..output.used()].to_vec()
                };
                let output = self.output.as_mut().unwrap();
                output.set_used(0);
                let _ = output.append(&unread);
            } else {
                self.output.as_mut().unwrap().set_used(0);
            }
            self.output_pos = 0;

            // A line that fills the entire buffer cannot contain a linefeed after all.
            if self.output.as_ref().unwrap().is_full() {
                let used = self.output.as_ref().unwrap().used();
                return Err(crate::io::unable_to_find_line_error(used));
            }

            if self.eof() {
                if allow_eof {
                    let line = {
                        let output = self.output.as_ref().unwrap();
                        String::from_utf8_lossy(output.bytes()).into_owned()
                    };
                    result = line;
                    break;
                }

                return Err(Error::throw(
                    error_type(FILE_READ),
                    "unexpected eof while reading line",
                ));
            }

            read_internal(
                &mut self.driver,
                &mut self.input,
                &mut self.input_pos,
                &mut self.input_same,
                &mut self.eof_all,
                self.output.as_mut().unwrap(),
                false,
            )?;
        }

        Ok(result)
    }

    fn read_var_int_u64(&mut self) -> crate::Result<u64> {
        self.assert_open();
        self.ensure_output();

        let output = self.output.as_mut().unwrap();
        let mut result: u64 = 0;

        for buffer_idx in 0..CVT_VARINT128_BUFFER_SIZE {
            // Read more data if the internal buffer is drained.
            if output.used() - self.output_pos == 0 {
                output.set_used(0);
                self.output_pos = 0;

                read_internal(
                    &mut self.driver,
                    &mut self.input,
                    &mut self.input_pos,
                    &mut self.input_same,
                    &mut self.eof_all,
                    output,
                    false,
                )?;

                if output.is_empty() {
                    return Err(Error::throw(error_type(FILE_READ), "unexpected eof"));
                }
            }

            let byte = output.bytes()[self.output_pos];
            self.output_pos += 1;

            result |= u64::from(byte & 0x7f) << (7 * buffer_idx);

            if byte < 0x80 {
                return Ok(result);
            }
        }

        Err(Error::throw(
            error_type(crate_error::name::FORMAT),
            "unterminated base-128 integer",
        ))
    }

    fn flush(&mut self, error_on_bytes: bool) -> crate::Result<u64> {
        self.assert_open();

        let mut result: u64 = 0;

        if !self.eof_all {
            let mut buffer = Buffer::new(io_buffer_size());

            loop {
                result += self.read(&mut buffer)? as u64;
                buffer.set_used(0);

                if self.eof_all {
                    break;
                }
            }
        }

        if result != 0 && error_on_bytes {
            return Err(Error::throw(
                error_type(FILE_READ),
                format!("expected EOF but flushed {result} byte(s)"),
            ));
        }

        Ok(result)
    }

    fn close(&mut self) -> crate::Result<()> {
        self.assert_open();
        self.driver.close()?;
        self.closed = true;
        Ok(())
    }
}

/// Copy from `input` (at `input_pos`) into `buffer` up to `buffer.remains()` bytes.
///
/// This is the implicit copy filter of round 5: if the output cannot hold all of the input,
/// the rest is kept (`input_same`) for the next call.
fn process_input(
    input: &mut Buffer,
    input_pos: &mut usize,
    input_same: &mut bool,
    buffer: &mut Buffer,
) {
    let copy_size = (input.used() - *input_pos).min(buffer.remains());

    if copy_size > 0 {
        let data = input.bytes()[*input_pos..*input_pos + copy_size].to_vec();
        let _ = buffer.append(&data);
        *input_pos += copy_size;
    }

    if *input_pos == input.used() {
        *input_same = false;
        *input_pos = 0;
    } else {
        *input_same = true;
    }
}

/// The core read loop, upstream `ioReadInternal()`.
///
/// Arguments are split out so callers can target either the external buffer or the internal
/// output buffer without borrow conflicts. `block` mirrors the upstream parameter: when
/// false the loop stops as soon as any data was produced (read_small/read_line use this).
fn read_internal<D: IoReadDriver>(
    driver: &mut D,
    input: &mut Option<Buffer>,
    input_pos: &mut usize,
    input_same: &mut bool,
    eof_all: &mut bool,
    buffer: &mut Buffer,
    block: bool,
) -> crate::Result<()> {
    let buffer_used_begin = buffer.used();

    while !*eof_all && buffer.remains() > 0 {
        // Extension point (round 5 filters): if `ioFilterGroupInputSame()` is true,
        // `ioFilterGroupProcess(group, input, buffer)` reprocesses the retained input.
        if *input_same {
            process_input(input.as_mut().unwrap(), input_pos, input_same, buffer);
        }
        // Else accept new input from the driver.
        else {
            let mut set_input_none = false;

            if let Some(input) = input.as_mut() {
                if !driver.eof() {
                    input.set_used(0);

                    // Extension point (round 5 filters): this is the `ioReadInterface.read()`
                    // call with upstream's `bufLimitSet` optimization for blocking reads.
                    if driver.is_blocking() && input.remains() > buffer.remains() {
                        let original_size = input.size();
                        input.shrink(buffer.remains());
                        driver.read(input, block)?;
                        if input.size() < original_size {
                            input.shrink(original_size);
                        }
                    } else {
                        driver.read(input, block)?;
                    }
                } else {
                    set_input_none = true;
                }
            }

            if set_input_none {
                *input = None;
            }

            // Extension point (round 5 filters): `ioFilterGroupProcess(group, input, buffer)`.
            // With the copy filter, an empty input is skipped (`!bufEmpty(input)` guard) and a
            // NULL input flush is a no-op because the copy filter is done.
            if let Some(input) = input.as_mut() {
                if !input.is_empty() {
                    process_input(input, input_pos, input_same, buffer);
                }
            }
        }

        // Stop if not blocking -- we don't need to fill the buffer as long as we got some data.
        if !block && buffer.used() > buffer_used_begin {
            break;
        }

        *eof_all = driver.eof() && !*input_same;
    }

    Ok(())
}
