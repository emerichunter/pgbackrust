//! In-memory read driver over a [`Buffer`], upstream `src/common/io/bufferRead.c`.
//!
//! `ioBufferRead*` of upstream is a driver: it consumes bytes from a caller-owned buffer and
//! attaches to a [`crate::read::Read`]. Both the raw driver ([`BufferRead`]) and the
//! convenience constructors (`ioBufferReadNew`/`ioBufferReadNewOpen` equivalents) are exposed.

use crate::Buffer;
use crate::read::{IoReadDriver, Read};

/// A read driver that drains a caller-owned [`Buffer`].
#[derive(Debug)]
pub struct BufferRead<'a> {
    source: &'a Buffer,
    /// Offset of the first unconsumed byte in `source`.
    position: usize,
    /// Set when all of `source` has been handed out.
    eof: bool,
}

impl<'a> BufferRead<'a> {
    /// Create a driver reading from `source`. Mirrors upstream `ioBufferReadNew()`.
    pub fn new(source: &'a Buffer) -> Self {
        Self {
            source,
            position: 0,
            eof: false,
        }
    }

    /// Create an unopened [`Read`] object over this driver. Mirrors `ioBufferReadNew()`.
    pub fn read_object(source: &'a Buffer) -> Read<Self> {
        Read::new(Self::new(source))
    }

    /// Create an open [`Read`] object over this driver. Mirrors `ioBufferReadNewOpen()`.
    pub fn new_open(source: &'a Buffer) -> crate::Result<Read<Self>> {
        Read::new_open(Self::new(source))
    }
}

impl IoReadDriver for BufferRead<'_> {
    // Buffer reads never block -- the whole source is in memory.
    fn is_blocking(&self) -> bool {
        false
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate::Result<usize> {
        let mut actual_bytes = 0;

        if !self.eof {
            actual_bytes = self.source.used() - self.position;

            if actual_bytes > buffer.remains() {
                actual_bytes = buffer.remains();
            } else {
                self.eof = true;
            }

            let bytes = self.source.bytes()[self.position..self.position + actual_bytes].to_vec();
            let _ = buffer.append(&bytes);

            self.position += actual_bytes;
        }

        Ok(actual_bytes)
    }
}
