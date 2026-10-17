//! In-memory write driver to a [`Buffer`], upstream `src/common/io/bufferWrite.c`.
//!
//! `ioBufferWrite*` of upstream is a driver: it appends written bytes to a caller-owned
//! target buffer and attaches to a [`crate::write::Write`].

use crate::Buffer;
use crate::write::{IoWriteDriver, Write};

/// A write driver that appends to a caller-owned [`Buffer`].
#[derive(Debug)]
pub struct BufferWrite<'a> {
    sink: &'a mut Buffer,
}

impl<'a> BufferWrite<'a> {
    /// Create a driver writing into `sink`. Mirrors upstream `ioBufferWriteNew()`.
    pub fn new(sink: &'a mut Buffer) -> Self {
        Self { sink }
    }

    /// Create an unopened [`Write`] object over this driver. Mirrors `ioBufferWriteNew()`.
    pub fn write_object(sink: &'a mut Buffer) -> Write<Self> {
        Write::new(Self::new(sink))
    }

    /// Create an open [`Write`] object over this driver. Mirrors `ioBufferWriteNewOpen()`.
    pub fn new_open(sink: &'a mut Buffer) -> crate::Result<Write<Self>> {
        Write::new_open(Self::new(sink))
    }
}

impl IoWriteDriver for BufferWrite<'_> {
    fn write(&mut self, buffer: &Buffer) -> crate::Result<()> {
        let _ = self.sink.append(buffer.bytes());
        Ok(())
    }
}
