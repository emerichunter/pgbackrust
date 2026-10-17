//! Read driver that returns at most N bytes then EOF, upstream `src/common/io/limitRead.c`.
//!
//! The limit driver wraps an inner [`Read`] (the object, not the driver, exactly like
//! upstream `ioLimitReadNew()`) and caps the total bytes handed out. It is non-blocking and
//! reports EOF as soon as the limit is reached, so the outer object stops reading even though
//! the inner stream still has data.

use crate::Buffer;
use crate::IoRead;
use crate::read::{IoReadDriver, Read};

/// A read driver that caps the total bytes read from an inner [`Read`].
#[derive(Debug)]
pub struct LimitRead<D: IoReadDriver> {
    inner: Read<D>,
    /// Total bytes the driver will hand out.
    limit: u64,
    /// Bytes handed out so far.
    current: u64,
}

impl<D: IoReadDriver> LimitRead<D> {
    /// Create a driver reading at most `limit` bytes from `inner`.
    ///
    /// `inner` must already be open (upstream leaves that to the caller; `open()` on this
    /// driver does not recurse into the inner read).
    pub fn new(inner: Read<D>, limit: u64) -> Self {
        Self {
            inner,
            limit,
            current: 0,
        }
    }

    /// Create an open [`Read`] object wrapping a limited inner read.
    pub fn new_open(inner: Read<D>, limit: u64) -> crate::Result<Read<Self>> {
        Read::new_open(Self::new(inner, limit))
    }
}

impl<D: IoReadDriver> IoReadDriver for LimitRead<D> {
    // Blocking is handled by the caller (the inner read's semantics).
    fn is_blocking(&self) -> bool {
        false
    }

    fn eof(&mut self) -> bool {
        self.limit == self.current
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate::Result<usize> {
        let result = if self.limit - self.current >= buffer.remains() as u64 {
            buffer.remains()
        } else {
            (self.limit - self.current) as usize
        };

        // Put a hard limit on how much the inner read can append and *keep it*. Upstream
        // (ioLimitRead) does `bufLimitSet(buffer, bufUsed(buffer) + result)` with no
        // `bufLimitClear`, so the shrunken size persists into the next call. Restoring the
        // original size would let a later call hand out more bytes than `result` allowed,
        // overcounting `current` and cutting the stream short before the limit was reached.
        buffer.shrink(buffer.used() + result);

        self.inner.read(buffer)?;

        self.current += result as u64;
        Ok(result)
    }
}
