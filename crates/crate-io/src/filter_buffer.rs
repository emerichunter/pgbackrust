//! Buffer (copy) filter — port of `src/common/io/filter/buffer.c`.
//!
//! The identity filter. Upstream uses it to bridge buffers of unequal size: whatever does not fit
//! in the output stays inside the filter and is emitted on the next call, which is what
//! `ioBufferInputSame()` reports.
//!
//! It is also the filter a driver uses when no filters are configured, so its behaviour is the
//! baseline for the chain.

use crate_types::Buffer;

use crate::filter::{BUFFER_FILTER_TYPE, Filter};

/// Identity filter that buffers bytes between unequal input and output sizes.
#[derive(Debug, Default)]
pub struct BufferFilter {
    /// Bytes accepted from the input but not yet emitted.
    pending: Vec<u8>,
}

impl BufferFilter {
    /// Create a buffer filter, mirroring `ioBufferNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes held back because the last output buffer was too small.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

impl Filter for BufferFilter {
    fn filter_type(&self) -> u64 {
        BUFFER_FILTER_TYPE
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        // Emit whatever was held back before accepting new input (upstream ioBufferProcess).
        // `Buffer::append` grows past capacity, so clamp explicitly: an over-full output buffer
        // is exactly the condition `inputSame` exists to report.
        if !self.pending.is_empty() {
            let take = output.remains().min(self.pending.len());
            if take > 0 {
                let _ = output.append(&self.pending[..take]);
                self.pending.drain(..take);
            }
        }

        if let Some(input) = input {
            let bytes = input.bytes();
            let take = output.remains().min(bytes.len());
            if take > 0 {
                let _ = output.append(&bytes[..take]);
            }
            if take < bytes.len() {
                self.pending.extend_from_slice(&bytes[take..]);
            }
        }
    }

    fn input_same(&self) -> bool {
        !self.pending.is_empty()
    }
}
