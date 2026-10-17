//! IO filter framework — port of `src/common/io/filter/filter.c` and `filter.intern.h`.
//!
//! A filter sits between a read or write driver and the caller. Upstream defines two shapes:
//!
//! - **In** filters consume input and produce only a *result* (the size filter, a hash). They do
//!   not modify the bytes that pass through.
//! - **InOut** filters consume input and produce *output* (compression, encryption, copy).
//!
//! Each filter carries a StringId type and an optional pack-encoded parameter list. Both travel
//! across the wire inside protocol messages, so the encoding is a compatibility surface:
//! [`crate::filter_group::FilterGroup::param_all`] must produce the same field sequence as
//! `ioFilterGroupParamAll()`.
//!
//! ## Rust shape vs the C shape
//!
//! Upstream aliases buffers — each filter's `input` is a pointer to the previous filter's
//! `output` — and `inputSame` means "call me again with the same input, the output buffer was
//! too small". That pointer graph is not expressible in safe Rust, so the group keeps owned
//! buffers per stage and surfaces undelivered bytes as pending output the caller drains. The
//! observable contract is the same; the aliasing is a C implementation detail.

use crate_types::Buffer;

/// Total bytes counted by the size filter — `STRID5("size", 0x2e9330)`.
pub const SIZE_FILTER_TYPE: u64 = 0x2e9330;
/// Discards everything — `STRID5("sink", 0x5b9330)`.
pub const SINK_FILTER_TYPE: u64 = 0x5b9330;
/// Identity/copy filter — `STRID5("buffer", 0x24531aa20)`.
pub const BUFFER_FILTER_TYPE: u64 = 0x24531aa20;

/// A filter, mirroring `IoFilterInterface`.
///
/// Implementors override only the callbacks they need; the defaults reproduce upstream's
/// "not implemented" semantics.
pub trait Filter: std::fmt::Debug {
    /// The filter's StringId type.
    fn filter_type(&self) -> u64;

    /// Pack-encoded parameter list, or `None` when the filter takes no parameters.
    ///
    /// Upstream stores a `Pack *paramList`; the bytes are already fully encoded and are written
    /// into the group parameter pack verbatim.
    fn param_list(&self) -> Option<&[u8]> {
        None
    }

    /// Whether the filter produces output (`true`) or only a result (`false`).
    fn produces_output(&self) -> bool {
        true
    }

    /// Whether the filter still needs the same input again.
    fn input_same(&self) -> bool {
        false
    }

    /// Whether all buffered data has been flushed.
    ///
    /// Upstream's default when the callback is absent is `!inputSame` (`filter.intern.h:27-31`).
    fn done(&self) -> bool {
        !self.input_same()
    }

    /// Process input without producing output (In filters).
    ///
    /// # Panics
    /// The default panics: an In filter must override it.
    fn process_in(&mut self, _input: &Buffer) {
        panic!("filter {:#x} has no process_in", self.filter_type());
    }

    /// Process input, appending output (InOut filters).
    ///
    /// `input` is `None` while flushing, after the driver has been fully read.
    ///
    /// # Panics
    /// The default panics: an InOut filter must override it.
    fn process_in_out(&mut self, _input: Option<&Buffer>, _output: &mut Buffer) {
        panic!("filter {:#x} has no process_in_out", self.filter_type());
    }

    /// The filter result, pack-encoded, or `None` when the filter produces no result.
    fn result(&mut self) -> Option<Vec<u8>> {
        None
    }
}
