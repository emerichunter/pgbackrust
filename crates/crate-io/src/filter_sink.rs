//! Sink filter — port of `src/common/io/filter/sink.c`.
//!
//! Accepts input and discards it. Upstream uses it to drain a read object (for example to consume
//! the remainder of a stream so the protocol stays in sync) without keeping the data.

use crate_types::Buffer;

use crate::filter::{Filter, SINK_FILTER_TYPE};

/// Discards all input. InOut filter that produces nothing.
#[derive(Debug, Default)]
pub struct SinkFilter;

impl SinkFilter {
    /// Create a sink filter, mirroring `ioSinkNew()`.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Filter for SinkFilter {
    fn filter_type(&self) -> u64 {
        SINK_FILTER_TYPE
    }

    fn process_in_out(&mut self, _input: Option<&Buffer>, _output: &mut Buffer) {
        // Everything is discarded by design.
    }
}
