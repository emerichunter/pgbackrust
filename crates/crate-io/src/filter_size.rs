//! Size filter — port of `src/common/io/filter/size.c`.
//!
//! Counts every byte that passes through and returns the total as a pack result
//! (`pckWriteU64P`, one u64 field). Upstream uses it to report bytes read/written and to verify
//! that a filter chain saw the expected amount of data.

use crate_pack::{PackWrite, WriteParam};
use crate_types::Buffer;

use crate::filter::{Filter, SIZE_FILTER_TYPE};

/// Counts the bytes that pass through an In filter chain.
#[derive(Debug, Default)]
pub struct SizeFilter {
    /// Total bytes seen so far.
    size: u64,
}

impl SizeFilter {
    /// Create a size filter, mirroring `ioSizeNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes counted so far.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }
}

impl Filter for SizeFilter {
    fn filter_type(&self) -> u64 {
        SIZE_FILTER_TYPE
    }

    fn produces_output(&self) -> bool {
        false
    }

    fn process_in(&mut self, input: &Buffer) {
        self.size += input.used() as u64;
    }

    fn result(&mut self) -> Option<Vec<u8>> {
        let mut writer = PackWrite::new(16);
        writer
            .write_u64(self.size, WriteParam::Default)
            .expect("u64 field");
        writer.write_end().expect("pack end");
        Some(writer.result().to_vec())
    }
}
