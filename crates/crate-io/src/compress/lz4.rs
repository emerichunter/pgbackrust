//! LZ4 filter — port of `src/common/compress/lz4/{compress.c,decompress.c}`.
//!
//! Upstream uses the LZ4 **frame** API (`LZ4F_compressFrame` / `LZ4F_decompress`), so the output
//! is a standard LZ4 frame, not a bare block.
//!
//! ## Gaps
//!
//! - Compression **level is ignored**: `lz4_flex` exposes no level control. The range -5..12 is
//!   validated and the parameter is carried on the wire, but the encoder always uses its default.
//! - Decompression **buffers**: `lz4_flex`'s frame decoder is read-side only, so compressed input
//!   is accumulated and decoded on flush instead of streaming.

use std::io::{Read as _, Write as _};

use crate_types::Buffer;

use super::{OutputPump, compress_param_list, decompress_param_list};
use crate::filter::Filter;

/// `STRID6("lz4-cmp", 0x103436e068c1)`.
pub const LZ4_COMPRESS_FILTER_TYPE: u64 = 0x103436e068c1;
/// `STRID6("lz4-dcmp", 0x40d0c46e068c1)`.
pub const LZ4_DECOMPRESS_FILTER_TYPE: u64 = 0x40d0c46e068c1;

/// LZ4 compressing filter.
#[derive(Debug)]
pub struct Lz4Compress {
    encoder: Option<lz4_flex::frame::FrameEncoder<Vec<u8>>>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl Lz4Compress {
    /// Create a compressing filter (`lz4CompressNew(level, raw)`).
    ///
    /// # Errors
    /// CompressionError when the parameter pack cannot be built.
    pub fn new(level: i32, raw: bool) -> crate::Result<Self> {
        Ok(Self {
            encoder: Some(lz4_flex::frame::FrameEncoder::new(Vec::new())),
            pump: OutputPump::default(),
            param: compress_param_list(level, raw)?,
            finished: false,
        })
    }
}

impl Filter for Lz4Compress {
    fn filter_type(&self) -> u64 {
        LZ4_COMPRESS_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param)
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        match input {
            Some(input) => {
                let encoder = self.encoder.as_mut().expect("encoder open");
                encoder
                    .write_all(input.bytes())
                    .expect("in-memory compression cannot fail");
                let produced = encoder.get_mut();
                self.pump.take(produced);
            }
            None if !self.finished => {
                let encoder = self.encoder.take().expect("encoder open");
                let mut produced = encoder.finish().expect("lz4 frame finish");
                self.pump.take(&mut produced);
                self.finished = true;
            }
            None => {}
        }

        self.pump.emit(output);
        if self.pump.remaining() == 0 {
            self.pump.compact();
        }
    }

    fn done(&self) -> bool {
        self.finished && self.pump.remaining() == 0
    }
}

/// LZ4 decompressing filter. Buffers the compressed stream, then decodes on flush.
#[derive(Debug)]
pub struct Lz4Decompress {
    input: Vec<u8>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl Lz4Decompress {
    /// Create a decompressing filter (`lz4DecompressNew(raw)`).
    #[must_use]
    pub fn new(raw: bool) -> Self {
        Self {
            input: Vec::new(),
            pump: OutputPump::default(),
            param: decompress_param_list(raw).expect("bool pack"),
            finished: false,
        }
    }
}

impl Filter for Lz4Decompress {
    fn filter_type(&self) -> u64 {
        LZ4_DECOMPRESS_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param)
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        match input {
            Some(input) => self.input.extend_from_slice(input.bytes()),
            None if !self.finished => {
                let mut decoder = lz4_flex::frame::FrameDecoder::new(self.input.as_slice());
                let mut decoded = Vec::new();
                decoder
                    .read_to_end(&mut decoded)
                    .expect("lz4 frame decode of buffered input");
                self.pump.sync(&decoded);
                self.finished = true;
            }
            None => {}
        }

        self.pump.emit(output);
        if self.pump.remaining() == 0 {
            self.pump.compact();
        }
    }

    fn done(&self) -> bool {
        self.finished && self.pump.remaining() == 0
    }
}
