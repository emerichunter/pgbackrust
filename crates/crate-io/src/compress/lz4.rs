//! LZ4 filter — port of `src/common/compress/lz4/{compress.c,decompress.c}`.
//!
//! Upstream uses the LZ4 **frame** API (`LZ4F_compressBegin` / `LZ4F_compressUpdate` /
//! `LZ4F_compressEnd` and `LZ4F_decompress`), so the output is a standard LZ4 frame, not a bare
//! block. The signed level range is -5..12; levels >= 3 select LZ4HC. Content checksum is enabled
//! unless `raw`.
//!
//! The encoder is `lzzzz`, a binding to the vendored liblz4, because no pure-Rust lz4 crate
//! exposes frame preferences with a signed level. Block mode (independent) and block size are the
//! values our previous encoder emitted: the size is selected from the first write exactly as
//! before, so swapping the codec does not change the block layout.
//!
//! Decompression retains the compressed frame and decodes it at flush via `decompress_to_vec`.
//! liblz4 reads every valid frame, including LZ4HC frames written by pgBackRest and frames written
//! by the previous `lz4_flex` encoder; this codec is the one stream gap noted in the `compress`
//! module docs.

use std::io::Write as _;

use lzzzz::lz4f::{BlockMode, BlockSize, ContentChecksum, PreferencesBuilder, WriteCompressor};

use crate_types::Buffer;

use super::{OutputPump, compress_param_list, decompress_param_list};
use crate::filter::Filter;

/// `STRID6("lz4-cmp", 0x103436e068c1)`.
pub const LZ4_COMPRESS_FILTER_TYPE: u64 = 0x103436e068c1;
/// `STRID6("lz4-dcmp", 0x40d0c46e068c1)`.
pub const LZ4_DECOMPRESS_FILTER_TYPE: u64 = 0x40d0c46e068c1;

/// Block size for the first write, matching the selection the previous encoder made.
fn block_size_for(first_write: usize) -> BlockSize {
    if first_write > 256 * 1024 {
        BlockSize::Max4MB
    } else if first_write > 64 * 1024 {
        BlockSize::Max256KB
    } else {
        BlockSize::Max64KB
    }
}

/// LZ4 compressing filter.
#[derive(Debug)]
pub struct Lz4Compress {
    encoder: Option<WriteCompressor<Vec<u8>>>,
    level: i32,
    raw: bool,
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
            encoder: None,
            level,
            raw,
            pump: OutputPump::default(),
            param: compress_param_list(level, raw)?,
            finished: false,
        })
    }

    /// Open the frame once the first non-empty input is known, so the block size matches the
    /// previous encoder's automatic choice.
    fn open(&mut self, first_write: usize) {
        if self.encoder.is_none() {
            let mut builder = PreferencesBuilder::new();
            builder
                .compression_level(self.level)
                .block_size(block_size_for(first_write))
                .block_mode(BlockMode::Independent)
                .content_checksum(if self.raw {
                    ContentChecksum::Disabled
                } else {
                    ContentChecksum::Enabled
                });
            self.encoder = Some(
                WriteCompressor::new(Vec::new(), builder.build())
                    .expect("lz4 compression context cannot fail"),
            );
        }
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
                let bytes = input.bytes();
                if self.encoder.is_none() && !bytes.is_empty() {
                    self.open(bytes.len());
                }
                if let Some(encoder) = self.encoder.as_mut() {
                    encoder
                        .write_all(bytes)
                        .expect("in-memory compression cannot fail");
                    let produced = encoder.get_mut();
                    self.pump.take(produced);
                }
            }
            None if !self.finished => {
                if self.encoder.is_none() {
                    self.open(0);
                }
                let encoder = self.encoder.take().expect("encoder open");
                let mut produced = encoder.into_inner();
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

/// LZ4 decompressing filter. Retains the compressed frame and decodes it at flush with
/// `lzzzz::lz4f::decompress_to_vec`.
///
/// This is the one codec that is not streamed: `lzzzz`'s streaming decoders share an 8 KiB
/// internal output buffer, which cannot decode the independent blocks this port writes
/// (see the `compress` module note). `decompress_to_vec` grows its destination to whatever the
/// largest block needs, so it is used here and the frame is buffered instead.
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

    /// Compressed bytes retained until the flush. This makes the lz4 streaming gap visible: the
    /// value grows with the relation's compressed size until the frame is decoded at flush.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.input.len()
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
                let mut decoded = Vec::new();
                lzzzz::lz4f::decompress_to_vec(self.input.as_slice(), &mut decoded)
                    .expect("lz4 frame decode of buffered input");
                self.pump.take(&mut decoded);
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
