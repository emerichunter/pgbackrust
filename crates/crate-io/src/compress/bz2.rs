//! bzip2 filter — port of `src/common/compress/bz2/{compress.c,decompress.c}`.
//!
//! Upstream calls `BZ2_bzCompressInit(&stream, level, 0, 0)`. The output is a standard bzip2
//! stream (`BZh` magic), levels 1..9, default 9.

use std::io::Write as _;

use crate_types::Buffer;

use super::{OutputPump, compress_param_list, decompress_param_list};
use crate::filter::Filter;

/// `STRID5("bz2-cmp", 0x41a3df3420)`.
pub const BZ2_COMPRESS_FILTER_TYPE: u64 = 0x41a3df3420;
/// `STRID5("bz2-dcmp", 0x83464df3420)`.
pub const BZ2_DECOMPRESS_FILTER_TYPE: u64 = 0x83464df3420;

/// bzip2 compressing filter.
pub struct Bz2Compress {
    encoder: Option<bzip2::write::BzEncoder<Vec<u8>>>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl Bz2Compress {
    /// Create a compressing filter (`bz2CompressNew(level, raw)`).
    ///
    /// # Errors
    /// CompressionError when the parameter pack cannot be built.
    pub fn new(level: i32, raw: bool) -> crate::Result<Self> {
        Ok(Self {
            encoder: Some(bzip2::write::BzEncoder::new(
                Vec::new(),
                bzip2::Compression::new(level as u32),
            )),
            pump: OutputPump::default(),
            param: compress_param_list(level, raw)?,
            finished: false,
        })
    }
}

impl std::fmt::Debug for Bz2Compress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bz2Compress")
            .field("finished", &self.finished)
            .finish()
    }
}

impl Filter for Bz2Compress {
    fn filter_type(&self) -> u64 {
        BZ2_COMPRESS_FILTER_TYPE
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
                let mut produced = encoder.finish().expect("bzip2 finish into Vec");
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

/// bzip2 decompressing filter.
pub struct Bz2Decompress {
    decoder: Option<bzip2::write::BzDecoder<Vec<u8>>>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl Bz2Decompress {
    /// Create a decompressing filter (`bz2DecompressNew(raw)`).
    #[must_use]
    pub fn new(raw: bool) -> Self {
        Self {
            decoder: Some(bzip2::write::BzDecoder::new(Vec::new())),
            pump: OutputPump::default(),
            param: decompress_param_list(raw).expect("bool pack"),
            finished: false,
        }
    }

    /// Bytes still held inside the codec's own output buffer (see
    /// [`super::gz::GzDecompress::buffered_len`] for the contract this exposes).
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.decoder
            .as_ref()
            .map(|decoder| decoder.get_ref().len())
            .unwrap_or(0)
    }
}

impl std::fmt::Debug for Bz2Decompress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bz2Decompress")
            .field("finished", &self.finished)
            .finish()
    }
}

impl Filter for Bz2Decompress {
    fn filter_type(&self) -> u64 {
        BZ2_DECOMPRESS_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param)
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        match input {
            Some(input) => {
                let decoder = self.decoder.as_mut().expect("decoder open");
                decoder
                    .write_all(input.bytes())
                    .expect("in-memory decompression cannot fail");
                let produced = decoder.get_mut();
                self.pump.take(produced);
            }
            None if !self.finished => {
                let mut decoder = self.decoder.take().expect("decoder open");
                let mut produced = decoder.finish().expect("bzip2 decoder finish");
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
