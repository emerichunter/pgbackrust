//! zstd filter — port of `src/common/compress/zst/{compress.c,decompress.c}`.
//!
//! Upstream drives `ZSTD_compressStream` / `ZSTD_endStream` over a `ZSTD_CStream`. The output is a
//! standard zstd frame, levels -7..22, default 3.

use std::io::Write as _;

use crate_types::Buffer;

use super::{OutputPump, assert_error, compress_param_list, decompress_param_list};
use crate::filter::Filter;

/// `STRID5("zst-cmp", 0x41a3dd27a0)`.
pub const ZST_COMPRESS_FILTER_TYPE: u64 = 0x41a3dd27a0;
/// `STRID5("zst-dcmp", 0x83464dd27a0)`.
pub const ZST_DECOMPRESS_FILTER_TYPE: u64 = 0x83464dd27a0;

/// zstd compressing filter.
pub struct ZstCompress {
    encoder: Option<zstd::stream::write::Encoder<'static, Vec<u8>>>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl std::fmt::Debug for ZstCompress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZstCompress")
            .field("finished", &self.finished)
            .finish()
    }
}

impl ZstCompress {
    /// Create a compressing filter (`zstCompressNew(level, raw)`).
    ///
    /// # Errors
    /// CompressionError when zstd rejects the level or the parameter pack cannot be built.
    pub fn new(level: i32, raw: bool) -> crate::Result<Self> {
        let encoder = zstd::stream::write::Encoder::new(Vec::new(), level)
            .map_err(|_| assert_error("unable to initialize zstd encoder"))?;

        Ok(Self {
            encoder: Some(encoder),
            pump: OutputPump::default(),
            param: compress_param_list(level, raw)?,
            finished: false,
        })
    }
}

impl Filter for ZstCompress {
    fn filter_type(&self) -> u64 {
        ZST_COMPRESS_FILTER_TYPE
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
                let mut produced = encoder.finish().expect("zstd finish into Vec");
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

/// zstd decompressing filter.
pub struct ZstDecompress {
    decoder: Option<zstd::stream::write::Decoder<'static, Vec<u8>>>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl std::fmt::Debug for ZstDecompress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZstDecompress")
            .field("finished", &self.finished)
            .finish()
    }
}

impl ZstDecompress {
    /// Create a decompressing filter (`zstDecompressNew(raw)`).
    #[must_use]
    pub fn new(raw: bool) -> Self {
        Self {
            decoder: zstd::stream::write::Decoder::new(Vec::new()).ok(),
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

impl Filter for ZstDecompress {
    fn filter_type(&self) -> u64 {
        ZST_DECOMPRESS_FILTER_TYPE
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
                // zstd's write decoder may hold a final block until flushed.
                let _ = decoder.flush();
                let produced = decoder.get_mut();
                self.pump.take(produced);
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
