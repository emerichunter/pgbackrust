//! gzip filter — port of `src/common/compress/gz/{compress.c,decompress.c}`.
//!
//! Upstream calls `deflateInit2(level, Z_DEFLATED, (raw ? 0 : WANT_GZ) | WINDOW_BITS, 9,
//! Z_DEFAULT_STRATEGY)`, where `WINDOW_BITS = 15` and `WANT_GZ = 16`:
//!
//! - `raw = false` → windowBits 31 → **gzip wrapper** (`GZ_EXT` `.gz`)
//! - `raw = true`  → windowBits 15 → **zlib wrapper** (the block-incremental/bundle framing),
//!   which is what zlib calls the "zlib format": a two-byte zlib header and an adler-32 trailer
//!   around a deflate stream, *not* a no-wrapper deflate stream.
//!
//! Level `-1` means `Z_DEFAULT_COMPRESSION`, which zlib treats as 6.
//!
//! One parameter of that call is not honoured here: `flate2::Compression` carries only the level,
//! so the `memLevel = 9` in the reference's `deflateInit2` is not expressible through flate2 and the
//! zlib-rs backend stays at its `DEF_MEM_LEVEL` (8). Closing it would promote `zlib-rs` from
//! flate2's internal backend to a direct dependency, which the dependency rules forbid; and the gap
//! is measured to be ~0.26% of the output size, not the engine-level difference between zlib-rs and
//! zlib (see `docs/BENCHMARKS.md`, 2027-01-01). Recorded so the known difference stays visible.

use std::io::Write as _;

use crate_types::Buffer;

use super::{CompressType, OutputPump, compress_param_list, decompress_param_list};
use crate::filter::Filter;

/// `STRID5("gz-cmp", 0x20d1ef470)`.
pub const GZ_COMPRESS_FILTER_TYPE: u64 = 0x20d1ef470;
/// `STRID5("gz-dcmp", 0x41a326f470)`.
pub const GZ_DECOMPRESS_FILTER_TYPE: u64 = 0x41a326f470;

/// zlib's "use the default level" sentinel (`Z_DEFAULT_COMPRESSION`).
const LEVEL_DEFAULT: i32 = -1;

fn level_to_compression(level: i32) -> flate2::Compression {
    if level == LEVEL_DEFAULT {
        flate2::Compression::new(6)
    } else {
        flate2::Compression::new(level as u32)
    }
}

enum Encoder {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Zlib(flate2::write::ZlibEncoder<Vec<u8>>),
}

impl Encoder {
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Gzip(enc) => enc.write_all(data),
            Self::Zlib(enc) => enc.write_all(data),
        }
    }

    fn produced(&mut self) -> &mut Vec<u8> {
        match self {
            Self::Gzip(enc) => enc.get_mut(),
            Self::Zlib(enc) => enc.get_mut(),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            // Writing into a Vec cannot fail.
            Self::Gzip(enc) => enc.finish().expect("gzip finish into Vec"),
            Self::Zlib(enc) => enc.finish().expect("zlib finish into Vec"),
        }
    }
}

enum Decoder {
    Gzip(flate2::write::GzDecoder<Vec<u8>>),
    Zlib(flate2::write::ZlibDecoder<Vec<u8>>),
}

impl Decoder {
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Gzip(dec) => dec.write_all(data),
            Self::Zlib(dec) => dec.write_all(data),
        }
    }

    fn produced(&mut self) -> &mut Vec<u8> {
        match self {
            Self::Gzip(dec) => dec.get_mut(),
            Self::Zlib(dec) => dec.get_mut(),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Gzip(dec) => dec.finish().expect("gzip decoder finish"),
            Self::Zlib(dec) => dec.finish().expect("zlib decoder finish"),
        }
    }
}

/// gzip compressing filter.
#[derive(Debug)]
pub struct GzCompress {
    encoder: Option<Encoder>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl GzCompress {
    /// Create a compressing filter (`gzCompressNew(level, raw)`).
    ///
    /// # Errors
    /// CompressionError when the parameter pack cannot be built.
    pub fn new(level: i32, raw: bool) -> crate::Result<Self> {
        let compression = level_to_compression(level);
        let encoder = if raw {
            Encoder::Zlib(flate2::write::ZlibEncoder::new(Vec::new(), compression))
        } else {
            Encoder::Gzip(flate2::write::GzEncoder::new(Vec::new(), compression))
        };

        Ok(Self {
            encoder: Some(encoder),
            pump: OutputPump::default(),
            param: compress_param_list(level, raw)?,
            finished: false,
        })
    }
}

impl std::fmt::Debug for Encoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Gzip(_) => "GzipEncoder",
            Self::Zlib(_) => "ZlibEncoder",
        })
    }
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Gzip(_) => "GzipDecoder",
            Self::Zlib(_) => "ZlibDecoder",
        })
    }
}

impl Filter for GzCompress {
    fn filter_type(&self) -> u64 {
        GZ_COMPRESS_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param)
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        match input {
            Some(input) => {
                let encoder = self.encoder.as_mut().expect("encoder open");
                encoder
                    .write(input.bytes())
                    .expect("in-memory compression cannot fail");
                let produced = encoder.produced();
                self.pump.take(produced);
            }
            None if !self.finished => {
                let encoder = self.encoder.take().expect("encoder open");
                let mut produced = encoder.finish();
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

/// gzip decompressing filter.
#[derive(Debug)]
pub struct GzDecompress {
    decoder: Option<Decoder>,
    pump: OutputPump,
    param: Vec<u8>,
    finished: bool,
}

impl GzDecompress {
    /// Create a decompressing filter (`gzDecompressNew(raw)`). Infallible in upstream too.
    #[must_use]
    pub fn new(raw: bool) -> Self {
        let decoder = if raw {
            Decoder::Zlib(flate2::write::ZlibDecoder::new(Vec::new()))
        } else {
            Decoder::Gzip(flate2::write::GzDecoder::new(Vec::new()))
        };

        Self {
            decoder: Some(decoder),
            pump: OutputPump::default(),
            param: decompress_param_list(raw).expect("bool pack"),
            finished: false,
        }
    }

    /// Bytes still held inside the codec's own output buffer.
    ///
    /// The streaming contract is that this stays at zero once a process call has drained the
    /// codec: the decoder's `Vec` is emptied into the pump on every call. It exists so a test can
    /// prove decompression does not accumulate the whole stream.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        match &self.decoder {
            Some(Decoder::Gzip(dec)) => dec.get_ref().len(),
            Some(Decoder::Zlib(dec)) => dec.get_ref().len(),
            None => 0,
        }
    }
}

impl Filter for GzDecompress {
    fn filter_type(&self) -> u64 {
        GZ_DECOMPRESS_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param)
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        match input {
            Some(input) => {
                let decoder = self.decoder.as_mut().expect("decoder open");
                decoder
                    .write(input.bytes())
                    .expect("in-memory decompression cannot fail");
                let produced = decoder.produced();
                self.pump.take(produced);
            }
            None if !self.finished => {
                let decoder = self.decoder.take().expect("decoder open");
                let mut produced = decoder.finish();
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

/// The compression type these filters serve.
pub const COMPRESS_TYPE: CompressType = CompressType::Gz;
