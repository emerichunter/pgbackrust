//! Compression filters — port of `src/common/compress`.
//!
//! Four formats, each with a compressing and a decompressing filter:
//!
//! | type | upstream | level range | default | container |
//! | --- | --- | --- | --- | --- |
//! | gz | `gz/compress.c` | -1..9 | 6 | gzip wrapper, or raw deflate when `raw` |
//! | bz2 | `bz2/compress.c` | 1..9 | 9 | bzip2 stream |
//! | lz4 | `lz4/compress.c` | -5..12 | 1 | LZ4 frame |
//! | zst | `zst/compress.c` | -7..22 | 3 | zstd frame |
//!
//! ## Compatibility
//!
//! Compressed bytes do **not** need to match upstream byte for byte: block checksums are
//! computed over the raw block before compression (`blockIncr.c:125`), so nothing stored in the
//! repository hashes compressed output. What must match exactly is the wire surface — the filter
//! type StringIds and the parameter packs produced by [`compress_param_list`] and
//! [`decompress_param_list`] — plus the ability of each side to decompress the other's stream.
//! That interop is tested against the real `gzip`, `bzip2` and `zstd` CLIs.
//!
//! ## Streaming
//!
//! Every decompression filter drains its codec output buffer on each process call
//! ([`OutputPump::take`]), mirroring the compression filters, so a restore holds only one input
//! chunk's worth of decoded output rather than the whole relation. This fix is complete for gz,
//! bz2 and zst.
//!
//! lz4 is the remaining gap: `lzzzz`'s streaming decoders (`WriteDecompressor`, `ReadDecompressor`,
//! `BufReadDecompressor`) share an 8 KiB internal output buffer and cannot decode the independent
//! blocks this port writes (the reference binary writes linked blocks, but it must also be able to
//! read ours, and we must read both). `DecompressionContext`, which would let us grow the output
//! buffer exactly as `decompress_to_vec` does, is private to `lzzzz`. The lz4 filter therefore
//! still retains the compressed frame and decodes it at flush, in both directions bounded only by
//! the relation's compressed size.

pub mod bz2;
pub mod gz;
pub mod lz4;
pub mod zst;

use crate_error::{Error, Result, error_type_by_name};
use crate_pack::{PackWrite, WriteParam};

use crate::filter::Filter;

/// `compressTypeNone` — `STRID5("none", 0x2b9ee0)`.
pub const COMPRESS_TYPE_NONE: u64 = 0x2b9ee0;
/// `compressTypeGz` — `STRID5("gz", 0x3470)`.
pub const COMPRESS_TYPE_GZ: u64 = 0x3470;
/// `compressTypeBz2` — `STRID5("bz2", 0x73420)`.
pub const COMPRESS_TYPE_BZ2: u64 = 0x73420;
/// `compressTypeLz4` — `STRID6("lz4", 0x2068c1)`.
pub const COMPRESS_TYPE_LZ4: u64 = 0x2068c1;
/// `compressTypeZst` — `STRID5("zst", 0x527a0)`.
pub const COMPRESS_TYPE_ZST: u64 = 0x527a0;

/// A compression type, mirroring upstream's `CompressType` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressType {
    /// No compression.
    None,
    /// gzip.
    Gz,
    /// bzip2.
    Bz2,
    /// LZ4 frame.
    Lz4,
    /// zstd.
    Zst,
}

impl CompressType {
    /// The type's StringId.
    #[must_use]
    pub const fn id(self) -> u64 {
        match self {
            Self::None => COMPRESS_TYPE_NONE,
            Self::Gz => COMPRESS_TYPE_GZ,
            Self::Bz2 => COMPRESS_TYPE_BZ2,
            Self::Lz4 => COMPRESS_TYPE_LZ4,
            Self::Zst => COMPRESS_TYPE_ZST,
        }
    }

    /// Resolve a StringId, mirroring `compressTypeEnum()`.
    #[must_use]
    pub fn from_id(id: u64) -> Option<Self> {
        match id {
            COMPRESS_TYPE_NONE => Some(Self::None),
            COMPRESS_TYPE_GZ => Some(Self::Gz),
            COMPRESS_TYPE_BZ2 => Some(Self::Bz2),
            COMPRESS_TYPE_LZ4 => Some(Self::Lz4),
            COMPRESS_TYPE_ZST => Some(Self::Zst),
            _ => None,
        }
    }

    /// File extension including the dot (`BZ2_EXT` etc.).
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Gz => ".gz",
            Self::Bz2 => ".bz2",
            Self::Lz4 => ".lz4",
            Self::Zst => ".zst",
        }
    }

    /// Default level from `build/config.yaml`.
    #[must_use]
    pub const fn level_default(self) -> i32 {
        match self {
            Self::None => 0,
            Self::Gz => 6,
            Self::Bz2 => 9,
            Self::Lz4 => 1,
            Self::Zst => 3,
        }
    }

    /// Allowed level range (`*_COMPRESS_LEVEL_MIN` / `MAX`).
    #[must_use]
    pub const fn level_range(self) -> (i32, i32) {
        match self {
            Self::None | Self::Gz => (-1, 9),
            Self::Bz2 => (1, 9),
            Self::Lz4 => (-5, 12),
            Self::Zst => (-7, 22),
        }
    }

    /// Whether `level` is valid for this type.
    #[must_use]
    pub const fn level_ok(self, level: i32) -> bool {
        let (min, max) = self.level_range();
        level >= min && level <= max
    }

    /// Create a compressing filter, mirroring `compressHelperNew()`.
    ///
    /// # Errors
    /// CompressionError when the level is outside the type's range.
    pub fn compress_filter(self, level: i32, raw: bool) -> Result<Box<dyn Filter>> {
        if !self.level_ok(level) {
            let (min, max) = self.level_range();
            return Err(assert_error(&format!(
                "assertion 'level >= {min} && level <= {max}' failed: {level} is not a valid {self:?} level"
            )));
        }

        Ok(match self {
            Self::None => Box::new(crate::filter_buffer::BufferFilter::new()),
            Self::Gz => Box::new(gz::GzCompress::new(level, raw)?),
            Self::Bz2 => Box::new(bz2::Bz2Compress::new(level, raw)?),
            Self::Lz4 => Box::new(lz4::Lz4Compress::new(level, raw)?),
            Self::Zst => Box::new(zst::ZstCompress::new(level, raw)?),
        })
    }

    /// Create a decompressing filter, mirroring `decompressHelperNew()`.
    ///
    /// # Errors
    /// CompressionError when the type cannot be decompressed.
    pub fn decompress_filter(self, raw: bool) -> Result<Box<dyn Filter>> {
        Ok(match self {
            Self::None => Box::new(crate::filter_buffer::BufferFilter::new()),
            Self::Gz => Box::new(gz::GzDecompress::new(raw)),
            Self::Bz2 => Box::new(bz2::Bz2Decompress::new(raw)),
            Self::Lz4 => Box::new(lz4::Lz4Decompress::new(raw)),
            Self::Zst => Box::new(zst::ZstDecompress::new(raw)),
        })
    }
}

/// Build an `AssertError`, which is what upstream raises for a programming error.
///
/// `gzCompressNew` asserts the level range (`ASSERT(level >= GZ_COMPRESS_LEVEL_MIN && level <=
/// GZ_COMPRESS_LEVEL_MAX)`); there is no CompressionError type in `build/error.yaml`, so an
/// out-of-range level is an assertion, not a runtime error.
pub(crate) fn assert_error(message: &str) -> Error {
    let error_type = error_type_by_name("assert").expect("assert error type is registered");
    Error::throw(error_type, message)
}

/// Pack the compression parameters, mirroring `compressParamList(level, raw)`.
///
/// Field 1 is the level as i32, field 2 is the `raw` flag. This crosses the wire, so the field
/// order and types are a compatibility surface.
///
/// # Errors
/// Pack write errors.
pub fn compress_param_list(level: i32, raw: bool) -> Result<Vec<u8>> {
    let mut writer = PackWrite::new(16);
    writer.write_i32(level, WriteParam::Default)?;
    writer.write_bool(raw, WriteParam::Default)?;
    writer.write_end()?;
    Ok(writer.result().to_vec())
}

/// Pack the decompression parameters, mirroring `decompressParamList(raw)`.
///
/// # Errors
/// Pack write errors.
pub fn decompress_param_list(raw: bool) -> Result<Vec<u8>> {
    let mut writer = PackWrite::new(8);
    writer.write_bool(raw, WriteParam::Default)?;
    writer.write_end()?;
    Ok(writer.result().to_vec())
}

/// Collects bytes a codec has produced and moves them into the caller's buffer a slice at a time.
///
/// The crate codecs write into an internal `Vec<u8>`; this keeps our own copy of what has been
/// produced so far plus a read position, which is what makes streaming honest: when the caller's
/// buffer fills we hold the undelivered remainder and continue from `pos` next call.
///
/// The codec's own output buffer must be drained on every process call ([`OutputPump::take`]), or
/// the codec keeps the whole stream in memory until the file completes. Compression filters were
/// fixed to drain theirs; the decompression filters followed, so a restore holds at most one
/// input chunk's worth of decoded output instead of the entire relation.
#[derive(Debug, Default)]
pub(crate) struct OutputPump {
    out: Vec<u8>,
    pos: usize,
}

impl OutputPump {
    /// Move all newly produced output into the pump and clear the codec's output buffer.
    ///
    /// Codecs write into an owned `Vec` that would otherwise retain the entire stream. Taking it
    /// on every process call keeps only the bytes not yet delivered, so a streaming caller does
    /// not hold the whole file in memory.
    pub fn take(&mut self, produced: &mut Vec<u8>) {
        self.out.append(produced);
        produced.clear();
    }

    /// Move as much pending output as fits into `output`.
    pub fn emit(&mut self, output: &mut crate_types::Buffer) {
        let take = output.remains().min(self.out.len() - self.pos);
        if take > 0 {
            let _ = output.append(&self.out[self.pos..self.pos + take]);
            self.pos += take;
        }
    }

    /// Bytes still to be emitted.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.out.len() - self.pos
    }

    /// Drop already-emitted bytes so a long stream does not grow without bound.
    pub fn compact(&mut self) {
        if self.pos > 0 {
            self.out.drain(..self.pos);
            self.pos = 0;
        }
    }
}
