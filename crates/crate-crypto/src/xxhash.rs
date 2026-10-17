//! xxHash — port of `src/common/crypto/xxhash.c`.
//!
//! Upstream uses **XXH3 128-bit** (`XXH3_128bits_update` / `XXH3_128bits_digest`,
//! `xxhash.c:71,97`) and emits the `XXH128_canonical_t` form, which is the digest in
//! big-endian byte order. The output is then truncated to the size the caller asked for, which
//! is the `size` argument of `xxHashNew()`: with size 5 the result is the first five bytes of
//! the canonical 16, as `cryptoTest.c:499-500` shows.
//!
//! ## Test vectors (upstream `cryptoTest.c:496-500`)
//!
//! - size 16, input `12345\n`: `1a3e11127b8856b804f0f99dc9fa4b56`
//! - size 5, input `12345\n`: `1a3e11127b`
//! - size 5, input ``: `99aa06d301`

use crate_types::Buffer;
use xxhash_rust::xxh3::Xxh3;

/// `XX_HASH_FILTER_TYPE` — `STRID5("xxhash", 0x1130a3180)`.
pub const XX_HASH_FILTER_TYPE: u64 = 0x1130a3180;

/// Maximum digest size (the canonical XXH3 128-bit output).
pub const XX_HASH_SIZE_MAX: usize = 16;

/// Default digest size upstream uses for backup checksums.
pub const XX_HASH_SIZE_DEFAULT: usize = XX_HASH_SIZE_MAX;

/// Streaming XXH3-128 hash with a fixed output size.
pub struct XxHash {
    hasher: Xxh3,
    size: usize,
}

impl XxHash {
    /// Start a hash whose output is `size` bytes (`xxHashNew(size)`).
    ///
    /// # Panics
    /// When `size` is 0 or greater than [`XX_HASH_SIZE_MAX`]: upstream asserts the same range
    /// in `xxHashNew`.
    #[must_use]
    pub fn new(size: usize) -> Self {
        assert!(
            size > 0 && size <= XX_HASH_SIZE_MAX,
            "xxhash size must be between 1 and {XX_HASH_SIZE_MAX}"
        );

        Self {
            hasher: Xxh3::new(),
            size,
        }
    }

    /// Feed data.
    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Finish and return the truncated canonical digest.
    #[must_use]
    pub fn result(&self) -> Buffer {
        // Canonical form is big-endian (XXH128_canonicalFromHash).
        let canonical = self.hasher.digest128().to_be_bytes();
        Buffer::from_bytes(&canonical[..self.size])
    }

    /// The configured output size.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }
}

impl std::fmt::Debug for XxHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XxHash").field("size", &self.size).finish()
    }
}

/// One-shot hash, mirroring `xxHashOne(size, message)`.
///
/// # Panics
/// When `size` is out of range.
#[must_use]
pub fn xx_hash_one(size: usize, data: &[u8]) -> Buffer {
    let mut hasher = XxHash::new(size);
    hasher.update(data);
    hasher.result()
}
