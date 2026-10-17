//! Minimal IO traits for the IO-backed pack reader and writer.
//!
//! Upstream `pckReadNewIo()`/`pckWriteNewIo()` (pack.c:369-380, 1242-1262) sit on the generic
//! `IoRead`/`IoWrite` objects of `src/common/io` and on the `ioBufferSize()` global. `src/common/io`
//! maps to the future `crate-io`, which does not exist yet, so this crate defines the two smallest
//! traits that express the operations pack.c actually performs on those objects:
//!
//! - `ioReadSmall()`: fill a buffer with up to `buffer.len()` bytes ([`PackIoRead::read`]).
//! - `ioWrite()`: write a whole buffer ([`PackIoWrite::write`]).
//!
//! The `ioBufferSize()` global becomes an explicit `buffer_size` constructor parameter (see
//! [`crate::PackRead::new_io`] and [`crate::PackWrite::new_io`]); `crate-io` can implement these
//! traits for its `IoRead`/`IoWrite` types when it lands, without any change to this crate. Byte
//! output is identical whether a pack is written to memory or through an IO: the IO path only
//! changes buffering, never content.

use crate_error::Result;

/// Read source for [`crate::PackRead::new_io`], standing in for upstream `IoRead`.
///
/// Mirrors the contract pack.c relies on from `ioReadSmall()` (read.c:202-249): the implementation
/// may return fewer bytes than `buffer.len()` — but only because the underlying source is
/// exhausted (EOF). Returning `0` means end of input.
///
/// # Errors
/// The implementation's own IO error.
///
/// # Panics
/// Implementations must not panic on malformed input; EOF is reported by returning fewer bytes.
pub trait PackIoRead {
    /// Read up to `buffer.len()` bytes into `buffer`, returning the number read.
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize>;
}

/// Write sink for [`crate::PackWrite::new_io`], standing in for upstream `IoWrite`.
///
/// Mirrors the contract pack.c relies on from `ioWrite()` (write.c:88-117): the whole buffer is
/// written before the call returns.
///
/// # Errors
/// The implementation's own IO error.
pub trait PackIoWrite {
    /// Write all of `buffer`.
    fn write(&mut self, buffer: &[u8]) -> Result<()>;
}

/// Error type produced by IO implementations, re-exported for trait implementors.
pub use crate_error::Error as IoError;
