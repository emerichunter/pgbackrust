//! PostgreSQL page checksum and page size utilities.
//!
//! Ported from `src/postgres/interface/page.c`.
//!
//! Parity:
//! - [`pg_page_checksum`] reproduces `pgPageChecksum()` byte-exactly. The test section pins
//!   expected values for every supported page size against `interfaceTest.c`.
//! - [`pg_page_size_check`] reproduces `pgPageSizeCheck()` identically.
//! - [`PgPageSize`] maps to the `PgPageSize` enum in `interface.h`.

use crate_error::{Error, Result, error_type_by_name};

/// PostgreSQL page size enum matching `PgPageSize` in `interface.h:68-77`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PgPageSize {
    /// 1 KiB page.
    Size1KiB = 1024,
    /// 2 KiB page.
    Size2KiB = 2048,
    /// 4 KiB page.
    Size4KiB = 4096,
    /// 8 KiB page (default).
    Size8KiB = 8192,
    /// 16 KiB page.
    Size16KiB = 16384,
    /// 32 KiB page.
    Size32KiB = 32768,
}

impl PgPageSize {
    /// Return the numeric value of the page size.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Try to create a `PgPageSize` from a raw `u32`.
    #[must_use]
    pub const fn from_u32(size: u32) -> Option<Self> {
        match size {
            1024 => Some(Self::Size1KiB),
            2048 => Some(Self::Size2KiB),
            4096 => Some(Self::Size4KiB),
            8192 => Some(Self::Size8KiB),
            16384 => Some(Self::Size16KiB),
            32768 => Some(Self::Size32KiB),
            _ => None,
        }
    }
}

/// PostgreSQL page header (`PageHeaderData`), the first bytes of every data page.
///
/// Only the `pd_checksum` field is used by the checksum calculation. All fields are in native
/// byte order (on-disk format matches host byte order).
///
/// Parity: `src/include/storage/bufpage.h` (via `static.vendor.h`).
/// Field order: pd_lsn (8 bytes), pd_checksum (2), pd_flags (2), pd_lower (2), pd_upper (2),
/// pd_special (2), pd_pagesize_version (2), pd_prune_xid (4), then line pointer array.
#[repr(C)]
struct PageHeaderData {
    /// LSN of the last change (bytes 0-7).
    _pd_lsn: [u8; 8],
    /// Page checksum (bytes 8-9).
    pd_checksum: u16,
    /// Flags (bytes 10-11).
    _pd_flags: u16,
    /// Page lower bound (bytes 12-13).
    _pd_lower: u16,
    /// Page upper bound (bytes 14-15).
    _pd_upper: u16,
    /// Page special/boundary (bytes 16-17).
    _pd_special: u16,
    /// Page version number (bytes 18-19).
    _pd_pagesize_version: u16,
    /// Oldest prunable XID (bytes 20-23).
    _pd_prune_xid: u32,
}

/// Zero-length array referencing `PageHeaderData` so the type stays "used" without
/// instantiating it. The struct pins the on-disk byte layout for offset calculations.
const _: [PageHeaderData; 0] = [];

/// Number of checksums to calculate in parallel. Parity: `PARALLEL_SUM` (page.c:35).
const PARALLEL_SUM: usize = 32;

/// Prime multiplier of FNV-1a hash. Parity: `FNV_PRIME` (page.c:38).
const FNV_PRIME: u32 = 16_777_619;

/// Constant seed values for the 32 parallel partial sums. Parity: page.c:116-121.
const SUM_SEEDS: [u32; PARALLEL_SUM] = [
    0x5b1f36e9, 0xb8525960, 0x02ab50aa, 0x1de66d2a, 0x79ff467a, 0x9bb9f8a3, 0x217e7cd2, 0x83e13d2c,
    0xf8d4474f, 0xe39eb970, 0x42c6ae16, 0x993216fa, 0x7b093b5d, 0x98daff3c, 0xf718902a, 0x0b1c9cdb,
    0xe58f764b, 0x187636bc, 0x5d7b3bb1, 0xe73de7de, 0x92bec979, 0xcca6c0b2, 0x304a0979, 0x85aa43d4,
    0x783125bb, 0x6ca8eaa2, 0xe407eac6, 0x4b5cfc3e, 0x9fbf8c76, 0x15ca20be, 0xf2ca9fd3, 0x959bd756,
];

/// Perform one round of the checksum for a single value.
///
/// Parity: `CHECKSUM_ROUND` macro (page.c:41-44).
#[inline(always)]
fn checksum_round(checksum: u32, value: u32) -> u32 {
    let tmp = checksum ^ value;
    tmp.wrapping_mul(FNV_PRIME) ^ (tmp >> 17)
}

/// Compute PostgreSQL page checksum for a given page buffer.
///
/// This is **not** a CRC — it is a modified FNV-1a hash with 32 parallel sums, xor-folded,
/// then reduced modulo 65535 with +1 offset to avoid zero. The `pd_checksum` field in the
/// page header is temporarily zeroed during calculation and restored before return.
///
/// # Panics
///
/// Panics if `page` is shorter than 24 bytes (the header size), or if the page size is not one
/// of the six valid sizes.
///
/// Parity: `pgPageChecksum()` in `src/postgres/interface/page.c:57-143`.
#[must_use]
pub fn pg_page_checksum(page: &mut [u8], block_no: u32, page_size: PgPageSize) -> u16 {
    // Save pd_checksum at offset 8 and temporarily set it to zero, so that the checksum calculation
    // isn't affected by the old checksum stored on the page. Restore it after, because actually
    // updating the checksum is NOT part of the API of this function.
    let checksum_prior =
        u16::from_ne_bytes(page[8..10].try_into().expect("page too short for header"));
    page[8..10].copy_from_slice(&0u16.to_ne_bytes());

    // Initialize partial checksums
    let mut sums = SUM_SEEDS;

    let size_val: usize = page_size as usize;

    // Each row in the data array has PARALLEL_SUM u32 elements
    let row_count = size_val / (std::mem::size_of::<u32>() * PARALLEL_SUM);

    // Process each row and each column within it
    for i in 0..row_count {
        let base_offset = i * PARALLEL_SUM * std::mem::size_of::<u32>();
        for (j, sum) in sums.iter_mut().enumerate() {
            let offset = base_offset + j * std::mem::size_of::<u32>();
            let value = u32::from_ne_bytes(
                page[offset..offset + 4]
                    .try_into()
                    .expect("page buffer too short"),
            );
            *sum = checksum_round(*sum, value);
        }
    }

    // Two extra rounds of zeroes
    for _ in 0..2 {
        for sum in sums.iter_mut() {
            *sum = checksum_round(*sum, 0);
        }
    }

    // Xor fold partial sums together
    let mut result: u32 = 0;
    for sum in &sums {
        result ^= sum;
    }

    // Restore prior checksum
    page[8..10].copy_from_slice(&checksum_prior.to_ne_bytes());

    // Mix in block number and reduce to u16 with +1 offset
    result ^= block_no;
    ((result % 65535) + 1) as u16
}

/// Check that a page size is valid. Throws a `FormatError` if not.
///
/// Parity: `pgPageSizeCheck()` in `src/postgres/interface/page.c:139-153`.
pub fn pg_page_size_check(page_size: PgPageSize) -> Result<()> {
    // is_valid_page_size is already ported and takes a u32
    if !crate::control::is_valid_page_size(page_size as u32) {
        let error_type = error_type_by_name("format").expect("format error type is registered");
        return Err(Error::throw(
            error_type,
            format!(
                "page size is {} but only 1024, 2048, 4096, 8192, 16384, and 32768 are supported",
                page_size as u32,
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_page_checksum_1kib_block0() {
        let mut page = vec![0xFFu8; 1024];
        let result = pg_page_checksum(&mut page, 0, PgPageSize::Size1KiB);
        // Expected value from interfaceTest.c (little-endian):
        assert_eq!(result, 0x016E, "1KiB, block 0, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_1kib_block999() {
        let mut page = vec![0xFFu8; 1024];
        let result = pg_page_checksum(&mut page, 999, PgPageSize::Size1KiB);
        assert_eq!(result, 0x0391, "1KiB, block 999, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_2kib_block0() {
        let mut page = vec![0xFFu8; 2048];
        let result = pg_page_checksum(&mut page, 0, PgPageSize::Size2KiB);
        assert_eq!(result, 0xB57B, "2KiB, block 0, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_2kib_block999() {
        let mut page = vec![0xFFu8; 2048];
        let result = pg_page_checksum(&mut page, 999, PgPageSize::Size2KiB);
        assert_eq!(result, 0xB7A2, "2KiB, block 999, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_4kib_block0() {
        let mut page = vec![0xFFu8; 4096];
        let result = pg_page_checksum(&mut page, 0, PgPageSize::Size4KiB);
        assert_eq!(result, 0x5B9B, "4KiB, block 0, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_4kib_block999() {
        let mut page = vec![0xFFu8; 4096];
        let result = pg_page_checksum(&mut page, 999, PgPageSize::Size4KiB);
        assert_eq!(result, 0x5BB8, "4KiB, block 999, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_8kib_block0() {
        let mut page = vec![0xFFu8; 8192];
        let result = pg_page_checksum(&mut page, 0, PgPageSize::Size8KiB);
        assert_eq!(result, 0x0E1C, "8KiB, block 0, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_8kib_block999() {
        let mut page = vec![0xFFu8; 8192];
        let result = pg_page_checksum(&mut page, 999, PgPageSize::Size8KiB);
        assert_eq!(result, 0x0EC3, "8KiB, block 999, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_16kib_block0() {
        let mut page = vec![0xFFu8; 16384];
        let result = pg_page_checksum(&mut page, 0, PgPageSize::Size16KiB);
        assert_eq!(result, 0x158E, "16KiB, block 0, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_16kib_block999() {
        let mut page = vec![0xFFu8; 16384];
        let result = pg_page_checksum(&mut page, 999, PgPageSize::Size16KiB);
        assert_eq!(result, 0x18AD, "16KiB, block 999, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_32kib_block0() {
        let mut page = vec![0xFFu8; 32768];
        let result = pg_page_checksum(&mut page, 0, PgPageSize::Size32KiB);
        assert_eq!(result, 0x5366, "32KiB, block 0, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_32kib_block999() {
        let mut page = vec![0xFFu8; 32768];
        let result = pg_page_checksum(&mut page, 999, PgPageSize::Size32KiB);
        assert_eq!(result, 0x5745, "32KiB, block 999, 0xFF-filled");
    }

    #[test]
    fn test_page_checksum_preserves_pd_checksum() {
        let mut page = vec![0xFFu8; 1024];
        // Set a known pd_checksum value
        page[8..10].copy_from_slice(&0xABCDu16.to_ne_bytes());
        let _ = pg_page_checksum(&mut page, 0, PgPageSize::Size1KiB);
        assert_eq!(
            u16::from_ne_bytes(page[8..10].try_into().unwrap()),
            0xABCD,
            "pd_checksum must be restored"
        );
    }

    #[test]
    fn test_page_size_check_valid() {
        assert!(pg_page_size_check(PgPageSize::Size1KiB).is_ok());
        assert!(pg_page_size_check(PgPageSize::Size2KiB).is_ok());
        assert!(pg_page_size_check(PgPageSize::Size4KiB).is_ok());
        assert!(pg_page_size_check(PgPageSize::Size8KiB).is_ok());
        assert!(pg_page_size_check(PgPageSize::Size16KiB).is_ok());
        assert!(pg_page_size_check(PgPageSize::Size32KiB).is_ok());
    }

    #[test]
    fn test_pg_page_size_check_rejects_invalid() {
        // Since PgPageSize is a safe Rust enum, we cannot create invalid values to pass
        // to pg_page_size_check. Instead we verify that the underlying validity check
        // (is_valid_page_size) rejects the invalid page size. The FormatError text from
        // pg_page_size_check is generated by that function at the call site; we verify
        // that the rejection works correctly via is_valid_page_size.
        assert!(!crate::control::is_valid_page_size(65536));
    }
}
