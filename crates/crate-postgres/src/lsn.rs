//! PostgreSQL log sequence number, ported from `pgLsnFromStr`/`pgLsnToStr` in
//! `src/postgres/interface.c:572-602`.
//!
//! The text form of a `pg_lsn` is two slash-separated hex halves `X/Y` (for example
//! `0/16B3A60`), where `X` is the high 32 bits and `Y` is the low 32 bits.

use std::fmt;
use std::str::FromStr;

use crate_error::{Error, error_type};

/// A PostgreSQL log sequence number, stored as its 64-bit integer form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lsn(u64);

impl Lsn {
    /// Construct an LSN from its raw 64-bit value.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw 64-bit value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// True when the LSN is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl FromStr for Lsn {
    type Err = Error;

    /// Parse an LSN from its `X/Y` hex text form.
    ///
    /// # Errors
    ///
    /// `FormatError` when the value does not have exactly two `/`-separated parts or a part is
    /// not hexadecimal, matching `pgLsnFromStr()`.
    ///
    /// Parity: `pgLsnFromStr()` — requires exactly two `/`-separated hex parts.
    fn from_str(lsn: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = lsn.split('/').collect();

        if parts.len() != 2 {
            return Err(Error::throw(error_type("format"), "lsn requires two parts"));
        }

        let major = u32::from_str_radix(parts[0].trim(), 16)
            .map_err(|_| Error::throw(error_type("format"), format!("invalid lsn '{lsn}'")))?;
        let minor = u32::from_str_radix(parts[1].trim(), 16)
            .map_err(|_| Error::throw(error_type("format"), format!("invalid lsn '{lsn}'")))?;

        Ok(Self((u64::from(major) << 32) | u64::from(minor)))
    }
}

impl fmt::Display for Lsn {
    /// Format as `%x/%x`, matching `pgLsnToStr()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}/{:x}", self.0 >> 32, self.0 & 0xFFFF_FFFF)
    }
}

// ---------------------------------------------------------------------------
// WAL-segment name conversions, ported from `src/postgres/interface.c:618-680`
// ---------------------------------------------------------------------------

/// Convert a timeline and LSN to a WAL segment name.
///
/// The result is a 24-character hex string in the format `%08X%08X%08X`:
/// timeline, LSN high 32 bits, LSN low 32 bits divided by `wal_segment_size`.
///
/// Parity: `pgLsnToWalSegment()`.
#[must_use]
pub fn pg_lsn_to_wal_segment(timeline: u32, lsn: u64, wal_segment_size: u32) -> String {
    let major = (lsn >> 32) as u32;
    let minor = (lsn & 0xFFFF_FFFF) as u32 / wal_segment_size;
    format!("{:08X}{:08X}{:08X}", timeline, major, minor)
}

/// Get the timeline from a WAL segment name.
///
/// The segment name is a 24-character hex string; the first 8 characters are the timeline.
///
/// # Panics
///
/// Panics if `wal_segment` is not exactly 24 hex characters.
///
/// Parity: `pgTimelineFromWalSegment()`.
#[must_use]
pub fn pg_timeline_from_wal_segment(wal_segment: &str) -> u32 {
    assert_eq!(
        wal_segment.len(),
        24,
        "wal segment name must be 24 characters"
    );
    u32::from_str_radix(&wal_segment[..8], 16).expect("timeline must be valid hex")
}

/// Convert a timeline and LSN range to a list of WAL segment names.
///
/// The result includes every WAL segment whose LSN range intersects
/// `[lsn_start, lsn_stop]`.
///
/// Parity: `pgLsnRangeToWalSegmentList()`.
#[must_use]
pub fn pg_lsn_range_to_wal_segment_list(
    timeline: u32,
    lsn_start: u64,
    lsn_stop: u64,
    wal_segment_size: u32,
) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();

    let start_major = (lsn_start >> 32) as u32;
    let start_minor = (lsn_start & 0xFFFF_FFFF) as u32 / wal_segment_size;

    let stop_major = (lsn_stop >> 32) as u32;
    let stop_minor = (lsn_stop & 0xFFFF_FFFF) as u32 / wal_segment_size;

    let minor_per_major: u32 = 0xFFFF_FFFF / wal_segment_size;

    // Add the first segment
    result.push(format!(
        "{:08X}{:08X}{:08X}",
        timeline, start_major, start_minor
    ));

    let mut cur_major = start_major;
    let mut cur_minor = start_minor;

    while !(cur_major == stop_major && cur_minor == stop_minor) {
        cur_minor += 1;

        if cur_minor > minor_per_major {
            cur_major += 1;
            cur_minor = 0;
        }

        result.push(format!(
            "{:08X}{:08X}{:08X}",
            timeline, cur_major, cur_minor
        ));
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_round_trip() {
        let lsn: Lsn = "0/16B3A60".parse().unwrap();
        assert_eq!(lsn.as_u64(), 0x016B_3A60);
        assert!(!lsn.is_zero());
        assert_eq!(lsn.to_string(), "0/16b3a60");
    }

    #[test]
    fn test_zero() {
        let lsn: Lsn = "0/0".parse().unwrap();
        assert!(lsn.is_zero());
        assert_eq!(lsn.as_u64(), 0);
    }

    #[test]
    fn test_requires_two_parts() {
        let err = "0/16B3A60/2".parse::<Lsn>().unwrap_err();
        assert_eq!(err.name(), "format");
        assert_eq!(err.message(), "lsn requires two parts");

        let err = "0".parse::<Lsn>().unwrap_err();
        assert_eq!(err.name(), "format");
        assert_eq!(err.message(), "lsn requires two parts");
    }

    #[test]
    fn test_invalid_hex() {
        let err = "0/zzz".parse::<Lsn>().unwrap_err();
        assert_eq!(err.name(), "format");
        assert_eq!(err.message(), "invalid lsn '0/zzz'");
    }

    // -----------------------------------------------------------------------
    // pg_lsn_to_wal_segment
    // -----------------------------------------------------------------------

    #[test]
    fn test_lsn_to_wal_segment_vector_1() {
        // (1, 0xFFFFFFFFAAAAAAAA, 0x1000000) -> "00000001FFFFFFFF000000AA"
        let result = pg_lsn_to_wal_segment(1, 0xFFFFFFFFAAAAAAAA, 0x1_000_000);
        assert_eq!(result, "00000001FFFFFFFF000000AA");
    }

    #[test]
    fn test_lsn_to_wal_segment_vector_2() {
        // (1, 0xFFFFFFFFAAAAAAAA, 0x40000000) -> "00000001FFFFFFFF00000002"
        let result = pg_lsn_to_wal_segment(1, 0xFFFFFFFFAAAAAAAA, 0x40_000_000);
        assert_eq!(result, "00000001FFFFFFFF00000002");
    }

    #[test]
    fn test_lsn_to_wal_segment_vector_3() {
        // (1, 0xFFFFFFFF40000000, 0x40000000) -> "00000001FFFFFFFF00000001"
        let result = pg_lsn_to_wal_segment(1, 0xFFFFFFFF40000000, 0x40_000_000);
        assert_eq!(result, "00000001FFFFFFFF00000001");
    }

    // -----------------------------------------------------------------------
    // pg_timeline_from_wal_segment
    // -----------------------------------------------------------------------

    #[test]
    fn test_timeline_from_wal_segment_vector_1() {
        assert_eq!(pg_timeline_from_wal_segment("00000001FFFFFFFF000000AA"), 1);
    }

    #[test]
    fn test_timeline_from_wal_segment_vector_2() {
        assert_eq!(
            pg_timeline_from_wal_segment("F000000FFFFFFFFF000000AA"),
            0xF000_000F
        );
    }

    // -----------------------------------------------------------------------
    // pg_lsn_range_to_wal_segment_list
    // -----------------------------------------------------------------------

    #[test]
    fn test_wal_segment_range_16mb() {
        // (2, 1/FD000000, 2/60, 16MiB)
        let result = pg_lsn_range_to_wal_segment_list(
            2,
            0x0000_0001_FD00_0000,
            0x0000_0002_0000_0060,
            16 * 1024 * 1024,
        );
        assert_eq!(
            result,
            vec![
                "0000000200000001000000FD",
                "0000000200000001000000FE",
                "0000000200000001000000FF",
                "000000020000000200000000",
            ]
        );
    }

    #[test]
    fn test_wal_segment_range_1gb() {
        // (2, A/800, B/C0000000, 1GiB)
        let result = pg_lsn_range_to_wal_segment_list(
            2,
            0x0000_000A_0000_0800,
            0x0000_000B_C000_0000,
            1024 * 1024 * 1024,
        );
        assert_eq!(
            result,
            vec![
                "000000020000000A00000000",
                "000000020000000A00000001",
                "000000020000000A00000002",
                "000000020000000A00000003",
                "000000020000000B00000000",
                "000000020000000B00000001",
                "000000020000000B00000002",
                "000000020000000B00000003",
            ]
        );
    }

    #[test]
    fn test_wal_segment_range_1mb() {
        // (3, 7/FFEFFFFF, 8/001AAAAA, 1MiB)
        let result = pg_lsn_range_to_wal_segment_list(
            3,
            0x0000_0007_FFEF_FFFF,
            0x0000_0008_001A_AAAA,
            1024 * 1024,
        );
        assert_eq!(
            result,
            vec![
                "000000030000000700000FFE",
                "000000030000000700000FFF",
                "000000030000000800000000",
                "000000030000000800000001",
            ]
        );
    }
}
