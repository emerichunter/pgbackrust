//! PostgreSQL log sequence number, ported from `pgLsnFromStr`/`pgLsnToStr` in
//! `src/postgres/interface.c:572-602`.
//!
//! The text form of a `pg_lsn` is two slash-separated hex halves `X/Y` (for example
//! `0/16B3A60`), where `X` is the high 32 bits and `Y` is the low 32 bits.

use std::fmt;
use std::str::FromStr;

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
    type Err = String;

    /// Parse an LSN from its `X/Y` hex text form.
    ///
    /// Parity: `pgLsnFromStr()` — requires exactly two `/`-separated hex parts.
    fn from_str(lsn: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = lsn.split('/').collect();

        if parts.len() != 2 {
            return Err("lsn requires two parts".to_string());
        }

        let major =
            u32::from_str_radix(parts[0].trim(), 16).map_err(|_| format!("invalid lsn '{lsn}'"))?;
        let minor =
            u32::from_str_radix(parts[1].trim(), 16).map_err(|_| format!("invalid lsn '{lsn}'"))?;

        Ok(Self((u64::from(major) << 32) | u64::from(minor)))
    }
}

impl fmt::Display for Lsn {
    /// Format as `%x/%x`, matching `pgLsnToStr()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}/{:x}", self.0 >> 32, self.0 & 0xFFFF_FFFF)
    }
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
        assert_eq!(
            "0/16B3A60/2".parse::<Lsn>().unwrap_err(),
            "lsn requires two parts"
        );
        assert_eq!("0".parse::<Lsn>().unwrap_err(), "lsn requires two parts");
    }

    #[test]
    fn test_invalid_hex() {
        assert!("0/zzz".parse::<Lsn>().is_err());
    }
}
