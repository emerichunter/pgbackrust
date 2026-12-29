//! PostgreSQL WAL file reader, ported from `src/postgres/interface.c:469-554`.
//!
//! Reads the first page header of a WAL segment to extract its version, size, and system id.
//!
//! Parity:
//! - [`PgWal`] maps to `PgWal` in `interface.h:114-118`.
//! - [`pg_wal_from_buffer`] reproduces `pgWalFromBuffer()`.
//! - [`pg_wal_from_file`] reproduces `pgWalFromFile()`.
//! - [`pg_wal_to_log`] reproduces `pgWalToLog()`.

use crate_error::{Error, Result, error_type_by_name};

use crate::version::{
    PG_VERSION_10, PG_VERSION_11, PG_VERSION_12, PG_VERSION_13, PG_VERSION_14, PG_VERSION_15,
    PG_VERSION_16, PG_VERSION_17, PG_VERSION_18, PG_VERSION_19, PG_VERSION_96, pg_version_from_str,
};

/// PostgreSQL WAL info, matching `PgWal` in `interface.h:114-118`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgWal {
    /// PostgreSQL version (e.g. 160000).
    pub version: u32,
    /// WAL segment size in bytes (e.g. 16777216 for 16 MiB).
    pub size: u32,
    /// System identifier from the WAL header.
    pub system_id: u64,
}

/// WAL long-header flag, matching `PG_WAL_LONG_HEADER` in `interface.c:478`.
const PG_WAL_LONG_HEADER: u16 = 0x0002;

/// The upstream project name for error messages.
const PROJECT_NAME: &str = "pgBackRest";

// WAL magic values from `src/postgres/interface/version.vendor.h` (`XLOG_PAGE_MAGIC` per
// version). The `interface.auto.c.inc` generated table pairs each supported PostgreSQL version
// with exactly the magic below, oldest last:
//   9.6 D093, 10 D097, 11 D098, 12 D101, 13 D106, 14 D10D, 15 D110,
//   16 D113, 17 D116, 18 D118, 19 D122.
const WAL_MAGIC_PG96: u16 = 0xD093;
const WAL_MAGIC_PG10: u16 = 0xD097;
const WAL_MAGIC_PG11: u16 = 0xD098;
const WAL_MAGIC_PG12: u16 = 0xD101;
const WAL_MAGIC_PG13: u16 = 0xD106;
const WAL_MAGIC_PG14: u16 = 0xD10D;
const WAL_MAGIC_PG15: u16 = 0xD110;
const WAL_MAGIC_PG16: u16 = 0xD113;
const WAL_MAGIC_PG17: u16 = 0xD116;
const WAL_MAGIC_PG18: u16 = 0xD118;
const WAL_MAGIC_PG19: u16 = 0xD122;

/// Determine the PG version from a WAL magic number (`pgWalFromBuffer()`, interface.c:488-497).
fn pg_version_from_wal_magic(magic: u16) -> Option<u32> {
    match magic {
        WAL_MAGIC_PG96 => Some(PG_VERSION_96),
        WAL_MAGIC_PG10 => Some(PG_VERSION_10),
        WAL_MAGIC_PG11 => Some(PG_VERSION_11),
        WAL_MAGIC_PG12 => Some(PG_VERSION_12),
        WAL_MAGIC_PG13 => Some(PG_VERSION_13),
        WAL_MAGIC_PG14 => Some(PG_VERSION_14),
        WAL_MAGIC_PG15 => Some(PG_VERSION_15),
        WAL_MAGIC_PG16 => Some(PG_VERSION_16),
        WAL_MAGIC_PG17 => Some(PG_VERSION_17),
        WAL_MAGIC_PG18 => Some(PG_VERSION_18),
        WAL_MAGIC_PG19 => Some(PG_VERSION_19),
        _ => None,
    }
}

/// Validate that a WAL segment size is valid.
fn wal_segment_size_check(wal_segment_size: u32) -> Result<()> {
    // WalSegMinSize = 1MB, WalSegMaxSize = 1GB
    const WAL_SEG_MIN_SIZE: u32 = 1_048_576;
    const WAL_SEG_MAX_SIZE: u32 = 1_073_741_824;

    if wal_segment_size == 0
        || !wal_segment_size.is_power_of_two()
        || !(WAL_SEG_MIN_SIZE..=WAL_SEG_MAX_SIZE).contains(&wal_segment_size)
    {
        let error_type = error_type_by_name("format").expect("format error type is registered");
        return Err(Error::throw(
            error_type,
            format!(
                "wal segment size is {wal_segment_size} but must be a power of two between \
                 {WAL_SEG_MIN_SIZE} and {WAL_SEG_MAX_SIZE} inclusive"
            ),
        ));
    }
    Ok(())
}

/// Get info from a WAL buffer (first 512 bytes of a WAL segment).
///
/// # Errors
///
/// - `FormatError` if the first page header is not in long format.
/// - `VersionNotSupportedError` if the WAL magic is not recognized.
/// - `FormatError` if the WAL segment size is invalid.
///
/// Parity: `pgWalFromBuffer()` in `src/postgres/interface.c:481-531`.
pub fn pg_wal_from_buffer(wal_buffer: &[u8], pg_version_force: Option<&str>) -> Result<PgWal> {
    // Must have at least magic (2) + info/flag (2) bytes to read the header
    if wal_buffer.len() < 4 {
        let error_type = error_type_by_name("version-not-supported")
            .expect("version-not-supported error type is registered");
        return Err(Error::throw(
            error_type,
            format!(
                "unexpected WAL magic 0\n\
                 HINT: is this version of PostgreSQL supported?\n\
                 HINT: is {} up to date on all hosts?",
                PROJECT_NAME,
            ),
        ));
    }

    // Check long header flag
    let flag = u16::from_le_bytes([wal_buffer[2], wal_buffer[3]]);
    if flag & PG_WAL_LONG_HEADER == 0 {
        let error_type = error_type_by_name("format").expect("format error type is registered");
        return Err(Error::throw(
            error_type,
            "first page header in WAL file is expected to be in long format",
        ));
    }

    let magic = u16::from_le_bytes([wal_buffer[0], wal_buffer[1]]);

    // Resolve the PostgreSQL version: forced directly, else matched from the WAL magic, exactly as
    // `pgWalFromBuffer()` does (`interface.c:483-508`).
    let version = if let Some(force_version_str) = pg_version_force {
        // `pgVersionFromStr()` first, then the version must be in the interface table
        // (`pgInterfaceVersion()`). The table spans 9.6 through PG_VERSION_MAX, so the check is
        // against the WAL magics this code knows rather than `pg_version_check()`, whose
        // `PG_VERSION_MIN` excludes 9.6 while the interface does not.
        let force_version = pg_version_from_str(force_version_str)
            .map_err(|_| version_not_supported(force_version_str))?;

        let interface_versions = [
            PG_VERSION_96,
            PG_VERSION_10,
            PG_VERSION_11,
            PG_VERSION_12,
            PG_VERSION_13,
            PG_VERSION_14,
            PG_VERSION_15,
            PG_VERSION_16,
            PG_VERSION_17,
            PG_VERSION_18,
            PG_VERSION_19,
        ];
        if !interface_versions.contains(&force_version) {
            return Err(version_not_supported(force_version_str));
        }

        force_version
    } else {
        pg_version_from_wal_magic(magic).ok_or_else(|| {
            let error_type = error_type_by_name("version-not-supported")
                .expect("version-not-supported error type is registered");
            Error::throw(
                error_type,
                format!(
                    "unexpected WAL magic {magic}\n\
                     HINT: is this version of PostgreSQL supported?\n\
                     HINT: is {} up to date on all hosts?",
                    PROJECT_NAME,
                ),
            )
        })?
    };

    // `XLogLongPageHeaderData` (`version.vendor.h:1809-1815`) lays the fields out after the 20-byte
    // `XLogPageHeaderData` (`xlp_magic` 2 + `xlp_info` 2 + `xlp_tli` 4 + `xlp_pageaddr` 8 +
    // `xlp_rem_len` 4).  `xlp_sysid` is a `uint64`, so C pads to 8-byte alignment: system id lives
    // at offset 24 and the segment size at 32. These offsets are identical for every supported
    // version because `XLogLongPageHeaderData` is declared once, outside the version `#if` blocks.
    const SYSTEM_ID_OFFSET: usize = 24;
    const SEG_SIZE_OFFSET: usize = 32;

    // Read the WAL header fields (long format, stable across PG 9.6-19)
    if wal_buffer.len() < SEG_SIZE_OFFSET + 4 {
        let error_type = error_type_by_name("format").expect("format error type is registered");
        return Err(Error::throw(
            error_type,
            "WAL buffer too short for long header".to_string(),
        ));
    }

    let system_id = u64::from_le_bytes(
        wal_buffer[SYSTEM_ID_OFFSET..SYSTEM_ID_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    let size = u32::from_le_bytes(
        wal_buffer[SEG_SIZE_OFFSET..SEG_SIZE_OFFSET + 4]
            .try_into()
            .unwrap(),
    );

    // Validate the segment size
    wal_segment_size_check(size)?;

    Ok(PgWal {
        version,
        size,
        system_id,
    })
}

/// Build the `version-not-supported` error for a forced version that is invalid or unsupported,
/// matching `pgInterfaceVersion()` (`interface.c:122-131`).
fn version_not_supported(version: &str) -> Error {
    let error_type = error_type_by_name("version-not-supported")
        .expect("version-not-supported error type is registered");
    Error::throw(
        error_type,
        format!(
            "invalid {} version {}\n\
             HINT: is this version of {} supported?\n\
             HINT: is {} up to date on all hosts?",
            "PostgreSQL", version, "PostgreSQL", PROJECT_NAME,
        ),
    )
}

/// Get info from a WAL file.
///
/// Reads the first 512 bytes of the WAL file from storage and parses the long header.
///
/// # Errors
///
/// Same as [`pg_wal_from_buffer`], plus storage-layer errors.
///
/// Parity: `pgWalFromFile()` in `src/postgres/interface.c:533-554`.
pub fn pg_wal_from_file(
    wal_file: &str,
    storage: &dyn crate_storage::storage::Storage,
    pg_version_force: Option<&str>,
) -> Result<PgWal> {
    const PG_WAL_HEADER_SIZE: u64 = 512;

    let wal_buffer = storage.open_read(wal_file, 0, Some(PG_WAL_HEADER_SIZE))?;
    pg_wal_from_buffer(&wal_buffer, pg_version_force)
}

/// Format a `PgWal` for debug logging, matching upstream `pgWalToLog()`.
///
/// Note: upstream's format is `{version: %u, systemId: %" PRIu64 "}` — it does NOT
/// include `size`.
///
/// Parity: `pgWalToLog()` in `src/postgres/interface.c:742-744`.
pub fn pg_wal_to_log(pg_wal: &PgWal, out: &mut String) {
    use std::fmt::Write;
    write!(
        out,
        "{{version: {}, systemId: {}}}",
        pg_wal.version, pg_wal.system_id,
    )
    .expect("write to String cannot fail");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pg_wal_to_log_format() {
        let wal = PgWal {
            version: 100000,
            size: 16 * 1024 * 1024,
            system_id: 0xFEFEFEFEFE,
        };
        let mut log = String::new();
        pg_wal_to_log(&wal, &mut log);
        assert_eq!(log, "{version: 100000, systemId: 1095199817470}");
    }

    #[test]
    fn test_pg_wal_from_buffer_short_format_error() {
        // A buffer that is valid length but has no long header flag
        let mut buf = vec![0u8; 512];
        // Set info/flag byte to 0 (not long header)
        // magic = 0xD113 (PG 16), flag = 0 (not long)
        buf[0..2].copy_from_slice(&0xD113u16.to_le_bytes());
        buf[2..4].copy_from_slice(&0u16.to_le_bytes());

        let err = pg_wal_from_buffer(&buf, None).unwrap_err();
        assert_eq!(err.name(), "format");
        assert_eq!(
            err.message(),
            "first page header in WAL file is expected to be in long format"
        );
    }

    #[test]
    fn test_pg_wal_from_buffer_unknown_magic() {
        // A buffer with a valid long header flag but an unknown magic (upstream vector: 777).
        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(&777u16.to_le_bytes());
        buf[2..4].copy_from_slice(&PG_WAL_LONG_HEADER.to_le_bytes());

        let err = pg_wal_from_buffer(&buf, None).unwrap_err();
        assert_eq!(err.name(), "version-not-supported");
        // Upstream vector: interfaceTest.c lines 471-475
        assert_eq!(
            err.message(),
            "unexpected WAL magic 777\n\
             HINT: is this version of PostgreSQL supported?\n\
             HINT: is pgBackRest up to date on all hosts?"
        );
    }

    #[test]
    fn test_pg_wal_from_buffer_too_short() {
        let err = pg_wal_from_buffer(&[0u8; 3], None).unwrap_err();
        assert_eq!(err.name(), "version-not-supported");
    }

    /// Every magic the C interface table knows maps to that version's numeric encoding.
    #[test]
    fn test_pg_version_from_wal_magic_table() {
        let cases = [
            (WAL_MAGIC_PG96, PG_VERSION_96),
            (WAL_MAGIC_PG10, PG_VERSION_10),
            (WAL_MAGIC_PG11, PG_VERSION_11),
            (WAL_MAGIC_PG12, PG_VERSION_12),
            (WAL_MAGIC_PG13, PG_VERSION_13),
            (WAL_MAGIC_PG14, PG_VERSION_14),
            (WAL_MAGIC_PG15, PG_VERSION_15),
            (WAL_MAGIC_PG16, PG_VERSION_16),
            (WAL_MAGIC_PG17, PG_VERSION_17),
            (WAL_MAGIC_PG18, PG_VERSION_18),
            (WAL_MAGIC_PG19, PG_VERSION_19),
        ];

        for (magic, version) in cases {
            assert_eq!(
                pg_version_from_wal_magic(magic),
                Some(version),
                "magic {magic:#06x} maps to version {version}"
            );
        }

        assert_eq!(pg_version_from_wal_magic(0xFFFF), None);
    }

    /// A long header built with the real `XLogLongPageHeaderData` layout. `xlp_sysid` is a `uint64`
    /// so C pads `XLogPageHeaderData` (20 bytes) up to 24, placing the system id at 24 and the
    /// segment size at 32. Both are little-endian, and the offsets are the same for every version.
    #[test]
    fn test_pg_wal_from_buffer_reads_real_long_header_offsets() {
        let segment_size = 16 * 1024 * 1024u32;
        let system_id = 0x0123_4567_89AB_CDEFu64;

        for (magic, version) in [
            (WAL_MAGIC_PG10, PG_VERSION_10),
            (WAL_MAGIC_PG16, PG_VERSION_16),
            (WAL_MAGIC_PG19, PG_VERSION_19),
        ] {
            let mut buf = vec![0u8; 512];
            buf[0..2].copy_from_slice(&magic.to_le_bytes());
            buf[2..4].copy_from_slice(&PG_WAL_LONG_HEADER.to_le_bytes());
            buf[24..32].copy_from_slice(&system_id.to_le_bytes());
            buf[32..36].copy_from_slice(&segment_size.to_le_bytes());

            let wal = pg_wal_from_buffer(&buf, None).unwrap();
            assert_eq!(wal.version, version, "version for magic {magic:#06x}");
            assert_eq!(wal.system_id, system_id);
            assert_eq!(wal.size, segment_size);
        }
    }

    /// `--pg-version-force` skips the magic lookup and reads the same offsets as the matched path;
    /// the buffered magic may be garbage as long as the long-header flag is set.
    #[test]
    fn test_pg_wal_from_buffer_force_version_ignores_magic() {
        let segment_size = 16 * 1024 * 1024u32;
        let system_id = 0xFACE_CAFE_FACE_CAFEu64;

        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(&777u16.to_le_bytes());
        buf[2..4].copy_from_slice(&PG_WAL_LONG_HEADER.to_le_bytes());
        buf[24..32].copy_from_slice(&system_id.to_le_bytes());
        buf[32..36].copy_from_slice(&segment_size.to_le_bytes());

        let wal = pg_wal_from_buffer(&buf, Some("15")).unwrap();
        assert_eq!(wal.version, PG_VERSION_15);
        assert_eq!(wal.system_id, system_id);
        assert_eq!(wal.size, segment_size);

        // An unsupported forced version still errors like `pgInterfaceVersion()`.
        let err = pg_wal_from_buffer(&buf, Some("20")).unwrap_err();
        assert_eq!(err.name(), "version-not-supported");
        assert_eq!(
            err.message(),
            "invalid PostgreSQL version 20\n\
             HINT: is this version of PostgreSQL supported?\n\
             HINT: is pgBackRest up to date on all hosts?"
        );
    }
}
