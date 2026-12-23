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

// WAL magic values from upstream version.auto.c.inc / version.vendor.h.
// PG 10 uses magic 0xD106; PG 11-19 use magic 0xD105.
const WAL_MAGIC_PG10: u16 = 0xD106;
const WAL_MAGIC_PG11_PLUS: u16 = 0xD105;

/// Determine the PG version from a WAL magic number.
fn pg_version_from_wal_magic(magic: u16) -> Option<u32> {
    match magic {
        WAL_MAGIC_PG10 => Some(100000),
        WAL_MAGIC_PG11_PLUS => Some(110000),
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

    // Determine WAL interface details (version, field offsets)
    struct PgWalInterface {
        version: u32,
        system_id_offset: usize,
        size_offset: usize,
    }

    let interface = if let Some(force_version_str) = pg_version_force {
        let force_version =
            crate::version::pg_version_from_str(force_version_str).map_err(|_| {
                let error_type = error_type_by_name("version-not-supported")
                    .expect("version-not-supported error type is registered");
                Error::throw(
                    error_type,
                    format!(
                        "invalid {} version {}\n\
                         HINT: is this version of {} supported?\n\
                         HINT: is {} up to date on all hosts?",
                        "PostgreSQL", force_version_str, "PostgreSQL", PROJECT_NAME,
                    ),
                )
            })?;

        // For PG 10-19, the long-header fields (after 4-byte magic+info) are:
        //   offset  4: xlp_pageaddr (u64)
        //   offset 12: xlp_rem_len (u32)
        //   offset 16: xlp_sysid (u64)
        //   offset 24: xlp_seg_size (u32)
        //   offset 28: xlp_xlog_blcksz (u32)
        PgWalInterface {
            version: force_version,
            system_id_offset: 16,
            size_offset: 24,
        }
    } else {
        let pg_version = pg_version_from_wal_magic(magic).ok_or_else(|| {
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
        })?;

        PgWalInterface {
            version: pg_version,
            system_id_offset: 16,
            size_offset: 24,
        }
    };

    // Read the WAL header fields (long format, stable across PG 10-19)
    if wal_buffer.len() < 32 {
        let error_type = error_type_by_name("format").expect("format error type is registered");
        return Err(Error::throw(
            error_type,
            "WAL buffer too short for long header".to_string(),
        ));
    }

    let system_id = u64::from_le_bytes(
        wal_buffer[interface.system_id_offset..interface.system_id_offset + 8]
            .try_into()
            .unwrap(),
    );
    let size = u32::from_le_bytes(
        wal_buffer[interface.size_offset..interface.size_offset + 4]
            .try_into()
            .unwrap(),
    );

    // Validate the segment size
    wal_segment_size_check(size)?;

    Ok(PgWal {
        version: interface.version,
        size,
        system_id,
    })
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
        // magic = 0xD105 (valid), flag = 0 (not long)
        buf[0..2].copy_from_slice(&0xD105u16.to_le_bytes());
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
}
