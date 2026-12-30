//! PostgreSQL version constants and conversion ported from `src/postgres/version.h`,
//! `src/postgres/version.auto.h`, and `src/postgres/interface.c:730-764`.
//!
//! - [`pg_version_from_str`] / [`pg_version_to_str`] reproduce `pgVersionFromStr` /
//!   `pgVersionToStr`.
//! - Constants use the same numeric encoding: major * 10000 for PG >= 10, major * 10000 +
//!   minor * 100 for older versions.
//! - [`PG_VERSION_WAL_RENAME`] and [`PG_VERSION_RECOVERY_GUC`] match upstream version thresholds.

/// PostgreSQL version for 9.6.
pub const PG_VERSION_96: u32 = 90600;
/// PostgreSQL version for 10.
pub const PG_VERSION_10: u32 = 100000;
/// PostgreSQL version for 11.
pub const PG_VERSION_11: u32 = 110000;
/// PostgreSQL version for 12.
pub const PG_VERSION_12: u32 = 120000;
/// PostgreSQL version for 13.
pub const PG_VERSION_13: u32 = 130000;
/// PostgreSQL version for 14.
pub const PG_VERSION_14: u32 = 140000;
/// PostgreSQL version for 15.
pub const PG_VERSION_15: u32 = 150000;
/// PostgreSQL version for 16.
pub const PG_VERSION_16: u32 = 160000;
/// PostgreSQL version for 17.
pub const PG_VERSION_17: u32 = 170000;
/// PostgreSQL version for 18.
pub const PG_VERSION_18: u32 = 180000;
/// PostgreSQL version for 19.
pub const PG_VERSION_19: u32 = 190000;

/// Maximum supported PostgreSQL version.
pub const PG_VERSION_MAX: u32 = PG_VERSION_19;

/// Version where xlog was renamed to wal (`PG_VERSION_10`).
pub const PG_VERSION_WAL_RENAME: u32 = PG_VERSION_10;

/// Version where recovery.conf became GUCs (`PG_VERSION_12`).
pub const PG_VERSION_RECOVERY_GUC: u32 = PG_VERSION_12;

/// All supported PG versions, newest first (matching upstream `pgInterface[]` order).
pub const PG_VERSIONS_NEWEST_FIRST: &[u32] = &[
    PG_VERSION_19,
    PG_VERSION_18,
    PG_VERSION_17,
    PG_VERSION_16,
    PG_VERSION_15,
    PG_VERSION_14,
    PG_VERSION_13,
    PG_VERSION_12,
    PG_VERSION_11,
    PG_VERSION_10,
];

/// Convert a version string like `"16"` or `"9.6"` to its numeric encoding.
///
/// Parity: `pgVersionFromStr()` in `src/postgres/interface.c:730-751`.
///
/// # Errors
///
/// `AssertError` when the string is empty or does not match `^[0-9]+[.]*[0-9]+$`, matching the
/// upstream `THROW_FMT(AssertError, "version %s format is invalid", ...)`.
pub fn pg_version_from_str(version: &str) -> crate_error::Result<u32> {
    let format_error =
        |message: String| crate_error::Error::throw(crate_error::error_type("assert"), message);

    if version.is_empty() {
        return Err(format_error("version string is empty".to_string()));
    }

    if version.len()
        != version
            .bytes()
            .filter(|b| b.is_ascii_digit() || *b == b'.')
            .count()
    {
        return Err(format_error(format!("version {version} format is invalid")));
    }

    let parts: Vec<&str> = version.split('.').collect();

    match parts.len() {
        1 => {
            let major: u32 = parts[0]
                .parse()
                .map_err(|_| format_error(format!("version {version} format is invalid")))?;
            Ok(major * 10000)
        }
        2 => {
            let major: u32 = parts[0]
                .parse()
                .map_err(|_| format_error(format!("version {version} format is invalid")))?;
            let minor: u32 = parts[1]
                .parse()
                .map_err(|_| format_error(format!("version {version} format is invalid")))?;
            Ok(major * 10000 + minor * 100)
        }
        _ => Err(format_error(format!("version {version} format is invalid"))),
    }
}

/// Convert a numeric version encoding back to a string like `"16"` or `"9.6"`.
///
/// Parity: `pgVersionToStr()` in `src/postgres/interface.c:754-764`.
#[must_use]
pub fn pg_version_to_str(version: u32) -> String {
    if version >= PG_VERSION_10 {
        format!("{}", version / 10000)
    } else {
        format!("{}.{}", version / 10000, (version % 10000) / 100)
    }
}

/// Convert `server_version_num` (e.g. 160002) to a PG version constant (e.g. 160000).
#[must_use]
pub fn pg_version_from_server_num(server_version_num: u32) -> u32 {
    (server_version_num / 100) * 100
}

/// Get the tablespace identifier for a given PG version and catalog version.
///
/// The result is a string like `"PG_16_999999999"` used to distinguish versions in a tablespace
/// directory.
///
/// Parity: `pgTablespaceId()` in `src/postgres/interface.c:572-582`.
#[must_use]
pub fn pg_tablespace_id(pg_version: u32, pg_catalog_version: u32) -> String {
    let ver_str = pg_version_to_str(pg_version);
    format!("PG_{}_{}", ver_str, pg_catalog_version)
}

/// Minimum supported PostgreSQL version.
pub const PG_VERSION_MIN: u32 = PG_VERSION_10;

/// First normal (non-system) object ID — OIDs >= this are user-assigned.
///
/// Parity: `FirstNormalObjectId` from `src/postgres/interface/static.vendor.h`.
pub const FIRST_NORMAL_OBJECT_ID: u32 = 16384;

/// Upstream PG_NAME define: `"PostgreSQL"`.
const PG_NAME: &str = "PostgreSQL";
/// Upstream PROJECT_NAME define: `"pgBackRest"`.
const PROJECT_NAME: &str = "pgBackRest";

/// Check that a PostgreSQL version is supported.
///
/// # Errors
///
/// Returns `VersionNotSupportedError` if `pg_version` is outside
/// `PG_VERSION_MIN..=PG_VERSION_MAX`.
///
/// Parity: `pgVersionCheck()` in `src/postgres/interface.c:457-465`, which calls
/// `pgInterfaceVersion()`.
pub fn pg_version_check(pg_version: u32) -> crate_error::Result<()> {
    if !(PG_VERSION_MIN..=PG_VERSION_MAX).contains(&pg_version) {
        let pg_ver_str = pg_version_to_str(pg_version);
        let error_type = crate_error::error_type_by_name("version-not-supported")
            .expect("version-not-supported error type is registered");
        let message = format!(
            "invalid {} version {}\n\
             HINT: is this version of {} supported?\n\
             HINT: is {} up to date on all hosts?",
            PG_NAME, pg_ver_str, PG_NAME, PROJECT_NAME,
        );
        return Err(crate_error::Error::throw(error_type, message));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pg_version_from_str() {
        assert_eq!(pg_version_from_str("10").unwrap(), PG_VERSION_10);
        assert_eq!(pg_version_from_str("16").unwrap(), PG_VERSION_16);
        assert_eq!(pg_version_from_str("19").unwrap(), PG_VERSION_19);

        assert!(pg_version_from_str("9.6.4").is_err());
        assert!(pg_version_from_str("abc").is_err());
    }

    #[test]
    fn test_pg_version_from_str_assert_class_and_message() {
        // Upstream vectors: interfaceTest.c lines 27-28
        let err = pg_version_from_str("9.6.4").unwrap_err();
        assert_eq!(err.error_type(), crate_error::error_type("assert"));
        assert_eq!(err.message(), "version 9.6.4 format is invalid");

        let err = pg_version_from_str("abc").unwrap_err();
        assert_eq!(err.error_type(), crate_error::error_type("assert"));
        assert_eq!(err.message(), "version abc format is invalid");
    }

    #[test]
    fn test_pg_version_to_str() {
        assert_eq!(pg_version_to_str(PG_VERSION_11), "11");
        assert_eq!(pg_version_to_str(PG_VERSION_16), "16");
    }

    #[test]
    fn test_pg_version_from_server_num() {
        assert_eq!(pg_version_from_server_num(160002), PG_VERSION_16);
        assert_eq!(pg_version_from_server_num(150004), PG_VERSION_15);
        assert_eq!(pg_version_from_server_num(140010), PG_VERSION_14);
    }

    #[test]
    fn test_pg_version_check_supported() {
        assert!(pg_version_check(PG_VERSION_10).is_ok());
        assert!(pg_version_check(PG_VERSION_16).is_ok());
        assert!(pg_version_check(PG_VERSION_19).is_ok());
    }

    #[test]
    fn test_pg_version_check_too_old() {
        // Upstream vector: interfaceTest.c lines 67-71
        let err = pg_version_check(90600).unwrap_err();
        assert_eq!(err.name(), "version-not-supported");
        assert_eq!(
            err.message(),
            "invalid PostgreSQL version 9.6\n\
             HINT: is this version of PostgreSQL supported?\n\
             HINT: is pgBackRest up to date on all hosts?"
        );
    }

    #[test]
    fn test_pg_version_check_too_new() {
        let err = pg_version_check(200000).unwrap_err();
        assert_eq!(err.name(), "version-not-supported");
        assert!(
            err.message()
                .contains("is this version of PostgreSQL supported?")
        );
    }
}
