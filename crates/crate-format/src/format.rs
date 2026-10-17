//! Repository format — port of `src/common/format/format.c` and `format.h`.
//!
//! Defines the format for info and manifest files as well as on-disk structure. A constant is
//! defined for each format so that code which varies by format can be explicit about the format
//! it applies to. [`REPOSITORY_FORMAT_MIN`]/[`REPOSITORY_FORMAT_MAX`] are the range that can be
//! read.
//!
//! # Error messages
//!
//! The error text uses [`PROJECT_NAME`] and [`PROJECT_VERSION`] to match upstream exactly.

use crate_error::{Error, Result, error_type_by_name};

/// Upstream `PROJECT_NAME`.
pub const PROJECT_NAME: &str = "pgBackRest";
/// Upstream `PROJECT_VERSION`.
pub const PROJECT_VERSION: &str = "2.60.0dev";

/// Repository format 5.
pub const REPOSITORY_FORMAT_5: u32 = 5;
/// Repository format 6.
pub const REPOSITORY_FORMAT_6: u32 = 6;

/// Minimum readable format.
pub const REPOSITORY_FORMAT_MIN: u32 = REPOSITORY_FORMAT_5;
/// Maximum readable format.
pub const REPOSITORY_FORMAT_MAX: u32 = REPOSITORY_FORMAT_6;

/// Error when a format cannot be read by this version.
///
/// The format in a cipher header is checked before anything is decrypted, since decrypting
/// requires knowing what the format expects and this version does not know what a newer format
/// expects.
///
/// # Errors
/// - `FormatError` when `format` is outside the readable range.
pub fn repo_format_validate(format: u32) -> Result<()> {
    let error_type = error_type_by_name("format").expect("format error type is registered");

    // A format newer than this version can read requires an upgrade.
    if format > REPOSITORY_FORMAT_MAX {
        return Err(Error::throw(
            error_type,
            format!(
                "repository format {format} requires a newer version of {project}\n\
HINT: {project} {version} supports repository format {min} to {max}.",
                project = PROJECT_NAME,
                version = PROJECT_VERSION,
                min = REPOSITORY_FORMAT_MIN,
                max = REPOSITORY_FORMAT_MAX,
            ),
        ));
    }

    // A format older than this version can read requires an older version to migrate the repository
    if format < REPOSITORY_FORMAT_MIN {
        return Err(Error::throw(
            error_type,
            format!(
                "repository format {format} is no longer supported by {project}\n\
HINT: {project} {version} supports repository format {min} to {max}.",
                project = PROJECT_NAME,
                version = PROJECT_VERSION,
                min = REPOSITORY_FORMAT_MIN,
                max = REPOSITORY_FORMAT_MAX,
            ),
        ));
    }

    Ok(())
}

/// Digest a pass stored in a file at this format derives the key with.
///
/// SHA-1 is what every repository used before format 6 and is kept for those, so a repository
/// that has not been migrated is read and written exactly as it was. A pass is generated with
/// the digest of the file it will be stored in, since that is what a reader will derive it with.
///
/// Returns the `HashType` StringId: [`crate_crypto::HASH_TYPE_SHA1`] for format 5,
/// [`crate_crypto::HASH_TYPE_SHA256`] for format 6+.
#[must_use]
pub fn repo_format_digest(format: u32) -> u64 {
    if format >= REPOSITORY_FORMAT_6 {
        crate_crypto::HASH_TYPE_SHA256
    } else {
        crate_crypto::HASH_TYPE_SHA1
    }
}
