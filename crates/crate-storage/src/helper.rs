//! Convenience wrappers for creating storage objects.
//!
//! Parity: `src/storage/helper.c`.

use crate::posix::PosixStorage;
use crate::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT};
use crate_error::Result;

/// Create a new local (read-only) Posix storage rooted at `/`.
pub fn storage_local() -> Result<PosixStorage> {
    Ok(PosixStorage::new(
        "/",
        MODE_FILE_DEFAULT,
        MODE_PATH_DEFAULT,
        false,
    ))
}

/// Create a new local writable Posix storage rooted at `/`.
pub fn storage_local_write() -> Result<PosixStorage> {
    Ok(PosixStorage::new(
        "/",
        MODE_FILE_DEFAULT,
        MODE_PATH_DEFAULT,
        true,
    ))
}
