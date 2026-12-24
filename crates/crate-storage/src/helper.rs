//! Convenience wrappers for creating storage objects.
//!
//! Parity: `src/storage/helper.c`.

use crate::cifs::{STORAGE_CIFS_TYPE, storage_cifs_helper, storage_type_spelling};
use crate::posix::{PosixNewParam, PosixStorage, StoragePosixIoMode, storage_posix_new_internal};
use crate::remote::storage::PathExpressionCallback;
use crate::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT};
use crate::write::STORAGE_POSIX_TYPE;
use crate_config::ConfigOption;
use crate_config::config::{
    cfg_option_idx_bool, cfg_option_idx_display, cfg_option_idx_seq, cfg_option_idx_str,
    cfg_option_valid,
};
use crate_error::name::ASSERT;
use crate_error::{Error, Result, error_type};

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

/// One entry of the storage helper table (`StorageHelper` in `src/storage/storage.intern.h`).
///
/// The port's `Storage` trait does not carry a path-expression callback, so the callback is
/// threaded through the helper exactly as the C function pointer is, and the drivers that ignore
/// it do so deliberately.
#[derive(Clone, Copy, Debug)]
pub struct StorageHelper {
    /// The storage type id the helper serves.
    pub type_id: u64,
    /// Constructor for the driver (`helper->helper`).
    pub helper: fn(usize, bool, Option<PathExpressionCallback>) -> Result<PosixStorage>,
}

/// The CIFS helper table entry (`STORAGE_CIFS_HELPER`).
pub const STORAGE_CIFS_HELPER: StorageHelper = StorageHelper {
    type_id: STORAGE_CIFS_TYPE,
    helper: storage_cifs_helper,
};

/// The registered helper list (`storageHelperList` in `src/main.c`).
///
/// POSIX is the built-in fallback rather than an entry, exactly as upstream: a repository whose
/// type is not in the list is resolved by [`storage_repo_idx`] with the POSIX driver.
pub const STORAGE_HELPER_LIST: &[StorageHelper] = &[STORAGE_CIFS_HELPER];

/// Resolve a repository storage from the configuration (`storageRepoGet()`'s local branch).
///
/// Searches [`STORAGE_HELPER_LIST`] for the repository's type and falls back to the built-in POSIX
/// driver. A type that is neither registered nor `posix` is rejected with the upstream assertion
/// (`CHECK(AssertError, type == STORAGE_POSIX_TYPE, "invalid storage type")`).
///
/// # Errors
/// An `assert` error when the repository type is not registered and is not `posix`.
pub fn storage_repo_idx(repo_idx: usize, write: bool) -> Result<PosixStorage> {
    // The port's config layer resolves a `string-id` option to its allow-list position, so the
    // repository type is matched by its spelling rather than by the `StringId` upstream compares.
    let type_name = cfg_option_idx_display(ConfigOption::RepoType, repo_idx);

    for helper in STORAGE_HELPER_LIST {
        if storage_type_spelling(helper.type_id) == type_name {
            return (helper.helper)(repo_idx, write, None);
        }
    }

    // If no helper was found then try Posix.
    if type_name != storage_type_spelling(STORAGE_POSIX_TYPE) {
        return Err(Error::throw(error_type(ASSERT), "invalid storage type"));
    }

    let no_sym_link = if cfg_option_valid(ConfigOption::RepoSymlink) {
        !cfg_option_idx_bool(ConfigOption::RepoSymlink, repo_idx)
    } else {
        true
    };
    Ok(storage_posix_new_internal(
        STORAGE_POSIX_TYPE,
        &cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        PosixNewParam {
            mode_file: MODE_FILE_DEFAULT,
            mode_path: MODE_PATH_DEFAULT,
            write,
            path_expression: None,
            path_sync: true,
            sym_link: !no_sym_link,
            io_mode: StoragePosixIoMode::from_seq(cfg_option_idx_seq(
                ConfigOption::RepoIoMode,
                repo_idx,
            )),
        },
    ))
}
