//! Shared repository helpers for the verify command.
//!
//! `verifyFile()` and the command both reach the repository through `storageRepo()`, which resolves
//! the default repository's path and cipher from the configuration. This module is that resolution
//! in one place so the command and the protocol worker agree on the repository.

use crate_config::config::{
    cfg_option_group_idx_default, cfg_option_idx_str, cfg_option_idx_str_id,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::spec::CIPHER_TYPE_NONE;
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT};

/// The default repository's index and path.
pub(crate) fn repo_path() -> (usize, String) {
    let repo_idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
    (
        repo_idx,
        cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
    )
}

/// The repository storage root (`storageRepo()`).
pub(crate) fn repo_storage() -> PosixStorage {
    let (_, path) = repo_path();
    PosixStorage::new(&path, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true)
}

/// The default repository's cipher type id and passphrase (`cfgCipherSpecMain()`).
///
/// `repo-cipher-type` is left unset when the user does not choose one, so this returns `none` then,
/// matching `cfgCipherSpecMainIdx()`.
pub(crate) fn repo_cipher() -> (u64, Option<String>) {
    let repo_idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);

    if crate_config::config::cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
        let cipher_type = cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx);
        if cipher_type != CIPHER_TYPE_NONE {
            return (
                cipher_type,
                Some(cfg_option_idx_str(ConfigOption::RepoCipherPass, repo_idx)),
            );
        }
    }

    (CIPHER_TYPE_NONE, None)
}
