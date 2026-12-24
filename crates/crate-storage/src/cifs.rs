//! CIFS storage driver.
//!
//! Parity: `src/storage/cifs/storage.c` (`storageCifsNew`) and `src/storage/cifs/helper.c`
//! (`storageCifsHelper`). Upstream's CIFS driver is the POSIX driver wearing a different type:
//! `storageCifsNew` is one call into `storagePosixNewInternal` with the `cifs` type id and the
//! link and path-sync features disabled. This module reproduces exactly that — there is no second
//! POSIX implementation, only a different call into
//! [`crate::posix::storage_posix_new_internal`].
//!
//! The two booleans upstream passes are easy to guess wrong from the parameter names
//! (`pathSync`, `symLink`): both are `false` for CIFS (`storage.c:31-33`), whereas the public
//! `storagePosixNew` passes `true` and `!noSymLink`.

use crate_config::ConfigOption;
use crate_config::config::{cfg_option_idx_display, cfg_option_idx_seq, cfg_option_idx_str};
use crate_error::name::ASSERT;
use crate_error::{Error, error_type};
use crate_types::string_id::str_id_to_bytes;

use crate::posix::{PosixNewParam, PosixStorage, StoragePosixIoMode, storage_posix_new_internal};
use crate::remote::storage::PathExpressionCallback;
use crate::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT};

/// The `cifs` storage type id (`STORAGE_CIFS_TYPE` = `STRID5("cifs", 0x999230)`).
pub const STORAGE_CIFS_TYPE: u64 = 0x0099_9230;

/// Decode a storage type id to its `repo-type` spelling (`strIdToZN`).
///
/// The port's config layer stores a `string-id` option as its allow-list position rather than the
/// `STRID5` upstream keeps, so the repository type is resolved by its spelling. The spelling is
/// decoded from the driver's type id, so the two can never disagree.
pub(crate) fn storage_type_spelling(type_id: u64) -> String {
    String::from_utf8_lossy(&str_id_to_bytes(type_id)).into_owned()
}

/// Create a CIFS storage (`storageCifsNew`).
///
/// Mirrors upstream's call into the POSIX internal constructor with `pathSync = false` and
/// `symLink = false` (`src/storage/cifs/storage.c:31-33`).
#[must_use]
pub fn storage_cifs_new(
    path: &str,
    mode_file: u32,
    mode_path: u32,
    write: bool,
    path_expression: Option<PathExpressionCallback>,
    io_mode: StoragePosixIoMode,
) -> PosixStorage {
    storage_posix_new_internal(
        STORAGE_CIFS_TYPE,
        path,
        PosixNewParam {
            mode_file,
            mode_path,
            write,
            path_expression,
            path_sync: false,
            sym_link: false,
            io_mode,
        },
    )
}

/// Create a CIFS storage from the configuration (`storageCifsHelper`).
///
/// Resolves the repository path, the default file/path modes, the write flag and the I/O mode from
/// the same options upstream reads, after asserting the repository type is `cifs`.
///
/// # Errors
/// An `assert` error when the configured `repo-type` is not `cifs`.
pub fn storage_cifs_helper(
    repo_idx: usize,
    write: bool,
    path_expression: Option<PathExpressionCallback>,
) -> Result<PosixStorage, Error> {
    // Upstream asserts the repo type id (`helper.c:22`):
    // `ASSERT(cfgOptionIdxStrId(cfgOptRepoType, repoIdx) == STORAGE_CIFS_TYPE)`. The port compares
    // the resolved spelling because its config layer keeps the allow-list position, not the
    // StringId (see [`storage_type_spelling`]).
    if cfg_option_idx_display(ConfigOption::RepoType, repo_idx)
        != storage_type_spelling(STORAGE_CIFS_TYPE)
    {
        return Err(Error::throw(
            error_type(ASSERT),
            "assertion 'cfgOptionIdxStrId(cfgOptRepoType, repoIdx) == STORAGE_CIFS_TYPE' failed",
        ));
    }

    Ok(storage_cifs_new(
        &cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        MODE_FILE_DEFAULT,
        MODE_PATH_DEFAULT,
        write,
        path_expression,
        StoragePosixIoMode::from_seq(cfg_option_idx_seq(ConfigOption::RepoIoMode, repo_idx)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::storage::{FileType, InfoLevel, Storage, write_options_default};
    use crate_config::config::{
        CfgValue, Config, ConfigOptionData, ConfigOptionValue, LockType, LogLevel, cfg_init,
    };
    use crate_config::parse::ConfigOptionDataType;
    use crate_config::{CFG_OPTION_TOTAL, ConfigCommand, ConfigCommandRole};
    use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};

    fn str_id(value: &[u8]) -> CfgValue {
        CfgValue::StringId(str_id_from_zn(value, value.len(), STRING_ID_SEQ_NONE))
    }

    fn set(opt: ConfigOption, data_type: ConfigOptionDataType, value: CfgValue, cfg: &mut Config) {
        let o = &mut cfg.options[opt as usize];
        o.valid = true;
        o.data_type = data_type;
        o.index[0].set = true;
        o.index[0].value = Some(value);
    }

    /// A repository config with `repo-type=cifs`, `repo-path=/repo` and `repo-io-mode=direct`.
    fn cifs_config(repo_type: &[u8], io_mode: u8) -> Config {
        let options = (0..CFG_OPTION_TOTAL)
            .map(|_| ConfigOptionData {
                name: String::new(),
                valid: false,
                group: false,
                sequence: false,
                group_id: 0,
                data_type: ConfigOptionDataType::String,
                index: vec![ConfigOptionValue::default()],
                index_name: vec![],
            })
            .collect();

        let mut cfg = Config {
            command: ConfigCommand::RepoLs,
            command_role: ConfigCommandRole::Main,
            bin: "/usr/bin/pgbackrust".to_string(),
            help: false,
            lock_required: false,
            lock_remote_required: false,
            lock_type: LockType::None,
            log_file: false,
            log_level_default: LogLevel::Info,
            param_list: vec![],
            option_groups: vec![],
            options,
        };

        set(
            ConfigOption::RepoType,
            ConfigOptionDataType::StringId,
            str_id(repo_type),
            &mut cfg,
        );
        // The config layer stores a string-id as its allow-list position; the display carries the
        // spelling the helper resolves against.
        cfg.options[ConfigOption::RepoType as usize].index[0].display =
            Some(String::from_utf8_lossy(repo_type).into_owned());
        set(
            ConfigOption::RepoPath,
            ConfigOptionDataType::String,
            CfgValue::Str("/repo".to_string()),
            &mut cfg,
        );
        // `repo-io-mode` is a sequence option; its value is the sequence index.
        let o = &mut cfg.options[ConfigOption::RepoIoMode as usize];
        o.valid = true;
        o.sequence = true;
        o.data_type = ConfigOptionDataType::StringId;
        o.index[0].set = true;
        o.index[0].sequence = io_mode;
        o.index[0].value = Some(CfgValue::StringId(0));

        cfg
    }

    fn temp_dir(name: &str) -> String {
        let unique = format!(
            "pgbr-cifs-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp dir");
        path.to_string_lossy().into_owned()
    }

    /// `STORAGE_CIFS_TYPE` must agree with the `STRID5` encoder, like upstream's macro.
    #[test]
    fn storage_cifs_type_matches_strid5() {
        assert_eq!(
            str_id_from_zn(b"cifs", 4, STRING_ID_SEQ_NONE),
            STORAGE_CIFS_TYPE
        );
    }

    /// `storageCifsNew` is the POSIX driver with the `cifs` type id and both feature booleans off.
    #[test]
    fn storage_cifs_new_uses_cifs_type_and_posix_features_off() {
        let storage = storage_cifs_new(
            "/",
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
            None,
            StoragePosixIoMode::Default,
        );
        assert_eq!(storage.type_id(), STORAGE_CIFS_TYPE);
        assert!(!storage.path_sync());
        assert!(!storage.sym_link());
        assert_eq!(storage.io_mode(), StoragePosixIoMode::Default);
    }

    /// The helper takes the path, the default modes, the write flag and the I/O mode from the
    /// options, and rejects a repository whose type is not `cifs`.
    #[test]
    fn helper_resolves_config_and_rejects_other_types() {
        let _guard = crate::test_support::CONFIG_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        cfg_init(cifs_config(b"cifs", 1));
        let storage = storage_cifs_helper(0, true, None).expect("cifs helper");
        assert_eq!(storage.base_path(), "/repo");
        assert_eq!(storage.mode_file(), MODE_FILE_DEFAULT);
        assert_eq!(storage.mode_path(), MODE_PATH_DEFAULT);
        assert!(storage.is_write());
        assert_eq!(storage.io_mode(), StoragePosixIoMode::Direct);
        assert_eq!(storage.type_id(), STORAGE_CIFS_TYPE);

        // The write flag comes from the argument, not the config.
        let storage = storage_cifs_helper(0, false, None).expect("cifs helper read-only");
        assert!(!storage.is_write());

        // A `repo-type` that is not `cifs` trips upstream's assertion.
        cfg_init(cifs_config(b"posix", 0));
        let error = storage_cifs_helper(0, false, None).expect_err("posix is not cifs");
        assert_eq!(error.name(), "assert");
        assert_eq!(
            error.message(),
            "assertion 'cfgOptionIdxStrId(cfgOptRepoType, repoIdx) == STORAGE_CIFS_TYPE' failed"
        );
    }

    /// A CIFS storage is a working POSIX storage: write, read, list and remove over a local
    /// directory, with links refused and directory fsyncs disabled.
    #[test]
    fn round_trip_write_read_list_remove() {
        let dir = temp_dir("roundtrip");
        let storage = storage_cifs_new(
            &dir,
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
            None,
            StoragePosixIoMode::Default,
        );

        // Write (creating the parent path), then read the bytes back.
        let opts = write_options_default();
        storage
            .write_file("a/b.txt", b"cifs-data", &opts)
            .expect("write");
        assert_eq!(
            storage.open_read("a/b.txt", 0, None).expect("read"),
            b"cifs-data"
        );

        // List the parent path and find the file.
        let entries = storage.info_list("a", InfoLevel::Basic).expect("list");
        let entry = entries
            .iter()
            .find(|info| info.name.as_deref() == Some("b.txt"))
            .expect("b.txt in listing");
        assert_eq!(entry.file_type, FileType::File);
        assert_eq!(entry.size, 9);

        // Directory fsyncs are disabled on a CIFS storage.
        assert_eq!(storage.path_sync_count(), 0);

        // Links are disabled on a CIFS storage.
        let error = storage.symlink("a/b.txt", "link").expect_err("symlink off");
        assert_eq!(error.name(), "feature-not-supported");

        // Remove the file.
        storage.remove_file("a/b.txt", true).expect("remove");
        assert!(!storage.exists("a/b.txt").expect("exists"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
