//! GCS storage helper.
//!
//! Parity: `src/storage/gcs/helper.c` (`storageGcsHelper`). The helper resolves the `repo-gcs-*`
//! options for a repository index and builds the driver with [`crate::storage::storage_gcs_new`].

use crate_config::ConfigOption;
use crate_config::config::{
    cfg_option_idx_bool, cfg_option_idx_seq, cfg_option_idx_str, cfg_option_idx_str_id,
    cfg_option_idx_str_null, cfg_option_idx_uint, cfg_option_idx_uint64,
};
use crate_error::name::{ASSERT, OPTION_INVALID};
use crate_error::{Error, error_type};

use crate::storage::{GcsKeyType, GcsNewParam, STORAGE_GCS_TYPE, StorageGcs, storage_gcs_new};

/// Create a GCS storage from the configuration (`storageGcsHelper`).
///
/// # Errors
/// An `assert` error when the configured `repo-type` is not `gcs`, an `option-invalid` error when a
/// required option is absent, or any error raised by [`storage_gcs_new`].
pub fn storage_gcs_helper(
    repo_idx: usize,
    write: bool,
    _path_expression_callback: Option<()>,
) -> Result<StorageGcs, Error> {
    // Upstream asserts the repo type id: `ASSERT(cfgOptionIdxStrId(cfgOptRepoType, repoIdx) ==
    // STORAGE_GCS_TYPE)`.
    let repo_type_id = cfg_option_idx_str_id(ConfigOption::RepoType, repo_idx);
    if repo_type_id != STORAGE_GCS_TYPE {
        return Err(Error::throw(
            error_type(ASSERT),
            "assertion 'cfgOptionIdxStrId(cfgOptRepoType, repoIdx) == STORAGE_GCS_TYPE' failed",
        ));
    }

    let key_type = GcsKeyType::from_seq(cfg_option_idx_seq(ConfigOption::RepoGcsKeyType, repo_idx));
    let key = str_null(ConfigOption::RepoGcsKey, repo_idx);

    // `auto` resolves between the other flows at runtime and needs no key.
    if key_type != GcsKeyType::Auto && key.is_none() {
        return Err(Error::throw(
            error_type(OPTION_INVALID),
            format!(
                "option '{}' is required for repo-gcs-key-type",
                crate_config::config::cfg_option_idx_name(ConfigOption::RepoGcsKey, repo_idx)
            ),
        ));
    }

    let param = GcsNewParam {
        path: cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        write,
        bucket: cfg_option_idx_str(ConfigOption::RepoGcsBucket, repo_idx),
        key_type,
        key,
        chunk_size: cfg_option_idx_uint64(ConfigOption::RepoStorageUploadChunkSize, repo_idx)
            as usize,
        tag: kv_pairs(ConfigOption::RepoStorageTag, repo_idx),
        endpoint: cfg_option_idx_str(ConfigOption::RepoGcsEndpoint, repo_idx),
        timeout_ms: cfg_option_idx_uint64(ConfigOption::IoTimeout, repo_idx),
        verify_peer: cfg_option_idx_bool(ConfigOption::RepoStorageVerifyTls, repo_idx),
        ca_file: str_null(ConfigOption::RepoStorageCaFile, repo_idx),
        ca_path: str_null(ConfigOption::RepoStorageCaPath, repo_idx),
        user_project: str_null(ConfigOption::RepoGcsUserProject, repo_idx),
        kms_key_name: str_null(ConfigOption::RepoGcsKmsKeyName, repo_idx),
        prefetch: cfg_option_idx_uint(ConfigOption::RepoStoragePrefetch, repo_idx),
        read_over: cfg_option_idx_uint64(ConfigOption::RepoStorageReadOver, repo_idx),
    };

    storage_gcs_new(param)
}

/// Read an optional string, treating the empty string the config accessor returns for an unset
/// option as absent (upstream `cfgOptionIdxStrNull` returns NULL).
fn str_null(opt: ConfigOption, repo_idx: usize) -> Option<std::string::String> {
    cfg_option_idx_str_null(opt, repo_idx).filter(|value| !value.is_empty())
}

/// The option list/key-value accessor is still a stub (`config.rs`), so a `repo-storage-tag` value
/// is not yet available here. The driver takes the fully-resolved ordered pairs, so wiring the real
/// value is a one-line change when hash/list support lands.
fn kv_pairs(
    _opt: ConfigOption,
    _repo_idx: usize,
) -> Vec<(std::string::String, std::string::String)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn mark_valid(opt: ConfigOption, data_type: ConfigOptionDataType, cfg: &mut Config) {
        let o = &mut cfg.options[opt as usize];
        o.valid = true;
        o.data_type = data_type;
    }

    fn base_config() -> Config {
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
            command: ConfigCommand::ArchivePush,
            command_role: ConfigCommandRole::Main,
            bin: "/usr/bin/pgbackrust".to_string(),
            help: false,
            lock_required: true,
            lock_remote_required: false,
            lock_type: LockType::Backup,
            log_file: true,
            log_level_default: LogLevel::Info,
            param_list: vec![],
            option_groups: vec![],
            options,
        };

        set(
            ConfigOption::RepoType,
            ConfigOptionDataType::StringId,
            str_id(b"gcs"),
            &mut cfg,
        );
        set(
            ConfigOption::RepoPath,
            ConfigOptionDataType::String,
            CfgValue::Str("/repo".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoGcsBucket,
            ConfigOptionDataType::String,
            CfgValue::Str("bucket".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoGcsKeyType,
            ConfigOptionDataType::StringId,
            CfgValue::StringId(1),
            &mut cfg,
        );
        cfg.options[ConfigOption::RepoGcsKeyType as usize].sequence = true;
        cfg.options[ConfigOption::RepoGcsKeyType as usize].index[0].sequence = 1;
        set(
            ConfigOption::RepoGcsKey,
            ConfigOptionDataType::String,
            CfgValue::Str("X X".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoGcsEndpoint,
            ConfigOptionDataType::String,
            CfgValue::Str("storage.googleapis.com".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoStorageUploadChunkSize,
            ConfigOptionDataType::Integer,
            CfgValue::Int(4 * 1024 * 1024),
            &mut cfg,
        );
        set(
            ConfigOption::IoTimeout,
            ConfigOptionDataType::Integer,
            CfgValue::Int(60_000),
            &mut cfg,
        );
        set(
            ConfigOption::RepoStorageVerifyTls,
            ConfigOptionDataType::Boolean,
            CfgValue::Bool(true),
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoStorageCaFile,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoStorageCaPath,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoGcsUserProject,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoGcsKmsKeyName,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        set(
            ConfigOption::RepoStoragePrefetch,
            ConfigOptionDataType::Integer,
            CfgValue::Int(0),
            &mut cfg,
        );
        set(
            ConfigOption::RepoStorageReadOver,
            ConfigOptionDataType::Integer,
            CfgValue::Int(0),
            &mut cfg,
        );
        cfg
    }

    /// Resolution and the repo-type assertion, run sequentially because they share the
    /// process-wide config.
    #[test]
    fn helper_resolution_and_validation() {
        cfg_init(base_config());

        let storage = storage_gcs_helper(0, false, None).unwrap();
        assert_eq!(storage.bucket(), "bucket");
        assert_eq!(storage.endpoint(), "storage.googleapis.com");
        assert_eq!(storage.chunk_size(), 4 * 1024 * 1024);
        assert_eq!(storage.token().as_deref(), Some("X X"));

        // A `repo-type` that is not `gcs` trips upstream's assertion.
        let mut cfg = base_config();
        set(
            ConfigOption::RepoType,
            ConfigOptionDataType::StringId,
            str_id(b"posix"),
            &mut cfg,
        );
        cfg_init(cfg);

        let error = storage_gcs_helper(0, false, None).unwrap_err();
        assert_eq!(error.name(), "assert");
    }
}
