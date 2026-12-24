//! Azure storage helper.
//!
//! Parity: `src/storage/azure/helper.c` (`storageAzureHelper`). The helper resolves the
//! `repo-azure-*` options for a repository index and builds the driver with
//! [`crate::storage::storage_azure_new`].
//!
//! The endpoint URL is parsed exactly as upstream does — protocol, host and port — and the
//! optional `repo-storage-host` / `repo-storage-port` options override the connection target. When
//! `repo-storage-host` is set and `repo-azure-uri-style` is defaulted, the URI style is forced to
//! path style, preserving the old Azurite behaviour (helper.c:59).

use crate_config::ConfigOption;
use crate_config::config::ConfigSource;
use crate_config::config::{
    cfg_option_idx_bool, cfg_option_idx_name, cfg_option_idx_seq, cfg_option_idx_source,
    cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_str_null, cfg_option_idx_uint,
    cfg_option_idx_uint64,
};
use crate_error::name::{ASSERT, OPTION_INVALID};
use crate_error::{Error, error_type};
use crate_io::http::url::{HttpProtocolType, http_url_host, http_url_new_parse, http_url_port};
use crate_types::EncodingType;

use crate::storage::{
    AzureKeyType, AzureNewParam, AzureUriStyle, STORAGE_AZURE_TYPE, StorageAzure, storage_azure_new,
};

/// The `CFGOPTVAL_REPO_AZURE_KEY_TYPE_SHARED` spelling used in the invalid-key hint.
const KEY_TYPE_SHARED_VALUE: &str = "shared";

/// Create an Azure storage from the configuration (`storageAzureHelper`).
///
/// # Errors
/// An `assert` error when the configured `repo-type` is not `azure`, an `option-invalid` error when
/// the shared key is not valid base64, or any error raised by [`storage_azure_new`].
pub fn storage_azure_helper(
    repo_idx: usize,
    write: bool,
    _path_expression_callback: Option<()>,
) -> Result<StorageAzure, Error> {
    // Upstream asserts the repo type id: `ASSERT(cfgOptionIdxStrId(cfgOptRepoType, repoIdx) ==
    // STORAGE_AZURE_TYPE)`.
    let repo_type_id = cfg_option_idx_str_id(ConfigOption::RepoType, repo_idx);
    if repo_type_id != STORAGE_AZURE_TYPE {
        return Err(Error::throw(
            error_type(ASSERT),
            "assertion 'cfgOptionIdxStrId(cfgOptRepoType, repoIdx) == STORAGE_AZURE_TYPE' failed",
        ));
    }

    // Parse the endpoint url.
    let url = http_url_new_parse(
        &crate::ts(&cfg_option_idx_str(
            ConfigOption::RepoAzureEndpoint,
            repo_idx,
        )),
        HttpProtocolType::Any,
        HttpProtocolType::Https,
    )?;
    let mut endpoint = http_url_host(&url).log_text();
    let mut port = http_url_port(&url);
    let mut protocol_type = url_protocol(&url);
    let mut uri_style = AzureUriStyle::from_seq(cfg_option_idx_seq(
        ConfigOption::RepoAzureUriStyle,
        repo_idx,
    ));

    // If the host is set then set it as the endpoint. The host option is used to set path-style
    // URIs when working with Azurite. This was ill-advised, so the uri-style option was added to
    // allow the user to select the URI style used by the server. Preserve the old behavior when
    // uri-style is defaulted.
    if str_null(ConfigOption::RepoStorageHost, repo_idx).is_some() {
        let host_url = http_url_new_parse(
            &crate::ts(&cfg_option_idx_str(ConfigOption::RepoStorageHost, repo_idx)),
            HttpProtocolType::Any,
            HttpProtocolType::Https,
        )?;

        endpoint = http_url_host(&host_url).log_text();
        port = http_url_port(&host_url);
        protocol_type = url_protocol(&host_url);

        if cfg_option_idx_source(ConfigOption::RepoAzureUriStyle, repo_idx) == ConfigSource::Default
        {
            uri_style = AzureUriStyle::Path;
        }
    }

    // Ensure the key is valid base64 when key type is shared.
    let key_type =
        AzureKeyType::from_seq(cfg_option_idx_seq(ConfigOption::RepoAzureKeyType, repo_idx));
    let key = str_null(ConfigOption::RepoAzureKey, repo_idx);

    if key_type == AzureKeyType::Shared
        && let Some(key) = key.as_deref()
        && let Err(error) = crate_types::decode_to_bin(EncodingType::Base64, key.as_bytes())
    {
        return Err(Error::throw(
            error_type(OPTION_INVALID),
            format!(
                "invalid value for '{}' option: {}\n\
                 HINT: value must be valid base64 when '{} = {}'.",
                cfg_option_idx_name(ConfigOption::RepoAzureKey, repo_idx),
                error.message(),
                cfg_option_idx_name(ConfigOption::RepoAzureKeyType, repo_idx),
                KEY_TYPE_SHARED_VALUE,
            ),
        ));
    }

    // If port was specified, overwrite the parsed/default port.
    if cfg_option_idx_source(ConfigOption::RepoStoragePort, repo_idx) != ConfigSource::Default {
        port = cfg_option_idx_uint(ConfigOption::RepoStoragePort, repo_idx);
    }

    let param = AzureNewParam {
        path: cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        write,
        container: cfg_option_idx_str(ConfigOption::RepoAzureContainer, repo_idx),
        account: cfg_option_idx_str(ConfigOption::RepoAzureAccount, repo_idx),
        key_type,
        key,
        block_size: cfg_option_idx_uint64(ConfigOption::RepoStorageUploadChunkSize, repo_idx)
            as usize,
        tag: kv_pairs(ConfigOption::RepoStorageTag, repo_idx),
        endpoint,
        uri_style,
        port,
        timeout_ms: cfg_option_idx_uint64(ConfigOption::IoTimeout, repo_idx),
        protocol_type,
        verify_peer: cfg_option_idx_bool(ConfigOption::RepoStorageVerifyTls, repo_idx),
        ca_file: str_null(ConfigOption::RepoStorageCaFile, repo_idx),
        ca_path: str_null(ConfigOption::RepoStorageCaPath, repo_idx),
        prefetch: cfg_option_idx_uint(ConfigOption::RepoStoragePrefetch, repo_idx),
        read_over: cfg_option_idx_uint64(ConfigOption::RepoStorageReadOver, repo_idx),
    };

    storage_azure_new(param)
}

/// Read an optional string, treating the empty string the config accessor returns for an unset
/// option as absent (upstream `cfgOptionIdxStrNull` returns NULL).
fn str_null(opt: ConfigOption, repo_idx: usize) -> Option<std::string::String> {
    cfg_option_idx_str_null(opt, repo_idx).filter(|value| !value.is_empty())
}

/// The protocol type of a parsed URL, mirroring `httpUrlProtocolType()`.
fn url_protocol(url: &crate_io::http::url::HttpUrl) -> HttpProtocolType {
    crate_io::http::url::http_url_protocol_type(url)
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
            str_id(b"azure"),
            &mut cfg,
        );
        set(
            ConfigOption::RepoPath,
            ConfigOptionDataType::String,
            CfgValue::Str("/repo".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoAzureContainer,
            ConfigOptionDataType::String,
            CfgValue::Str("container".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoAzureAccount,
            ConfigOptionDataType::String,
            CfgValue::Str("account".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoAzureEndpoint,
            ConfigOptionDataType::String,
            CfgValue::Str("blob.core.windows.net".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoAzureKeyType,
            ConfigOptionDataType::StringId,
            CfgValue::StringId(0),
            &mut cfg,
        );
        cfg.options[ConfigOption::RepoAzureKeyType as usize].sequence = true;
        cfg.options[ConfigOption::RepoAzureKeyType as usize].index[0].sequence = 0;
        set(
            ConfigOption::RepoAzureKey,
            ConfigOptionDataType::String,
            CfgValue::Str("YXpLZXk=".to_string()),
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
            ConfigOption::RepoStorageHost,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoStoragePort,
            ConfigOptionDataType::Integer,
            &mut cfg,
        );
        cfg.options[ConfigOption::RepoAzureUriStyle as usize].sequence = true;
        cfg.options[ConfigOption::RepoAzureUriStyle as usize].index[0].sequence = 0;
        cfg.options[ConfigOption::RepoAzureUriStyle as usize].valid = true;
        cfg.options[ConfigOption::RepoAzureUriStyle as usize].data_type =
            ConfigOptionDataType::StringId;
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

        let storage = storage_azure_helper(0, false, None).unwrap();
        assert_eq!(storage.account(), "account");
        assert_eq!(storage.container(), "container");
        assert_eq!(storage.host(), "account.blob.core.windows.net");
        assert_eq!(storage.path_prefix(), "/container");
        assert_eq!(storage.block_size(), 4 * 1024 * 1024);

        // An invalid shared key (`helper.c:83`) becomes an option-invalid error.
        let mut cfg = base_config();
        set(
            ConfigOption::RepoAzureKey,
            ConfigOptionDataType::String,
            CfgValue::Str("X X".to_string()),
            &mut cfg,
        );
        cfg_init(cfg);

        let error = storage_azure_helper(0, false, None).unwrap_err();
        assert_eq!(error.name(), "option-invalid");
        assert_eq!(
            error.message(),
            "invalid value for 'repo-azure-key' option: base64 size 3 is not evenly divisible by 4\n\
             HINT: value must be valid base64 when 'repo-azure-key-type = shared'."
        );

        // A `repo-type` that is not `azure` trips upstream's assertion.
        let mut cfg = base_config();
        set(
            ConfigOption::RepoType,
            ConfigOptionDataType::StringId,
            str_id(b"posix"),
            &mut cfg,
        );
        cfg_init(cfg);

        let error = storage_azure_helper(0, false, None).unwrap_err();
        assert_eq!(error.name(), "assert");
    }
}
