//! S3 storage helper.
//!
//! Parity: `src/storage/s3/helper.c` (`storageS3Helper`). The helper resolves the `repo-s3-*`
//! options for a repository index and builds the driver with [`crate::storage::storage_s3_new`].
//!
//! The endpoint URL is parsed exactly as upstream does — protocol, host and port — and the
//! optional `repo-storage-host` / `repo-storage-port` options override the connection target while
//! leaving the `Host` header at the bucket endpoint. The web-identity and pod-identity flows pull
//! their role, token file and credential URL from the same environment variables upstream reads,
//! and fail with the same `option-invalid` message when they are absent.

use crate_config::ConfigOption;
use crate_config::config::ConfigSource;
use crate_config::config::{
    cfg_option_idx_lst, cfg_option_idx_name, cfg_option_idx_seq, cfg_option_idx_source,
    cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_str_null, cfg_option_idx_uint,
    cfg_option_idx_uint64,
};
use crate_error::name::{ASSERT, OPTION_INVALID};
use crate_error::{Error, error_type};
use crate_io::http::url::{HttpProtocolType, http_url_host, http_url_new_parse, http_url_port};
use crate_types::string_id::str_id_to_bytes;

use crate::storage::{
    S3KeyType, S3NewParam, S3UriStyle, STORAGE_S3_TYPE, StorageS3, storage_s3_new,
};

const S3_ENV_AWS_ROLE_ARN: &str = "AWS_ROLE_ARN";
const S3_ENV_AWS_WEB_IDENTITY_TOKEN_FILE: &str = "AWS_WEB_IDENTITY_TOKEN_FILE";
const S3_ENV_AWS_CONTAINER_CREDENTIALS_FULL_URI: &str = "AWS_CONTAINER_CREDENTIALS_FULL_URI";
const S3_ENV_AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: &str =
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE";

/// Resolve the StringId spelling of an option value.
fn option_str_id_spelling(opt: ConfigOption, repo_idx: usize) -> String {
    let id = cfg_option_idx_str_id(opt, repo_idx);
    String::from_utf8_lossy(&str_id_to_bytes(id)).into_owned()
}

/// Create an S3 storage from the configuration (`storageS3Helper`).
///
/// # Errors
/// An `assert` error when the configured `repo-type` is not `s3`, an `option-invalid` error when a
/// credential-flow environment variable is missing, or any error raised by [`storage_s3_new`].
pub fn storage_s3_helper(
    repo_idx: usize,
    write: bool,
    _path_expression_callback: Option<()>,
) -> Result<StorageS3, Error> {
    // Upstream asserts the repo type id: `ASSERT(cfgOptionIdxStrId(cfgOptRepoType, repoIdx) ==
    // STORAGE_S3_TYPE)`.
    let repo_type_id = cfg_option_idx_str_id(ConfigOption::RepoType, repo_idx);
    if repo_type_id != STORAGE_S3_TYPE {
        return Err(Error::throw(
            error_type(ASSERT),
            "assertion 'cfgOptionIdxStrId(cfgOptRepoType, repoIdx) == STORAGE_S3_TYPE' failed",
        ));
    }

    let endpoint_url = http_url_new_parse(
        &crate::ts(&cfg_option_idx_str(ConfigOption::RepoS3Endpoint, repo_idx)),
        HttpProtocolType::Any,
        HttpProtocolType::Https,
    )?;
    let endpoint = http_url_host(&endpoint_url).log_text();
    let mut port = http_url_port(&endpoint_url);
    let mut protocol_type = endpoint_url_protocol(&endpoint_url);

    let mut host: Option<String> = None;

    if cfg_option_idx_source(ConfigOption::RepoStorageHost, repo_idx) != ConfigSource::Default {
        let host_url = http_url_new_parse(
            &crate::ts(&cfg_option_idx_str(ConfigOption::RepoStorageHost, repo_idx)),
            HttpProtocolType::Any,
            HttpProtocolType::Https,
        )?;
        host = Some(http_url_host(&host_url).log_text());
        port = http_url_port(&host_url);
        protocol_type = endpoint_url_protocol(&host_url);
    }

    if cfg_option_idx_source(ConfigOption::RepoStoragePort, repo_idx) != ConfigSource::Default {
        port = cfg_option_idx_uint(ConfigOption::RepoStoragePort, repo_idx);
    }

    let key_type = S3KeyType::from_seq(cfg_option_idx_seq(ConfigOption::RepoS3KeyType, repo_idx));
    let mut role = cfg_option_idx_str_null(ConfigOption::RepoS3Role, repo_idx);
    let mut token_file: Option<String> = None;
    let mut cred_url: Option<String> = None;

    if key_type == S3KeyType::WebId {
        let role_env = std::env::var(S3_ENV_AWS_ROLE_ARN).ok();
        let token_env = std::env::var(S3_ENV_AWS_WEB_IDENTITY_TOKEN_FILE).ok();

        if role_env.is_none() || token_env.is_none() {
            return Err(Error::throw(
                error_type(OPTION_INVALID),
                format!(
                    "option '{}' is 'web-id' but '{S3_ENV_AWS_ROLE_ARN}' and \
                     '{S3_ENV_AWS_WEB_IDENTITY_TOKEN_FILE}' are not set",
                    cfg_option_idx_name(ConfigOption::RepoS3KeyType, repo_idx)
                ),
            ));
        }

        role = role_env;
        token_file = token_env;
    } else if key_type == S3KeyType::PodId {
        let cred_url_env = std::env::var(S3_ENV_AWS_CONTAINER_CREDENTIALS_FULL_URI).ok();
        let token_env = std::env::var(S3_ENV_AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE).ok();

        if cred_url_env.is_none() || token_env.is_none() {
            return Err(Error::throw(
                error_type(OPTION_INVALID),
                format!(
                    "option '{}' is 'pod-id' but \
                     '{S3_ENV_AWS_CONTAINER_CREDENTIALS_FULL_URI}' and \
                     '{S3_ENV_AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE}' are not set",
                    cfg_option_idx_name(ConfigOption::RepoS3KeyType, repo_idx)
                ),
            ));
        }

        cred_url = cred_url_env;
        token_file = token_env;
    }

    let cred_cmd = if key_type == S3KeyType::Process {
        cfg_option_idx_lst(ConfigOption::RepoS3ProcessCmd, repo_idx)
    } else {
        Vec::new()
    };

    let _ = option_str_id_spelling(ConfigOption::RepoS3UriStyle, repo_idx);

    let param = S3NewParam {
        path: cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        write,
        bucket: cfg_option_idx_str(ConfigOption::RepoS3Bucket, repo_idx),
        endpoint,
        region: cfg_option_idx_str(ConfigOption::RepoS3Region, repo_idx),
        service: cfg_option_idx_str(ConfigOption::RepoS3Service, repo_idx),
        key_type,
        uri_style: S3UriStyle::from_seq(cfg_option_idx_seq(ConfigOption::RepoS3UriStyle, repo_idx)),
        access_key: cfg_option_idx_str_null(ConfigOption::RepoS3Key, repo_idx),
        secret_access_key: cfg_option_idx_str_null(ConfigOption::RepoS3KeySecret, repo_idx),
        security_token: cfg_option_idx_str_null(ConfigOption::RepoS3Token, repo_idx),
        kms_key_id: cfg_option_idx_str_null(ConfigOption::RepoS3KmsKeyId, repo_idx),
        kms_context: kv_pairs(ConfigOption::RepoS3KmsContext, repo_idx),
        sse_customer_key: cfg_option_idx_str_null(ConfigOption::RepoS3SseCustomerKey, repo_idx),
        cred_role: role,
        token_file,
        cred_url,
        cred_cmd,
        sts_host: cfg_option_idx_str_null(ConfigOption::RepoS3StsHost, repo_idx),
        part_size: cfg_option_idx_uint64(ConfigOption::RepoStorageUploadChunkSize, repo_idx)
            as usize,
        tag: kv_pairs(ConfigOption::RepoStorageTag, repo_idx),
        host,
        port,
        timeout_ms: cfg_option_idx_uint64(ConfigOption::IoTimeout, repo_idx),
        protocol_type,
        verify_peer: crate_config::config::cfg_option_idx_bool(
            ConfigOption::RepoStorageVerifyTls,
            repo_idx,
        ),
        ca_file: cfg_option_idx_str_null(ConfigOption::RepoStorageCaFile, repo_idx),
        ca_path: cfg_option_idx_str_null(ConfigOption::RepoStorageCaPath, repo_idx),
        requester_pays: crate_config::config::cfg_option_idx_bool(
            ConfigOption::RepoS3RequesterPays,
            repo_idx,
        ),
        prefetch: cfg_option_idx_uint(ConfigOption::RepoStoragePrefetch, repo_idx),
        read_over: cfg_option_idx_uint64(ConfigOption::RepoStorageReadOver, repo_idx),
    };

    storage_s3_new(param)
}

/// The option list/key-value accessors are still stubs (`config.rs`), so a `repo-storage-tag` or
/// `repo-s3-kms-context` value is not yet available here. The driver takes the fully-resolved
/// ordered pairs, so wiring the real values is a one-line change when list support lands.
fn kv_pairs(_opt: ConfigOption, _repo_idx: usize) -> Vec<(String, String)> {
    Vec::new()
}

/// The protocol type of a parsed URL, mirroring `httpUrlProtocolType()`.
fn endpoint_url_protocol(url: &crate_io::http::url::HttpUrl) -> HttpProtocolType {
    crate_io::http::url::http_url_protocol_type(url)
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
            str_id(b"s3"),
            &mut cfg,
        );
        set(
            ConfigOption::RepoS3Endpoint,
            ConfigOptionDataType::String,
            CfgValue::Str("s3.amazonaws.com".to_string()),
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoS3Role,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        cfg
    }

    /// The three validation errors, run sequentially because they share the process-wide config.
    #[test]
    fn helper_validation_errors() {
        // A `repo-type` that is not `s3` trips upstream's assertion.
        let mut cfg = base_config();
        set(
            ConfigOption::RepoType,
            ConfigOptionDataType::StringId,
            str_id(b"posix"),
            &mut cfg,
        );
        cfg_init(cfg);
        let error = storage_s3_helper(0, false, None).unwrap_err();
        assert_eq!(error.name(), "assert");

        // `repo-s3-key-type=web-id` without the identity variables (`helper.c:73`).
        let mut cfg = base_config();
        set(
            ConfigOption::RepoS3KeyType,
            ConfigOptionDataType::StringId,
            CfgValue::StringId(2),
            &mut cfg,
        );
        cfg.options[ConfigOption::RepoS3KeyType as usize].sequence = true;
        cfg.options[ConfigOption::RepoS3KeyType as usize].index[0].sequence = 2;
        cfg_init(cfg);
        let error = storage_s3_helper(0, false, None).unwrap_err();
        assert_eq!(error.name(), "option-invalid");
        assert_eq!(
            error.message(),
            "option 'repo-s3-key-type' is 'web-id' but 'AWS_ROLE_ARN' and \
             'AWS_WEB_IDENTITY_TOKEN_FILE' are not set"
        );

        // `repo-s3-key-type=pod-id` without the container credential variables (`helper.c:95`).
        let mut cfg = base_config();
        set(
            ConfigOption::RepoS3KeyType,
            ConfigOptionDataType::StringId,
            CfgValue::StringId(3),
            &mut cfg,
        );
        cfg.options[ConfigOption::RepoS3KeyType as usize].sequence = true;
        cfg.options[ConfigOption::RepoS3KeyType as usize].index[0].sequence = 3;
        cfg_init(cfg);
        let error = storage_s3_helper(0, false, None).unwrap_err();
        assert_eq!(error.name(), "option-invalid");
        assert_eq!(
            error.message(),
            "option 'repo-s3-key-type' is 'pod-id' but \
             'AWS_CONTAINER_CREDENTIALS_FULL_URI' and \
             'AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE' are not set"
        );

        // A malformed endpoint fails at parse time (`helper.c:43`).
        let mut cfg = base_config();
        set(
            ConfigOption::RepoS3Endpoint,
            ConfigOptionDataType::String,
            CfgValue::Str("http://".to_string()),
            &mut cfg,
        );
        cfg_init(cfg);
        let error = storage_s3_helper(0, false, None).unwrap_err();
        assert_eq!(error.name(), "format");
        assert_eq!(error.message(), "invalid URL 'http://'");
    }

    /// The redact list carries every sensitive header name.
    #[test]
    fn redact_list_covers_secrets() {
        let list = crate::storage::header_redact_list();
        for name in [
            "authorization",
            "x-amz-date",
            "x-amz-server-side-encryption-customer-key",
            "x-amz-server-side-encryption-customer-key-md5",
            "x-amz-security-token",
        ] {
            assert!(list.exists(&crate::ts(name)), "missing redact: {name}");
        }
    }
}
