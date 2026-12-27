//! SFTP storage helper.
//!
//! Parity: `src/storage/sftp/helper.c` (`storageSftpHelper`). The helper resolves the `repo-sftp-*`
//! options for a repository index and builds the driver with [`storage_sftp_new`].

use crate_config::ConfigOption;
use crate_config::config::{
    cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_str_null, cfg_option_idx_uint,
    cfg_option_uint64,
};
use crate_error::Error;
use crate_types::string_id::str_id_to_bytes;

use super::session::{HostKeyCheckType, HostKeyHashType};
use super::storage::{STORAGE_SFTP_TYPE, SftpNewParam, SftpStorage, storage_sftp_new};
use crate::remote::storage::PathExpressionCallback;

/// Resolve the StringId spelling of an option value (e.g. `sha1`, `strict`).
fn option_str_id_spelling(opt: ConfigOption, repo_idx: usize) -> String {
    let id = cfg_option_idx_str_id(opt, repo_idx);
    String::from_utf8_lossy(&str_id_to_bytes(id)).into_owned()
}

/// Create an SFTP storage from the configuration (`storageSftpHelper`).
///
/// # Errors
/// If the configured `repo-type` is not `sftp`, if an option value is invalid, or if the connection
/// fails (see [`storage_sftp_new`]).
pub fn storage_sftp_helper(
    repo_idx: usize,
    write: bool,
    path_expression_callback: Option<PathExpressionCallback>,
) -> Result<SftpStorage, Error> {
    // The crate's Storage trait does not carry a path-expression callback, so it is recorded but not
    // applied; the storage's base path handles the repo prefix.
    let _ = path_expression_callback;

    // Upstream asserts the repo type id (`storageSftpHelper`): `ASSERT(cfgOptionIdxStrId(cfgOptRepoType,
    // repoIdx) == STORAGE_SFTP_TYPE)`.
    let repo_type_id = cfg_option_idx_str_id(ConfigOption::RepoType, repo_idx);
    assert_eq!(
        repo_type_id, STORAGE_SFTP_TYPE,
        "assertion 'cfgOptionIdxStrId(cfgOptRepoType, repoIdx) == STORAGE_SFTP_TYPE' failed"
    );

    let hash_type = HostKeyHashType::parse(&option_str_id_spelling(
        ConfigOption::RepoSftpHostKeyHashType,
        repo_idx,
    ))?;
    let check_type = HostKeyCheckType::parse(&option_str_id_spelling(
        ConfigOption::RepoSftpHostKeyCheckType,
        repo_idx,
    ))?;

    let param = SftpNewParam {
        path: cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        host: cfg_option_idx_str(ConfigOption::RepoSftpHost, repo_idx),
        port: cfg_option_idx_uint(ConfigOption::RepoSftpHostPort, repo_idx),
        user: cfg_option_idx_str(ConfigOption::RepoSftpHostUser, repo_idx),
        timeout_ms: cfg_option_uint64(ConfigOption::IoTimeout),
        key_priv: cfg_option_idx_str(ConfigOption::RepoSftpPrivateKeyFile, repo_idx),
        host_key_hash_type: hash_type,
        write,
        mode_file: 0,
        mode_path: 0,
        key_pub: cfg_option_idx_str_null(ConfigOption::RepoSftpPublicKeyFile, repo_idx),
        key_passphrase: cfg_option_idx_str_null(
            ConfigOption::RepoSftpPrivateKeyPassphrase,
            repo_idx,
        ),
        host_key_check_type: check_type,
        host_fingerprint: cfg_option_idx_str_null(ConfigOption::RepoSftpHostFingerprint, repo_idx),
        known_hosts: cfg_option_idx_lst_known_hosts(repo_idx),
    };

    storage_sftp_new(param)
}

/// `repo-sftp-known-host` values for `repo_idx` (`cfgOptionIdxLst(cfgOptRepoSftpKnownHost)`).
///
/// An empty list makes the driver fall back to the `ssh` default known-hosts files, exactly as
/// upstream does for an empty option. Each entry is trimmed and a leading `~/` is expanded by
/// [`session::known_hosts_files`].
fn cfg_option_idx_lst_known_hosts(repo_idx: usize) -> Vec<String> {
    crate_config::config::cfg_option_idx_lst(ConfigOption::RepoSftpKnownHost, repo_idx)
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

    use crate::sftp::session;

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

    /// Mark an option valid but unset (so the nullable accessors can read it).
    fn mark_valid(opt: ConfigOption, data_type: ConfigOptionDataType, cfg: &mut Config) {
        let o = &mut cfg.options[opt as usize];
        o.valid = true;
        o.data_type = data_type;
    }

    fn test_config() -> Config {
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
            command: ConfigCommand::Backup,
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
            str_id(b"sftp"),
            &mut cfg,
        );
        set(
            ConfigOption::RepoPath,
            ConfigOptionDataType::String,
            CfgValue::Str("/repo".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoSftpHost,
            ConfigOptionDataType::String,
            CfgValue::Str("localhost".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoSftpHostPort,
            ConfigOptionDataType::Integer,
            CfgValue::Int(1),
            &mut cfg,
        );
        set(
            ConfigOption::RepoSftpHostUser,
            ConfigOptionDataType::String,
            CfgValue::Str("u".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::IoTimeout,
            ConfigOptionDataType::Integer,
            CfgValue::Int(1000),
            &mut cfg,
        );
        set(
            ConfigOption::RepoSftpPrivateKeyFile,
            ConfigOptionDataType::String,
            CfgValue::Str("/key".to_string()),
            &mut cfg,
        );
        set(
            ConfigOption::RepoSftpHostKeyHashType,
            ConfigOptionDataType::StringId,
            str_id(b"sha1"),
            &mut cfg,
        );
        set(
            ConfigOption::RepoSftpHostKeyCheckType,
            ConfigOptionDataType::StringId,
            str_id(b"strict"),
            &mut cfg,
        );

        // Nullable options the helper reads; valid but unset.
        mark_valid(
            ConfigOption::RepoSftpPublicKeyFile,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoSftpPrivateKeyPassphrase,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        mark_valid(
            ConfigOption::RepoSftpHostFingerprint,
            ConfigOptionDataType::String,
            &mut cfg,
        );
        // `repo-sftp-known-host` is a list option the helper reads; valid but unset.
        mark_valid(
            ConfigOption::RepoSftpKnownHost,
            ConfigOptionDataType::List,
            &mut cfg,
        );

        cfg
    }

    #[test]
    fn helper_resolves_config_and_attempts_connection() {
        let _guard = crate::test_support::CONFIG_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cfg_init(test_config());
        let err = storage_sftp_helper(0, false, None).unwrap_err();
        // Port 1 is closed, so the TCP connect fails before any SSH exchange.
        assert_eq!(err.name(), "service");
        assert!(
            err.message().starts_with("unable to connect to sftp host"),
            "unexpected message: {}",
            err.message()
        );
    }

    /// `repo-sftp-known-host` is a list option: every supplied value is carried by the config layer
    /// and expanded by the driver (`storageSftpKnownHostsFilesList`, `storage.c:639`).
    #[test]
    fn known_host_list_is_carried_from_config() {
        let _guard = crate::test_support::CONFIG_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut cfg = test_config();
        let o = &mut cfg.options[ConfigOption::RepoSftpKnownHost as usize];
        o.index[0].set = true;
        o.index[0].value = Some(CfgValue::List(vec![
            "  ~/.ssh/pgbackrest_known_hosts  ".to_string(),
            "/etc/ssh/ssh_known_hosts".to_string(),
        ]));
        cfg_init(cfg);

        let list = cfg_option_idx_lst_known_hosts(0);
        assert_eq!(
            list,
            vec![
                "  ~/.ssh/pgbackrest_known_hosts  ".to_string(),
                "/etc/ssh/ssh_known_hosts".to_string()
            ]
        );

        // The driver trims each entry and expands a leading tilde, matching upstream.
        let files = session::known_hosts_files(&list);
        assert_eq!(
            files[0],
            format!(
                "{}/.ssh/pgbackrest_known_hosts",
                session::user_home().expect("HOME is set")
            )
        );
        assert_eq!(files[1], "/etc/ssh/ssh_known_hosts");
    }
}
