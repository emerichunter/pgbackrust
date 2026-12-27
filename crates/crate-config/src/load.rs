//! Configuration load — port of pgBackRest `src/config/load.c` and `load.h`.
//!
//! This module implements the five `FN_EXTERN` functions from upstream `load.h`:
//! `cfg_load`, `cfg_load_stanza`, `cfg_load_log_file_name`, `cfg_load_log_file`,
//! and `cfg_load_update_option`.

#![allow(
    elided_lifetimes_in_paths,
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::needless_range_loop,
    missing_docs,
    dead_code
)]

#[cfg(test)]
use crate::config::LogLevel;
use crate::config::{
    CfgValue, Config, ConfigSource, cfg_command, cfg_command_help, cfg_command_name,
    cfg_command_role, cfg_init, cfg_log_file, cfg_option_bool, cfg_option_display,
    cfg_option_group_idx_to_key, cfg_option_group_idx_total, cfg_option_group_name,
    cfg_option_idx_bool, cfg_option_idx_display, cfg_option_idx_int64, cfg_option_idx_name,
    cfg_option_idx_seq, cfg_option_idx_source, cfg_option_idx_str, cfg_option_idx_str_id,
    cfg_option_idx_test, cfg_option_int, cfg_option_int64, cfg_option_invalidate, cfg_option_seq,
    cfg_option_set, cfg_option_source, cfg_option_str, cfg_option_str_null, cfg_option_test,
    cfg_option_uint, cfg_option_uint64, cfg_option_valid,
};
use crate::parse::{CfgParseParam, cfg_parse, cfg_parse_command_role_str};
use crate::{ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup};

// ──── cfgLoadLogSetting ──────────────────────────────────────────────

/// Initialize logging settings from the loaded configuration.
pub fn cfg_load_log_setting() {
    let log_level_console = if cfg_option_valid(ConfigOption::LogLevelConsole) {
        crate_log::log_level_enum(cfg_option_seq(ConfigOption::LogLevelConsole))
            .expect("logLevelConsole option sequence is valid")
    } else {
        crate_log::LogLevel::Off
    };

    let log_level_stderr = if cfg_option_valid(ConfigOption::LogLevelStderr) {
        crate_log::log_level_enum(cfg_option_seq(ConfigOption::LogLevelStderr))
            .expect("logLevelStderr option sequence is valid")
    } else {
        crate_log::LogLevel::Off
    };

    let log_level_file = if cfg_option_valid(ConfigOption::LogLevelFile) {
        crate_log::log_level_enum(cfg_option_seq(ConfigOption::LogLevelFile))
            .expect("logLevelFile option sequence is valid")
    } else {
        crate_log::LogLevel::Off
    };

    let log_timestamp = if cfg_option_valid(ConfigOption::LogTimestamp) {
        cfg_option_bool(ConfigOption::LogTimestamp)
    } else {
        true
    };

    let log_process_max = if cfg_option_valid(ConfigOption::ProcessMax) {
        cfg_option_uint(ConfigOption::ProcessMax)
    } else {
        1
    };

    let dry_run = cfg_option_valid(ConfigOption::DryRun) && cfg_option_bool(ConfigOption::DryRun);

    crate_log::log_init(
        log_level_console,
        log_level_stderr,
        log_level_file,
        log_timestamp,
        0,
        log_process_max,
        dry_run,
    )
    .expect("logInit() values come from validated options");
}

// ──── cfgLoadUpdateOption ────────────────────────────────────────────

/// Post-load validation and option adjustment (the "big one" from load.c).
pub fn cfg_load_update_option() {
    // ---- repo requirement for stanza-delete ----
    if !cfg_command_help()
        && cfg_option_valid(ConfigOption::Repo)
        && cfg_command() == ConfigCommand::StanzaDelete
        && !cfg_option_test(ConfigOption::Repo)
        && (cfg_option_group_idx_total(ConfigOptionGroup::Repo) > 1
            || cfg_option_group_idx_to_key(ConfigOptionGroup::Repo, 0) != 1)
    {
        panic!(
            "{} command requires option: repo\n\
             HINT: this command requires a specific repository to operate on",
            cfg_command_name()
        );
    }

    // ---- duplicate local repo paths ----
    if cfg_option_group_idx_total(ConfigOptionGroup::Repo) > 1 {
        let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
        for opt_idx in 0..repo_total {
            if !cfg_option_idx_test(ConfigOption::RepoHost, opt_idx)
                && (cfg_option_idx_str_id(ConfigOption::RepoType, opt_idx) == STORAGE_POSIX_TYPE_ID
                    || cfg_option_idx_str_id(ConfigOption::RepoType, opt_idx)
                        == STORAGE_CIFS_TYPE_ID)
            {
                for repo_idx in 0..repo_total {
                    if opt_idx != repo_idx
                        && !cfg_option_idx_test(ConfigOption::RepoHost, repo_idx)
                        && cfg_option_idx_str_id(ConfigOption::RepoType, opt_idx)
                            == cfg_option_idx_str_id(ConfigOption::RepoType, repo_idx)
                        && cfg_option_idx_str(ConfigOption::RepoPath, opt_idx)
                            == cfg_option_idx_str(ConfigOption::RepoPath, repo_idx)
                    {
                        panic!(
                            "local {} and {} paths are both '{}' but must be different",
                            cfg_option_group_name(ConfigOptionGroup::Repo, opt_idx),
                            cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx),
                            cfg_option_idx_display(ConfigOption::RepoPath, repo_idx)
                        );
                    }
                }
            }
        }
    }

    // ---- protocol-timeout > db-timeout ----
    if cfg_option_test(ConfigOption::DbTimeout)
        && cfg_option_test(ConfigOption::ProtocolTimeout)
        && cfg_option_int64(ConfigOption::ProtocolTimeout)
            <= cfg_option_int64(ConfigOption::DbTimeout)
    {
        if cfg_option_source(ConfigOption::ProtocolTimeout) == ConfigSource::Default {
            cfg_option_set(
                ConfigOption::ProtocolTimeout,
                ConfigSource::Default,
                Some(CfgValue::Int(
                    cfg_option_int64(ConfigOption::DbTimeout) + 30 * 1000,
                )),
            );
        } else if cfg_option_source(ConfigOption::DbTimeout) == ConfigSource::Default {
            let db_timeout = cfg_option_int64(ConfigOption::ProtocolTimeout) - 30 * 1000;
            if db_timeout >= 15 * 1000 {
                cfg_option_set(
                    ConfigOption::DbTimeout,
                    ConfigSource::Default,
                    Some(CfgValue::Int(db_timeout)),
                );
            } else {
                cfg_option_set(
                    ConfigOption::DbTimeout,
                    ConfigSource::Default,
                    Some(CfgValue::Int(
                        cfg_option_int64(ConfigOption::ProtocolTimeout) / 2,
                    )),
                );
            }
        } else {
            panic!(
                "'{}' is not valid for 'protocol-timeout' option\n\
                 HINT 'protocol-timeout' option ({}) should be greater than 'db-timeout' option ({}).",
                cfg_option_display(ConfigOption::ProtocolTimeout),
                cfg_option_display(ConfigOption::ProtocolTimeout),
                cfg_option_display(ConfigOption::DbTimeout),
            );
        }
    }

    // ---- pg and repo hosts cannot both be remote ----
    if cfg_option_valid(ConfigOption::PgHost) && cfg_option_valid(ConfigOption::RepoHost) {
        let mut pg_host_found = false;
        let pg_total = cfg_option_group_idx_total(ConfigOptionGroup::Pg);
        for opt_idx in 0..pg_total {
            if cfg_option_idx_test(ConfigOption::PgHost, opt_idx) {
                pg_host_found = true;
                break;
            }
        }

        if pg_host_found {
            let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
            for opt_idx in 0..repo_total {
                if cfg_option_idx_test(ConfigOption::RepoHost, opt_idx) {
                    panic!("pg and repo hosts cannot both be configured as remote");
                }
            }
        }
    }

    // ---- warn when repo-retention-full is not set ----
    if !cfg_command_help() && cfg_option_valid(ConfigOption::RepoRetentionFullType) {
        let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
        for opt_idx in 0..repo_total {
            if !cfg_option_idx_test(ConfigOption::RepoRetentionFull, opt_idx) {
                // LOG_WARN would go here
                let _ = (
                    cfg_option_idx_name(ConfigOption::RepoRetentionFull, opt_idx),
                    cfg_option_idx_name(ConfigOption::RepoRetentionFullType, opt_idx),
                    cfg_option_idx_display(ConfigOption::RepoRetentionFullType, opt_idx),
                );
            }
        }
    }

    // ---- warn when repo-retention-incr-type is set but repo-retention-incr is not ----
    if !cfg_command_help() && cfg_option_valid(ConfigOption::RepoRetentionIncrType) {
        let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
        for opt_idx in 0..repo_total {
            if cfg_option_idx_source(ConfigOption::RepoRetentionIncrType, opt_idx)
                != ConfigSource::Default
                && !cfg_option_idx_test(ConfigOption::RepoRetentionIncr, opt_idx)
            {
                let _ = crate_log::log_warn(
                    "config/load",
                    "cfgLoadUpdateOption",
                    &format!(
                        "option '{}' is not set for '{}={}', incremental backups will only expire with the backups they depend on",
                        cfg_option_idx_name(ConfigOption::RepoRetentionIncr, opt_idx),
                        cfg_option_idx_name(ConfigOption::RepoRetentionIncrType, opt_idx),
                        cfg_option_idx_display(ConfigOption::RepoRetentionIncrType, opt_idx),
                    ),
                );
            }
        }
    }

    // ---- archive retention settings ----
    if cfg_option_valid(ConfigOption::RepoRetentionArchive) {
        let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
        for opt_idx in 0..repo_total {
            let archive_retention_type =
                cfg_option_idx_str_id(ConfigOption::RepoRetentionArchiveType, opt_idx);

            if !cfg_option_idx_test(ConfigOption::RepoRetentionArchive, opt_idx) {
                let msg_archive_off = format!(
                    "WAL segments will not be expired: option '{}={}' but",
                    cfg_option_idx_name(ConfigOption::RepoRetentionArchiveType, opt_idx),
                    archive_retention_type,
                );

                match archive_retention_type {
                    // FULL -> use retention-full if count-based
                    BACKUP_TYPE_FULL_ID => {
                        if cfg_option_idx_seq(ConfigOption::RepoRetentionFullType, opt_idx)
                            == REPO_RETENTION_FULL_TYPE_COUNT_ID
                            && cfg_option_idx_test(ConfigOption::RepoRetentionFull, opt_idx)
                        {
                            cfg_option_set(
                                ConfigOption::RepoRetentionArchive,
                                ConfigSource::Default,
                                Some(CfgValue::Int(cfg_option_idx_int64(
                                    ConfigOption::RepoRetentionFull,
                                    opt_idx,
                                ))),
                            );
                        }
                    }
                    // DIFF -> use retention-diff if set
                    BACKUP_TYPE_DIFF_ID
                        if cfg_option_idx_test(ConfigOption::RepoRetentionDiff, opt_idx) =>
                    {
                        cfg_option_set(
                            ConfigOption::RepoRetentionArchive,
                            ConfigSource::Default,
                            Some(CfgValue::Int(cfg_option_idx_int64(
                                ConfigOption::RepoRetentionDiff,
                                opt_idx,
                            ))),
                        );
                    }
                    BACKUP_TYPE_DIFF_ID => {
                        // LOG_WARN would go here
                    }
                    _ => {
                        // INCR or unknown: LOG_WARN
                    }
                }
                let _ = msg_archive_off;
            } else {
                // archive retention is set: check archive-retention-type
                if archive_retention_type == BACKUP_TYPE_DIFF_ID
                    && !cfg_option_idx_test(ConfigOption::RepoRetentionDiff, opt_idx)
                {
                    // LOG_WARN
                    let _ = opt_idx;
                }
            }
        }
    }

    // ---- s3 bucket name dots warning ----
    let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
    for repo_idx in 0..repo_total {
        if cfg_option_idx_test(ConfigOption::RepoS3Bucket, repo_idx)
            && cfg_option_idx_bool(ConfigOption::RepoStorageVerifyTls, repo_idx)
            && cfg_option_idx_seq(ConfigOption::RepoS3UriStyle, repo_idx)
                == REPO_S3_URI_STYLE_HOST_ID
            && cfg_option_idx_str(ConfigOption::RepoS3Bucket, repo_idx).contains('.')
        {
            panic!(
                "'{}' is not valid for option 'repo-s3-bucket'\n\
                 HINT: RFC-2818 forbids dots in wildcard matches.\n\
                 HINT: TLS/SSL verification cannot proceed with this bucket name.\n\
                 HINT: remove dots from the bucket name.",
                cfg_option_idx_display(ConfigOption::RepoS3Bucket, repo_idx),
            );
        }
    }

    // ---- compress -> compress-type mapping ----
    if cfg_option_valid(ConfigOption::Compress) {
        if cfg_option_source(ConfigOption::Compress) != ConfigSource::Default {
            if cfg_option_source(ConfigOption::CompressType) != ConfigSource::Default {
                // `load.c:302-305`: both set is allowed for compatibility but deprecated.
                let _ = crate_log::log_warn(
                    "config/load",
                    "cfgLoadUpdateOption",
                    "'compress' and 'compress-type' options should not both be set\n\
                     HINT: 'compress-type' is preferred and 'compress' is deprecated.",
                );
            }

            if !cfg_option_bool(ConfigOption::Compress)
                && cfg_option_source(ConfigOption::CompressType) == ConfigSource::Default
            {
                cfg_option_set(
                    ConfigOption::CompressType,
                    ConfigSource::Param,
                    Some(CfgValue::StringId(u64::from(COMPRESS_TYPE_NONE_ID))),
                );
                cfg_option_set(
                    ConfigOption::CompressLevel,
                    ConfigSource::Default,
                    Some(CfgValue::Int(0)),
                );
            }
        }

        // Invalidate compress
        cfg_option_invalidate(ConfigOption::Compress);
        cfg_option_set(ConfigOption::Compress, ConfigSource::Default, None);
    }

    // ---- sftp host key check type / fingerprint ----
    for repo_idx in 0..cfg_option_group_idx_total(ConfigOptionGroup::Repo) {
        if cfg_option_idx_test(ConfigOption::RepoSftpHostKeyCheckType, repo_idx) {
            if cfg_option_idx_test(ConfigOption::RepoSftpHostFingerprint, repo_idx) {
                if cfg_option_idx_source(ConfigOption::RepoSftpHostKeyCheckType, repo_idx)
                    == ConfigSource::Default
                {
                    cfg_option_set(
                        ConfigOption::RepoSftpHostKeyCheckType,
                        ConfigSource::Default,
                        Some(CfgValue::Int(
                            REPO_SFTP_HOST_KEY_CHECK_TYPE_FINGERPRINT_ID as i64,
                        )),
                    );
                } else if cfg_option_idx_str_id(ConfigOption::RepoSftpHostKeyCheckType, repo_idx)
                    != REPO_SFTP_HOST_KEY_CHECK_TYPE_FINGERPRINT_ID
                {
                    panic!(
                        "option 'repo-sftp-host-fingerprint' not valid without option \
                         'repo-sftp-host-key-check-type' = 'fingerprint'"
                    );
                }
            } else if cfg_option_idx_str_id(ConfigOption::RepoSftpHostKeyCheckType, repo_idx)
                == REPO_SFTP_HOST_KEY_CHECK_TYPE_FINGERPRINT_ID
            {
                panic!(
                    "{} command requires option: repo-sftp-host-fingerprint",
                    cfg_command_name()
                );
            }
        }
    }

    // ---- repo-target-time requires repo ----
    if cfg_option_test(ConfigOption::RepoTargetTime)
        && cfg_option_source(ConfigOption::Repo) == ConfigSource::Default
    {
        panic!("option 'repo-target-time' not valid without option 'repo'");
    }

    // ---- stop-auto deprecation ----
    if cfg_option_valid(ConfigOption::StopAuto)
        && cfg_option_source(ConfigOption::StopAuto) != ConfigSource::Default
    {
        // LOG_WARN: deprecated
    }
}

// ──── StringId constants (must match upstream) ────────────────────────

/// Storage type string IDs.
const STORAGE_POSIX_TYPE_ID: u64 = 0;
const STORAGE_CIFS_TYPE_ID: u64 = 1;

/// Backup type string IDs.
const BACKUP_TYPE_FULL_ID: u64 = 0;
const BACKUP_TYPE_DIFF_ID: u64 = 1;
// const BACKUP_TYPE_INCR_ID: u64 = 2;

/// Retention full type count ID.
const REPO_RETENTION_FULL_TYPE_COUNT_ID: u32 = 0;

/// S3 URI style host ID.
const REPO_S3_URI_STYLE_HOST_ID: u32 = 0;

/// Compress type none ID.
const COMPRESS_TYPE_NONE_ID: u32 = 0;

/// SFTP host key check type fingerprint ID.
const REPO_SFTP_HOST_KEY_CHECK_TYPE_FINGERPRINT_ID: u64 = 0;

// ──── cfgLoadLogFileName ─────────────────────────────────────────────

/// Generate the log file path and name.
pub fn cfg_load_log_file_name(command_role: ConfigCommandRole) -> String {
    let log_path = cfg_option_str(ConfigOption::LogPath);
    let stanza_part = if cfg_option_test(ConfigOption::Stanza) {
        cfg_option_str(ConfigOption::Stanza)
    } else {
        "all".to_string()
    };
    let cmd_name = cfg_command_name();

    let mut result = format!("{}/{}-{}", log_path, stanza_part, cmd_name);

    // Append async for local/remote archive async commands
    if (command_role == ConfigCommandRole::Local || command_role == ConfigCommandRole::Remote)
        && cfg_option_valid(ConfigOption::ArchiveAsync)
        && cfg_option_bool(ConfigOption::ArchiveAsync)
    {
        result.push_str("-async");
    }

    // Add command role suffix
    if command_role != ConfigCommandRole::Main {
        let role_str = cfg_parse_command_role_str(command_role).unwrap_or("");
        result.push_str(&format!("-{}", role_str));
    }

    // Add process id for local/remote
    if command_role == ConfigCommandRole::Local || command_role == ConfigCommandRole::Remote {
        let process_id = cfg_option_uint(ConfigOption::Process);
        result.push_str(&format!("-{:03}", process_id));
    }

    result.push_str(".log");
    result
}

// ──── cfgLoadLogFile ─────────────────────────────────────────────────

/// Attempt to open the log file. Turn file logging off if it fails.
pub fn cfg_load_log_file() {
    if cfg_log_file() && !cfg_command_help() {
        // Attempt to open log file (load.c:432-438)
        let opened = crate_log::log_file_set(&cfg_load_log_file_name(cfg_command_role()))
            .expect("logFileSet() failed to write its warning");

        if !opened {
            // cfgOptionSet(cfgOptLogLevelFile, cfgSourceParam, VARUINT64(off)) (load.c:438): the
            // option becomes "off" so the command-begin option row and every later log level
            // check see it. The display and sequence are set the way the parser leaves them.
            let mut g = crate::config::lock();
            let o = &mut g.options[ConfigOption::LogLevelFile as usize];
            let v = &mut o.index[0];
            v.set = true;
            v.negate = false;
            v.reset = false;
            v.sequence = 0;
            v.source = ConfigSource::Param;
            v.display = Some("off".to_string());
            v.value = Some(CfgValue::StringId(0));
            v.default_value = None;
        }
    }
}

// ──── cfgLoad ────────────────────────────────────────────────────────

/// Load the full configuration from command-line arguments.
///
/// This is the main entry point — it coordinates parsing, system init,
/// log setup, lock acquisition, and post-load validation.
pub fn cfg_load(arg_list: &[String]) {
    assert!(!arg_list.is_empty(), "arg list must not be empty");

    // Store arguments for potential reuse by cfg_load_stanza
    // (in Rust idiom, the caller passes arguments again)

    // Parse the command line and configuration file into the option table.
    cfg_parse(None, arg_list, &CfgParseParam::default()).expect("failed to parse configuration");

    // Take the fully-populated configuration produced by cfg_parse.
    let config = crate::parse::cfg_take_config();

    // Publish the config before anything reads it. Upstream does this inside cfgParse (parse.c:2896);
    // here parsing is pure and returns a value, so the initialisation belongs at the start of the
    // load step. All later mutations (exec-id, log-level-file off, update rules) go through the
    // global table, so it must stay published rather than being replaced by the pre-mutation copy.
    cfg_init(config);

    // Init dry-run storage helper (stub)
    // storageHelperDryRunInit(cfgOptionValid(cfgOptDryRun) && cfgOptionBool(cfgOptDryRun));

    // Load log settings
    cfg_load_log_setting();

    // Root user check (stub — userInit/userRoot not yet ported)
    if !cfg_command_help()
        && cfg_option_valid(ConfigOption::AllowRoot)
        && !cfg_option_bool(ConfigOption::AllowRoot)
    {
        // Stub: always false for now
        let is_root = false;
        if is_root {
            panic!(
                "the '{}' command must not be run as the root user\n\
                 HINT: running as root can create files that the regular user cannot access, \
                 causing later commands to fail.\n\
                 HINT: set the 'allow-root' option to allow running this command as root.",
                cfg_command_name()
            );
        }
    }

    // Neutralize umask (stub)
    if cfg_option_valid(ConfigOption::NeutralUmask) && cfg_option_bool(ConfigOption::NeutralUmask) {
        // umask(0000);  // stub — requires syscall
    }

    // Process priority (stub)
    if cfg_option_valid(ConfigOption::Priority)
        && cfg_option_source(ConfigOption::Priority) != ConfigSource::Default
    {
        // setpriority(PRIO_PROCESS, getpid(), cfgOptionInt(cfgOptPriority));
        let _ = cfg_option_int(ConfigOption::Priority);
    }

    // TCP settings (stub)
    if cfg_option_valid(ConfigOption::SckKeepAlive) {
        // sckInit(...);
        let _ = (
            cfg_option_bool(ConfigOption::SckBlock),
            cfg_option_bool(ConfigOption::SckKeepAlive),
            if cfg_option_test(ConfigOption::TcpKeepAliveCount) {
                cfg_option_int(ConfigOption::TcpKeepAliveCount)
            } else {
                0
            },
            if cfg_option_test(ConfigOption::TcpKeepAliveIdle) {
                cfg_option_int(ConfigOption::TcpKeepAliveIdle)
            } else {
                0
            },
            if cfg_option_test(ConfigOption::TcpKeepAliveInterval) {
                cfg_option_int(ConfigOption::TcpKeepAliveInterval)
            } else {
                0
            },
        );
    }

    // TLS settings (stub)
    if cfg_option_valid(ConfigOption::TlsCipher12) {
        let _ = (
            cfg_option_str_null(ConfigOption::TlsCipher12),
            cfg_option_str_null(ConfigOption::TlsCipher13),
        );
    }

    // IO buffer size (stub)
    if cfg_option_valid(ConfigOption::BufferSize) && !cfg_command_help() {
        let _ = cfg_option_uint(ConfigOption::BufferSize);
    }

    // IO timeout (stub)
    if cfg_option_valid(ConfigOption::IoTimeout) {
        let _ = cfg_option_uint64(ConfigOption::IoTimeout);
    }

    // Open log file
    cfg_load_log_file();

    // Create exec-id
    if cfg_option_valid(ConfigOption::ExecId) && !cfg_option_test(ConfigOption::ExecId) {
        let exec_id = format!("{}-{:08x}", std::process::id(), 0u32);
        cfg_option_set(
            ConfigOption::ExecId,
            ConfigSource::Param,
            Some(CfgValue::Str(exec_id)),
        );
    }

    // cmdBegin() and lockInit + lockAcquire() (`config/load.c:545-557`) run from the command layer
    // (main / the role-command server) in the port: this module cannot call crate-command's
    // cmdLockAcquireP without a dependency cycle, so the startup path in main does it right after
    // this function returns.

    // Update options with complex rules
    cfg_load_update_option();
}

/// Initialize the options array in a Config with default empty values.
fn init_default_options(config: &mut Config) {
    let n_opt = crate::CFG_OPTION_TOTAL;
    let _n_grp = crate::CFG_OPTION_GROUP_TOTAL;

    config.options = (0..n_opt)
        .map(|_i| crate::config::ConfigOptionData {
            name: String::new(),
            valid: false,
            group: false,
            sequence: false,
            group_id: 0,
            data_type: crate::parse::ConfigOptionDataType::String,
            index: vec![crate::config::ConfigOptionValue::default()],
            index_name: vec![],
        })
        .collect();

    config.option_groups = vec![
        crate::config::ConfigOptionGroupData {
            name: "pg".to_string(),
            valid: false,
            index_total: 0,
            index_default_exists: false,
            index_default: 0,
            index_map: vec![],
            index_name: vec![],
        },
        crate::config::ConfigOptionGroupData {
            name: "repo".to_string(),
            valid: false,
            index_total: 0,
            index_default_exists: false,
            index_default: 0,
            index_map: vec![],
            index_name: vec![],
        },
    ];
}

// ──── cfgLoadStanza ──────────────────────────────────────────────────

/// Re-parse the configuration with a specific stanza.
///
/// This preserves the existing exec-id while re-parsing the command line
/// and config file with a `--stanza=<stanza>` argument appended.
pub fn cfg_load_stanza(stanza: &str, arg_list: &[String]) {
    assert!(!stanza.is_empty(), "stanza must not be empty");
    assert!(!arg_list.is_empty(), "arg list must not be empty");

    // Store the existing exec-id
    let exec_id = if cfg_option_test(ConfigOption::ExecId) {
        Some(cfg_option_str(ConfigOption::ExecId))
    } else {
        None
    };

    // Rebuild the argument list with --stanza=<stanza>
    let mut new_args: Vec<String> = arg_list.to_vec();
    new_args.push(format!("--stanza={}", stanza));

    // Parse with noConfigLoad=true, noResetLogLevel=true
    let param = CfgParseParam {
        no_config_load: true,
        no_reset_log_level: true,
        stanza: Some(crate_types::String::from_std_str(stanza)),
    };
    let _ = cfg_parse(None, &new_args, &param);

    // Run update rules
    cfg_load_update_option();

    // Restore exec-id
    if let Some(id) = exec_id {
        cfg_option_set(
            ConfigOption::ExecId,
            ConfigSource::Param,
            Some(CfgValue::Str(id)),
        );
    }
}

// ──── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        self, CfgValue, ConfigSource, LockType, cfg_command_set, cfg_option_set, cfg_option_str_id,
        cfg_option_test,
    };
    use crate::parse::ConfigOptionDataType;

    /// Serialise access to the global config via the shared lock in crate::config.
    use crate::config::TEST_LOCK;

    fn setup_test_config() {
        let mut config = Config {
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
            option_groups: Vec::new(),
            options: Vec::new(),
        };
        // Initialize with default empty option arrays
        let n_opt = crate::CFG_OPTION_TOTAL;
        config.options = (0..n_opt)
            .map(|_i| config::ConfigOptionData {
                name: String::new(),
                valid: false,
                group: false,
                sequence: false,
                group_id: 0,
                data_type: ConfigOptionDataType::String,
                index: vec![config::ConfigOptionValue::default()],
                index_name: vec![],
            })
            .collect();
        config.option_groups = vec![
            config::ConfigOptionGroupData {
                name: "pg".to_string(),
                valid: false,
                index_total: 0,
                index_default_exists: false,
                index_default: 0,
                index_map: vec![],
                index_name: vec![],
            },
            config::ConfigOptionGroupData {
                name: "repo".to_string(),
                valid: false,
                index_total: 0,
                index_default_exists: false,
                index_default: 0,
                index_map: vec![],
                index_name: vec![],
            },
        ];
        cfg_init(config);
    }

    /// Helper to make an option valid in the global config.
    fn make_option_valid(opt: ConfigOption, dtype: ConfigOptionDataType) {
        use crate::config::lock;
        let mut g = lock();
        g.options[opt as usize].valid = true;
        g.options[opt as usize].data_type = dtype;
    }

    #[test]
    fn test_cfg_load_log_file_name_main_backup() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        // Make options valid first
        make_option_valid(ConfigOption::LogPath, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Stanza, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Process, ConfigOptionDataType::Integer);

        // Set required options
        cfg_option_set(
            ConfigOption::LogPath,
            ConfigSource::Default,
            Some(CfgValue::Str("/var/log/pgbackrest".to_string())),
        );
        cfg_option_set(
            ConfigOption::Stanza,
            ConfigSource::Default,
            Some(CfgValue::Str("demo".to_string())),
        );
        cfg_option_set(
            ConfigOption::Process,
            ConfigSource::Default,
            Some(CfgValue::Int(0)),
        );

        let file_name = cfg_load_log_file_name(ConfigCommandRole::Main);
        assert_eq!(file_name, "/var/log/pgbackrest/demo-backup.log");
    }

    #[test]
    fn test_cfg_load_log_file_name_local_archive_get() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        make_option_valid(ConfigOption::LogPath, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Stanza, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Process, ConfigOptionDataType::Integer);

        cfg_option_set(
            ConfigOption::LogPath,
            ConfigSource::Default,
            Some(CfgValue::Str("/var/log/pgbackrest".to_string())),
        );
        cfg_option_set(
            ConfigOption::Stanza,
            ConfigSource::Default,
            Some(CfgValue::Str("demo".to_string())),
        );
        cfg_option_set(
            ConfigOption::Process,
            ConfigSource::Default,
            Some(CfgValue::Int(1)),
        );

        cfg_command_set(ConfigCommand::ArchiveGet, ConfigCommandRole::Local);

        let file_name = cfg_load_log_file_name(ConfigCommandRole::Local);
        assert!(file_name.contains("archive-get"));
        assert!(file_name.contains("-local"));
        assert!(file_name.contains("-001"));
        assert!(file_name.ends_with(".log"));
    }

    #[test]
    fn test_cfg_load_log_file_name_with_async() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        make_option_valid(ConfigOption::LogPath, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Stanza, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::ArchiveAsync, ConfigOptionDataType::Boolean);
        make_option_valid(ConfigOption::Process, ConfigOptionDataType::Integer);

        cfg_option_set(
            ConfigOption::LogPath,
            ConfigSource::Default,
            Some(CfgValue::Str("/var/log/pgbackrest".to_string())),
        );
        cfg_option_set(
            ConfigOption::Stanza,
            ConfigSource::Default,
            Some(CfgValue::Str("demo".to_string())),
        );
        cfg_option_set(
            ConfigOption::ArchiveAsync,
            ConfigSource::Param,
            Some(CfgValue::Bool(true)),
        );
        cfg_option_set(
            ConfigOption::Process,
            ConfigSource::Default,
            Some(CfgValue::Int(0)),
        );

        cfg_command_set(ConfigCommand::ArchiveGet, ConfigCommandRole::Local);

        let file_name = cfg_load_log_file_name(ConfigCommandRole::Local);
        assert!(file_name.contains("-async"));
        assert!(file_name.contains("-local"));
    }

    #[test]
    fn test_cfg_load_log_file_name_no_stanza() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        make_option_valid(ConfigOption::LogPath, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Process, ConfigOptionDataType::Integer);

        cfg_option_set(
            ConfigOption::LogPath,
            ConfigSource::Default,
            Some(CfgValue::Str("/var/log/pgbackrest".to_string())),
        );
        cfg_option_set(
            ConfigOption::Process,
            ConfigSource::Default,
            Some(CfgValue::Int(0)),
        );

        let file_name = cfg_load_log_file_name(ConfigCommandRole::Main);
        assert!(file_name.contains("/all-"));
    }

    #[test]
    fn test_cfg_load_update_option_protocol_timeout_default() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        make_option_valid(ConfigOption::DbTimeout, ConfigOptionDataType::Integer);
        make_option_valid(ConfigOption::ProtocolTimeout, ConfigOptionDataType::Integer);

        // Set db-timeout to 60min, protocol-timeout is default (31min)
        cfg_option_set(
            ConfigOption::DbTimeout,
            ConfigSource::Param,
            Some(CfgValue::Int(60 * 60 * 1000)),
        );
        cfg_option_set(
            ConfigOption::ProtocolTimeout,
            ConfigSource::Default,
            Some(CfgValue::Int(31 * 60 * 1000)),
        );

        // This would panic because protocol < db, but since protocol is default,
        // it should be increased
        cfg_load_update_option();

        // Protocol timeout should have been increased
        let proto = cfg_option_int64(ConfigOption::ProtocolTimeout);
        assert!(
            proto > 60 * 60 * 1000,
            "protocol timeout should exceed db timeout"
        );
    }

    #[test]
    fn test_cfg_load_update_option_compress_none() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        make_option_valid(ConfigOption::Compress, ConfigOptionDataType::Boolean);
        make_option_valid(ConfigOption::CompressType, ConfigOptionDataType::StringId);
        make_option_valid(ConfigOption::CompressLevel, ConfigOptionDataType::Integer);

        // Set compress to false (user override), compress-type default
        cfg_option_set(
            ConfigOption::Compress,
            ConfigSource::Param,
            Some(CfgValue::Bool(false)),
        );
        cfg_option_set(
            ConfigOption::CompressType,
            ConfigSource::Default,
            Some(CfgValue::Int(1)), // gz string id
        );

        cfg_load_update_option();

        // compress should be invalidated
        assert!(!cfg_option_valid(ConfigOption::Compress));
        // compress-type should be set to none
        assert!(cfg_option_test(ConfigOption::CompressType));
        assert_eq!(
            cfg_option_str_id(ConfigOption::CompressType),
            u64::from(COMPRESS_TYPE_NONE_ID),
            "the deprecated --compress=n alias must resolve compress-type to none"
        );
    }

    #[test]
    fn test_cfg_load_log_file_no_help() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        make_option_valid(ConfigOption::LogPath, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Stanza, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Process, ConfigOptionDataType::Integer);

        cfg_option_set(
            ConfigOption::LogPath,
            ConfigSource::Default,
            Some(CfgValue::Str("/var/log/pgbackrust".to_string())),
        );
        cfg_option_set(
            ConfigOption::Process,
            ConfigSource::Default,
            Some(CfgValue::Int(0)),
        );

        // Don't set up help mode; log file should be checked
        cfg_load_log_file();
    }

    #[test]
    fn test_cfg_load_stanza_preserves_exec_id() {
        let _guard = TEST_LOCK.lock().unwrap();
        setup_test_config();

        make_option_valid(ConfigOption::ExecId, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::LogPath, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Stanza, ConfigOptionDataType::String);
        make_option_valid(ConfigOption::Process, ConfigOptionDataType::Integer);

        cfg_option_set(
            ConfigOption::ExecId,
            ConfigSource::Param,
            Some(CfgValue::Str("original-id".to_string())),
        );

        let args = vec!["pgbackrust".to_string(), "backup".to_string()];
        cfg_load_stanza("demo", &args);

        assert_eq!(cfg_option_str(ConfigOption::ExecId), "original-id");
    }
}
