//! PgBackRust port of pgBackRest `src/command/command.c` and `command.h`.
//!
//! # Parity
//! - `cmdInit` — captures time at the start of main
//! - `cmdBegin` — logs the command begin with options
//! - `cmdOption` — generates the option string for logging
//! - `cmdEnd` — logs command end with error message or success and elapsed time

#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::too_many_lines,
    clippy::module_name_repetitions
)]

use std::sync::Mutex;

use crate_config::config::{
    self, ConfigSource, cfg_log_level_default, cfg_option_bool, cfg_option_group,
    cfg_option_group_id, cfg_option_group_idx_total, cfg_option_idx_display, cfg_option_idx_name,
    cfg_option_idx_negate, cfg_option_idx_reset, cfg_option_idx_source, cfg_option_idx_str_id,
    cfg_option_idx_test, cfg_option_source, cfg_option_valid,
};
use crate_config::{ConfigOption, ConfigOptionGroup, ConfigOptionType};
use crate_error::{Error, Result, error_type};

/// `PROJECT_VERSION` from upstream `src/version.h` at the synced tip (`2.61.0dev`).
pub const PROJECT_VERSION: &str = "2.61.0dev";

/// Convert the configuration layer's level enum to the log crate's level enum.
fn log_level(level: config::LogLevel) -> crate_log::LogLevel {
    match level {
        config::LogLevel::Off => crate_log::LogLevel::Off,
        config::LogLevel::Error => crate_log::LogLevel::Error,
        config::LogLevel::Warn => crate_log::LogLevel::Warn,
        config::LogLevel::Info => crate_log::LogLevel::Info,
        config::LogLevel::Detail => crate_log::LogLevel::Detail,
        config::LogLevel::Debug => crate_log::LogLevel::Debug,
        config::LogLevel::Trace => crate_log::LogLevel::Trace,
    }
}

// ──── State ────────────────────────────────────────────────────────────

/// Time the command started (milliseconds since epoch).
static TIME_BEGIN: Mutex<i64> = Mutex::new(0);

/// Cached option string for the current command.
static CMD_OPTION_STR: Mutex<Option<std::string::String>> = Mutex::new(None);

// ──── cmdInit ──────────────────────────────────────────────────────────

/// Capture time at the very start of main so total time is more accurate.
pub fn cmd_init() {
    *TIME_BEGIN.lock().unwrap() = crate_log::time::time_msec();
}

/// Initialize the statistics collector (`statInit()`, `main.c:84`).
///
/// Called at process start before the configuration loads, so [`cmd_end_try`] can render the
/// `statistics:` detail line when any counters were incremented.
pub fn cmd_stat_init() {
    crate_common::stat::stat_init();
}

// ──── cmdBegin ─────────────────────────────────────────────────────────

/// Begin the command: log the command name, version, and options.
///
/// Upstream `cmdBegin()` (`command.c:164-197`): the message is emitted at
/// `cfgLogLevelDefault()` and skipped entirely when `logAny()` says no output would take it.
/// This wrapper keeps the original infallible signature for callers/tests; [`cmd_begin_try`]
/// propagates a `file-write` failure to the CLI.
pub fn cmd_begin() {
    let _ = cmd_begin_try();
}

/// `cmdBegin()` with its write failure propagated.
///
/// # Errors
/// `file-write` (64) when writing the begin line to a destination fails.
pub fn cmd_begin_try() -> Result<()> {
    assert!(config::cfg_inited());

    let level = log_level(cfg_log_level_default());

    // This is fairly expensive log message to generate so skip it if it won't be output
    if crate_log::log_any(level) {
        // Build: "{command_role} command begin {version}:{options}"
        let role_name = config::cfg_command_role_name();

        // Free the old option string if it exists, so it gets regenerated for new commands.
        *CMD_OPTION_STR.lock().unwrap() = None;

        let options_str = cmd_option();
        let message = format!("{role_name} command begin {PROJECT_VERSION}:{options_str}");

        crate_log::log_internal(
            level,
            crate_log::level::LOG_LEVEL_MIN..=crate_log::level::LOG_LEVEL_MAX,
            crate_log::level::LOG_PROCESS_ID_NONE,
            0,
            "command/command.c",
            "cmdBegin",
            &message,
        )?;
    }

    // `cfgLoadUpdateOption()`'s warnings run from [`cmd_load_warnings`] after the command lock is
    // acquired (`config/load.c:551-560`), so a run that fails to take the lock never emits them.
    Ok(())
}

/// Emit the warnings `cfgLoadUpdateOption()` writes after `cmdBegin()` (`load.c:210-360`).
///
/// The option mutations those rules perform already live in `crate_config::load`; this is the
/// observable log half, in the same position upstream runs it (after the begin row).
///
/// # Errors
/// `file-write` when a destination rejects the warning.
pub fn cmd_load_warnings() -> Result<()> {
    // Warn when repo-retention-full is not set on a configured repo (load.c:129-143)
    if !config::cfg_command_help() && cfg_option_valid(ConfigOption::RepoRetentionFullType) {
        for option_idx in 0..cfg_option_group_idx_total(ConfigOptionGroup::Repo) {
            if !cfg_option_idx_test(ConfigOption::RepoRetentionFull, option_idx) {
                let message = format!(
                    "option '{}' is not set for '{}={}', the repository may run out of space\n\
                     HINT: to retain full backups indefinitely (without warning), set option '{}' to the maximum.",
                    cfg_option_idx_name(ConfigOption::RepoRetentionFull, option_idx),
                    cfg_option_idx_name(ConfigOption::RepoRetentionFullType, option_idx),
                    cfg_option_idx_display(ConfigOption::RepoRetentionFullType, option_idx),
                    cfg_option_idx_name(ConfigOption::RepoRetentionFull, option_idx),
                );
                crate_log::log_warn("config/load.c", "cfgLoadUpdateOption", &message)?;
            }
        }
    }

    // Archive retention notices (load.c:151-205)
    if cfg_option_valid(ConfigOption::RepoRetentionArchive) {
        for option_idx in 0..cfg_option_group_idx_total(ConfigOptionGroup::Repo) {
            let archive_type =
                cfg_option_idx_str_id(ConfigOption::RepoRetentionArchiveType, option_idx);
            let archive_type_name = match archive_type {
                0 => "full",
                1 => "diff",
                _ => "incr",
            };
            let archive_off = format!(
                "WAL segments will not be expired: option '{}={}' but",
                cfg_option_idx_name(ConfigOption::RepoRetentionArchiveType, option_idx),
                archive_type_name,
            );

            if !cfg_option_idx_test(ConfigOption::RepoRetentionArchive, option_idx) {
                match archive_type {
                    // full: silently defaults from repo-retention-full when count-based
                    0 => {}
                    // diff
                    1 => {
                        if !cfg_option_idx_test(ConfigOption::RepoRetentionDiff, option_idx) {
                            let message = format!(
                                "{archive_off} neither option '{}' nor option '{}' is set",
                                cfg_option_idx_name(ConfigOption::RepoRetentionArchive, option_idx),
                                cfg_option_idx_name(ConfigOption::RepoRetentionDiff, option_idx),
                            );
                            crate_log::log_warn("config/load.c", "cfgLoadUpdateOption", &message)?;
                        }
                    }
                    // incr
                    _ => {
                        let message = format!(
                            "{archive_off} option '{}' is not set",
                            cfg_option_idx_name(ConfigOption::RepoRetentionArchive, option_idx),
                        );
                        crate_log::log_warn("config/load.c", "cfgLoadUpdateOption", &message)?;
                    }
                }
            } else if archive_type == 1
                && !cfg_option_idx_test(ConfigOption::RepoRetentionDiff, option_idx)
            {
                let message = format!(
                    "option '{}' is not set for '{}={}'\n\
                     HINT: to retain differential backups indefinitely (without warning), set option '{}' to the maximum.",
                    cfg_option_idx_name(ConfigOption::RepoRetentionDiff, option_idx),
                    cfg_option_idx_name(ConfigOption::RepoRetentionArchiveType, option_idx),
                    "diff",
                    cfg_option_idx_name(ConfigOption::RepoRetentionDiff, option_idx),
                );
                crate_log::log_warn("config/load.c", "cfgLoadUpdateOption", &message)?;
            }
        }
    }

    // deprecation of stop-auto (load.c:378-386)
    if cfg_option_valid(ConfigOption::StopAuto)
        && cfg_option_source(ConfigOption::StopAuto) != ConfigSource::Default
    {
        crate_log::log_warn(
            "config/load.c",
            "cfgLoadUpdateOption",
            "option 'stop-auto' is deprecated\n\
             HINT: all supported versions use non-exclusive backup.\n\
             HINT: stop using this option to avoid an error when it is removed.",
        )?;
    }

    Ok(())
}

// ──── cmdOption ────────────────────────────────────────────────────────

/// Get the command options as a string.
pub fn cmd_option() -> String {
    if let Some(ref cached) = *CMD_OPTION_STR.lock().unwrap() {
        return cached.clone();
    }

    let result = build_option_string();

    let mut guard = CMD_OPTION_STR.lock().unwrap();
    *guard = Some(result.clone());
    result
}

fn build_option_string() -> String {
    use crate_config::config::cfg_command_param;

    let mut cmd_option_str = String::new();

    // Add command parameters if they exist
    let command_param_list = cfg_command_param();
    if !command_param_list.is_empty() {
        cmd_option_str.push_str(" [");
        for (i, param) in command_param_list.iter().enumerate() {
            if i != 0 {
                cmd_option_str.push_str(", ");
            }
            if param.contains(' ') {
                cmd_option_str.push_str(&format!("\"{}\"", param));
            } else {
                cmd_option_str.push_str(param);
            }
        }
        cmd_option_str.push(']');
    }

    // Upstream iterates the ConfigOption enum, which is alphabetical by option name. Our
    // generated enum follows config.yaml's declaration order, so sort the option ids by name to
    // produce the same option row.
    let mut option_ids: Vec<crate_config::ConfigOption> = crate_config::OPTION_BY_IDX.to_vec();
    option_ids.sort_by_key(|option| crate_config::parse::cfg_parse_option_name(*option));

    // Loop through options and add the ones that are interesting
    for option in option_ids {
        // Skip the option if not valid for this command
        if !cfg_option_valid(option)
            || !crate_config::parse::cfg_parse_option_valid(
                config::cfg_command(),
                config::cfg_command_role(),
                option,
            )
        {
            continue;
        }

        // Loop through option indexes
        let option_idx_total = if cfg_option_group(option) {
            let gid = cfg_option_group_id(option);
            let group = if gid == 0 {
                ConfigOptionGroup::Pg
            } else {
                ConfigOptionGroup::Repo
            };
            cfg_option_group_idx_total(group)
        } else {
            1
        };

        for option_val_idx in 0..option_idx_total {
            // If option was negated
            if cfg_option_idx_negate(option, option_val_idx) {
                let name = cfg_option_idx_name(option, option_val_idx);
                cmd_option_str.push_str(&format!(" --no-{}", name));
            }
            // If option was reset
            else if cfg_option_idx_reset(option, option_val_idx) {
                let name = cfg_option_idx_name(option, option_val_idx);
                cmd_option_str.push_str(&format!(" --reset-{}", name));
            }
            // Else not default
            else if cfg_option_idx_source(option, option_val_idx) != ConfigSource::Default {
                // Don't show redacted options
                if crate_config::parse::cfg_parse_option_secure(option) {
                    let name = cfg_option_idx_name(option, option_val_idx);
                    cmd_option_str.push_str(&format!(" --{}=<redacted>", name));
                }
                // Output boolean option
                else if matches!(
                    crate_config::parse::cfg_parse_option_type(option),
                    ConfigOptionType::Boolean
                ) {
                    let name = cfg_option_idx_name(option, option_val_idx);
                    cmd_option_str.push_str(&format!(" --{}", name));
                }
                // Output other options
                else {
                    let name = cfg_option_idx_name(option, option_val_idx);
                    let display = cfg_option_idx_display(option, option_val_idx);

                    // Quote values with spaces
                    if display.contains(' ') {
                        cmd_option_str.push_str(&format!(" --{}=\"{}\"", name, display));
                    } else {
                        cmd_option_str.push_str(&format!(" --{}={}", name, display));
                    }
                }
            }
        }
    }

    cmd_option_str
}

// ──── cmdEnd ───────────────────────────────────────────────────────────

/// End the command: log success or error with elapsed time.
///
/// Keeps the original infallible signature; [`cmd_end_try`] propagates write failures.
pub fn cmd_end(error_message: Option<&str>) {
    let _ = cmd_end_try(error_message);
}

/// `cmdEnd()` with its write failure propagated.
///
/// # Errors
/// `file-write` (64) when writing the end line to a destination fails.
pub fn cmd_end_try(error_message: Option<&str>) -> Result<()> {
    assert!(config::cfg_inited());

    let level = log_level(cfg_log_level_default());

    // Skip this log message if it won't be output
    if crate_log::log_any(level) {
        // Output statistics if there are any (`cmdEnd()`, `command.c:207-214`).
        if let Some(stat_json) = crate_common::stat::stat_to_json() {
            crate_log::log_detail(
                "command/command.c",
                "cmdEnd",
                &format!("statistics: {}", stat_json.log_text()),
            )?;
        }

        let role_name = config::cfg_command_role_name();

        let message = if let Some(msg) = error_message {
            format!("{role_name} command end: {msg}")
        } else {
            let mut message = format!("{role_name} command end: completed successfully");

            if cfg_option_bool(ConfigOption::LogTimestamp) {
                let elapsed = crate_log::time::time_msec() - *TIME_BEGIN.lock().unwrap();
                message.push_str(&format!(" ({}ms)", u64::try_from(elapsed).unwrap_or(0)));
            }

            message
        };

        crate_log::log_internal(
            level,
            crate_log::level::LOG_LEVEL_MIN..=crate_log::level::LOG_LEVEL_MAX,
            crate_log::level::LOG_PROCESS_ID_NONE,
            0,
            "command/command.c",
            "cmdEnd",
            &message,
        )?;
    }

    // Reset timeBegin in case there is another command following this one
    *TIME_BEGIN.lock().unwrap() = crate_log::time::time_msec();
    Ok(())
}

/// Log a command failure the way `exitSafe()` does (`exit.c:140-172`).
///
/// At assert level or when a destination is at debug level the full error with the issue-report
/// detail is logged with the debug range; otherwise the plain error is logged with the
/// `LOG_LEVEL_MIN..logLevelDetail` range. The two ranges make sure an output configured at debug
/// receives only the detailed form, never both.
///
/// # Errors
/// `file-write` (64) when a destination rejects the line.
pub fn cmd_exit_error(error: &Error) -> Result<()> {
    let assert_code = error_type("assert").code;
    let level = if error.code() == assert_code {
        crate_log::LogLevel::Assert
    } else {
        crate_log::LogLevel::Error
    };

    if level == crate_log::LogLevel::Assert || crate_log::log_any(crate_log::LogLevel::Debug) {
        let role = if config::cfg_inited() {
            config::cfg_command_role_name()
        } else {
            String::new()
        };
        let options = if config::cfg_inited() {
            cmd_option()
        } else {
            String::new()
        };
        let detail = format!(
            "--------------------------------------------------------------------\n\
             If SUBMITTING AN ISSUE please provide the following information:\n\n\
             version: {PROJECT_VERSION}\n\
             command: {role}\n\
             options:{options}\n\n\
             stack trace:\n{}\n\
             --------------------------------------------------------------------",
            error.stack_trace(),
        );
        let message = format!("{}\n{detail}", error.message());

        crate_log::log_internal(
            level,
            if level == crate_log::LogLevel::Assert {
                crate_log::level::LOG_LEVEL_MIN
            } else {
                crate_log::LogLevel::Debug
            }..=crate_log::level::LOG_LEVEL_MAX,
            0,
            error.code(),
            error.file(),
            error.function(),
            &message,
        )?;
    }

    if level != crate_log::LogLevel::Assert {
        crate_log::log_internal(
            crate_log::LogLevel::Error,
            crate_log::level::LOG_LEVEL_MIN..=crate_log::LogLevel::Detail,
            0,
            error.code(),
            error.file(),
            error.function(),
            error.message(),
        )?;
    }

    Ok(())
}

// ──── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate_config::config::{Config, LockType};
    use crate_config::parse::ConfigOptionDataType;
    use crate_config::{ConfigCommand, ConfigCommandRole};

    fn setup_test_config(command: ConfigCommand) {
        let n_opt = crate_config::CFG_OPTION_TOTAL;

        let options: Vec<config::ConfigOptionData> = (0..n_opt)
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

        let option_groups = vec![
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

        let config = Config {
            command,
            command_role: ConfigCommandRole::Main,
            bin: "/usr/bin/pgbackrust".to_string(),
            help: false,
            lock_required: true,
            lock_remote_required: false,
            lock_type: LockType::None,
            log_file: false,
            log_level_default: config::LogLevel::Info,
            param_list: vec![],
            option_groups,
            options,
        };
        config::cfg_init(config);
    }

    #[test]
    fn test_cmd_init() {
        setup_test_config(ConfigCommand::Info);
        cmd_init();
        let start = *TIME_BEGIN.lock().unwrap();
        assert!(start > 0, "cmdInit should set a positive timestamp");
    }

    #[test]
    fn test_cmd_option_empty() {
        setup_test_config(ConfigCommand::Info);
        let opts = cmd_option();
        // Empty config: no options set, so option string should be empty
        assert!(
            !opts.contains("--"),
            "empty config should produce no options"
        );
    }

    #[test]
    fn test_cmd_option_caches() {
        setup_test_config(ConfigCommand::Info);
        let opts1 = cmd_option();
        let opts2 = cmd_option();
        assert_eq!(opts1, opts2, "option string should be cached");
    }

    #[test]
    fn test_cmd_begin_and_end() {
        setup_test_config(ConfigCommand::Info);
        cmd_init();
        cmd_begin();
        cmd_end(None);
    }

    #[test]
    fn test_cmd_end_with_error() {
        setup_test_config(ConfigCommand::Info);
        cmd_init();
        cmd_begin();
        cmd_end(Some("aborted with exception [025]"));
    }
}
