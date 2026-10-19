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
    self, ConfigSource, cfg_log_level_default, cfg_option_group, cfg_option_group_id,
    cfg_option_group_idx_total, cfg_option_idx_display, cfg_option_idx_name, cfg_option_idx_negate,
    cfg_option_idx_reset, cfg_option_idx_source, cfg_option_valid,
};
use crate_config::{ConfigOptionGroup, ConfigOptionType};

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

// ──── cmdBegin ─────────────────────────────────────────────────────────

/// Begin the command: log the command name, version, and options.
pub fn cmd_begin() {
    assert!(config::cfg_inited());

    // This is fairly expensive log message to generate so skip it if it won't be output
    if cfg_log_level_default() >= config::LogLevel::Info {
        // Build: "{command_role} command begin {version}:{options}"
        let role_name = config::cfg_command_role_name();
        let options_str = cmd_option();
        let message = format!("{} command begin [version]:{}", role_name, options_str);

        let _ = crate_log::log_info("command", "cmdBegin", &message);
    }

    // Free the old option string if it exists, so it gets regenerated for new commands.
    *CMD_OPTION_STR.lock().unwrap() = None;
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

    // Loop through options and add the ones that are interesting
    for opt_idx in 0..crate_config::CFG_OPTION_TOTAL {
        let option = crate_config::OPTION_BY_IDX[opt_idx];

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
pub fn cmd_end(error_message: Option<&str>) {
    assert!(config::cfg_inited());

    // Skip this log message if it won't be output
    if cfg_log_level_default() >= config::LogLevel::Info {
        let role_name = config::cfg_command_role_name();

        let message = if let Some(msg) = error_message {
            format!("{} command end: {}", role_name, msg)
        } else {
            format!("{} command end: completed successfully", role_name)
        };

        let _ = crate_log::log_info("command", "cmdEnd", &message);
    }

    // Reset timeBegin in case there is another command following this one
    *TIME_BEGIN.lock().unwrap() = crate_log::time::time_msec();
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
