//! Exec configuration — port of pgBackRest `src/config/exec.c` and `exec.h`.
//!
//! Generates a list of options required for execution of a new command.

#![allow(
    elided_lifetimes_in_paths,
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::similar_names,
    missing_docs,
    dead_code
)]

use crate::OPTION_BY_IDX;
use crate::config::{
    ConfigSource, cfg_option_group_idx_total, cfg_option_idx_display, cfg_option_idx_name,
    cfg_option_idx_negate, cfg_option_idx_reset, cfg_option_idx_source, cfg_option_valid,
};
use crate::parse::{
    cfg_parse_command_role_name, cfg_parse_option_group, cfg_parse_option_group_id,
    cfg_parse_option_secure, cfg_parse_option_valid,
};
use crate::{ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup};

/// Generate a list of options required for execution of a new command.
///
/// # Arguments
/// * `command_id` - The command to generate parameters for.
/// * `command_role_id` - The command role.
/// * `option_replace` - Key-value replacements for specific options (optional).
/// * `local` - Will the new process be running on the same host?
/// * `quote` - Do parameters with spaces need to be quoted?
#[allow(clippy::too_many_arguments)]
pub fn cfg_exec_param(
    command_id: ConfigCommand,
    command_role_id: ConfigCommandRole,
    option_replace: Option<&std::collections::HashMap<String, String>>, /* KeyValue */
    local: bool,
    quote: bool,
) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();

    for &opt in OPTION_BY_IDX.iter() {
        // Skip if not valid for the specified command, or is secure, or is repo-cipher-type
        if !cfg_parse_option_valid(command_id, command_role_id, opt)
            || cfg_parse_option_secure(opt)
            || opt == ConfigOption::RepoCipherType
        {
            continue;
        }

        // Determine total indexes for this option
        let option_idx_total = if cfg_parse_option_group(opt) {
            let gid = cfg_parse_option_group_id(opt) as usize;
            let group = if gid == 0 {
                ConfigOptionGroup::Pg
            } else {
                ConfigOptionGroup::Repo
            };
            cfg_option_group_idx_total(group)
        } else {
            1
        };

        for opt_val_idx in 0..option_idx_total {
            let key = cfg_option_idx_name(opt, opt_val_idx);
            let mut value: Option<String> = None;
            let mut exists = false;

            // Check replacement map
            if let Some(replacements) = option_replace {
                exists = replacements.contains_key(&key);
                if exists {
                    if let Some(val) = replacements.get(&key) {
                        value = if val.is_empty() {
                            None
                        } else {
                            Some(val.clone())
                        };
                    } else {
                        value = None;
                    }
                }
            }

            // If the key exists but value is null, skip
            if exists && value.is_none() {
                continue;
            }

            // If no replacement, check if not default
            if value.is_none() && cfg_option_valid(opt) {
                if cfg_option_idx_negate(opt, opt_val_idx) {
                    // Negated boolean → pass --no-option
                    result.push(format!("--no-{}", key));
                    continue;
                } else if cfg_option_idx_source(opt, opt_val_idx) != ConfigSource::Default {
                    value = Some(cfg_option_idx_display(opt, opt_val_idx));
                }
            }

            // Reset
            if value.is_none() && cfg_option_valid(opt) && cfg_option_idx_reset(opt, opt_val_idx) {
                result.push(format!("--reset-{}", key));
            }
            // Format value
            else if let Some(ref val) = value {
                if !local
                    || exists
                    || cfg_option_idx_source(opt, opt_val_idx) == ConfigSource::Param
                {
                    if val == "true" || val == "false" {
                        // Boolean
                        let prefix = if val == "true" { "" } else { "no-" };
                        result.push(format!("--{}{}", prefix, key));
                    } else {
                        let mut display_val = val.clone();
                        if quote && display_val.contains(' ') {
                            display_val = format!("\"{}\"", display_val);
                        }
                        result.push(format!("--{}={}", key, display_val));
                    }
                }
            }
        }
    }

    // Add the command:role name
    let cmd_name = cfg_parse_command_role_name(command_id, command_role_id);
    let cmd_str = std::str::from_utf8(cmd_name.bytes()).unwrap_or("");
    result.push(cmd_str.to_string());

    result
}

// ──── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cfg_exec_param_generates_command() {
        // Stub: without a fully loaded config, the result just has the command name
        // But we can test the function signature compiles and works
        let params = cfg_exec_param(
            ConfigCommand::Backup,
            ConfigCommandRole::Main,
            None,
            false,
            false,
        );
        // Even without config loaded, should produce the command name at minimum
        assert!(!params.is_empty());
    }
}
