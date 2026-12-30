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
    cfg_parse_option_name, cfg_parse_option_secure, cfg_parse_option_valid,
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

    // The upstream `ConfigOption` enum is emitted alphabetically by option name
    // (`build/lib/config/parse.py:199` "Options, sorted"), and `cfgExecParam()` walks that enum in
    // order, so the produced options are alphabetical (`--config`, `--pg1-path`, `--stanza`).
    // `OPTION_BY_IDX` here follows the source order of `build/config.yaml` (which is grouped by
    // section, so `stanza` precedes `pg-path`), so sort a local copy to reproduce the enum walk.
    let mut option_order: Vec<ConfigOption> = OPTION_BY_IDX.to_vec();
    option_order.sort_by_key(|opt| cfg_parse_option_name(*opt));

    for &opt in option_order.iter() {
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
    use crate::config::{TEST_LOCK, cfg_option_name};
    use crate::load::cfg_load;
    use std::collections::HashMap;
    use std::path::PathBuf;

    /// A temp directory with a config file, so `cfg_load` has something to read.
    fn temp_conf(name: &str) -> PathBuf {
        let unique = format!(
            "pgbr-exec-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&root).expect("temp dir");
        let conf = root.join("pgbackrest.conf");
        std::fs::write(
            &conf,
            "[global]\nrepo1-path=/var/lib/pgbackrest\nlog-path=/var/log/pgbackrest\n\
             [demo]\npg1-path=/var/lib/postgresql/16/demo\n",
        )
        .expect("write config");
        conf
    }

    /// The option list `archive-get` embeds in `restore_command`, exactly as
    /// `restoreRecoveryOption()` builds it (`config.c.inc:84-106`): the binary is supplied
    /// separately by the caller, `cfg_exec_param` returns the `--option=value` words plus the
    /// trailing `archive-get` name. With `local=true` only command-line (param-sourced) options are
    /// kept, so the config-file options (`repo1-path`, `log-path`, `pg1-port`…) are omitted and only
    /// `--config`, `--pg1-path` and `--stanza` remain. Values containing a space are double-quoted.
    #[test]
    fn archive_get_exec_param_keeps_only_command_line_options() {
        let _guard = TEST_LOCK.lock().unwrap();
        let conf = temp_conf("archive-get");
        let args = vec![
            "/usr/bin/pgbackrust".to_string(),
            format!("--config={}", conf.display()),
            "--stanza=demo".to_string(),
            "--pg1-path=/var/lib/postgresql/16/restored".to_string(),
            "restore".to_string(),
        ];
        cfg_load(&args);

        // The ten options that do not make sense to forward to archive-get are nulled out.
        let mut option_replace: HashMap<String, String> = HashMap::new();
        for opt in [
            ConfigOption::ExecId,
            ConfigOption::JobRetry,
            ConfigOption::JobRetryInterval,
            ConfigOption::LogLevelConsole,
            ConfigOption::LogLevelFile,
            ConfigOption::LogLevelStderr,
            ConfigOption::LogSubprocess,
            ConfigOption::LogTimestamp,
            ConfigOption::ProcessMax,
            ConfigOption::Cmd,
        ] {
            option_replace.insert(cfg_option_name(opt), String::new());
        }

        let params = cfg_exec_param(
            ConfigCommand::ArchiveGet,
            ConfigCommandRole::Main,
            Some(&option_replace),
            true,
            true,
        );

        assert_eq!(
            params,
            vec![
                format!("--config={}", conf.display()),
                "--pg1-path=/var/lib/postgresql/16/restored".to_string(),
                "--stanza=demo".to_string(),
                "archive-get".to_string(),
            ],
            "archive-get exec params must be the command-line options followed by archive-get"
        );
    }
}
