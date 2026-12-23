//! The text renderer for the help command — a port of `src/command/help/help.c`.
//!
//! [`help_render_text`] is the pure wrapping primitive; [`help_render`] assembles the general
//! help, the per-command option list and the per-option reference from the generated help data
//! ([`crate::data`]) plus the option metadata the rest of the program validates against
//! (`crate-config`). The help text is generated from the same `config.yaml` declaration the
//! option table comes from, so an option cannot appear in one and not the other.

use std::collections::BTreeMap;

use crate_config::config::{
    ConfigSource, cfg_bin, cfg_command, cfg_command_help, cfg_command_param, cfg_option_bool,
    cfg_option_group, cfg_option_group_id, cfg_option_group_idx_total, cfg_option_group_name,
    cfg_option_idx_default_value, cfg_option_idx_display, cfg_option_idx_source, cfg_option_seq,
};
use crate_config::parse::{
    CfgParseOptionParam, cfg_parse_command_name, cfg_parse_option_by_str, cfg_parse_option_name,
    cfg_parse_option_valid,
};
use crate_config::{
    COMMAND_BY_IDX, ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup,
};
use crate_error::{Error, Result, error_type};

use crate::data::{HELP_COMMANDS, HELP_OPTIONS, HelpCommandData, HelpOptionData};

/// Upstream `PROJECT_NAME` (`src/version.h`).
pub const PROJECT_NAME: &str = "pgBackRest";
/// Upstream `PROJECT_VERSION` (`src/version.h`).
pub const PROJECT_VERSION: &str = "2.61.0dev";
/// Upstream `PROJECT_VERSION_NUM` (`src/version.h`).
pub const PROJECT_VERSION_NUM: i64 = 2061000;
/// Upstream `PROJECT_BIN` (`src/version.h`). The help text is a compatibility surface, so it names
/// the reference binary exactly as upstream does.
pub const PROJECT_BIN: &str = "pgbackrest";

/// The fixed console width (`CONSOLE_WIDTH` in `help.c`).
const CONSOLE_WIDTH: usize = 80;

/// Sequence index of the `num` value of `output` for the `version` command
/// (`CFGOPTVAL_VERSION_OUTPUT_NUM` in the generated `config.auto.h`).
const VERSION_OUTPUT_NUM: u32 = 1;

// ---------------------------------------------------------------------------
// helpRenderSplitSize
// ---------------------------------------------------------------------------

/// Split a string on a delimiter with a maximum size per item, skipping delimiters when the item
/// would be too long.
///
/// Port of `helpRenderSplitSize()` (`help.c`): the item ends at the last delimiter that keeps it
/// within `size`, and a delimiter that would push it over ends the item there.
fn help_render_split_size(string: &str, delimiter: &str, size: usize) -> Vec<String> {
    assert!(size > 0);

    let bytes = string.as_bytes();
    let dlen = delimiter.len();
    let dbytes = delimiter.as_bytes();

    let find = |from: usize| -> Option<usize> {
        if dlen == 0 || from > bytes.len() {
            return None;
        }
        bytes[from..]
            .windows(dlen)
            .position(|window| window == dbytes)
            .map(|i| i + from)
    };

    let mut result = Vec::new();
    let mut string_base = 0usize;
    let mut string_match_last: Option<usize> = None;

    loop {
        let search_start = string_match_last.unwrap_or(string_base);
        let string_match = find(search_start);

        match string_match {
            Some(m) => {
                if m - string_base >= size {
                    let end = string_match_last.map_or(m, |sml| sml - dlen);
                    result.push(string[string_base..end].to_string());
                    string_base = end + dlen;
                    string_match_last = None;
                } else {
                    string_match_last = Some(m + dlen);
                }
            }
            None => {
                if let Some(sml) = string_match_last {
                    if string.len() - string_base >= size + dlen {
                        result.push(string[string_base..sml - dlen].to_string());
                        string_base = sml;
                    }
                }

                result.push(string[string_base..].to_string());
                break;
            }
        }
    }

    result
}

// ---------------------------------------------------------------------------
// helpRenderText
// ---------------------------------------------------------------------------

/// Render help text, wrapping each paragraph to `length` and indenting continuation lines.
///
/// Port of `helpRenderText()` (`help.c:84-158`). The `internal`/`beta` warnings are appended as a
/// final paragraph, exactly as upstream.
#[must_use]
pub fn help_render_text(
    text: &str,
    internal: bool,
    beta: bool,
    indent: usize,
    indent_first: bool,
    length: usize,
) -> String {
    assert!(length > 0);

    let mut full = String::with_capacity(text.len() + 64);
    full.push_str(text);
    if beta {
        full.push_str("\n\nFOR BETA TESTING ONLY. DO NOT USE IN PRODUCTION.");
    } else if internal {
        full.push_str("\n\nFOR INTERNAL USE ONLY. DO NOT USE IN PRODUCTION.");
    }

    let mut result = String::new();

    for line in full.split('\n') {
        if !result.is_empty() {
            result.push('\n');
        }

        let part_list = help_render_split_size(line, " ", length.saturating_sub(indent));

        for (part_idx, part) in part_list.iter().enumerate() {
            if part_idx != 0 || indent_first {
                if part_idx != 0 {
                    result.push('\n');
                }

                if !part.is_empty() {
                    for _ in 0..indent {
                        result.push(' ');
                    }
                }
            }

            result.push_str(part);
        }
    }

    result
}

// ---------------------------------------------------------------------------
// helpRenderSummary
// ---------------------------------------------------------------------------

/// Strip the final period from a summary and lower-case the first letter when the first word is not
/// an acronym or proper name.
///
/// Port of `helpRenderSummary()` (`help.c`).
fn help_render_summary(summary: &str) -> String {
    let count = summary.chars().count();
    let mut result: String = summary.chars().take(count.saturating_sub(1)).collect();

    let mut total_letter = 0u32;
    let mut total_capital = 0u32;

    for ch in result.chars() {
        if ch == ' ' {
            break;
        }
        if ch.is_ascii_alphabetic() {
            total_letter += 1;
        }
        if ch.is_ascii_uppercase() {
            total_capital += 1;
        }
    }

    if total_capital == 1 && total_capital != total_letter {
        let mut chars: Vec<char> = result.chars().collect();
        if let Some(first) = chars.first_mut() {
            *first = first.to_ascii_lowercase();
        }
        result = chars.into_iter().collect();
    }

    result
}

// ---------------------------------------------------------------------------
// helpRenderValue / helpRenderDefault
// ---------------------------------------------------------------------------

/// The current value of one option index, or `None` when it is the default.
///
/// Port of `helpRenderValueIdx()` (`help.c`). A secure option is redacted by the caller.
fn help_render_value_idx(opt: ConfigOption, idx: usize) -> Option<String> {
    if cfg_option_idx_source(opt, idx) != ConfigSource::Default {
        Some(cfg_option_idx_display(opt, idx))
    } else {
        None
    }
}

/// The current value of an option, or `<multi>` when the group indices disagree.
///
/// Port of `helpRenderValue()` (`help.c`).
fn help_render_value(opt: ConfigOption) -> Option<String> {
    let mut result = help_render_value_idx(opt, 0);

    if cfg_option_group(opt) {
        let gid = group_of(cfg_option_group_id(opt));
        for idx in 1..cfg_option_group_idx_total(gid) {
            if result != help_render_value_idx(opt, idx) {
                result = Some("<multi>".to_string());
                break;
            }
        }
    }

    result
}

/// The default value of an option, or `<multi>` when the group indices disagree.
///
/// Port of `helpRenderDefault()` (`help.c`). The `cmd` default is dynamic — the binary path — which
/// the config declaration writes as `default-type: dynamic` and the runtime exposes as
/// [`cfg_bin`].
fn help_render_default(opt: ConfigOption) -> Option<String> {
    let default_of = |idx: usize| -> Option<String> {
        if opt == ConfigOption::Cmd {
            Some(cfg_bin())
        } else {
            cfg_option_idx_default_value(opt, idx)
        }
    };

    let mut result = default_of(0);

    if cfg_option_group(opt) {
        let gid = group_of(cfg_option_group_id(opt));
        for idx in 1..cfg_option_group_idx_total(gid) {
            if result != default_of(idx) {
                result = Some("<multi>".to_string());
                break;
            }
        }
    }

    result
}

/// Map the numeric group id to its enum.
fn group_of(gid: usize) -> ConfigOptionGroup {
    match gid {
        0 => ConfigOptionGroup::Pg,
        _ => ConfigOptionGroup::Repo,
    }
}

// ---------------------------------------------------------------------------
// option data with command overrides applied
// ---------------------------------------------------------------------------

struct OptData {
    internal: bool,
    section: Option<&'static str>,
    summary: &'static str,
    description: &'static str,
    depend: Option<&'static str>,
    deprecated: &'static [&'static str],
    format: Option<u32>,
}

fn help_option_data(name: &str) -> Option<&'static HelpOptionData> {
    HELP_OPTIONS.iter().find(|opt| opt.name == name)
}

/// The option's help with the current command's overrides applied (`help.c:455-500`).
fn opt_data(opt: ConfigOption, command_name: &str) -> OptData {
    let name = cfg_parse_option_name(opt);
    let base = help_option_data(name).unwrap_or_else(|| panic!("no help data for option '{name}'"));

    let mut result = OptData {
        internal: base.internal,
        // The pack reads a missing section as "general" (`help.c:412`: `.defaultValue =
        // STRDEF("general")`), which is how command-line-only options land in General rather
        // than Command.
        section: base.section.or(Some("general")),
        summary: base.summary,
        description: base.description,
        depend: base.depend,
        deprecated: base.deprecated,
        format: base.format,
    };

    for over in base.overrides {
        if over.command != command_name {
            continue;
        }

        result.internal = over.internal;
        if over.depend.is_some() {
            result.depend = over.depend;
        }
        if let Some(summary) = over.summary {
            result.section = None;
            result.summary = summary;
            result.description = over.description.unwrap_or("");
        }
    }

    result
}

// ---------------------------------------------------------------------------
// helpRender
// ---------------------------------------------------------------------------

/// Render help to a string (`helpRender()` in `help.c`).
///
/// # Errors
/// `param-invalid` (96) for more than one option after the command and `option-invalid` (31) for an
/// option that does not exist or is not valid for the command.
pub fn help_render() -> Result<String> {
    let mut result = format!("{PROJECT_NAME} {PROJECT_VERSION}");

    // Display version only.
    if !cfg_command_help() {
        let version_only = (cfg_command() == ConfigCommand::Help
            && cfg_option_bool(ConfigOption::Version)
            && !cfg_option_bool(ConfigOption::Help))
            || cfg_command() == ConfigCommand::Version;

        if version_only {
            if cfg_command() == ConfigCommand::Version
                && cfg_option_seq(ConfigOption::Output) == VERSION_OUTPUT_NUM
            {
                return Ok(PROJECT_VERSION_NUM.to_string());
            }

            result.push('\n');
            return Ok(result);
        }
    }

    // Message for more help when it is available.
    let mut more: Option<String> = None;

    if !cfg_command_help() {
        // General help.
        result.push_str(
            " - General help\n\
             \n\
             Usage:\n    ",
        );
        result.push_str(PROJECT_BIN);
        result.push_str(" [options] [command]\n\nCommands:\n");

        // Size of the longest non-internal command name.
        let mut command_size_max = 0usize;
        for &command in COMMAND_BY_IDX.iter() {
            let name = cfg_parse_command_name(command);
            let cmd = help_command_data(name);
            if cmd.is_some_and(|c| !c.internal) && name.len() > command_size_max {
                command_size_max = name.len();
            }
        }

        for &command in COMMAND_BY_IDX.iter() {
            let name = cfg_parse_command_name(command);
            let Some(cmd) = help_command_data(name) else {
                continue;
            };
            if cmd.internal {
                continue;
            }

            let pad = command_size_max - name.len() + 2;
            let summary = help_render_text(
                &help_render_summary(cmd.summary),
                false,
                false,
                command_size_max + 6,
                false,
                CONSOLE_WIDTH,
            );
            result.push_str("    ");
            result.push_str(name);
            for _ in 0..pad {
                result.push(' ');
            }
            result.push_str(&summary);
            result.push('\n');
        }

        more = Some("[command]".to_string());
    } else {
        let command_id = cfg_command();
        let command_name = cfg_parse_command_name(command_id);

        result.push_str(&format!(" - '{command_name}' command"));

        let params = cfg_command_param();

        if params.is_empty() {
            // Command help.
            let cmd = help_command_data(command_name)
                .unwrap_or_else(|| panic!("command help missing for '{command_name}'"));

            result.push_str(" help\n\n");
            result.push_str(&help_render_text(
                cmd.summary,
                false,
                false,
                0,
                true,
                CONSOLE_WIDTH,
            ));
            result.push_str("\n\n");
            result.push_str(&help_render_text(
                cmd.description,
                cmd.internal,
                false,
                0,
                true,
                CONSOLE_WIDTH,
            ));
            result.push('\n');

            // Group options by section, in option-name order.
            let mut sections: BTreeMap<&'static str, Vec<ConfigOption>> = BTreeMap::new();
            let mut option_size_max = 0usize;

            for (name, opt) in sorted_options() {
                if !cfg_parse_option_valid(command_id, ConfigCommandRole::Main, opt) {
                    continue;
                }

                let data = opt_data(opt, command_name);
                if data.internal {
                    continue;
                }

                let section = match data.section {
                    Some(s)
                        if matches!(
                            s,
                            "general" | "log" | "maintainer" | "repository" | "stanza"
                        ) =>
                    {
                        s
                    }
                    _ => "command",
                };

                sections.entry(section).or_default().push(opt);
                if name.len() > option_size_max {
                    option_size_max = name.len();
                }
            }

            for (section, option_list) in &sections {
                let heading = first_upper(section);
                result.push_str(&format!("\n{heading} Options:\n\n"));

                for &opt in option_list {
                    let data = opt_data(opt, command_name);
                    let mut summary = help_render_summary(data.summary);

                    let default_value = help_render_default(opt);
                    let value = help_render_value(opt);

                    if value.is_some() || default_value.is_some() {
                        summary.push_str(" [");
                        if let Some(value) = &value {
                            if crate_config::parse::cfg_parse_option_secure(opt) {
                                summary.push_str("current=<redacted>");
                            } else {
                                summary.push_str(&format!("current={value}"));
                            }
                        }
                        if let Some(default_value) = &default_value {
                            if value.is_some() {
                                summary.push_str(", ");
                            }
                            summary.push_str(&format!("default={default_value}"));
                        }
                        summary.push(']');
                    }

                    let name = cfg_parse_option_name(opt);
                    let pad = option_size_max - name.len() + 2;
                    let rendered = help_render_text(
                        &summary,
                        false,
                        false,
                        option_size_max + 6,
                        false,
                        CONSOLE_WIDTH,
                    );
                    result.push_str("  --");
                    result.push_str(name);
                    for _ in 0..pad {
                        result.push(' ');
                    }
                    result.push_str(&rendered);
                    result.push('\n');
                }
            }

            assert!(option_size_max > 0);
            more = Some(format!("{command_name} [option]"));
        } else {
            // Option help.
            if params.len() > 1 {
                return Err(Error::throw(
                    error_type("param-invalid"),
                    "only one option allowed for option help",
                ));
            }

            let option_name = &params[0];
            let option = cfg_parse_option_by_str(
                option_name.as_bytes(),
                CfgParseOptionParam {
                    prefix_match: false,
                    ignore_missing_index: true,
                },
            );

            if !option.found
                || !cfg_parse_option_valid(command_id, ConfigCommandRole::Main, option.id)
            {
                return Err(Error::throw(
                    error_type("option-invalid"),
                    format!("option '{option_name}' is not valid for command '{command_name}'"),
                ));
            }

            let data = opt_data(option.id, command_name);
            let canonical = cfg_parse_option_name(option.id);

            result.push_str(&format!(
                " - '{canonical}' option help\n\n{}\n\n{}\n",
                help_render_text(data.summary, false, false, 0, true, CONSOLE_WIDTH),
                help_render_text(
                    data.description,
                    data.internal,
                    option.beta,
                    0,
                    true,
                    CONSOLE_WIDTH
                ),
            ));

            let depend = data.depend;
            let default_value = help_render_default(option.id);
            let value = help_render_value(option.id);
            let format = data.format.unwrap_or(0);

            if value.is_some() || default_value.is_some() || format != 0 || depend.is_some() {
                result.push('\n');

                if let Some(depend) = depend {
                    result.push_str(&format!("valid with: {depend}\n"));
                }

                if let Some(value) = &value {
                    result.push_str("current:");
                    if crate_config::parse::cfg_parse_option_secure(option.id) {
                        result.push_str(" <redacted>\n");
                    } else if value != "<multi>" {
                        result.push_str(&format!(" {value}\n"));
                    } else {
                        let gid = group_of(cfg_option_group_id(option.id));
                        result.push('\n');
                        for idx in 0..cfg_option_group_idx_total(gid) {
                            if let Some(value) = help_render_value_idx(option.id, idx) {
                                result.push_str(&format!(
                                    "  {}: {value}\n",
                                    cfg_option_group_name(gid, idx)
                                ));
                            }
                        }
                    }
                }

                if let Some(default_value) = &default_value {
                    result.push_str("default:");
                    if default_value != "<multi>" {
                        result.push_str(&format!(" {default_value}\n"));
                    } else {
                        let gid = group_of(cfg_option_group_id(option.id));
                        result.push('\n');
                        for idx in 0..cfg_option_group_idx_total(gid) {
                            if let Some(value) = help_render_default_idx(option.id, idx) {
                                result.push_str(&format!(
                                    "  {}: {value}\n",
                                    cfg_option_group_name(gid, idx)
                                ));
                            }
                        }
                    }
                }

                if format != 0 {
                    result.push_str(&format!("minimum repository format: {format}\n"));
                }
            }

            if !data.deprecated.is_empty() {
                let plural = if data.deprecated.len() > 1 { "s" } else { "" };
                result.push_str(&format!(
                    "\ndeprecated name{plural}: {}\n",
                    data.deprecated.join(", ")
                ));
            }
        }
    }

    if let Some(more) = more {
        result.push_str(&format!(
            "\nUse '{PROJECT_BIN} help {more}' for more information.\n"
        ));
    }

    Ok(result)
}

/// The default of one index, with the dynamic `cmd` default resolved.
fn help_render_default_idx(opt: ConfigOption, idx: usize) -> Option<String> {
    if opt == ConfigOption::Cmd {
        Some(cfg_bin())
    } else {
        cfg_option_idx_default_value(opt, idx)
    }
}

/// All options sorted by name, matching upstream's alphabetical `ConfigOption` enum order.
fn sorted_options() -> Vec<(String, ConfigOption)> {
    let mut options: Vec<(String, ConfigOption)> = crate_config::OPTION_BY_IDX
        .iter()
        .map(|&opt| (cfg_parse_option_name(opt).to_string(), opt))
        .collect();
    options.sort_by(|a, b| a.0.cmp(&b.0));
    options
}

fn help_command_data(name: &str) -> Option<&'static HelpCommandData> {
    HELP_COMMANDS.iter().find(|cmd| cmd.name == name)
}

/// Upper-case the first character (`strFirstUpper()`).
fn first_upper(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}
