//! Config parse engine — value assignment, precedence, and the construction of a loaded
//! [`Config`] from the command line and configuration file.
//!
//! This is the "values, sources, and precedence" half of `src/config/parse.c`. The name/type
//! lookup surface lives in [`crate::parse`]; this module turns the raw argv + INI data into a
//! fully-populated [`Config`] that the rest of the program reads through
//! [`crate::config`] accessors.

use crate::CFG_OPTION_TOTAL;
use crate::config::{
    CfgValue, Config, ConfigOptionData, ConfigOptionGroupData, ConfigOptionValue, ConfigSource,
    LockType, LogLevel,
};
use crate::ini::{
    Ini, ini_get, ini_get_list, ini_parse, ini_section_key_is_list, ini_section_key_list,
};
use crate::options::{COMMANDS, OPTIONS, OptionDef};
use crate::parse::{
    CfgParseOptionParam, CfgParseParam, ConfigOptionDataType, cfg_parse_command_name,
    cfg_parse_option_data_type, cfg_parse_option_impl, cfg_parse_option_key_idx_name,
    cfg_parse_option_name, cfg_parse_option_secure, cfg_parse_option_valid,
};
use crate::{
    CFG_OPTION_GROUP_TOTAL, ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionType,
    ConfigSection, OPTION_META,
};

/// Default configuration directory (upstream `CFGOPTDEF_CONFIG_PATH`).
const CONFIG_PATH_DEFAULT: &str = "/etc/pgbackrest";

/// Maximum key index for indexed options.
const CFG_OPTION_KEY_MAX: usize = 256;

// ──── Parse state ─────────────────────────────────────────────────────

/// A single parsed value for an option at a key index (cf. `ParseOptionValue`).
#[derive(Clone, Debug)]
struct ParseOptionValue {
    found: bool,
    negate: bool,
    reset: bool,
    source: ConfigSource,
    value_list: Vec<String>,
}

impl Default for ParseOptionValue {
    fn default() -> Self {
        Self {
            found: false,
            negate: false,
            reset: false,
            source: ConfigSource::Default,
            value_list: Vec::new(),
        }
    }
}

/// All parsed values for one option (cf. `ParseOption`).
#[derive(Clone, Debug, Default)]
struct ParseOption {
    index_list: Vec<ParseOptionValue>,
}

// ──── Option metadata helpers ─────────────────────────────────────────

fn option_def(opt: ConfigOption) -> Option<&'static OptionDef> {
    let name = cfg_parse_option_name(opt);
    OPTIONS.iter().find(|o| o.name == name)
}

fn group_id_from_name(name: Option<&str>) -> usize {
    match name {
        Some("pg") => 0,
        Some("repo") => 1,
        _ => 0,
    }
}

/// The log-level allow list, shared by `log-level-console`, `log-level-file` and `log-level-stderr`
/// (upstream `log-level-file`/`log-level-stderr` inherit it from `log-level-console`).
const LOG_LEVEL_ALLOW_LIST: &[&str] = &["off", "error", "warn", "info", "detail", "debug", "trace"];

/// The effective value type. `log-level-file`/`log-level-stderr` inherit `string-id` from
/// `log-level-console`, which neither generated table resolves, so it is corrected here.
fn effective_type(opt: ConfigOption) -> ConfigOptionType {
    match opt {
        ConfigOption::LogLevelFile | ConfigOption::LogLevelStderr => ConfigOptionType::StringId,
        _ => OPTION_META[opt as usize].opt_type,
    }
}

/// The effective sequence flag. Upstream lets the command override the option-wide sequence
/// (`parse.c`: "Does the command override sequence?"), which is how `type` is a sequence for
/// `restore` only. Without the per-command rule, `cfgOptionSeq(cfgOptType)` in `restore` aborts.
fn effective_sequence(opt: ConfigOption, command: ConfigCommand) -> bool {
    match opt {
        ConfigOption::LogLevelFile | ConfigOption::LogLevelStderr => true,
        _ => {
            let def = option_def(opt);
            def.is_some_and(|d| d.sequence)
                || def
                    .and_then(|d| d.command)
                    .and_then(|spec| command_rule(spec, command))
                    .is_some_and(|rule| rule.contains("sequence: true"))
        }
    }
}

/// Return the command-specific rule text for `command` from an option's `command` metadata.
///
/// The generated `command` field is a comma-separated list of `name: { ... }` entries at brace
/// depth zero, optionally prefixed with `+role: ...`. Command-specific rules carry their own
/// `allow-list` and `default`, which upstream applies on top of the option-wide values.
fn command_rule(spec: &str, command: ConfigCommand) -> Option<&str> {
    let name = cfg_parse_command_name(command);
    let bytes = spec.as_bytes();
    let mut depth = 0i32;
    let mut start = 0usize;

    for idx in 0..=bytes.len() {
        let at_end = idx == bytes.len();
        let byte = if at_end { 0 } else { bytes[idx] };

        if !at_end {
            match byte {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                _ => {}
            }
        }

        if at_end || (byte == b',' && depth == 0) {
            let entry = spec[start..idx].trim();
            start = idx + 1;
            if let Some(colon) = entry.find(':') {
                if entry[..colon].trim() == name {
                    return Some(entry[colon + 1..].trim());
                }
            }
        }
    }

    None
}

/// Read a field from a command-specific rule, e.g. `allow-list` or `default`.
fn command_rule_field<'a>(rule: &'a str, field: &str) -> Option<&'a str> {
    let bytes = rule.as_bytes();
    let field_bytes = field.as_bytes();
    let mut depth = 0i32;
    let mut idx = 0usize;

    while idx + field_bytes.len() <= bytes.len() {
        match bytes[idx] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }

        if depth == 1 && bytes[idx..].starts_with(field_bytes) {
            let before_ok = idx == 0 || matches!(bytes[idx - 1], b'{' | b',' | b' ');
            let after = idx + field_bytes.len();
            if before_ok {
                let mut cursor = after;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b':' {
                    cursor += 1;
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    let value_start = cursor;
                    if cursor < bytes.len() && bytes[cursor] == b'[' {
                        let mut inner_depth = 0i32;
                        while cursor < bytes.len() {
                            match bytes[cursor] {
                                b'[' => inner_depth += 1,
                                b']' => {
                                    inner_depth -= 1;
                                    if inner_depth == 0 {
                                        return Some(&rule[value_start..=cursor]);
                                    }
                                }
                                _ => {}
                            }
                            cursor += 1;
                        }
                    } else {
                        let mut inner_depth = 0i32;
                        while cursor < bytes.len() {
                            match bytes[cursor] {
                                b'{' | b'[' => inner_depth += 1,
                                b'}' | b']' if inner_depth == 0 => break,
                                b'}' | b']' => inner_depth -= 1,
                                b',' if inner_depth == 0 => break,
                                _ => {}
                            }
                            cursor += 1;
                        }
                        return Some(rule[value_start..cursor].trim());
                    }
                }
            }
        }

        idx += 1;
    }

    None
}

fn effective_allow_list(opt: ConfigOption, command: ConfigCommand) -> Vec<String> {
    match opt {
        ConfigOption::LogLevelConsole
        | ConfigOption::LogLevelFile
        | ConfigOption::LogLevelStderr => LOG_LEVEL_ALLOW_LIST
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        _ => {
            let def = option_def(opt);
            if let Some(list) = def
                .and_then(|d| d.command)
                .and_then(|spec| command_rule(spec, command))
                .and_then(|rule| command_rule_field(rule, "allow-list"))
            {
                return parse_allow_list(list);
            }
            def.and_then(|d| d.allow_list)
                .map(parse_allow_list)
                .unwrap_or_default()
        }
    }
}

/// Effective default for the current command: command-specific first, option-wide second.
fn effective_default(opt: ConfigOption, command: ConfigCommand) -> Option<&'static str> {
    option_def(opt)
        .and_then(|d| d.command)
        .and_then(|spec| command_rule(spec, command))
        .and_then(|rule| command_rule_field(rule, "default"))
        .or_else(|| option_def(opt).and_then(|d| d.default))
}

fn data_type_of(opt: ConfigOption) -> crate::parse::ConfigOptionDataType {
    use crate::parse::ConfigOptionDataType;
    match effective_type(opt) {
        ConfigOptionType::Boolean => ConfigOptionDataType::Boolean,
        ConfigOptionType::Hash => ConfigOptionDataType::Hash,
        ConfigOptionType::Integer | ConfigOptionType::Size | ConfigOptionType::Time => {
            ConfigOptionDataType::Integer
        }
        ConfigOptionType::List => ConfigOptionDataType::List,
        ConfigOptionType::StringId => ConfigOptionDataType::StringId,
        ConfigOptionType::String | ConfigOptionType::Path => ConfigOptionDataType::String,
    }
}

/// Parse an `allow-list` literal like `[none, bz2, gz, lz4, zst: HAVE_LIBZST]` into its values.
fn parse_allow_list(literal: &str) -> Vec<String> {
    let inner = literal.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| match s.find(':') {
            Some(idx) => s[..idx].trim().to_string(),
            None => s.to_string(),
        })
        .collect()
}

/// Expand the `CFGOPTDEF_CONFIG_PATH` template defaults into their literal paths.
fn expand_default(default: &str) -> Option<String> {
    let result = default
        .replace(
            "CFGOPTDEF_CONFIG_PATH \"/\" PROJECT_CONFIG_FILE",
            &format!("{CONFIG_PATH_DEFAULT}/pgbackrest.conf"),
        )
        .replace(
            "CFGOPTDEF_CONFIG_PATH \"/\" PROJECT_CONFIG_INCLUDE_PATH",
            &format!("{CONFIG_PATH_DEFAULT}/conf.d"),
        )
        .replace("CFGOPTDEF_CONFIG_PATH", CONFIG_PATH_DEFAULT);
    Some(result)
}

/// The dependency declaration in force for `opt` under `command`: the command override when it
/// declares one, else the option-wide declaration. Mirrors the reconcile step in
/// `build/lib/config/parse.py` (`_option_list`).
fn effective_depend_spec(opt: ConfigOption, command: ConfigCommand) -> Option<String> {
    option_def(opt)
        .and_then(|d| d.command)
        .and_then(|spec| command_rule(spec, command))
        .and_then(|rule| command_rule_field(rule, "depend"))
        .map(str::to_string)
        .or_else(|| OPTION_META[opt as usize].depend.map(str::to_string))
}

/// Parse a dependency declaration into `(option, value_list, default)`.
///
/// The declaration is the generator's rendering of the YAML mapping, e.g.
/// `option: repo-type, list: [azure, s3]` or `option: compress-type, list: [bz2, gz], default: 0`.
fn parse_depend_spec(spec: &str) -> Option<(String, Vec<String>, Option<String>)> {
    let option = field_after(spec, "option:")?;
    let value_list = match spec.find("list: [") {
        Some(start) => {
            let rest = &spec[start + "list: [".len()..];
            let end = rest.find(']')?;
            rest[..end]
                .split(',')
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect()
        }
        None => Vec::new(),
    };
    let default = field_after(spec, "default:");
    Some((option, value_list, default))
}

/// Resolve a per-type default map (`{gz: 6, bz2: 9, ...}`) for the value of the option it maps on.
fn resolve_map_default(default: &str, key: Option<&str>) -> Option<String> {
    let inner = default.trim().strip_prefix('{')?.strip_suffix('}')?;
    let key = key?;

    for pair in inner.split(',') {
        if let Some((k, v)) = pair.split_once(':') {
            if k.trim() == key {
                return Some(v.trim().to_string());
            }
        }
    }

    None
}

/// The scalar following `key` up to the next top-level comma.
fn field_after(spec: &str, key: &str) -> Option<String> {
    let start = spec.find(key)? + key.len();
    let rest = spec[start..].trim_start();
    let end = rest.find(',').unwrap_or(rest.len());
    let value = rest[..end]
        .trim()
        .trim_matches(|c| matches!(c, '[' | ']' | '{' | '}'))
        .trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// A value's display form, matching [`crate::config::cfg_option_idx_display`] without locking the
/// global config (the parse engine is still building it).
fn value_display(value: &ConfigOptionValue) -> Option<String> {
    if let Some(display) = &value.display {
        return Some(display.clone());
    }
    match &value.value {
        Some(CfgValue::Bool(b)) => Some(if *b { "true" } else { "false" }.to_string()),
        Some(CfgValue::Int(i)) => Some(i.to_string()),
        Some(CfgValue::Str(s)) => Some(s.clone()),
        Some(CfgValue::StringId(id)) => Some(id.to_string()),
        Some(CfgValue::List(values)) => Some(values.join(", ")),
        Some(CfgValue::Raw(s)) => Some(s.clone()),
        None => None,
    }
}

/// Look up a `ConfigOption` by its name.
fn find_option_by_name(name: &str) -> Option<ConfigOption> {
    crate::OPTION_BY_IDX
        .iter()
        .copied()
        .find(|opt| cfg_parse_option_name(*opt) == name)
}

// ──── Value parsers (ports of src/config/common.c) ─────────────────────

/// Port of `cfgParseSize` (`src/config/common.c:58`).
fn cfg_parse_size(value: &str) -> Result<i64, String> {
    let lower = value.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let size = bytes.len();

    // Match the regex ^[0-9]+(kib|kb|k|mib|mb|m|gib|gb|g|tib|tb|t|pib|pb|p|b)*$
    let units = [
        "kib", "kb", "k", "mib", "mb", "m", "gib", "gb", "g", "tib", "tb", "t", "pib", "pb", "p",
        "b",
    ];
    let mut num_end = 0usize;
    while num_end < size && bytes[num_end].is_ascii_digit() {
        num_end += 1;
    }
    if num_end == 0 {
        return Err(format!("value '{value}' is not valid"));
    }
    let mut rem = &lower[num_end..];
    while !rem.is_empty() {
        let mut matched = false;
        for unit in &units {
            if let Some(r) = rem.strip_prefix(unit) {
                rem = r;
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(format!("value '{value}' is not valid"));
        }
    }

    // Locate the qualifier letter.
    let chr_pos = if size >= 1 && bytes[size - 1] == b'b' {
        if bytes[size - 2] <= b'9' {
            size - 1
        } else if bytes[size - 2] == b'i' {
            size - 3
        } else {
            size - 2
        }
    } else if size >= 1 && bytes[size - 1] > b'9' {
        size - 1
    } else {
        usize::MAX
    };

    let mut multiplier: i64 = 1;
    let mut truncate_at = size;
    if chr_pos != usize::MAX {
        multiplier = match bytes[chr_pos] {
            b'b' => 1,
            b'k' => 1024,
            b'm' => 1024 * 1024,
            b'g' => 1024 * 1024 * 1024,
            b't' => 1024i64 * 1024 * 1024 * 1024,
            b'p' => 1024i64 * 1024 * 1024 * 1024 * 1024,
            _ => return Err(format!("value '{value}' is not valid")),
        };
        truncate_at = chr_pos;
    }

    let num = lower[..truncate_at]
        .parse::<i64>()
        .map_err(|_| format!("value '{value}' is not valid"))?;
    Ok(num * multiplier)
}

/// Port of `cfgParseTime` (`src/config/common.c:121`).
fn cfg_parse_time(value: &str) -> Result<i64, String> {
    let bytes = value.as_bytes();
    let size = bytes.len();
    let mut qualifier_size = 0usize;
    let mut multiplier: i64 = 1000;

    if size > 1
        && bytes[size - 2].eq_ignore_ascii_case(&b'm')
        && bytes[size - 1].eq_ignore_ascii_case(&b's')
    {
        qualifier_size = 2;
        multiplier = 1;
    } else if size > 0 {
        match bytes[size - 1].to_ascii_lowercase() {
            b's' => {
                qualifier_size = 1;
                multiplier = 1000;
            }
            b'm' => {
                qualifier_size = 1;
                multiplier = 60 * 1000;
            }
            b'h' => {
                qualifier_size = 1;
                multiplier = 60 * 60 * 1000;
            }
            b'd' => {
                qualifier_size = 1;
                multiplier = 24 * 60 * 60 * 1000;
            }
            b'w' => {
                qualifier_size = 1;
                multiplier = 7 * 24 * 60 * 60 * 1000;
            }
            _ => {}
        }
    }

    if size - qualifier_size > 0 {
        let num_str = &value[..size - qualifier_size];
        if let Ok(num) = num_str.parse::<i64>() {
            if num <= i64::MAX / multiplier {
                return Ok(num * multiplier);
            }
        }
    }

    Err(format!("value '{value}' is not valid"))
}

fn parse_i64_value(value: &str) -> Result<i64, String> {
    value
        .parse::<i64>()
        .map_err(|_| format!("'{value}' is not valid"))
}

// ──── Option value conversion ─────────────────────────────────────────

fn option_key_name(opt: ConfigOption, key_idx: u32) -> String {
    cfg_parse_option_key_idx_name(opt, key_idx)
}

/// Convert a raw string value into a typed [`ConfigOptionValue`] (excluding boolean).
fn convert_value(
    opt: ConfigOption,
    command: ConfigCommand,
    raw: &str,
) -> Result<ConfigOptionValue, String> {
    let mtype = effective_type(opt);
    let mut value = ConfigOptionValue {
        set: true,
        ..Default::default()
    };

    match mtype {
        ConfigOptionType::Integer => {
            let parsed = parse_i64_value(raw)?;
            check_range(opt, parsed, raw)?;
            value.value = Some(CfgValue::Int(parsed));
            value.display = Some(raw.to_string());
        }
        ConfigOptionType::Size => {
            let parsed = cfg_parse_size(raw)?;
            check_range(opt, parsed, raw)?;
            value.value = Some(CfgValue::Int(parsed));
            value.display = Some(raw.to_string());
        }
        ConfigOptionType::Time => {
            let parsed = cfg_parse_time(raw)?;
            check_range(opt, parsed, raw)?;
            value.value = Some(CfgValue::Int(parsed));
            value.display = Some(raw.to_string());
        }
        ConfigOptionType::StringId => {
            let allow_list = effective_allow_list(opt, command);
            match allow_list.iter().position(|a| a == raw) {
                Some(seq) => {
                    value.value = Some(CfgValue::StringId(seq as u64));
                    value.sequence = seq as u8;
                    value.display = Some(raw.to_string());
                }
                None => {
                    let hint = allow_list
                        .iter()
                        .map(|a| format!("'{a}'"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(format!(
                        "'{raw}' is not allowed for '{}' option\nHINT: allowed values are {hint}",
                        option_key_name(opt, 0)
                    ));
                }
            }
        }
        ConfigOptionType::String => {
            if raw.is_empty() {
                return Err(format!(
                    "'{raw}' must be >= 1 character for '{}' option",
                    option_key_name(opt, 0)
                ));
            }
            value.value = Some(CfgValue::Str(raw.to_string()));
            value.display = Some(raw.to_string());
        }
        ConfigOptionType::Path => {
            validate_path(opt, raw)?;
            value.value = Some(CfgValue::Str(raw.to_string()));
            value.display = Some(raw.to_string());
        }
        ConfigOptionType::Boolean => unreachable!("boolean handled by caller"),
        ConfigOptionType::Hash => {
            value.value = Some(CfgValue::Raw(raw.to_string()));
            value.display = Some(raw.to_string());
        }
        ConfigOptionType::List => {
            value.value = Some(CfgValue::List(vec![raw.to_string()]));
            value.display = Some(raw.to_string());
        }
    }

    Ok(value)
}

/// Build the typed value for a dependency default (`default: false`, `default: 0`). The default is
/// expressed in the depending option's own type; the declarations keep it to boolean or integer, so
/// those are the cases that must parse cleanly.
fn depend_default_value(opt: ConfigOption, raw: &str) -> CfgValue {
    match effective_type(opt) {
        ConfigOptionType::Boolean => CfgValue::Bool(raw == "true"),
        ConfigOptionType::Integer | ConfigOptionType::Size | ConfigOptionType::Time => {
            CfgValue::Int(raw.parse::<i64>().unwrap_or(0))
        }
        _ => CfgValue::Raw(raw.to_string()),
    }
}

fn validate_path(opt: ConfigOption, raw: &str) -> Result<(), String> {
    if !raw.starts_with('/') {
        return Err(format!(
            "'{raw}' must begin with / for '{}' option",
            option_key_name(opt, 0)
        ));
    }
    if raw.contains("//") {
        return Err(format!(
            "'{raw}' cannot contain // for '{}' option",
            option_key_name(opt, 0)
        ));
    }
    Ok(())
}

fn check_range(opt: ConfigOption, parsed: i64, raw: &str) -> Result<(), String> {
    let meta = &OPTION_META[opt as usize];
    let mtype = effective_type(opt);

    let bound = |b: Option<&str>| -> Option<i64> {
        let s = b?;
        if s.is_empty() {
            return None;
        }
        match mtype {
            ConfigOptionType::Integer => s.parse::<i64>().ok(),
            ConfigOptionType::Size => cfg_parse_size(s).ok(),
            ConfigOptionType::Time => cfg_parse_time(s).ok(),
            _ => None,
        }
    };

    let below_min = bound(meta.min).is_some_and(|min| parsed < min);
    let above_max = bound(meta.max).is_some_and(|max| parsed > max);

    if below_min || above_max {
        // Upstream renders the bound through `cfgParseOptionValueStr()` (`parse.c:2655-2656`), which
        // for each range type is the literal the rule was declared with (`parseRuleValueSizeStrMap`,
        // `parseRuleValueTimeStrMap`, `parseRuleValueIntStrMap`). The generated metadata carries that
        // literal verbatim (`build.rs::range_val`), so it is rendered unchanged.
        return Err(format!(
            "'{raw}' is out of range for '{}' option\nHINT: allowed range is {} to {} inclusive",
            option_key_name(opt, 0),
            meta.min.unwrap_or_default(),
            meta.max.unwrap_or_default()
        ));
    }
    Ok(())
}

// ──── Command rule mapping ─────────────────────────────────────────────

fn lock_type_from_str(s: Option<&str>) -> LockType {
    match s {
        Some("archive") => LockType::Archive,
        Some("backup") => LockType::Backup,
        Some("restore") => LockType::Restore,
        Some("all") => LockType::All,
        _ => LockType::None,
    }
}

fn log_level_from_name(s: Option<&str>) -> LogLevel {
    match s {
        Some("DEBUG") => LogLevel::Debug,
        _ => LogLevel::Info,
    }
}

fn command_def(cmd: ConfigCommand) -> Option<&'static crate::options::CommandDef> {
    COMMANDS
        .iter()
        .find(|c| c.name == cfg_parse_command_name(cmd))
}

// ──── Config construction ──────────────────────────────────────────────

/// Build a fully-populated [`Config`] from the argument list and (optionally) the config file.
///
/// This is the Rust counterpart of `cfgParse` (`src/config/parse.c:1700`): phase 1 parses the
/// command line, phase 3 loads the configuration file, phase 4 resolves indexed options into
/// groups, and phase 5 validates values and loads them (plus defaults) into the configuration.
pub fn build_config(arg_list: &[String], param: &CfgParseParam) -> Result<Config, String> {
    assert!(!arg_list.is_empty(), "arg list must not be empty");
    let bin = arg_list[0].clone();

    let mut command = ConfigCommand::Help;
    let mut command_role = ConfigCommandRole::Main;
    let mut help = false;
    let mut command_set = false;
    let mut command_help_set = false;
    let mut param_list: Vec<String> = Vec::new();

    let mut option_list: Vec<ParseOption> = vec![ParseOption::default(); CFG_OPTION_TOTAL];

    // Phase 1: parse command line parameters
    let mut idx = 1;
    while idx < arg_list.len() {
        let arg = &arg_list[idx];
        if arg.starts_with('-') {
            if !arg.starts_with("--") {
                return Err(format!("option '{arg}' must begin with --"));
            }
            let rest = &arg[2..];
            let (option_name_typed, option_arg_str): (&str, Option<&str>) = match rest.find('=') {
                Some(eq) => (&rest[..eq], Some(&rest[eq + 1..])),
                None => (rest, None),
            };

            let mut lookup = cfg_parse_option_impl(
                option_name_typed.as_bytes(),
                CfgParseOptionParam {
                    prefix_match: true,
                    ..Default::default()
                },
            );
            if !lookup.found {
                return Err(format!("invalid option '--{rest}'"));
            }

            let rule_type = effective_type(lookup.id);
            let mut option_arg: Option<&str> = option_arg_str;

            if !lookup.negate && !lookup.reset {
                if rule_type == ConfigOptionType::Boolean {
                    if let Some(v) = option_arg {
                        if v == "n" {
                            lookup.negate = true;
                        } else if v != "y" {
                            return Err(format!(
                                "boolean option '--{option_name_typed}' argument must be 'y' or 'n'"
                            ));
                        }
                    }
                } else if option_arg.is_none() {
                    if idx == arg_list.len() - 1 {
                        return Err(format!(
                            "option '--{option_name_typed}' requires an argument"
                        ));
                    }
                    idx += 1;
                    option_arg = Some(&arg_list[idx]);
                }
            } else if option_arg.is_some() {
                return Err(format!(
                    "option '{option_name_typed}' does not allow an argument"
                ));
            }

            // A secure option must not appear on the command line.
            if cfg_parse_option_secure(lookup.id) {
                return Err(format!(
                    "option '{}' is not allowed on the command-line\nHINT: this option could expose secrets in the process list.\nHINT: specify the option in a configuration file or an environment variable instead.",
                    option_key_name(lookup.id, lookup.key_idx)
                ));
            }

            let option_value = parse_option_idx_value(
                &mut option_list,
                lookup.id as usize,
                lookup.key_idx as usize,
            );
            if !option_value.found {
                option_value.found = true;
                option_value.negate = lookup.negate;
                option_value.reset = lookup.reset;
                option_value.source = ConfigSource::Param;
                if let Some(v) = option_arg {
                    option_value.value_list.push(v.to_string());
                }
            } else {
                let key_name = option_key_name(lookup.id, lookup.key_idx);
                if option_value.negate && lookup.negate {
                    return Err(format!("option '{key_name}' is negated multiple times"));
                }
                if option_value.reset && lookup.reset {
                    return Err(format!("option '{key_name}' is reset multiple times"));
                }
                if (option_value.reset && lookup.negate) || (option_value.negate && lookup.reset) {
                    return Err(format!("option '{key_name}' cannot be negated and reset"));
                }
                if option_value.negate != lookup.negate {
                    return Err(format!("option '{key_name}' cannot be set and negated"));
                }
                if option_value.reset != lookup.reset {
                    return Err(format!("option '{key_name}' cannot be set and reset"));
                }
                if let Some(v) = option_arg {
                    if lookup.multi {
                        option_value.value_list.push(v.to_string());
                    } else {
                        return Err(format!("option '{key_name}' cannot be set multiple times"));
                    }
                }
            }
        } else if !command_set {
            // First non-option argument is the command (possibly with a role suffix).
            let (cmd_name, role_part) = match arg.find(':') {
                Some(colon) => (&arg[..colon], Some(&arg[colon + 1..])),
                None => (arg.as_str(), None),
            };
            let cmd = COMMANDS
                .iter()
                .position(|c| c.name == cmd_name)
                .map(|i| crate::COMMAND_BY_IDX[i])
                .ok_or_else(|| format!("invalid command '{arg}'"))?;

            if cmd == ConfigCommand::Help && !command_help_set {
                command_help_set = true;
            } else {
                command_role = match role_part {
                    Some("async") => ConfigCommandRole::Async,
                    Some("local") => ConfigCommandRole::Local,
                    Some("remote") => ConfigCommandRole::Remote,
                    _ => ConfigCommandRole::Main,
                };
                // Error when role is not valid for the command.
                let role_mask = command_role_mask(&cmd);
                if role_mask & (1u32 << command_role as u32) == 0 {
                    return Err(format!("invalid command/role combination '{arg}'"));
                }
                help = command_help_set;
                command = cmd;
                command_set = true;
            }
        } else {
            param_list.push(arg.clone());
        }
        idx += 1;
    }

    // Handle "no command found".
    if !command_set && !command_help_set {
        for (opt, data) in option_list.iter().enumerate() {
            if data.index_list.iter().any(|pv| pv.found)
                && !cfg_parse_option_valid(
                    ConfigCommand::Help,
                    ConfigCommandRole::Main,
                    crate::OPTION_BY_IDX[opt],
                )
            {
                return Err("no command found".to_string());
            }
        }
    }

    // Apply command rule properties.
    let rule_command = command_def(command);
    let lock_required = rule_command.is_some_and(|c| c.lock_required);
    let lock_remote_required = rule_command.is_some_and(|c| c.lock_remote_required);
    let lock_type = lock_type_from_str(rule_command.and_then(|c| c.lock_type));
    let log_file = rule_command.is_some_and(|c| c.log_file);
    let log_level_default = log_level_from_name(rule_command.and_then(|c| c.log_level_default));

    // Error when parameters found but the command does not allow parameters.
    if !param_list.is_empty() && !help && !rule_command.is_some_and(|c| c.parameter_allowed) {
        return Err("command does not allow parameters".to_string());
    }

    // Enable logging for the main role so config file warnings are output (parse.c:2000-2002). The
    // parse runs before cfgLoadLogSetting() installs the configured log levels, so upstream sews a
    // bare warn level on stdout here to make the option warnings below visible.
    if !param.no_reset_log_level && command_role == ConfigCommandRole::Main {
        crate_log::log_init(
            crate_log::LogLevel::Warn,
            crate_log::LogLevel::Off,
            crate_log::LogLevel::Off,
            false,
            0,
            1,
            false,
        )
        .expect("logInit() with constant warn settings cannot fail");
    }

    // Phase 3: load the configuration file unless --no-config was passed.
    let option_load = command != ConfigCommand::Help && command != ConfigCommand::Version;
    let mut ini: Option<Ini> = None;

    if option_load && !param.no_config_load {
        let config_value = option_list[ConfigOption::Config as usize]
            .index_list
            .first()
            .cloned()
            .unwrap_or_default();
        let config_found = config_value.found;
        let config_negate = config_value.negate;

        let config_path: Option<String> = if config_negate {
            None
        } else if config_found {
            config_value.value_list.first().cloned()
        } else {
            Some(format!("{CONFIG_PATH_DEFAULT}/pgbackrest.conf"))
        };

        if let Some(path) = config_path {
            match std::fs::read(&path) {
                Ok(bytes) => match ini_parse(&bytes, false) {
                    Ok(parsed) => ini = Some(parsed),
                    Err(e) => return Err(format!("{e}")),
                },
                Err(_) if config_found => {
                    return Err(format!(
                        "unable to open file '{path}': [2] {}",
                        std::io::Error::from_raw_os_error(2)
                    ));
                }
                Err(_) => {}
            }
        }
    }

    // Phase 3b: apply configuration file sections with precedence.
    if let Some(ini) = ini.as_ref() {
        let stanza = if let Some(param_stanza) = &param.stanza {
            std::str::from_utf8(param_stanza.bytes())
                .ok()
                .map(str::to_string)
        } else {
            option_list[ConfigOption::Stanza as usize]
                .index_list
                .first()
                .and_then(|pv| pv.value_list.first().cloned())
        };

        let command_name = cfg_parse_command_name(command);
        let mut section_list: Vec<String> = Vec::new();
        if let Some(stanza) = &stanza {
            section_list.push(format!("{stanza}:{command_name}"));
            section_list.push(stanza.clone());
        }
        section_list.push(format!("global:{command_name}"));
        section_list.push("global".to_string());

        for (section_idx, section) in section_list.iter().enumerate() {
            let section = crate_types::String::from_std_str(section);
            let section_str = std::str::from_utf8(section.bytes()).unwrap_or("");
            let key_list = ini_section_key_list(ini, &section);
            let mut found_keys: std::collections::HashMap<u64, String> =
                std::collections::HashMap::new();

            for key in key_list {
                let key_str = std::str::from_utf8(key.bytes()).unwrap_or("");
                let lookup = cfg_parse_option_impl(key.bytes(), CfgParseOptionParam::default());

                // Warn if the option could not be resolved, or is one of the negate/reset forms,
                // which are never allowed in a configuration file (parse.c:2154-2171). The warning
                // does not apply the option and does not fail the run.
                if !lookup.found {
                    let _ = crate_log::log_warn(
                        "config/parse.c",
                        "cfgParseOptionIni",
                        &format!("configuration file contains invalid option '{key_str}'"),
                    );
                    continue;
                } else if lookup.negate {
                    let _ = crate_log::log_warn(
                        "config/parse.c",
                        "cfgParseOptionIni",
                        &format!("configuration file contains negate option '{key_str}'"),
                    );
                    continue;
                } else if lookup.reset {
                    let _ = crate_log::log_warn(
                        "config/parse.c",
                        "cfgParseOptionIni",
                        &format!("configuration file contains reset option '{key_str}'"),
                    );
                    continue;
                }

                let rule_section = OPTION_META[lookup.id as usize].section;

                // Warn if this option is command-line only (parse.c:2173-2178).
                if rule_section == ConfigSection::CommandLine {
                    let _ = crate_log::log_warn(
                        "config/parse.c",
                        "cfgParseOptionIni",
                        &format!(
                            "configuration file contains command-line only option '{key_str}'"
                        ),
                    );
                    continue;
                }

                // Duplicate option (alternate name) within the same section.
                let dup_key = lookup.id as u64 * CFG_OPTION_KEY_MAX as u64 + lookup.key_idx as u64;
                if found_keys.insert(dup_key, key_str.to_string()).is_some() {
                    return Err(format!(
                        "configuration file contains duplicate options ('{key_str}', '{}') in section '[{}]'",
                        std::str::from_utf8(section.bytes()).unwrap_or(""),
                        std::str::from_utf8(section.bytes()).unwrap_or("")
                    ));
                }

                if !cfg_parse_option_valid(command, command_role, lookup.id) {
                    // Warn about an option that is not valid for the current command only when it
                    // is read from a command section; the stanza and global sections are silent
                    // (parse.c:2193-2204). A command section is at an even index in section_list.
                    if section_idx % 2 == 0 {
                        let _ = crate_log::log_warn(
                            "config/parse.c",
                            "cfgParseOptionIni",
                            &format!(
                                "configuration file contains option '{key_str}' invalid for section '{section_str}'"
                            ),
                        );
                    }
                    continue;
                }
                if rule_section == ConfigSection::Stanza
                    && (section.eq_z(b"global") || section.begins_with_z(b"global:"))
                {
                    let _ = crate_log::log_warn(
                        "config/parse.c",
                        "cfgParseOptionIni",
                        &format!(
                            "configuration file contains stanza-only option '{key_str}' in global section '{section_str}'"
                        ),
                    );
                    continue;
                }

                let option_value = parse_option_idx_value(
                    &mut option_list,
                    lookup.id as usize,
                    lookup.key_idx as usize,
                );
                if option_value.found {
                    continue; // higher-precedence source already set it
                }

                option_value.found = true;
                option_value.source = ConfigSource::Config;

                if ini_section_key_is_list(ini, &section, &key) {
                    if !lookup.multi {
                        return Err(format!(
                            "option '{}' cannot be set multiple times",
                            option_key_name(lookup.id, lookup.key_idx)
                        ));
                    }
                    if let Some(list) = ini_get_list(ini, &section, &key) {
                        option_value.value_list = list
                            .iter()
                            .map(|s| std::str::from_utf8(s.bytes()).unwrap_or("").to_string())
                            .collect();
                    }
                } else {
                    let value = ini_get(ini, &section, &key);
                    let value_str = value
                        .map(|s| std::str::from_utf8(s.bytes()).unwrap_or("").to_string())
                        .unwrap_or_default();

                    if value_str.is_empty() {
                        return Err(format!(
                            "section '{}', key '{key_str}' must have a value",
                            std::str::from_utf8(section.bytes()).unwrap_or("")
                        ));
                    }

                    if effective_type(lookup.id) == ConfigOptionType::Boolean {
                        if value_str == "n" {
                            option_value.negate = true;
                        } else if value_str != "y" {
                            return Err(format!("boolean option '{key_str}' must be 'y' or 'n'"));
                        }
                    } else {
                        option_value.value_list.push(value_str);
                    }
                }
            }
        }
    }

    // Phase 4: resolve indexed options into groups.
    let mut group_idx_map = [[false; CFG_OPTION_KEY_MAX]; CFG_OPTION_GROUP_TOTAL];
    let mut option_group_valid = [false; CFG_OPTION_GROUP_TOTAL];

    for opt in 0..CFG_OPTION_TOTAL {
        let meta = &OPTION_META[opt];
        if meta.group.is_none()
            || !cfg_parse_option_valid(command, command_role, crate::OPTION_BY_IDX[opt])
        {
            continue;
        }
        let gid = group_id_from_name(meta.group);
        option_group_valid[gid] = true;
        for (key_idx, pv) in option_list[opt].index_list.iter().enumerate() {
            if key_idx < CFG_OPTION_KEY_MAX && pv.found && !pv.reset {
                group_idx_map[gid][key_idx] = true;
            }
        }
    }

    let mut option_groups = vec![
        ConfigOptionGroupData {
            name: "pg".to_string(),
            valid: option_group_valid[0],
            index_total: 0,
            index_default_exists: false,
            index_default: 0,
            index_map: Vec::new(),
            index_name: Vec::new(),
        },
        ConfigOptionGroupData {
            name: "repo".to_string(),
            valid: option_group_valid[1],
            index_total: 0,
            index_default_exists: false,
            index_default: 0,
            index_map: Vec::new(),
            index_name: Vec::new(),
        },
    ];

    for gid in 0..CFG_OPTION_GROUP_TOTAL {
        if !option_group_valid[gid] {
            continue;
        }
        let is_pg = gid == 0;
        let mut index_map: Vec<usize> = Vec::new();
        let any_used = (0..CFG_OPTION_KEY_MAX).any(|k| group_idx_map[gid][k]);
        if !any_used {
            index_map.push(0);
        } else {
            if is_pg {
                index_map.push(0); // key 1 always reserved at index 0 for the pg group
            }
            let start = if is_pg { 1 } else { 0 };
            for (k, used) in group_idx_map[gid]
                .iter()
                .enumerate()
                .skip(start)
                .take(CFG_OPTION_KEY_MAX - start)
            {
                if *used {
                    index_map.push(k);
                }
            }
        }
        option_groups[gid].index_map = index_map.clone();
        option_groups[gid].index_total = index_map.len();

        // Group default index.
        let default_opt = if is_pg {
            ConfigOption::Pg
        } else {
            ConfigOption::Repo
        };
        let default_valid = cfg_parse_option_valid(command, command_role, default_opt);
        option_groups[gid].index_default_exists = is_pg || default_valid;
        let default_key = if is_pg {
            0
        } else {
            option_list[default_opt as usize]
                .index_list
                .first()
                .and_then(|pv| pv.value_list.first())
                .and_then(|s| s.parse::<usize>().ok())
                .map(|n| n.saturating_sub(1))
                .unwrap_or(0)
        };
        option_groups[gid].index_default = index_map
            .iter()
            .position(|k| *k == default_key)
            .unwrap_or(0);
    }

    // Phase 5: validate option definitions and load into the configuration.
    let mut options: Vec<ConfigOptionData> = Vec::with_capacity(CFG_OPTION_TOTAL);

    for opt in 0..CFG_OPTION_TOTAL {
        let meta = &OPTION_META[opt];
        let opt_id = crate::OPTION_BY_IDX[opt];

        if !cfg_parse_option_valid(command, command_role, opt_id) {
            // Error if an invalid option was explicitly set on the command line.
            if option_list[opt]
                .index_list
                .iter()
                .any(|pv| pv.found && pv.source == ConfigSource::Param)
            {
                return Err(format!(
                    "option '{}' not valid for command '{}'",
                    cfg_parse_option_name(opt_id),
                    cfg_parse_command_name(command)
                ));
            }
            options.push(ConfigOptionData {
                name: meta.name.to_string(),
                valid: false,
                group: false,
                sequence: false,
                group_id: 0,
                data_type: crate::parse::ConfigOptionDataType::String,
                index: vec![ConfigOptionValue::default()],
                index_name: vec![],
            });
            continue;
        }

        let group = meta.group.is_some();
        let group_id = group_id_from_name(meta.group);
        let index_total = if group {
            option_groups[group_id].index_total
        } else {
            1
        };
        let option_type = effective_type(opt_id);

        let mut data = ConfigOptionData {
            name: meta.name.to_string(),
            valid: true,
            group,
            sequence: effective_sequence(opt_id, command),
            group_id,
            data_type: data_type_of(opt_id),
            index: Vec::with_capacity(index_total),
            index_name: vec![String::new(); index_total],
        };

        for idx in 0..index_total {
            let key_idx = if group {
                option_groups[group_id].index_map[idx]
            } else {
                0
            };
            let pv = option_list[opt]
                .index_list
                .get(key_idx)
                .cloned()
                .unwrap_or_default();

            let option_set =
                pv.found && (option_type == ConfigOptionType::Boolean || !pv.negate) && !pv.reset;

            let mut cv = ConfigOptionValue {
                negate: pv.negate,
                reset: pv.reset,
                ..Default::default()
            };

            if option_set {
                cv.set = true;
                cv.source = pv.source;
                if option_type == ConfigOptionType::Boolean {
                    cv.value = Some(CfgValue::Bool(!pv.negate));
                } else if option_type == ConfigOptionType::List {
                    // A list option keeps every value supplied (upstream stores a VariantList,
                    // `cfgOptionIdxLst`). The display joins them for help/log output.
                    cv.value = Some(CfgValue::List(pv.value_list.clone()));
                    cv.display = Some(pv.value_list.join(", "));
                } else {
                    let raw = pv.value_list.first().cloned().unwrap_or_default();
                    let converted = convert_value(opt_id, command, &raw)?;
                    cv.value = converted.value;
                    cv.display = converted.display;
                    cv.sequence = converted.sequence;
                    cv.default_value = converted.default_value;
                }
            } else if pv.negate {
                cv.source = pv.source;
                if option_type == ConfigOptionType::Boolean {
                    cv.value = Some(CfgValue::Bool(false));
                }
            }

            // Apply the default when the value was not set (and not negated), or whenever help was
            // requested. Upstream enters this block for `(!set && !negate) || config->help`
            // (parse.c:2864): help output always shows an option's default, even for an option the
            // invocation set, which is why `help backup --log-level-console=off` renders
            // `[current=off, default=warn]`.
            if (!cv.set && !pv.negate) || help {
                // RepoCipherType is intentionally left unset: cmd_info uses its own cipher
                // fallback, and applying the string-id default would change the rendered cipher.
                // The default value is still recorded so `help` can show it, which is what
                // upstream does before cmd_info overrides the value.
                if opt_id == ConfigOption::RepoCipherType {
                    cv.default_value = effective_default(opt_id, command).map(str::to_string);
                    data.index.push(cv);
                    continue;
                }
                if let Some(default_raw) = effective_default(opt_id, command) {
                    if let Some(mut expanded) = expand_default(default_raw) {
                        // The log-level options spell the first allow-list value `false` in the
                        // declaration (off), which the help renders as `off`.
                        if matches!(
                            opt_id,
                            ConfigOption::LogLevelFile | ConfigOption::LogLevelStderr
                        ) && expanded == "false"
                        {
                            expanded = "off".to_string();
                        }

                        if option_type == ConfigOptionType::Boolean {
                            // Only set the value when it was not already set, so an option the
                            // invocation set keeps its value while still recording the default
                            // (parse.c:2867-2875).
                            if !cv.set {
                                cv.set = true;
                                cv.value = Some(CfgValue::Bool(expanded == "true"));
                            }
                            // Upstream stores the raw boolean default as y/n
                            // (`cfgParseOptionValuePack()`, parse.c:964-970), which is what the
                            // help and log output render.
                            cv.default_value =
                                Some(if expanded == "true" { "y" } else { "n" }.to_string());
                        } else if let Ok(converted) = convert_value(opt_id, command, &expanded) {
                            if !cv.set {
                                cv.set = true;
                                cv.value = converted.value;
                                cv.display = converted.display;
                                cv.sequence = converted.sequence;
                            }
                            // Store the expanded default, as upstream does: the C compiler has
                            // already concatenated `CFGOPTDEF_CONFIG_PATH "/" PROJECT_CONFIG_FILE`
                            // into the real path by the time `defaultRaw` is read (parse.c:1274).
                            cv.default_value = Some(expanded.clone());
                        }
                    }
                }
            }

            data.index.push(cv);
        }

        options.push(data);
    }

    // A per-type default (`compress-level: {gz: 6, bz2: 9, ...}`) is stored as a map; resolve it
    // to the entry for the value of the option it maps on. This needs every option built, so it
    // runs here rather than in the loop above.
    for opt_id in 0..CFG_OPTION_TOTAL {
        let opt = crate::OPTION_BY_IDX[opt_id];
        let Some(default) = option_def(opt).and_then(|d| d.default) else {
            continue;
        };
        if !default.starts_with('{') {
            continue;
        }
        let Some(spec) = effective_depend_spec(opt, command) else {
            continue;
        };
        let Some((depend_name, _, _)) = parse_depend_spec(&spec) else {
            continue;
        };
        let Some(depend_opt) = find_option_by_name(&depend_name) else {
            continue;
        };
        let key = options[depend_opt as usize]
            .index
            .first()
            .and_then(value_display);
        let Some(value) = resolve_map_default(default, key.as_deref()) else {
            continue;
        };
        for cv in &mut options[opt_id].index {
            cv.default_value = Some(value.clone());
        }
    }

    // Upstream applies an option's default only when its dependency is resolved
    // (`cfgParseOptionalFilterDepend()`, parse.c:1326-1393): an option whose dependency is not
    // resolved is left null, not defaulted, so e.g. `repo-azure-host` has no default while
    // `repo-type=posix`. The default of an unresolved option is not a default at all, and the
    // option is not "set", which is what lets a chain (repo-host -> repo-host-type -> repo-host-user)
    // collapse from the bottom up.
    //
    // The effective set flag is tracked separately from the stored value: the help reads
    // `defaultValue`, and clearing that is what makes an unresolved option render without a
    // default, while the parsed value stays available to callers that already read it (the same
    // text the port has always produced for a config-file value). This runs to a fixed point
    // because unsetting one option can unresolve a later option's dependency.
    let mut effectively_set: Vec<bool> = options
        .iter()
        .map(|opt| opt.index.first().is_some_and(|value| value.set))
        .collect();
    let mut changed = true;
    while changed {
        changed = false;

        for opt_id in 0..CFG_OPTION_TOTAL {
            let opt = crate::OPTION_BY_IDX[opt_id];
            let Some(spec) = effective_depend_spec(opt, command) else {
                continue;
            };
            let Some((depend_name, value_list, depend_default)) = parse_depend_spec(&spec) else {
                continue;
            };
            let Some(depend_opt) = find_option_by_name(&depend_name) else {
                continue;
            };

            let resolved = effectively_set[depend_opt as usize]
                && (value_list.is_empty()
                    || options[depend_opt as usize]
                        .index
                        .first()
                        .and_then(value_display)
                        .is_some_and(|display| value_list.iter().any(|v| v == &display)));

            if resolved {
                continue;
            }

            // Upstream resolves an unresolved dependency to the declared depend default when one
            // exists (`else if (dependResult.defaultExists)`, parse.c:2828-2836): the option is set
            // to that default with source Default. The display and `defaultValue` stay null because
            // upstream copies `optionalRules.defaultRaw` there and that rule was never evaluated
            // (parse.c:2834-2835), so `help` renders no `[default=...]` for such an option. Without
            // this, a defaulted option such as `archive-check` looks resolved when `online=false`, so
            // a command that depends on it (`archive-copy`) never sees it as unresolved. A
            // command-line value is never overwritten here — it is an error upstream and is reported
            // after the fixed point below.
            if let Some(default_raw) = depend_default.as_deref() {
                let depend_value = depend_default_value(opt, default_raw);
                for value in &mut options[opt_id].index {
                    if value.source == ConfigSource::Param {
                        continue;
                    }
                    value.set = true;
                    value.source = ConfigSource::Default;
                    value.display = None;
                    value.default_value = None;
                    value.value = Some(depend_value.clone());
                }
                continue;
            }

            // The default is never recorded for an unresolved dependency: upstream reaches the
            // depend-default branch without calling `cfgParseOptionalRule(Default)`, so
            // `optionalRules.defaultRaw` is null even when the dependency declares a default
            // (parse.c:2900-2910). A value given on the command line is an error upstream rather
            // than a value to silently drop, so it is left alone.
            for value in &mut options[opt_id].index {
                if value.source != ConfigSource::Param {
                    value.default_value = None;
                }
            }

            if effectively_set[opt_id] {
                effectively_set[opt_id] = false;
                changed = true;
            }
        }
    }

    // Upstream refuses an option whose dependency is not resolved when the value was given on the
    // command line (`cfgParseOptionalFilterDepend()` reaching the `!dependResult.valid && optionSet
    // && source == cfgSourceParam` branch, parse.c:2447-2518). A config-file value is left alone
    // because it may be there for another command; only a command-line value is an error. This runs
    // after the fixed point above so the dependency's resolved state is final.
    for opt_id in 0..CFG_OPTION_TOTAL {
        let opt = crate::OPTION_BY_IDX[opt_id];
        let Some(spec) = effective_depend_spec(opt, command) else {
            continue;
        };
        let Some((depend_name, value_list, _)) = parse_depend_spec(&spec) else {
            continue;
        };
        let Some(depend_opt) = find_option_by_name(&depend_name) else {
            continue;
        };

        let resolved = effectively_set[depend_opt as usize]
            && (value_list.is_empty()
                || options[depend_opt as usize]
                    .index
                    .first()
                    .and_then(value_display)
                    .is_some_and(|display| value_list.iter().any(|v| v == &display)));

        if resolved {
            continue;
        }

        // Only a value that came from the command line is an error; a config-file value for an
        // unresolved dependency is dropped above and never reaches here. The first set index gives
        // the key index upstream reports (`optionKeyIdx`).
        let Some(key_idx) = options[opt_id]
            .index
            .iter()
            .position(|value| value.set && value.source == ConfigSource::Param)
        else {
            continue;
        };
        let key_idx = key_idx as u32;

        let opt_name = cfg_parse_option_key_idx_name(opt, key_idx);
        let depend_data_type = cfg_parse_option_data_type(depend_opt);
        let depend_base = cfg_parse_option_key_idx_name(depend_opt, key_idx);

        // A boolean dependency names the negated form when the required value is false: the `force`
        // option requires `online=false`, so its message reads `not valid without option 'no-online'`
        // (parse.c:2481-2489). Non-boolean dependencies append the accepted values.
        let (depend_display, error_value) = match depend_data_type {
            ConfigOptionDataType::Boolean => {
                let name = if value_list.first().map(String::as_str) == Some("false") {
                    format!("no-{depend_base}")
                } else {
                    depend_base
                };
                (name, String::new())
            }
            _ => {
                let error_value = match value_list.as_slice() {
                    [one] => format!(" = '{one}'"),
                    many => format!(
                        " in ({})",
                        many.iter()
                            .map(|v| format!("'{v}'"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                };
                (depend_base, error_value)
            }
        };

        return Err(format!(
            "option '{opt_name}' not valid without option '{depend_display}'{error_value}"
        ));
    }

    Ok(Config {
        command,
        command_role,
        bin,
        help,
        lock_required,
        lock_remote_required,
        lock_type,
        log_file,
        log_level_default,
        param_list,
        option_groups,
        options,
    })
}

fn parse_option_idx_value(
    option_list: &mut [ParseOption],
    opt_id: usize,
    key_idx: usize,
) -> &mut ParseOptionValue {
    let opt = &mut option_list[opt_id];
    if key_idx >= opt.index_list.len() {
        opt.index_list
            .resize_with(key_idx + 1, ParseOptionValue::default);
    }
    &mut opt.index_list[key_idx]
}

/// The role bitmask for a command (main plus the roles declared in `config.yaml`).
fn command_role_mask(cmd: &ConfigCommand) -> u32 {
    let Some(def) = command_def(*cmd) else {
        return 1;
    };
    let mut mask = 1u32; // main
    for role in def.command_role {
        match *role {
            "async" => mask |= 1u32 << ConfigCommandRole::Async as u32,
            "local" => mask |= 1u32 << ConfigCommandRole::Local as u32,
            "remote" => mask |= 1u32 << ConfigCommandRole::Remote as u32,
            _ => {}
        }
    }
    mask
}

// ──── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn args(argv: &[&str]) -> Vec<String> {
        let mut v = vec!["pgbackrust".to_string()];
        v.extend(argv.iter().map(|s| (*s).to_string()));
        v
    }

    fn write_config(content: &str) -> String {
        let dir = std::env::temp_dir().join(format!(
            "pgbackrust-pc-test-{}-{}",
            std::process::id(),
            content.len()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("pgbackrest.conf");
        std::fs::write(&path, content).expect("write config");
        path.to_str().unwrap().to_string()
    }

    /// The command overrides the option-wide sequence flag (upstream `parse.c`: "Does the command
    /// override sequence?"). `type` is a sequence for `restore` only, which is what
    /// `cfgOptionSeq(cfgOptType)` relies on — without it the process aborts with "option must be a
    /// sequence" before it can restore anything.
    #[test]
    fn test_type_is_a_sequence_for_restore_only() {
        assert!(effective_sequence(
            ConfigOption::Type,
            ConfigCommand::Restore
        ));
        assert!(!effective_sequence(
            ConfigOption::Type,
            ConfigCommand::Backup
        ));

        let restore = build_config(
            &args(&["restore", "--type=immediate"]),
            &CfgParseParam::default(),
        )
        .unwrap();
        assert!(
            restore.options[ConfigOption::Type as usize].sequence,
            "the restore option table must mark type as a sequence"
        );
    }

    /// An option-wide sequence is a sequence in every command.
    #[test]
    fn test_option_wide_sequence_is_command_independent() {
        assert!(effective_sequence(
            ConfigOption::Output,
            ConfigCommand::Backup
        ));
        assert!(effective_sequence(
            ConfigOption::Output,
            ConfigCommand::Restore
        ));
    }

    /// Two invocations differing only in `--output` must populate the option table differently.
    /// This is the property that was absent: the option table is the single source of truth, and
    /// `--output=json` vs `--output=text` must not collapse to the same default.
    #[test]
    fn test_output_json_and_text_differ() {
        let text =
            build_config(&args(&["info", "--output=text"]), &CfgParseParam::default()).unwrap();
        let json =
            build_config(&args(&["info", "--output=json"]), &CfgParseParam::default()).unwrap();

        let text_val = &text.options[ConfigOption::Output as usize].index[0];
        let json_val = &json.options[ConfigOption::Output as usize].index[0];

        assert_eq!(text_val.sequence, 0, "--output=text -> sequence 0");
        assert_eq!(json_val.sequence, 1, "--output=json -> sequence 1");
        assert_eq!(text_val.display.as_deref(), Some("text"));
        assert_eq!(json_val.display.as_deref(), Some("json"));
        assert_ne!(text_val.sequence, json_val.sequence);
        assert_eq!(text_val.source, ConfigSource::Param);
        assert_eq!(json_val.source, ConfigSource::Param);
    }

    /// Precedence: command line > stanza > global. The same option is set in all three places and
    /// the highest-precedence source must win.
    #[test]
    fn test_precedence_command_line_stanza_global() {
        let conf = write_config("[global]\ncompress=y\n\n[test]\ncompress=n\n");

        // No command-line override: the stanza section beats the global section.
        let stanza_wins = build_config(
            &args(&["--config", &conf, "--stanza=test", "backup"]),
            &CfgParseParam::default(),
        )
        .unwrap();
        let compress = &stanza_wins.options[ConfigOption::Compress as usize].index[0];
        assert!(compress.set);
        assert!(matches!(compress.value, Some(CfgValue::Bool(false))));
        assert_eq!(compress.source, ConfigSource::Config);

        // Command line beats the stanza section.
        let cmdline_wins = build_config(
            &args(&["--config", &conf, "--stanza=test", "--compress", "backup"]),
            &CfgParseParam::default(),
        )
        .unwrap();
        let compress = &cmdline_wins.options[ConfigOption::Compress as usize].index[0];
        assert!(compress.set);
        assert!(matches!(compress.value, Some(CfgValue::Bool(true))));
        assert_eq!(compress.source, ConfigSource::Param);
    }

    /// A value set on the command line and in the config file keeps the command-line source.
    #[test]
    fn test_command_line_source_marked_param() {
        let conf = write_config("[global]\nrepo1-path=/from/config\n");
        let config = build_config(
            &args(&["--config", &conf, "--stanza=test", "info"]),
            &CfgParseParam::default(),
        )
        .unwrap();

        let repo_path = &config.options[ConfigOption::RepoPath as usize].index[0];
        assert!(repo_path.set);
        assert_eq!(repo_path.source, ConfigSource::Config);
        assert!(matches!(&repo_path.value, Some(CfgValue::Str(s)) if s == "/from/config"));
    }

    /// Help mode records an option's default even when the invocation set the option, so the help
    /// renderer can show both: `help backup --log-level-console=off` must render
    /// `[current=off, default=warn]`. Before this, the set branch overwrote `default_value` with
    /// the (empty) default of the parsed value, so the default was dropped.
    #[test]
    fn test_help_records_default_for_set_option() {
        let config = build_config(
            &args(&[
                "help",
                "backup",
                "--log-level-console=off",
                "--process-max=3",
            ]),
            &CfgParseParam::default(),
        )
        .unwrap();

        let console = &config.options[ConfigOption::LogLevelConsole as usize].index[0];
        assert!(console.set);
        assert_eq!(console.source, ConfigSource::Param);
        assert_eq!(console.display.as_deref(), Some("off"));
        assert_eq!(console.default_value.as_deref(), Some("warn"));

        let process_max = &config.options[ConfigOption::ProcessMax as usize].index[0];
        assert_eq!(process_max.display.as_deref(), Some("3"));
        assert_eq!(process_max.default_value.as_deref(), Some("1"));
    }

    /// A set boolean keeps its value while the default is recorded (the negated form too).
    #[test]
    fn test_help_records_boolean_default_for_set_option() {
        let config = build_config(
            &args(&["help", "backup", "--no-online"]),
            &CfgParseParam::default(),
        )
        .unwrap();

        let online = &config.options[ConfigOption::Online as usize].index[0];
        assert!(online.set);
        assert!(matches!(online.value, Some(CfgValue::Bool(false))));
        assert_eq!(online.default_value.as_deref(), Some("y"));
    }

    /// Unknown options are an error, not a silent default.
    #[test]
    fn test_unknown_option_is_error() {
        let result = build_config(
            &args(&["info", "--definitely-not-an-option"]),
            &CfgParseParam::default(),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("invalid option"));
    }

    /// A command-line option whose dependency is unresolved is `OptionInvalidError` with upstream's
    /// message (`cfgParseOptionalFilterDepend`, parse.c:2447-2518). `--archive-copy` requires
    /// `--archive-check`, which in turn requires `online=true`; the copy option is one whose own
    /// message and a transitive case are both pinned here.
    #[test]
    fn test_dependency_refusal_matches_upstream() {
        let copy_without_check = build_config(
            &args(&[
                "backup",
                "--stanza=test",
                "--archive-copy=y",
                "--archive-check=n",
            ]),
            &CfgParseParam::default(),
        )
        .unwrap_err();
        assert_eq!(
            copy_without_check,
            "option 'archive-copy' not valid without option 'archive-check'"
        );

        // `--no-online` leaves `archive-check` unresolved (its depend default is false), so the
        // copy option is refused the same way.
        let copy_offline = build_config(
            &args(&["backup", "--stanza=test", "--archive-copy=y", "--no-online"]),
            &CfgParseParam::default(),
        )
        .unwrap_err();
        assert_eq!(
            copy_offline,
            "option 'archive-copy' not valid without option 'archive-check'"
        );

        // A boolean dependency names the negated form when the required value is false.
        let force_online = build_config(
            &args(&["backup", "--stanza=test", "--force"]),
            &CfgParseParam::default(),
        )
        .unwrap_err();
        assert_eq!(
            force_online,
            "option 'force' not valid without option 'no-online'"
        );

        // A resolved dependency is accepted, so the refusal does not fire spuriously.
        assert!(
            build_config(
                &args(&["backup", "--stanza=test", "--archive-copy=y"]),
                &CfgParseParam::default(),
            )
            .is_ok()
        );
    }

    /// An out-of-range value carries upstream's hint, not just the first line. Vectors from
    /// `parseTest.c:1073,1379-1454`: `'0' is out of range for 'process-max' option\nHINT: allowed
    /// range is 1 to 999 inclusive`, and the size/time bounds render their declared literals
    /// (`manifest-save-threshold` `1B`/`1TiB`, `protocol-timeout` `100ms`/`7d`).
    #[test]
    fn test_range_error_carries_upstream_hint() {
        let err = |opt: ConfigOption, parsed: i64, raw: &str| {
            check_range(opt, parsed, raw).expect_err("an out-of-range value must error")
        };

        // Integer range (`--process-max`), both ends.
        assert_eq!(
            err(ConfigOption::ProcessMax, 0, "0"),
            "'0' is out of range for 'process-max' option\n\
             HINT: allowed range is 1 to 999 inclusive"
        );
        assert_eq!(
            err(ConfigOption::ProcessMax, 65_536, "65536"),
            "'65536' is out of range for 'process-max' option\n\
             HINT: allowed range is 1 to 999 inclusive"
        );
        // Values inside the range never error.
        assert!(check_range(ConfigOption::ProcessMax, 1, "1").is_ok());
        assert!(check_range(ConfigOption::ProcessMax, 999, "999").is_ok());

        // Size range (`--manifest-save-threshold`).
        let one_tib = 1024i64 * 1024 * 1024 * 1024;
        assert_eq!(
            err(
                ConfigOption::ManifestSaveThreshold,
                one_tib + 1,
                "1099511627777"
            ),
            "'1099511627777' is out of range for 'manifest-save-threshold' option\n\
             HINT: allowed range is 1B to 1TiB inclusive"
        );

        // Time range (`--protocol-timeout`).
        let seven_days_ms = 7i64 * 24 * 60 * 60 * 1000;
        assert_eq!(
            err(
                ConfigOption::ProtocolTimeout,
                seven_days_ms + 1,
                "604800001"
            ),
            "'604800001' is out of range for 'protocol-timeout' option\n\
             HINT: allowed range is 100ms to 7d inclusive"
        );
    }

    /// The hint reaches the caller through `build_config`, not only through the helper.
    #[test]
    fn test_build_config_reports_range_hint() {
        let error = build_config(
            &args(&["restore", "--stanza=db", "--pg1-path=/x", "--process-max=0"]),
            &CfgParseParam::default(),
        )
        .expect_err("process-max=0 must be refused");
        assert_eq!(
            error,
            "'0' is out of range for 'process-max' option\n\
             HINT: allowed range is 1 to 999 inclusive"
        );
    }
}
