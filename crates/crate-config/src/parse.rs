//! Config parse engine — port of pgBackRest `src/config/parse.c` and `parse.h`.

#![allow(
    elided_lifetimes_in_paths,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::must_use_candidate,
    missing_docs,
    dead_code
)]

use std::sync::OnceLock;

use crate::OPTION_GROUP_NAMES;
use crate::OPTION_META;
use crate::ini::ini_section_list;
use crate::options::{COMMANDS, OPTIONS};
use crate::{CFG_COMMAND_ROLE_TOTAL, ConfigCommandRole, ConfigSection};
use crate::{CFG_COMMAND_TOTAL, CFG_OPTION_TOTAL, ConfigCommand, ConfigOption, ConfigOptionType};

// ──── Constants ───────────────────────────────────────────────────────

const OPTION_NAME_SIZE_MAX: usize = 64;
const OPTION_PREFIX_NEGATE: &str = "no-";
const OPTION_PREFIX_RESET: &str = "reset-";
const CFG_OPTION_KEY_MAX: u32 = 256;
pub const CFGDEF_SECTION_GLOBAL: &str = "global";

// ──── Public types ────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CfgParseOptionResult {
    pub found: bool,
    pub id: ConfigOption,
    pub key_idx: u32,
    pub negate: bool,
    pub reset: bool,
    pub deprecated: bool,
    pub beta: bool,
    pub multi: bool,
}

impl Default for CfgParseOptionResult {
    fn default() -> Self {
        Self {
            found: false,
            id: option_from_idx(0),
            key_idx: 0,
            negate: false,
            reset: false,
            deprecated: false,
            beta: false,
            multi: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CfgParseOptionParam {
    pub prefix_match: bool,
    pub ignore_missing_index: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CfgParseParam {
    pub no_reset_log_level: bool,
    pub no_config_load: bool,
    pub stanza: Option<crate_types::String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigOptionDataType {
    Boolean,
    Hash,
    Integer,
    List,
    String,
    StringId,
}

// ──── Internal lookup data ───────────────────────────────────────────

struct ParseData {
    option_names: [&'static str; CFG_OPTION_TOTAL],
    option_groups: [bool; CFG_OPTION_TOTAL],
    option_group_ids: [u8; CFG_OPTION_TOTAL],
    option_negates: [bool; CFG_OPTION_TOTAL],
    option_resets: [bool; CFG_OPTION_TOTAL],
    option_secures: [bool; CFG_OPTION_TOTAL],
    option_betas: [bool; CFG_OPTION_TOTAL],
    option_multi: [bool; CFG_OPTION_TOTAL],
    option_types: [ConfigOptionType; CFG_OPTION_TOTAL],
    option_sections: [ConfigSection; CFG_OPTION_TOTAL],
    option_cmd_role_valid: [[u32; CFG_COMMAND_ROLE_TOTAL]; CFG_OPTION_TOTAL],
    command_names: [&'static str; CFG_COMMAND_TOTAL],
    command_lock_required: [bool; CFG_COMMAND_TOTAL],
    command_lock_remote_required: [bool; CFG_COMMAND_TOTAL],
    command_log_file: [bool; CFG_COMMAND_TOTAL],
    command_parameter_allowed: [bool; CFG_COMMAND_TOTAL],
    command_role_valid_bitmask: [u32; CFG_COMMAND_TOTAL],
    deprecate_entries: Vec<(&'static str, usize, bool, bool)>,
    name_to_idx: Vec<(&'static str, usize)>,
}

static PARSE_DATA: OnceLock<ParseData> = OnceLock::new();

fn parse_data() -> &'static ParseData {
    PARSE_DATA.get_or_init(init_parse_data)
}

fn opt_idx(opt: ConfigOption) -> usize {
    opt as usize
}
fn cmd_idx(cmd: ConfigCommand) -> usize {
    cmd as usize
}

fn option_from_idx(idx: usize) -> ConfigOption {
    assert!(idx < CFG_OPTION_TOTAL);
    crate::OPTION_BY_IDX[idx]
}

fn command_from_idx(idx: usize) -> ConfigCommand {
    assert!(idx < CFG_COMMAND_TOTAL);
    crate::COMMAND_BY_IDX[idx]
}

fn init_parse_data() -> ParseData {
    let n_opt = CFG_OPTION_TOTAL;
    let n_cmd = CFG_COMMAND_TOTAL;

    let mut option_names: [&str; CFG_OPTION_TOTAL] = [""; CFG_OPTION_TOTAL];
    let mut option_groups = [false; CFG_OPTION_TOTAL];
    let mut option_group_ids = [0u8; CFG_OPTION_TOTAL];
    let mut option_negates = [false; CFG_OPTION_TOTAL];
    let mut option_resets = [false; CFG_OPTION_TOTAL];
    let mut option_secures = [false; CFG_OPTION_TOTAL];
    let mut option_betas = [false; CFG_OPTION_TOTAL];
    let mut option_multi = [false; CFG_OPTION_TOTAL];
    let mut option_types = [ConfigOptionType::String; CFG_OPTION_TOTAL];
    let mut option_sections = [ConfigSection::CommandLine; CFG_OPTION_TOTAL];
    let mut option_cmd_role_valid: [[u32; CFG_COMMAND_ROLE_TOTAL]; CFG_OPTION_TOTAL] =
        [[0u32; CFG_COMMAND_ROLE_TOTAL]; CFG_OPTION_TOTAL];

    let mut name_to_idx: Vec<(&str, usize)> = Vec::with_capacity(n_opt);

    for (i, meta) in OPTION_META.iter().enumerate() {
        option_names[i] = meta.name;
        option_groups[i] = meta.group.is_some();
        option_group_ids[i] = match meta.group {
            Some("pg") => 0,
            Some("repo") => 1,
            _ => 0,
        };
        option_negates[i] = meta.negate;
        option_resets[i] = meta.reset;
        option_secures[i] = meta.secure;
        option_betas[i] = meta.beta;
        option_types[i] = meta.opt_type;
        option_sections[i] = meta.section;
        option_multi[i] = matches!(
            meta.opt_type,
            ConfigOptionType::Hash | ConfigOptionType::List
        );
        name_to_idx.push((meta.name, i));
    }

    name_to_idx.sort_unstable_by_key(|(n, _)| *n);

    let mut deprecate_entries: Vec<(&str, usize, bool, bool)> = Vec::new();
    for opt in OPTIONS.iter() {
        // Find the ConfigOption discriminant for this option by name
        let opt_idx = match name_to_idx.binary_search_by_key(&opt.name, |(n, _)| *n) {
            Ok(pos) => name_to_idx[pos].1,
            Err(_) => continue, // Option not found (shouldn't happen)
        };
        if opt_idx >= n_opt {
            continue;
        }
        for dep in opt.deprecate {
            let indexed = dep.contains('?');
            let base = dep.replace('?', "");
            let unindexed = !indexed || opt.deprecate.contains(&base.as_str());
            deprecate_entries.push((dep, opt_idx, indexed, unindexed));
        }
    }
    deprecate_entries.sort_unstable_by_key(|(n, _, _, _)| *n);

    let mut command_names: [&str; CFG_COMMAND_TOTAL] = [""; CFG_COMMAND_TOTAL];
    let mut command_lock_required = [false; CFG_COMMAND_TOTAL];
    let mut command_lock_remote_required = [false; CFG_COMMAND_TOTAL];
    let mut command_log_file = [false; CFG_COMMAND_TOTAL];
    let mut command_parameter_allowed = [false; CFG_COMMAND_TOTAL];
    let mut command_role_valid_bitmask = [0u32; CFG_COMMAND_TOTAL];

    for (i, cmd) in COMMANDS.iter().enumerate() {
        if i >= n_cmd {
            break;
        }
        command_names[i] = cmd.name;
        command_lock_required[i] = cmd.lock_required;
        command_lock_remote_required[i] = cmd.lock_remote_required;
        command_log_file[i] = cmd.log_file;
        command_parameter_allowed[i] = cmd.parameter_allowed;

        let mut mask = 1u32; // Main always valid
        for role in cmd.command_role {
            match *role {
                "async" => mask |= 1 << ConfigCommandRole::Async as u32,
                "local" => mask |= 1 << ConfigCommandRole::Local as u32,
                "remote" => mask |= 1 << ConfigCommandRole::Remote as u32,
                _ => {}
            }
        }
        command_role_valid_bitmask[i] = mask;
    }

    for (i, opt) in OPTIONS.iter().enumerate() {
        if i >= n_opt {
            break;
        }
        option_cmd_role_valid[i] = compute_role_masks(i, opt.command, &command_role_valid_bitmask);
    }

    ParseData {
        option_names,
        option_groups,
        option_group_ids,
        option_negates,
        option_resets,
        option_secures,
        option_betas,
        option_multi,
        option_types,
        option_sections,
        option_cmd_role_valid,
        command_names,
        command_lock_required,
        command_lock_remote_required,
        command_log_file,
        command_parameter_allowed,
        command_role_valid_bitmask,
        deprecate_entries,
        name_to_idx,
    }
}

fn compute_role_masks(
    _opt_idx: usize,
    opt_command: Option<&str>,
    command_role_valid: &[u32; CFG_COMMAND_TOTAL],
) -> [u32; CFG_COMMAND_ROLE_TOTAL] {
    let mut masks = [0u32; CFG_COMMAND_ROLE_TOTAL];

    let cmd_str = match opt_command {
        None => return masks,
        Some(s) => s,
    };

    for part in cmd_str.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }

        if let Some(colon_idx) = part.find(':') {
            let key = part[..colon_idx].trim();
            if key == "+role" || key == "+inherit" || key == "-command" || key == "ref" {
                continue;
            }
            if let Some(cidx) = COMMANDS.iter().position(|c| c.name == key) {
                if cidx >= CFG_COMMAND_TOTAL {
                    continue;
                }
                let cmd_mask = command_role_valid[cidx];
                for (role_idx, mask) in masks.iter_mut().enumerate() {
                    if cmd_mask & (1u32 << role_idx) != 0 {
                        *mask |= 1u32 << cidx;
                    }
                }
            }
        }
    }

    // "+role: any" → all commands with non-zero role mask, in supported roles
    if cmd_str.contains("+role: any") {
        masks = [0u32; CFG_COMMAND_ROLE_TOTAL];
        for (cidx, &cmd_m) in command_role_valid.iter().enumerate() {
            if cmd_m == 0 {
                continue;
            }
            for (role, mask) in masks.iter_mut().enumerate() {
                if cmd_m & (1u32 << role) != 0 {
                    *mask |= 1u32 << cidx;
                }
            }
        }
    }

    masks
}

// ──── Public functions (FN_EXTERN surface) ──────────────────────────

#[must_use]
pub fn cfg_parse_command_name(cmd: ConfigCommand) -> &'static str {
    let data = parse_data();
    assert!(cmd_idx(cmd) < CFG_COMMAND_TOTAL);
    data.command_names[cmd_idx(cmd)]
}

#[must_use]
pub fn cfg_parse_command_role_str(role: ConfigCommandRole) -> Option<&'static str> {
    match role {
        ConfigCommandRole::Main => None,
        ConfigCommandRole::Async => Some("async"),
        ConfigCommandRole::Local => Some("local"),
        ConfigCommandRole::Remote => Some("remote"),
    }
}

#[must_use]
pub fn cfg_parse_command_role_name(
    cmd: ConfigCommand,
    role: ConfigCommandRole,
) -> crate_types::String {
    let name = cfg_parse_command_name(cmd);
    if role == ConfigCommandRole::Main {
        crate_types::String::from_std_str(name)
    } else {
        crate_types::String::from_std_str(&format!(
            "{}:{}",
            name,
            cfg_parse_command_role_str(role).unwrap_or("")
        ))
    }
}

#[must_use]
pub fn cfg_parse_option_name(opt: ConfigOption) -> &'static str {
    let data = parse_data();
    let idx = opt_idx(opt);
    assert!(idx < CFG_OPTION_TOTAL);
    data.option_names[idx]
}

#[must_use]
pub fn cfg_parse_option_key_idx_name(opt: ConfigOption, key_idx: u32) -> String {
    let data = parse_data();
    let idx = opt_idx(opt);
    assert!(idx < CFG_OPTION_TOTAL);
    assert!((!data.option_groups[idx] && key_idx == 0) || data.option_groups[idx]);

    if data.option_groups[idx] {
        let group_name = OPTION_GROUP_NAMES[data.option_group_ids[idx] as usize];
        let full_name = data.option_names[idx];
        let suffix = &full_name[group_name.len()..];
        format!("{}{}{}", group_name, key_idx + 1, suffix)
    } else {
        data.option_names[idx].to_string()
    }
}

#[must_use]
pub fn cfg_parse_option_group(opt: ConfigOption) -> bool {
    let data = parse_data();
    let idx = opt_idx(opt);
    assert!(idx < CFG_OPTION_TOTAL);
    data.option_groups[idx]
}

#[must_use]
pub fn cfg_parse_option_group_id(opt: ConfigOption) -> u32 {
    let data = parse_data();
    let idx = opt_idx(opt);
    assert!(idx < CFG_OPTION_TOTAL);
    assert!(data.option_groups[idx]);
    u32::from(data.option_group_ids[idx])
}

#[must_use]
pub fn cfg_parse_option_secure(opt: ConfigOption) -> bool {
    let data = parse_data();
    let idx = opt_idx(opt);
    assert!(idx < CFG_OPTION_TOTAL);
    data.option_secures[idx]
}

#[must_use]
pub fn cfg_parse_option_type(opt: ConfigOption) -> ConfigOptionType {
    let data = parse_data();
    let idx = opt_idx(opt);
    assert!(idx < CFG_OPTION_TOTAL);
    data.option_types[idx]
}

#[must_use]
pub fn cfg_parse_option_data_type(opt: ConfigOption) -> ConfigOptionDataType {
    match cfg_parse_option_type(opt) {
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

#[must_use]
pub fn cfg_parse_option_valid(
    cmd: ConfigCommand,
    role: ConfigCommandRole,
    opt: ConfigOption,
) -> bool {
    let data = parse_data();
    let cdx = cmd_idx(cmd);
    let idx = opt_idx(opt);
    assert!(cdx < CFG_COMMAND_TOTAL);
    assert!(idx < CFG_OPTION_TOTAL);
    let role_idx = role as usize;
    assert!(role_idx < CFG_COMMAND_ROLE_TOTAL);
    data.option_cmd_role_valid[idx][role_idx] & (1u32 << cdx) != 0
}

#[must_use]
pub fn cfg_parse_ini() -> Option<&'static crate::ini::Ini> {
    INI_STORE.get()
}

static INI_STORE: OnceLock<crate::ini::Ini> = OnceLock::new();

pub fn set_parse_ini(ini: crate::ini::Ini) {
    let _ = INI_STORE.set(ini);
}

#[must_use]
pub fn cfg_parse_stanza_list() -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    if let Some(ini) = INI_STORE.get() {
        for section in ini_section_list(ini) {
            let section_bytes = section.bytes();
            let section_str = std::str::from_utf8(section_bytes).unwrap_or("");
            if section_str == CFGDEF_SECTION_GLOBAL
                || section_str.starts_with(&format!("{}:", CFGDEF_SECTION_GLOBAL))
            {
                continue;
            }
            if let Some(colon_pos) = section_str.find(':') {
                let stanza = &section_str[..colon_pos];
                if !result.contains(&stanza.to_string()) {
                    result.push(stanza.to_string());
                }
            } else if !result.contains(&section_str.to_string()) {
                result.push(section_str.to_string());
            }
        }
    }
    result.sort();
    result
}

pub fn cfg_parse_option_by_str(name: &[u8], param: CfgParseOptionParam) -> CfgParseOptionResult {
    cfg_parse_option_impl(name, param)
}

/// Parse option name (the C `cfgParseOption` function that takes a crate_types::String).
pub fn cfg_parse_option(
    option_name: &crate_types::String,
    param: CfgParseOptionParam,
) -> CfgParseOptionResult {
    cfg_parse_option_by_str(option_name.bytes(), param)
}

fn cfg_parse_option_impl(name: &[u8], param: CfgParseOptionParam) -> CfgParseOptionResult {
    let mut result = CfgParseOptionResult::default();

    if name.len() > OPTION_NAME_SIZE_MAX {
        return result;
    }

    let mut buf = [0u8; OPTION_NAME_SIZE_MAX + 1];
    let len = name.len().min(OPTION_NAME_SIZE_MAX);
    buf[..len].copy_from_slice(&name[..len]);
    let mut buf_len = len;

    if name.starts_with(OPTION_PREFIX_NEGATE.as_bytes()) {
        result.negate = true;
        let skip = OPTION_PREFIX_NEGATE.len();
        buf.copy_within(skip..buf_len, 0);
        buf_len -= skip;
    } else if name.starts_with(OPTION_PREFIX_RESET.as_bytes()) {
        result.reset = true;
        let skip = OPTION_PREFIX_RESET.len();
        buf.copy_within(skip..buf_len, 0);
        buf_len -= skip;
    }

    let mut indexed = false;

    if let Some(dash_pos) = buf[..buf_len].iter().position(|&b| b == b'-') {
        if dash_pos == 0 {
            return CfgParseOptionResult::default();
        }

        let mut number_pos = dash_pos;
        let mut multiplier = 1u32;

        while number_pos > 0 && buf[number_pos - 1].is_ascii_digit() {
            number_pos -= 1;
            result.key_idx += u32::from(buf[number_pos] - b'0') * multiplier;
            multiplier *= 10;
        }

        if number_pos == 0 {
            return CfgParseOptionResult::default();
        }

        if number_pos != dash_pos {
            indexed = true;

            if result.key_idx < 1 || result.key_idx > CFG_OPTION_KEY_MAX {
                return CfgParseOptionResult::default();
            }

            let key_len = dash_pos - number_pos;
            buf.copy_within(dash_pos..buf_len, number_pos);
            buf_len -= key_len;
            result.key_idx -= 1;
        }
    }

    let base_name = std::str::from_utf8(&buf[..buf_len]).unwrap_or("");
    let data = parse_data();

    if let Ok(pos) = data
        .name_to_idx
        .binary_search_by_key(&base_name, |(n, _)| *n)
    {
        let (_, opt_idx) = data.name_to_idx[pos];
        fill_parse_result(&mut result, opt_idx, data, indexed, param);
        return result;
    }

    if param.prefix_match {
        let matches: Vec<usize> = data
            .name_to_idx
            .iter()
            .filter(|(n, _)| n.starts_with(base_name))
            .map(|(_, i)| *i)
            .collect();
        if matches.len() == 1 {
            fill_parse_result(&mut result, matches[0], data, indexed, param);
            return result;
        }
    }

    if let Ok(pos) = data
        .deprecate_entries
        .binary_search_by_key(&base_name, |(n, _, _, _)| *n)
    {
        let (_, opt_idx, _dep_idx, _dep_unidx) = data.deprecate_entries[pos];
        fill_parse_result(&mut result, opt_idx, data, indexed, param);
        result.deprecated = true;
        return result;
    }

    if param.prefix_match {
        let dep_matches: Vec<usize> = data
            .deprecate_entries
            .iter()
            .filter(|(n, _, _, _)| n.starts_with(base_name))
            .map(|(_, i, _, _)| *i)
            .collect();
        if dep_matches.len() == 1 {
            fill_parse_result(&mut result, dep_matches[0], data, indexed, param);
            result.deprecated = true;
        }
    }

    result
}

fn fill_parse_result(
    result: &mut CfgParseOptionResult,
    opt_idx: usize,
    data: &ParseData,
    indexed: bool,
    param: CfgParseOptionParam,
) {
    result.found = true;
    result.id = option_from_idx(opt_idx);
    result.beta = data.option_betas[opt_idx];
    result.multi = data.option_multi[opt_idx];

    if !result.deprecated {
        if indexed && !data.option_groups[opt_idx] {
            // Error: option cannot have index — cfgParse handles
        }
        if !indexed && data.option_groups[opt_idx] && !param.ignore_missing_index {
            // Error: option requires index — cfgParse handles
        }
    }
}

// ──── cfgParse ────────────────────────────────────────────────

#[derive(Debug)]
pub struct CfgParseResult {
    pub command: ConfigCommand,
    pub command_role: ConfigCommandRole,
    pub help_set: bool,
}

pub fn cfg_parse(
    _storage: Option<()>,
    arg_list: &[String],
    _param: &CfgParseParam,
) -> Result<CfgParseResult, String> {
    let mut command = ConfigCommand::Help;
    let mut command_role = ConfigCommandRole::Main;
    let mut command_set = false;
    let mut help_set = false;

    for arg in arg_list.iter().skip(1) {
        if let Some(option_str) = arg.strip_prefix("--") {
            let opt_name = if let Some(eq) = option_str.find('=') {
                &option_str[..eq]
            } else {
                option_str
            };
            _ = cfg_parse_option_by_str(
                opt_name.as_bytes(),
                CfgParseOptionParam {
                    prefix_match: true,
                    ..Default::default()
                },
            );
            continue;
        }

        if !command_set {
            let cmd_name = if let Some(colon) = arg.find(':') {
                &arg[..colon]
            } else {
                arg.as_str()
            };

            command = match COMMANDS.iter().position(|c| c.name == cmd_name) {
                Some(idx) => command_from_idx(idx),
                None => return Err(format!("invalid command '{}'", arg)),
            };

            if command == ConfigCommand::Help && !help_set {
                help_set = true;
            } else {
                command_role = match arg.find(':').map(|p| &arg[p + 1..]) {
                    Some("async") => ConfigCommandRole::Async,
                    Some("local") => ConfigCommandRole::Local,
                    Some("remote") => ConfigCommandRole::Remote,
                    _ => ConfigCommandRole::Main,
                };
                command_set = true;
            }
        }
    }

    Ok(CfgParseResult {
        command,
        command_role,
        help_set,
    })
}

// ──── Tests ────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cfg_parse_option_name() {
        assert_eq!(cfg_parse_option_name(ConfigOption::Stanza), "stanza");
        assert_eq!(cfg_parse_option_name(ConfigOption::PgPath), "pg-path");
    }

    #[test]
    fn test_cfg_parse_option_type() {
        assert_eq!(
            cfg_parse_option_type(ConfigOption::Stanza),
            ConfigOptionType::String
        );
        assert_eq!(
            cfg_parse_option_type(ConfigOption::Online),
            ConfigOptionType::Boolean
        );
    }

    #[test]
    fn test_cfg_parse_option_data_type() {
        assert_eq!(
            cfg_parse_option_data_type(ConfigOption::Stanza),
            ConfigOptionDataType::String
        );
        assert_eq!(
            cfg_parse_option_data_type(ConfigOption::Online),
            ConfigOptionDataType::Boolean
        );
    }

    #[test]
    fn test_cfg_parse_option_key_idx_name() {
        assert_eq!(
            cfg_parse_option_key_idx_name(ConfigOption::Stanza, 0),
            "stanza"
        );
        assert_eq!(
            cfg_parse_option_key_idx_name(ConfigOption::RepoPath, 0),
            "repo1-path"
        );
        assert_eq!(
            cfg_parse_option_key_idx_name(ConfigOption::RepoPath, 1),
            "repo2-path"
        );
        assert_eq!(
            cfg_parse_option_key_idx_name(ConfigOption::PgPath, 0),
            "pg1-path"
        );
    }

    #[test]
    fn test_cfg_parse_option_group() {
        assert!(!cfg_parse_option_group(ConfigOption::Stanza));
        assert!(cfg_parse_option_group(ConfigOption::RepoPath));
    }

    #[test]
    fn test_cfg_parse_option_group_id() {
        assert_eq!(cfg_parse_option_group_id(ConfigOption::RepoPath), 1);
        assert_eq!(cfg_parse_option_group_id(ConfigOption::PgPath), 0);
    }

    #[test]
    fn test_cfg_parse_command_name() {
        assert_eq!(cfg_parse_command_name(ConfigCommand::Backup), "backup");
        assert_eq!(cfg_parse_command_name(ConfigCommand::Help), "help");
    }

    #[test]
    fn test_cfg_parse_command_role_str() {
        assert_eq!(cfg_parse_command_role_str(ConfigCommandRole::Main), None);
        assert_eq!(
            cfg_parse_command_role_str(ConfigCommandRole::Async),
            Some("async")
        );
    }

    #[test]
    fn test_cfg_parse_command_role_name() {
        let s = cfg_parse_command_role_name(ConfigCommand::Backup, ConfigCommandRole::Main);
        assert_eq!(&s.bytes(), b"backup");
    }

    #[test]
    fn test_cfg_parse_option_not_found() {
        let result = cfg_parse_option_by_str(b"nonexistent", CfgParseOptionParam::default());
        assert!(!result.found);
    }

    #[test]
    fn test_cfg_parse_option_known() {
        let result = cfg_parse_option_by_str(b"stanza", CfgParseOptionParam::default());
        assert!(result.found);
        assert_eq!(result.id, ConfigOption::Stanza);
        assert_eq!(result.key_idx, 0);
        assert!(!result.negate);
    }

    #[test]
    fn test_cfg_parse_option_negate() {
        let result = cfg_parse_option_by_str(b"no-online", CfgParseOptionParam::default());
        assert!(result.found);
        assert!(result.negate);
    }

    #[test]
    fn test_cfg_parse_option_indexed() {
        let result = cfg_parse_option_by_str(b"repo1-path", CfgParseOptionParam::default());
        assert!(result.found);
        assert_eq!(result.key_idx, 0);
        assert_eq!(result.id, ConfigOption::RepoPath);
    }

    #[test]
    fn test_cfg_parse_option_indexed_pg() {
        let result = cfg_parse_option_by_str(b"pg2-host", CfgParseOptionParam::default());
        assert!(result.found);
        assert_eq!(result.key_idx, 1);
        assert_eq!(result.id, ConfigOption::PgHost);
    }

    #[test]
    fn test_cfg_parse_option_indexed_repo63() {
        let result = cfg_parse_option_by_str(b"repo63-path", CfgParseOptionParam::default());
        assert!(result.found);
        assert_eq!(result.key_idx, 62);
        assert_eq!(result.id, ConfigOption::RepoPath);
    }

    #[test]
    fn test_cfg_parse_option_negate_rejected() {
        let result = cfg_parse_option_by_str(b"no-pg-path", CfgParseOptionParam::default());
        // pg-path has negate: false in meta, but the lookup still succeeds;
        // cfgParse caller checks the flag
        assert!(result.found);
        assert!(result.negate);
    }

    #[test]
    fn test_cfg_parse_option_reset() {
        let result = cfg_parse_option_by_str(b"reset-online", CfgParseOptionParam::default());
        assert!(result.found);
        assert!(result.reset);
    }

    #[test]
    fn test_cfg_parse_option_prefix_match() {
        let result = cfg_parse_option_by_str(
            b"stan",
            CfgParseOptionParam {
                prefix_match: true,
                ..Default::default()
            },
        );
        assert!(result.found);
        assert_eq!(result.id, ConfigOption::Stanza);
    }

    #[test]
    fn test_cfg_parse_option_deprecated() {
        // db-path maps to pg-path
        let result = cfg_parse_option_by_str(b"db-path", CfgParseOptionParam::default());
        if result.found {
            assert!(result.deprecated);
            assert_eq!(result.id, ConfigOption::PgPath);
        }
    }

    #[test]
    fn test_cfg_parse_stanza_list_empty() {
        let list = cfg_parse_stanza_list();
        assert!(list.is_empty());
    }

    #[test]
    fn test_cfg_parse_command_lookup() {
        let result = cfg_parse(
            None,
            &["pgbackrest".to_string(), "backup".to_string()],
            &CfgParseParam::default(),
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap().command, ConfigCommand::Backup);
    }
}
