//! Runtime configuration — port of pgBackRest `src/config/config.c` and `config.intern.h`.
//!
//! This module stores the currently-loaded configuration in a global [`Config`] struct
//! and provides all the public accessor functions that the rest of the program uses
//! to read options, groups, commands, sources, and cipher specs at runtime.

#![allow(
    elided_lifetimes_in_paths,
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    missing_docs,
    dead_code
)]

use std::sync::Mutex;

use crate::parse::{
    ConfigOptionDataType, cfg_parse_command_name, cfg_parse_command_role_name,
    cfg_parse_option_key_idx_name, cfg_parse_option_name, cfg_parse_option_type,
};
use crate::{ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup, ConfigOptionType};

// ──── Enums ──────────────────────────────────────────────────────────

/// Where an option value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSource {
    /// Default value.
    Default = 0,
    /// Passed as command-line parameter.
    Param = 1,
    /// From configuration file or environment variable.
    Config = 2,
}

/// Lock type required for the current command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockType {
    Archive = 0,
    Backup = 1,
    Restore = 2,
    All = 3,
    None = 4,
}

/// Log level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Detail = 4,
    Debug = 5,
    Trace = 6,
}

// ──── Value storage ──────────────────────────────────────────────────

/// Value stored for a single option × index.
#[derive(Debug, Clone)]
pub enum CfgValue {
    Bool(bool),
    Int(i64),
    Str(String),
    StringId(u64),
    /// A `type: list` option's values, in the order they were supplied (`cfgOptionIdxLst`).
    List(Vec<String>),
    /// Not stored as real KeyValue in this round; value is the raw string.
    Raw(String),
}

/// Per-index option value.
#[derive(Debug, Clone)]
pub struct ConfigOptionValue {
    pub set: bool,
    pub negate: bool,
    pub reset: bool,
    pub sequence: u8,
    pub source: ConfigSource,
    pub display: Option<String>,
    pub default_value: Option<String>,
    pub value: Option<CfgValue>,
}

impl Default for ConfigOptionValue {
    fn default() -> Self {
        Self {
            set: false,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Default,
            display: None,
            default_value: None,
            value: None,
        }
    }
}

// ──── Config structures ──────────────────────────────────────────────

/// Per-option metadata.
#[derive(Debug, Clone)]
pub struct ConfigOptionData {
    pub name: String,
    pub valid: bool,
    pub group: bool,
    pub sequence: bool,
    pub group_id: usize,
    pub data_type: ConfigOptionDataType,
    pub index: Vec<ConfigOptionValue>,
    pub index_name: Vec<String>,
}

/// Per-option-group metadata.
#[derive(Debug, Clone)]
pub struct ConfigOptionGroupData {
    pub name: String,
    pub valid: bool,
    pub index_total: usize,
    pub index_default_exists: bool,
    pub index_default: usize,
    pub index_map: Vec<usize>,
    pub index_name: Vec<String>,
}

/// The full loaded configuration (cf. `Config` in config.intern.h).
#[derive(Debug, Clone)]
pub struct Config {
    pub command: ConfigCommand,
    pub command_role: ConfigCommandRole,
    pub bin: String,
    pub help: bool,
    pub lock_required: bool,
    pub lock_remote_required: bool,
    pub lock_type: LockType,
    pub log_file: bool,
    pub log_level_default: LogLevel,
    pub param_list: Vec<String>,
    pub option_groups: Vec<ConfigOptionGroupData>,
    pub options: Vec<ConfigOptionData>,
}

// ──── Global state ───────────────────────────────────────────────────

/// Thread-safe global configuration. Initialised once by `cfg_init()`.
static CONFIG: std::sync::OnceLock<Mutex<Config>> = std::sync::OnceLock::new();

/// Serialises test access to the shared global configuration. Every test that calls [`cfg_init`]
/// (in this module and in [`crate::load`]) holds this lock for its whole body so parallel test
/// threads do not overwrite each other's published config.
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

// ──── Helpers ────────────────────────────────────────────────────────

/// Lock the global config (pub(crate) for test helpers).
pub(crate) fn lock() -> std::sync::MutexGuard<'static, Config> {
    CONFIG
        .get()
        .expect("cfg_init not called")
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn opt_idx(id: ConfigOption) -> usize {
    id as usize
}

fn grp_idx(id: ConfigOptionGroup) -> usize {
    id as usize
}

/// Determine if the option is a sequence type (non-locking, takes &Config).
fn cfg_option_sequence_ref(cfg: &Config, opt: ConfigOption) -> bool {
    cfg.options[opt_idx(opt)].sequence
}

// ──── Init / Inited ──────────────────────────────────────────────────

/// Initialize the global config with the given `Config`.
pub fn cfg_init(config: Config) {
    // Re-set by replacing inner value if already initialized (for tests)
    if let Some(mtx) = CONFIG.get() {
        *mtx.lock().unwrap_or_else(|e| e.into_inner()) = config;
    } else {
        let _ = CONFIG.set(Mutex::new(config));
    }
}

/// Has the configuration been initialised?
#[must_use]
pub fn cfg_inited() -> bool {
    CONFIG.get().is_some()
}

// ──── Command accessors ──────────────────────────────────────────────

#[must_use]
pub fn cfg_command() -> ConfigCommand {
    lock().command
}

#[must_use]
pub fn cfg_command_role() -> ConfigCommandRole {
    lock().command_role
}

pub fn cfg_command_set(cmd: ConfigCommand, role: ConfigCommandRole) {
    let mut g = lock();
    g.command = cmd;
    g.command_role = role;
}

#[must_use]
pub fn cfg_command_help() -> bool {
    lock().help
}

#[must_use]
pub fn cfg_command_name() -> String {
    cfg_parse_command_name(cfg_command()).to_string()
}

#[must_use]
pub fn cfg_command_role_name() -> String {
    let rn = cfg_parse_command_role_name(cfg_command(), cfg_command_role());
    std::str::from_utf8(rn.bytes()).unwrap_or("").to_string()
}

#[must_use]
pub fn cfg_command_param() -> Vec<String> {
    lock().param_list.clone()
}

#[must_use]
pub fn cfg_bin() -> String {
    lock().bin.clone()
}

// ──── Lock / log property accessors ──────────────────────────────────
// These access internal config fields WITHOUT recursively locking.

#[must_use]
pub fn cfg_lock_required() -> bool {
    let g = lock();
    (g.lock_required && g.command_role == ConfigCommandRole::Main)
        || g.command_role == ConfigCommandRole::Async
}

#[must_use]
pub fn cfg_lock_remote_required() -> bool {
    lock().lock_remote_required
}

#[must_use]
pub fn cfg_lock_type() -> LockType {
    lock().lock_type
}

#[must_use]
pub fn cfg_log_file() -> bool {
    let g = lock();
    // Read all needed data while holding the lock once
    let log_file = g.log_file;
    let lf_valid = g.options[ConfigOption::LogLevelFile as usize].valid;
    let lf_source = g.options[ConfigOption::LogLevelFile as usize].index[0].source;
    let role = g.command_role;
    // Drop g (lock released)
    drop(g);

    // Use the read data
    log_file || (lf_valid && lf_source == ConfigSource::Param) || role == ConfigCommandRole::Async
}
#[must_use]
pub fn cfg_log_level_default() -> LogLevel {
    lock().log_level_default
}

// ──── Option group functions ─────────────────────────────────────────

#[must_use]
pub fn cfg_option_group(opt: ConfigOption) -> bool {
    lock().options[opt_idx(opt)].group
}

#[must_use]
pub fn cfg_option_group_id(opt: ConfigOption) -> usize {
    let g = lock();
    assert!(g.options[opt_idx(opt)].group, "option must be in a group");
    g.options[opt_idx(opt)].group_id
}

#[must_use]
pub fn cfg_option_group_name(gid: ConfigOptionGroup, gidx: usize) -> String {
    let g = lock();
    let grp = &g.option_groups[grp_idx(gid)];
    assert!(gidx < grp.index_total, "group idx out of range");
    if gidx < grp.index_name.len() && !grp.index_name[gidx].is_empty() {
        return grp.index_name[gidx].clone();
    }
    format!("{}{}", grp.name, grp.index_map[gidx] + 1)
}

#[must_use]
pub fn cfg_option_group_idx_default(gid: ConfigOptionGroup) -> usize {
    let g = lock();
    let grp = &g.option_groups[grp_idx(gid)];
    assert!(grp.index_default_exists, "no default index exists");
    grp.index_default
}

#[must_use]
pub fn cfg_option_group_idx_to_key(gid: ConfigOptionGroup, gidx: usize) -> usize {
    let g = lock();
    let grp = &g.option_groups[grp_idx(gid)];
    assert!(gidx < grp.index_total, "group idx out of range");
    grp.index_map[gidx] + 1
}

#[must_use]
pub fn cfg_option_group_idx_total(gid: ConfigOptionGroup) -> usize {
    let g = lock();
    g.option_groups[grp_idx(gid)].index_total
}

// ──── Option valid / test ────────────────────────────────────────────

#[must_use]
pub fn cfg_option_valid(opt: ConfigOption) -> bool {
    let g = lock();
    g.options[opt_idx(opt)].valid
}

pub fn cfg_option_invalidate(opt: ConfigOption) {
    let mut g = lock();
    g.options[opt_idx(opt)].valid = false;
}

#[must_use]
pub fn cfg_option_test(opt: ConfigOption) -> bool {
    cfg_option_idx_test(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_test(opt: ConfigOption, oidx: usize) -> bool {
    let g = lock();
    g.options[opt_idx(opt)].valid && g.options[opt_idx(opt)].index[oidx].set
}

// ──── Option default index ───────────────────────────────────────────

#[must_use]
pub fn cfg_option_idx_default(opt: ConfigOption) -> usize {
    let g = lock();
    let o = &g.options[opt_idx(opt)];
    if o.group {
        let gid = o.group_id;
        let grp = &g.option_groups[gid];
        assert!(grp.index_default_exists, "no default index");
        grp.index_default
    } else {
        0
    }
}

#[must_use]
pub fn cfg_option_idx_total(opt: ConfigOption) -> usize {
    let g = lock();
    let o = &g.options[opt_idx(opt)];
    if o.group {
        g.option_groups[o.group_id].index_total
    } else {
        1
    }
}

// ──── Option source ──────────────────────────────────────────────────

#[must_use]
pub fn cfg_option_source(opt: ConfigOption) -> ConfigSource {
    cfg_option_idx_source(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_source(opt: ConfigOption, idx: usize) -> ConfigSource {
    lock().options[opt_idx(opt)].index[idx].source
}

// ──── Negate / Reset ─────────────────────────────────────────────────

#[must_use]
pub fn cfg_option_idx_negate(opt: ConfigOption, idx: usize) -> bool {
    lock().options[opt_idx(opt)].index[idx].negate
}

#[must_use]
pub fn cfg_option_idx_reset(opt: ConfigOption, idx: usize) -> bool {
    lock().options[opt_idx(opt)].index[idx].reset
}

// ──── Display helper ─────────────────────────────────────────────────

/// Convert a CfgValue to its display string.
fn display_variant(
    val: &CfgValue,
    opt_type: ConfigOptionType,
    is_seq: bool,
    seq: &mut u8,
) -> Option<String> {
    match val {
        CfgValue::Bool(b) => Some(if *b {
            "true".to_string()
        } else {
            "false".to_string()
        }),
        CfgValue::Int(i) => match opt_type {
            ConfigOptionType::Time => {
                let secs = *i as f64 / 1000.0;
                let mut s = format!("{:.3}", secs);
                while s.contains('.') && (s.ends_with('0') || s.ends_with('.')) {
                    s.pop();
                    if s.ends_with('.') {
                        s.pop();
                        break;
                    }
                }
                Some(s)
            }
            ConfigOptionType::StringId => {
                if is_seq {
                    *seq = (*i & 0xFF) as u8;
                }
                Some(i.to_string())
            }
            _ => Some(i.to_string()),
        },
        CfgValue::Str(s) => Some(s.clone()),
        CfgValue::StringId(id) => {
            if is_seq {
                *seq = (*id & 0xFF) as u8;
            }
            Some(id.to_string())
        }
        CfgValue::List(values) => Some(values.join(", ")),
        CfgValue::Raw(s) => Some(s.clone()),
    }
}

// ──── Option display ─────────────────────────────────────────────────

#[must_use]
pub fn cfg_option_display(opt: ConfigOption) -> String {
    cfg_option_idx_display(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_display(opt: ConfigOption, idx: usize) -> String {
    let mut g = lock();
    let o = &mut g.options[opt_idx(opt)];
    assert!(o.valid, "option not valid for current command");
    let v = &mut o.index[idx];

    if let Some(ref disp) = v.display {
        return disp.clone();
    }

    let is_seq = o.sequence;
    let seq = &mut v.sequence;
    let disp = match &v.value {
        Some(val) => display_variant(val, cfg_parse_option_type(opt), is_seq, seq),
        None => None,
    };

    v.display = disp.clone();
    disp.unwrap_or_else(|| "null".to_string())
}

/// The default value for an option index, or `None` when the option has no default.
///
/// Port of `cfgOptionIdxDefaultValue()` (`config.c:439-453`): the string the parse layer stored
/// for the default. Booleans are stored as `y`/`n` (the raw form the help and log output use),
/// which is what upstream's `cfgParseOptionValuePack()` writes.
#[must_use]
pub fn cfg_option_idx_default_value(opt: ConfigOption, idx: usize) -> Option<String> {
    lock().options[opt_idx(opt)].index[idx]
        .default_value
        .clone()
}

// ──── Option name ────────────────────────────────────────────────────

#[must_use]
pub fn cfg_option_name(opt: ConfigOption) -> String {
    cfg_parse_option_name(opt).to_string()
}

#[must_use]
pub fn cfg_option_idx_name(opt: ConfigOption, idx: usize) -> String {
    let g = lock();
    let o = &g.options[opt_idx(opt)];

    if o.group {
        if idx < o.index_name.len() && !o.index_name[idx].is_empty() {
            return o.index_name[idx].clone();
        }
        let gid = o.group_id;
        let key_idx = g.option_groups[gid].index_map[idx];
        cfg_parse_option_key_idx_name(opt, key_idx as u32)
    } else {
        cfg_parse_option_name(opt).to_string()
    }
}

// ──── Option Getters by type ─────────────────────────────────────────

#[must_use]
fn cfg_option_idx_internal(
    opt: ConfigOption,
    idx: usize,
    type_req: ConfigOptionDataType,
    null_allowed: bool,
) -> CfgValue {
    let g = lock();
    let o = &g.options[opt_idx(opt)];
    assert!(o.valid, "option not valid for current command");
    let v = &o.index[idx];

    if v.set {
        if o.data_type != type_req {
            panic!(
                "option type {:?} but {:?} was requested",
                o.data_type, type_req
            );
        }
        v.value.clone().expect("set but value is None")
    } else if !null_allowed {
        panic!("option is null but non-null was requested");
    } else {
        match type_req {
            ConfigOptionDataType::Boolean => CfgValue::Bool(false),
            ConfigOptionDataType::Integer => CfgValue::Int(0),
            ConfigOptionDataType::String => CfgValue::Str(String::new()),
            ConfigOptionDataType::StringId => CfgValue::StringId(0),
            ConfigOptionDataType::List => CfgValue::List(Vec::new()),
            _ => panic!("null value for non-nullable type {:?}", type_req),
        }
    }
}

#[must_use]
pub fn cfg_option_idx_bool(opt: ConfigOption, idx: usize) -> bool {
    match cfg_option_idx_internal(opt, idx, ConfigOptionDataType::Boolean, false) {
        CfgValue::Bool(b) => b,
        _ => panic!("expected bool"),
    }
}

#[must_use]
pub fn cfg_option_bool(opt: ConfigOption) -> bool {
    cfg_option_idx_bool(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_int(opt: ConfigOption, idx: usize) -> i32 {
    match cfg_option_idx_internal(opt, idx, ConfigOptionDataType::Integer, false) {
        CfgValue::Int(i) => i as i32,
        _ => panic!("expected int"),
    }
}

#[must_use]
pub fn cfg_option_int(opt: ConfigOption) -> i32 {
    cfg_option_idx_int(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_int64(opt: ConfigOption, idx: usize) -> i64 {
    match cfg_option_idx_internal(opt, idx, ConfigOptionDataType::Integer, false) {
        CfgValue::Int(i) => i,
        _ => panic!("expected int64"),
    }
}

#[must_use]
pub fn cfg_option_int64(opt: ConfigOption) -> i64 {
    cfg_option_idx_int64(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_uint(opt: ConfigOption, idx: usize) -> u32 {
    let val = cfg_option_idx_int64(opt, idx);
    assert!(val >= 0 && val <= u32::MAX as i64, "value out of u32 range");
    val as u32
}

#[must_use]
pub fn cfg_option_uint(opt: ConfigOption) -> u32 {
    cfg_option_idx_uint(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_uint64(opt: ConfigOption, idx: usize) -> u64 {
    let val = cfg_option_idx_int64(opt, idx);
    assert!(val >= 0, "value must be non-negative");
    val as u64
}

#[must_use]
pub fn cfg_option_uint64(opt: ConfigOption) -> u64 {
    cfg_option_idx_uint64(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_str(opt: ConfigOption, idx: usize) -> String {
    match cfg_option_idx_internal(opt, idx, ConfigOptionDataType::String, false) {
        CfgValue::Str(s) => s,
        _ => panic!("expected string"),
    }
}

#[must_use]
pub fn cfg_option_str(opt: ConfigOption) -> String {
    cfg_option_idx_str(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_str_null(opt: ConfigOption, idx: usize) -> Option<String> {
    // `cfgOptionIdxStrNull` (config.c:838-849) returns the union's `.string` pointer, which is
    // NULL when the option is unset. The port therefore returns `None` for an unset option rather
    // than an empty string: several callers treat `Some("")` as "a value was supplied", which
    // breaks `pg-version-force` (an empty forced version is not the same as no forced version).
    let g = lock();
    let o = &g.options[opt_idx(opt)];
    assert!(o.valid, "option not valid for current command");
    let v = &o.index[idx];

    if !v.set {
        return None;
    }

    if o.data_type != ConfigOptionDataType::String {
        panic!(
            "option type {:?} but {:?} was requested",
            o.data_type,
            ConfigOptionDataType::String
        );
    }

    match &v.value {
        Some(CfgValue::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

#[must_use]
pub fn cfg_option_str_null(opt: ConfigOption) -> Option<String> {
    cfg_option_idx_str_null(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_str_id(opt: ConfigOption, idx: usize) -> u64 {
    match cfg_option_idx_internal(opt, idx, ConfigOptionDataType::StringId, false) {
        CfgValue::StringId(id) => id,
        _ => panic!("expected stringId"),
    }
}

#[must_use]
pub fn cfg_option_str_id(opt: ConfigOption) -> u64 {
    cfg_option_idx_str_id(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_seq(opt: ConfigOption, idx: usize) -> u32 {
    let g = lock();
    let o = &g.options[opt_idx(opt)];
    assert!(o.sequence, "option must be a sequence");
    o.index[idx].sequence as u32
}

#[must_use]
pub fn cfg_option_seq(opt: ConfigOption) -> u32 {
    cfg_option_idx_seq(opt, cfg_option_idx_default(opt))
}

// ──── Option kv / lst (stubs until Variant infra is ported) ──────────

#[must_use]
pub fn cfg_option_idx_kv(_opt: ConfigOption, _idx: usize) -> Option<String> {
    None
}

#[must_use]
pub fn cfg_option_kv(opt: ConfigOption) -> Option<String> {
    cfg_option_idx_kv(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_kv_null(_opt: ConfigOption, _idx: usize) -> Option<String> {
    None
}

#[must_use]
pub fn cfg_option_kv_null(opt: ConfigOption) -> Option<String> {
    cfg_option_idx_kv_null(opt, cfg_option_idx_default(opt))
}

#[must_use]
pub fn cfg_option_idx_lst(opt: ConfigOption, idx: usize) -> Vec<String> {
    match cfg_option_idx_internal(opt, idx, ConfigOptionDataType::List, true) {
        CfgValue::List(values) => values,
        _ => Vec::new(),
    }
}

#[must_use]
pub fn cfg_option_lst(opt: ConfigOption) -> Vec<String> {
    cfg_option_idx_lst(opt, cfg_option_idx_default(opt))
}

// ──── Option set ─────────────────────────────────────────────────────

pub fn cfg_option_set(opt: ConfigOption, source: ConfigSource, value: Option<CfgValue>) {
    let default_idx = cfg_option_idx_default(opt);
    cfg_option_idx_set(opt, default_idx, source, value);
}

pub fn cfg_option_idx_set(
    opt: ConfigOption,
    idx: usize,
    source: ConfigSource,
    value: Option<CfgValue>,
) {
    let mut g = lock();
    let opt_type = cfg_parse_option_type(opt);
    let o = &mut g.options[opt_idx(opt)];
    let is_seq = o.sequence;
    let v = &mut o.index[idx];
    v.source = source;
    v.display = None;

    match value {
        Some(val) => {
            v.set = true;
            v.value = Some(val);
        }
        None => {
            v.set = false;
            v.value = None;
        }
    }

    // `cfgOptionIdxSet()` updates the default when the source is default (config.c:1024-1036):
    // setting a default to null is how `cfgLoadUpdateOption()` removes one (the deprecated
    // `compress` alias is invalidated this way so `help` shows no default for it).
    if source == ConfigSource::Default {
        let mut seq = v.sequence;
        let default_value = match &v.value {
            Some(val) => display_variant(val, opt_type, is_seq, &mut seq),
            None => None,
        };
        v.sequence = seq;
        v.default_value = default_value;
    }
}

// ──── Cipher spec ────────────────────────────────────────────────────

/// Main (repository) cipher spec for a repo, mirroring `cfgCipherSpecMainIdx()`
/// (config.c:1094-1128).
///
/// One spec per repo: each repo has its own cipher type and passphrase, so the spec is built on
/// demand from `repo[N]-cipher-type` and `repo[N]-cipher-pass` and never shared. The digest is
/// unset (`0`) because the format of the file this pass opens determines it — exactly what the C
/// code does (the comment at config.c:1120).
///
/// # Panics
/// When `repo_idx` is outside the repo group, or the cipher type is not `none` but no passphrase
/// is configured (the config `depend` enforces this before `cfg_init` returns).
#[must_use]
pub fn cfg_cipher_spec_main_idx(repo_idx: usize) -> crate_crypto::CipherSpec {
    assert!(
        repo_idx < cfg_option_group_idx_total(ConfigOptionGroup::Repo),
        "assertion 'repoIdx < cfgOptionGroupIdxTotal(cfgOptGrpRepo)' failed"
    );

    let cipher_type = cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx);

    // No cipher type means the none spec, which encrypts nothing.
    if cipher_type == crate_crypto::CIPHER_TYPE_NONE {
        return crate_crypto::CipherSpec::none();
    }

    let pass = cfg_option_idx_str(ConfigOption::RepoCipherPass, repo_idx);

    // The digest is deliberately unset: the format of the file this pass opens determines it.
    crate_crypto::CipherSpec::new(cipher_type, 0, pass.as_bytes())
        .unwrap_or_else(|err| panic!("cfgCipherSpecMainIdx: {}", err.message()))
}

// ──── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigCommand::Backup;
    use crate::ConfigOption::{DryRun, Online, Stanza};
    use crate::parse::ConfigOptionDataType;

    fn make_test_config() -> Config {
        let n_opt = crate::CFG_OPTION_TOTAL;

        let options = (0..n_opt)
            .map(|_i| ConfigOptionData {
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

        let option_groups = vec![
            ConfigOptionGroupData {
                name: "pg".to_string(),
                valid: false,
                index_total: 0,
                index_default_exists: false,
                index_default: 0,
                index_map: vec![],
                index_name: vec![],
            },
            ConfigOptionGroupData {
                name: "repo".to_string(),
                valid: false,
                index_total: 0,
                index_default_exists: false,
                index_default: 0,
                index_map: vec![],
                index_name: vec![],
            },
        ];

        Config {
            command: Backup,
            command_role: ConfigCommandRole::Main,
            bin: "/usr/bin/pgbackrust".to_string(),
            help: false,
            lock_required: true,
            lock_remote_required: false,
            lock_type: LockType::Backup,
            log_file: true,
            log_level_default: LogLevel::Info,
            param_list: vec![],
            option_groups,
            options,
        }
    }

    #[test]
    fn test_cfg_init_and_inited() {
        let _guard = TEST_LOCK.lock().unwrap();
        let cfg = make_test_config();
        cfg_init(cfg);
        assert!(cfg_inited());
    }

    #[test]
    fn test_cfg_command_accessors() {
        let _guard = TEST_LOCK.lock().unwrap();
        cfg_init(make_test_config());
        assert_eq!(cfg_command(), ConfigCommand::Backup);
        assert_eq!(cfg_command_role(), ConfigCommandRole::Main);
        assert!(!cfg_command_help());
        assert_eq!(cfg_command_name(), "backup");
        cfg_command_set(ConfigCommand::Restore, ConfigCommandRole::Main);
        assert_eq!(cfg_command_name(), "restore");
    }

    #[test]
    fn test_cfg_option_bool() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[DryRun as usize].valid = true;
        cfg.options[DryRun as usize].data_type = ConfigOptionDataType::Boolean;
        cfg_init(cfg);

        // Set a default value before reading
        cfg_option_set(DryRun, ConfigSource::Default, Some(CfgValue::Bool(false)));
        assert!(!cfg_option_bool(DryRun), "DryRun defaults to false");

        cfg_option_set(DryRun, ConfigSource::Param, Some(CfgValue::Bool(true)));
        assert!(cfg_option_bool(DryRun));
    }

    #[test]
    fn test_cfg_option_str() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[Stanza as usize].valid = true;
        cfg.options[Stanza as usize].data_type = ConfigOptionDataType::String;
        cfg_init(cfg);

        cfg_option_set(
            Stanza,
            ConfigSource::Config,
            Some(CfgValue::Str("demo".to_string())),
        );
        assert_eq!(cfg_option_str(Stanza), "demo");
    }

    #[test]
    fn test_cfg_option_str_null_is_none_when_unset() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[Stanza as usize].valid = true;
        cfg.options[Stanza as usize].data_type = ConfigOptionDataType::String;
        cfg_init(cfg);

        // `cfgOptionStrNull()` returns the union's `.string` pointer, which is NULL for an unset
        // option. An empty string would falsely read as "a value was supplied", which breaks
        // `pg-version-force` when it is absent.
        assert_eq!(cfg_option_str_null(Stanza), None);

        cfg_option_set(
            Stanza,
            ConfigSource::Config,
            Some(CfgValue::Str("demo".to_string())),
        );
        assert_eq!(cfg_option_str_null(Stanza), Some("demo".to_string()));
    }

    #[test]
    fn test_cfg_option_test_and_valid() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[Online as usize].valid = true;
        cfg.options[Online as usize].data_type = ConfigOptionDataType::Boolean;
        cfg_init(cfg);

        assert!(cfg_option_valid(Online));
        // Not set yet, but test should still not panic
        assert!(!cfg_option_test(Online), "not set yet");

        cfg_option_set(Online, ConfigSource::Param, Some(CfgValue::Bool(true)));
        assert!(cfg_option_test(Online));
    }

    #[test]
    fn test_cfg_option_source() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[DryRun as usize].valid = true;
        cfg.options[DryRun as usize].data_type = ConfigOptionDataType::Boolean;
        cfg_init(cfg);

        cfg_option_set(DryRun, ConfigSource::Default, Some(CfgValue::Bool(false)));
        assert!(matches!(cfg_option_source(DryRun), ConfigSource::Default));

        cfg_option_set(DryRun, ConfigSource::Param, Some(CfgValue::Bool(true)));
        assert!(matches!(cfg_option_source(DryRun), ConfigSource::Param));
    }

    #[test]
    fn test_cfg_option_negate_reset() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[Online as usize].valid = true;
        cfg.options[Online as usize].index[0].negate = true;
        cfg.options[Online as usize].index[0].set = true;
        cfg.options[Online as usize].index[0].value = Some(CfgValue::Bool(false));
        cfg.options[Online as usize].data_type = ConfigOptionDataType::Boolean;
        cfg_init(cfg);

        assert!(cfg_option_idx_negate(Online, 0));
        assert!(!cfg_option_idx_reset(Online, 0));
    }

    #[test]
    fn test_cfg_option_invalidate() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[Online as usize].valid = true;
        cfg_init(cfg);

        assert!(cfg_option_valid(Online));
        cfg_option_invalidate(Online);
        assert!(!cfg_option_valid(Online));
    }

    #[test]
    fn test_cfg_option_display() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.options[DryRun as usize].valid = true;
        cfg.options[DryRun as usize].data_type = ConfigOptionDataType::Boolean;
        cfg_init(cfg);

        cfg_option_set(DryRun, ConfigSource::Param, Some(CfgValue::Bool(false)));
        assert_eq!(cfg_option_display(DryRun), "false");

        cfg_option_set(DryRun, ConfigSource::Param, Some(CfgValue::Bool(true)));
        assert_eq!(cfg_option_display(DryRun), "true");
    }

    #[test]
    fn test_group_functions() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.option_groups[1].valid = true;
        cfg.option_groups[1].index_total = 2;
        cfg.option_groups[1].index_default_exists = true;
        cfg.option_groups[1].index_default = 0;
        cfg.option_groups[1].index_map = vec![0, 1];
        cfg.option_groups[1].index_name = vec!["repo1".to_string(), "repo2".to_string()];
        cfg_init(cfg);

        assert_eq!(cfg_option_group_idx_total(ConfigOptionGroup::Repo), 2);
        assert_eq!(cfg_option_group_idx_default(ConfigOptionGroup::Repo), 0);
        assert_eq!(cfg_option_group_idx_to_key(ConfigOptionGroup::Repo, 1), 2);
        assert_eq!(cfg_option_group_name(ConfigOptionGroup::Repo, 0), "repo1");
    }

    #[test]
    fn test_cfg_log_file() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.log_file = true;
        cfg_init(cfg);
        assert!(cfg_log_file());
    }

    #[test]
    fn test_cfg_lock_required() {
        let _guard = TEST_LOCK.lock().unwrap();
        let mut cfg = make_test_config();
        cfg.lock_required = true;
        cfg.command_role = ConfigCommandRole::Main;
        cfg_init(cfg);
        assert!(cfg_lock_required());

        cfg_command_set(ConfigCommand::Backup, ConfigCommandRole::Async);
        assert!(cfg_lock_required());
    }
}
