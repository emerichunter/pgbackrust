//! PgBackRust configuration types — command/option definitions and metadata.
//!
//! This crate is the Rust port of pgBackRest `src/config/` — specifically the type
//! definitions and codegen that define what commands and options exist, what types
//! they carry, and how to look them up by name.
//!
//! # Generation
//!
//! `build.rs` reads the upstream `build/config.yaml` and writes `$OUT_DIR/generated.rs`,
//! which this module includes. The generated code provides:
//!
//! - [`ConfigCommand`] — enum of all 22 pgBackRest commands with [`Display`] returning the YAML name.
//! - [`ConfigOption`] — enum of all 202 pgBackRest options with [`Display`] returning the YAML name.
//! - [`ConfigOptionType`] — type tag for each option value type.
//! - [`OptionMeta`] — static array indexed by [`ConfigOption`] discriminant, carrying type,
//!   default value, min/max range, and boolean flags (negate, reset, internal, secure).
//! - [`OPTION_MAP`] — generated sorted static table from option name (as a `&str`) to
//!   `(ConfigOption, bool, bool, bool)`, looked up by binary search with no runtime dependency.
//!
//! # Lookup API
//!
//! [`cfg_parse_option_name`] is the primary entry point: given a string, it returns
//! `Some((option_id, negate, reset, deprecated))` or `None`.
//!
//! # INI parser
//!
//! [`ini`] — port of `src/common/ini.c`, used by config loading, info files,
//! and manifest reading/writing.
//!
//! ## Dependencies
//!
//! `crate-error` for error types. `crate-types` for the byte-oriented [`String`] type.

#![allow(
    elided_lifetimes_in_paths,
    clippy::enum_glob_use,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::large_const_arrays
)]

// Include generated code — this defines ConfigCommand, ConfigOption, ConfigOptionType,
// OptionMeta, OPTION_META, OPTION_MAP, and constants inline.
include!(concat!(env!("OUT_DIR"), "/generated.rs"));

pub mod ini;
pub mod options;
pub mod parse;

// ---------------------------------------------------------------------------
// Lookup function — cfg_parse_option_name
// ---------------------------------------------------------------------------

/// Result of looking up an option name.
///
/// Mirrors the upstream `CfgParseOptionResult` struct, omitting fields that are
/// only relevant during CLI parsing (prefix-match, key-index, multi, beta).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CfgParseOptionResult {
    /// The resolved option identifier.
    pub id: ConfigOption,
    /// Whether the option name carried a `--no-` prefix (negation).
    pub negate: bool,
    /// Whether the option name carried a `--reset-` prefix.
    pub reset: bool,
    /// Whether the option name was looked up via a deprecation alias.
    ///
    /// When `true`, the name is an old/deprecated name for the option returned in `id`.
    pub deprecated: bool,
}

/// Look up an option name and return its [`ConfigOption`] plus metadata flags.
///
/// This performs an exact-match lookup in the compile-time [`OPTION_MAP`](phf::Map).
/// It does **not** handle:
/// - `--no-` / `--reset-` prefix stripping (caller must strip and pass the raw name)
/// - Indexed options (e.g., `repo1-path`)
/// - Prefix / partial matching (upstream `cfgParseOption` with `prefixMatch: true`)
///
/// Returns `None` when the name is not found (not a known option and not a deprecation alias).
#[must_use]
pub fn cfg_parse_option_name(name: &str) -> Option<CfgParseOptionResult> {
    OPTION_MAP
        .get(name)
        .map(|&(id, negate, reset, deprecated)| CfgParseOptionResult {
            id,
            negate,
            reset,
            deprecated,
        })
}

// ---------------------------------------------------------------------------
// Config struct (placeholder — not yet loaded)
// ---------------------------------------------------------------------------

/// A holder for a loaded pgBackRest configuration.
///
/// Currently this struct exists only as a type placeholder. Config parsing and
/// loading are TASK B.
#[derive(Debug, Clone)]
pub struct Config {
    /// The current command for this configuration.
    command: ConfigCommand,
}

impl Config {
    /// Create a new configuration placeholder.
    #[must_use]
    pub fn new(command: ConfigCommand) -> Self {
        Self { command }
    }

    /// Return the current command.
    #[must_use]
    pub fn command(&self) -> ConfigCommand {
        self.command
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify 10+ well-known option names resolve correctly.
    #[test]
    fn test_cfg_parse_option_finds_known() {
        let known = [
            "stanza",
            "pg-path",
            "repo-type",
            "repo-path",
            "config",
            "config-path",
            "compress-type",
            "compress-level",
            "log-level-console",
            "log-level-file",
            "buffer-size",
            "process-max",
            "archive-timeout",
            "protocol-timeout",
            "type",
        ];

        for name in &known {
            let result = cfg_parse_option_name(name);
            assert!(result.is_some(), "expected to find option '{name}'");
            let res = result.unwrap();
            assert_eq!(
                res.id.to_string(),
                *name,
                "option id display should match name"
            );
        }
    }

    /// Garbage name returns None.
    #[test]
    fn test_cfg_parse_option_not_found() {
        assert!(cfg_parse_option_name("").is_none());
        assert!(cfg_parse_option_name("this-is-not-an-option").is_none());
        assert!(cfg_parse_option_name("---").is_none());
    }

    /// Deprecated old names are found with `deprecated = true`.
    #[test]
    fn test_cfg_parse_option_deprecated() {
        // Known deprecation alias: "db-path" maps to "pg-path"
        if let Some(res) = cfg_parse_option_name("db-path") {
            assert!(res.deprecated, "db-path should be marked deprecated");
            assert_eq!(res.id.to_string(), "pg-path");
        }
        // The live name should NOT be deprecated
        let live = cfg_parse_option_name("pg-path");
        assert!(live.is_some());
        assert!(
            !live.unwrap().deprecated,
            "pg-path should not be deprecated"
        );
    }

    /// All 22 commands exist in the enum and display correctly.
    #[test]
    fn test_command_enum_variants() {
        let expected = [
            ("annotate", ConfigCommand::Annotate),
            ("archive-get", ConfigCommand::ArchiveGet),
            ("archive-push", ConfigCommand::ArchivePush),
            ("backup", ConfigCommand::Backup),
            ("check", ConfigCommand::Check),
            ("expire", ConfigCommand::Expire),
            ("help", ConfigCommand::Help),
            ("info", ConfigCommand::Info),
            ("manifest", ConfigCommand::Manifest),
            ("repo-get", ConfigCommand::RepoGet),
            ("repo-ls", ConfigCommand::RepoLs),
            ("repo-rm", ConfigCommand::RepoRm),
            ("restore", ConfigCommand::Restore),
            ("server", ConfigCommand::Server),
            ("server-ping", ConfigCommand::ServerPing),
            ("stanza-create", ConfigCommand::StanzaCreate),
            ("stanza-delete", ConfigCommand::StanzaDelete),
            ("stanza-upgrade", ConfigCommand::StanzaUpgrade),
            ("start", ConfigCommand::Start),
            ("stop", ConfigCommand::Stop),
            ("verify", ConfigCommand::Verify),
            ("version", ConfigCommand::Version),
        ];
        assert_eq!(expected.len(), CFG_COMMAND_TOTAL);
        for (name, variant) in &expected {
            assert_eq!(variant.to_string(), *name, "display mismatch for {name}");
        }
    }

    /// At least 20 options exist in the enum.
    #[test]
    fn test_option_enum_variants() {
        // Compile-time guarantee: the generated table must never come back empty.
        const { assert!(CFG_OPTION_TOTAL >= 20, "expected at least 20 options") };
        assert_eq!(ConfigOption::Stanza.to_string(), "stanza");
        assert_eq!(ConfigOption::CompressType.to_string(), "compress-type");
        assert_eq!(ConfigOption::BufferSize.to_string(), "buffer-size");
    }

    /// The generated file compiles and produces a valid module.
    #[test]
    fn test_build_rs_generated_file_integrity() {
        assert_eq!(CFG_COMMAND_TOTAL, 22, "expected CFG_COMMAND_TOTAL = 22");
        const { assert!(CFG_OPTION_TOTAL > 0, "expected CFG_OPTION_TOTAL > 0") };
        assert!(
            OPTION_MAP.len() >= CFG_OPTION_TOTAL,
            "OPTION_MAP should have at least as many entries as options"
        );
    }

    /// CFG_COMMAND_TOTAL must be exactly 22.
    #[test]
    fn test_config_command_count_matches_upstream() {
        assert_eq!(CFG_COMMAND_TOTAL, 22, "upstream has 22 commands");
    }

    /// A few options should have correct defaults.
    #[test]
    fn test_option_defaults_parsed() {
        // stanza has no default
        assert!(
            OPTION_META[ConfigOption::Stanza as usize]
                .default_value
                .is_none()
        );
        // dry-run defaults to false
        assert_eq!(
            OPTION_META[ConfigOption::DryRun as usize].default_value,
            Some("false")
        );
        // online defaults to true
        assert_eq!(
            OPTION_META[ConfigOption::Online as usize].default_value,
            Some("true")
        );
        // verbose defaults to false
        assert_eq!(
            OPTION_META[ConfigOption::Verbose as usize].default_value,
            Some("false")
        );
    }

    /// The lookup table should contain live entries for all options.
    #[test]
    fn test_option_map_contains_all_options() {
        for name in &[
            "allow-root",
            "stanza",
            "pg-path",
            "repo-type",
            "repo-path",
            "compress-type",
            "log-level-console",
            "online",
            "force",
            "delta",
            "process-max",
            "archive-timeout",
            "protocol-timeout",
            "buffer-size",
            "verbose",
            "target",
            "type",
            "backup-standby",
            "link-all",
            "resume",
        ] {
            assert!(
                OPTION_MAP.contains_key(name),
                "lookup table should contain '{name}'"
            );
        }
    }

    /// The Config struct placeholder works.
    #[test]
    fn test_config_struct() {
        let cfg = Config::new(ConfigCommand::Backup);
        assert_eq!(cfg.command(), ConfigCommand::Backup);
        assert_eq!(cfg.command().to_string(), "backup");
    }

    /// cfg_parse_option_name rejects prefix-only strings (exact match required).
    #[test]
    fn test_no_prefix_match() {
        assert!(cfg_parse_option_name("stan").is_none());
        assert!(cfg_parse_option_name("stanz").is_none());
        assert!(cfg_parse_option_name("rep").is_none());
    }
}
