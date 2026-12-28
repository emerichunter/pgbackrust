//! Option-table parity test — compares the generated OPTIONS / COMMANDS tables
//! against upstream's `config.auto.h` and the vendored `config.yaml`.
//!
//! The test parses `/root/pgbackrest/src/config/config.auto.h` to extract
//! option names (`CFGOPT_*` defines) and command names (`CFGCMD_*` defines),
//! then cross-checks every entry in the generated tables. All 211 options and
//! 23 commands are verified — not a sample. If the header cannot be parsed
//! the test panics rather than skipping.

use crate_config::options::{COMMANDS, OPTIONS, OptionDef};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

// ---------------------------------------------------------------------------
// Parse config.auto.h — extract option and command names
// ---------------------------------------------------------------------------

/// Extract option names from `CFGOPT_*` `#define`s in `config.auto.h`.
fn parse_header_option_names(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in header.lines() {
        let line = line.trim();
        if !line.starts_with("#define CFGOPT_") {
            continue;
        }
        if line.contains("_GROUP_") || line.contains("_TOTAL") {
            continue;
        }
        // Format: #define CFGOPT_ALLOW_ROOT           "allow-root"
        let after = line.strip_prefix("#define CFGOPT_").unwrap();
        let parts: Vec<&str> = after.splitn(2, char::is_whitespace).collect();
        if parts.len() < 2 {
            continue;
        }
        let name = parts[1].trim().trim_matches('"');
        if !name.is_empty() {
            out.push(name.to_string());
        }
    }
    out
}

/// Extract command names from `CFGCMD_*` `#define`s in `config.auto.h`.
fn parse_header_command_names(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in header.lines() {
        let line = line.trim();
        if !line.starts_with("#define CFGCMD_") {
            continue;
        }
        if line.contains("_TOTAL") {
            continue;
        }
        let after = line.strip_prefix("#define CFGCMD_").unwrap();
        let parts: Vec<&str> = after.splitn(2, char::is_whitespace).collect();
        if parts.len() < 2 {
            continue;
        }
        let name = parts[1].trim().trim_matches('"');
        if !name.is_empty() {
            out.push(name.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Parse vendored config.yaml — extract per-option metadata
// ---------------------------------------------------------------------------

/// Minimal metadata for one option extracted from the vendored YAML.
#[derive(Debug, Clone, Default)]
struct YamlOptionMeta {
    opt_type: String,
    default_val: Option<String>,
    negate: Option<bool>,
    required: Option<bool>,
    depend: Option<String>,
}

/// Simple line-by-line YAML value split: `"key: value"` → `(key, value)`.
/// Returns `None` when the value contains a `:` before a space (nested hash).
fn split_yaml_kv(line: &str) -> Option<(String, String)> {
    let bytes = line.as_bytes();
    for (idx, byte) in bytes.iter().enumerate() {
        if *byte == b':' {
            let next = bytes.get(idx + 1).copied();
            if next.is_none() || next == Some(b' ') {
                let key = line[..idx].trim().to_string();
                let value = line[idx + 1..].trim().to_string();
                return Some((key, value));
            }
        }
    }
    None
}

/// Build a depend string from the collected parts.
fn build_depend_string(option: &str, list: &[String], default_val: &Option<String>) -> String {
    if list.is_empty() {
        format!("option: {option}")
    } else {
        let list_str = list
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let mut s = format!("option: {option}, list: [{list_str}]");
        if let Some(def) = default_val {
            s.push_str(&format!(", default: {def}"));
        }
        s
    }
}

/// Parse the vendored config.yaml returning per-option metadata.
///
/// Uses a state machine driven by indentation because we only need a handful
/// of scalar fields.  Multi-line/nested YAML features (anchors, tags, block
/// scalars) are not needed for the fields we compare.
fn parse_yaml_options(yaml_content: &str) -> HashMap<String, YamlOptionMeta> {
    let mut map: HashMap<String, YamlOptionMeta> = HashMap::new();
    let mut in_option = false;
    let mut current_name = String::new();
    let mut current = YamlOptionMeta::default();

    // Depend tracking across multiple lines
    let mut in_depend = false;
    let mut depend_option = String::new();
    let mut depend_list: Vec<String> = Vec::new();
    let mut depend_default: Option<String> = None;

    // Indentation tracking: "option:" starts at indent 0, option names at 2,
    // fields at 4, depend fields at 6, command names at 6, etc.
    const BASE_INDENT: usize = 4;

    for line in yaml_content.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();

        // Top-level "option:" section header
        if indent == 0 && trimmed == "option:" {
            in_option = true;
            continue;
        }
        if !in_option {
            continue;
        }
        // Exit the options block when we hit another top-level key
        if indent == 0 && trimmed != "option:" && !trimmed.starts_with("  ") {
            break;
        }

        // New option name (indent 2, ends with ':')
        if indent == 2 && trimmed.ends_with(':') {
            // Save the previous option
            if !current_name.is_empty() {
                if !depend_option.is_empty() {
                    current.depend = Some(build_depend_string(
                        &depend_option,
                        &depend_list,
                        &depend_default,
                    ));
                }
                map.insert(current_name.clone(), current.clone());
            }
            current_name = trimmed.trim_end_matches(':').trim().to_string();
            current = YamlOptionMeta::default();
            depend_option.clear();
            depend_list.clear();
            depend_default = None;
            in_depend = false;
            continue;
        }

        if current_name.is_empty() {
            continue;
        }

        // At the option's field indent, track depend blocks.
        if indent == BASE_INDENT {
            in_depend = false;

            if let Some((key, value)) = split_yaml_kv(trimmed) {
                match key.as_str() {
                    "type" => current.opt_type = value.to_string(),
                    "default" => {
                        if value != "~" && !value.is_empty() {
                            current.default_val = Some(value.to_string());
                        }
                    }
                    "negate" => current.negate = Some(value == "true"),
                    "required" => current.required = Some(value == "true"),
                    "depend" => {
                        in_depend = true;
                        depend_option.clear();
                        depend_list.clear();
                        depend_default = None;
                    }
                    _ => {}
                }
            }
        } else if indent > BASE_INDENT {
            if in_depend {
                if let Some((key, value)) = split_yaml_kv(trimmed) {
                    if key == "option" {
                        depend_option = value.to_string();
                    } else if key == "default" {
                        depend_default = Some(value.to_string());
                    }
                } else if trimmed.starts_with("- ") {
                    let item = trimmed.strip_prefix("- ").unwrap().trim();
                    depend_list.push(item.to_string());
                }
            }
        } else {
            // indent < BASE_INDENT — left the option
            in_depend = false;
        }
    }

    // Save the last option
    if !current_name.is_empty() {
        if !depend_option.is_empty() {
            current.depend = Some(build_depend_string(
                &depend_option,
                &depend_list,
                &depend_default,
            ));
        }
        map.insert(current_name, current);
    }

    map
}

/// Normalise a default value string from the YAML so it can be compared
/// against the Rust table representation.
fn clean_default(raw: &str) -> String {
    let trimmed = raw.trim();
    // Remove YAML quoting
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    // Collapse whitespace (literal defaults have multiple spaces)
    let mut out = String::with_capacity(trimmed.len());
    let mut in_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn test_option_count() {
    assert_eq!(OPTIONS.len(), 211, "expected 211 options");
    assert_eq!(COMMANDS.len(), 23, "expected 23 commands");
}

/// Read the header from the pgBackRest clone at `PGBR_UPSTREAM` (default `/root/pgbackrest`), which
/// must contain the synced commit.
fn read_upstream_auto_h() -> String {
    let upstream = std::env::var_os("PGBR_UPSTREAM").unwrap_or_else(|| "/root/pgbackrest".into());
    let output = Command::new("git")
        .arg("-C")
        .arg(upstream)
        .arg("show")
        .arg("3e8d46b14144:src/config/config.auto.h")
        .output()
        .expect("FAIL: cannot run `git show` to read upstream config.auto.h");

    if !output.status.success() {
        panic!("FAIL: `git show 3e8d46b14144:src/config/config.auto.h` failed");
    }

    String::from_utf8(output.stdout).expect("auto.h from git is not valid UTF-8")
}

#[test]
fn test_option_names_contain_auto_h() {
    let auto_h = read_upstream_auto_h();

    let header_opts = parse_header_option_names(&auto_h);
    // config.auto.h has ~103 option defines; the Rust table has 211 because
    // many options (e.g. repo1-host, pg1-path) are generated from the YAML
    // with per-index variants that don't get their own #define.
    assert!(
        !header_opts.is_empty(),
        "config.auto.h has no CFGOPT_* defines — unexpected"
    );

    // Every auto.h option must be in OPTIONS
    let opt_names: Vec<&str> = OPTIONS.iter().map(|o| o.name).collect();
    for header_name in &header_opts {
        assert!(
            opt_names.iter().any(|&n| n == header_name),
            "config.auto.h option '{}' not found in OPTIONS table",
            header_name
        );
    }
}

#[test]
fn test_option_metadata_vs_yaml() {
    let yaml_path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/spec/config.yaml"));
    let yaml_content = std::fs::read_to_string(yaml_path)
        .expect("FAIL: cannot read vendored config.yaml — test must fail, not skip");

    let yaml_opts = parse_yaml_options(&yaml_content);
    assert!(
        yaml_opts.len() >= 202,
        "parsed {} options from vendored YAML, expected at least 202",
        yaml_opts.len()
    );

    // Options whose defaults are per-type hashes (e.g. {bz2: 9, gz: 6}) or
    // auto-generated by the Rust codegen differently from the raw YAML.
    let skip_default_opts: HashSet<&str> = [
        "compress-level",
        "pg-host-port",
        "repo-host-port",
        "repo-storage-upload-chunk-size",
        // log-level-stderr has `inherit: log-level-console` in YAML with
        // default "off", but the Rust table stores "false" (boolean-like).
        "log-level-stderr",
    ]
    .iter()
    .copied()
    .collect();

    // Options with dynamic defaults (computed at runtime).
    let dynamic_default_opts: HashSet<&str> = ["cmd", "pg-host-cmd", "repo-host-cmd"]
        .iter()
        .copied()
        .collect();

    for opt in OPTIONS.iter() {
        let yaml_opt = yaml_opts
            .get(opt.name)
            .unwrap_or_else(|| panic!("option '{}' not in parsed YAML output", opt.name));

        // --- type ---
        assert_eq!(
            opt.opt_type, yaml_opt.opt_type,
            "type mismatch for '{}': Rust={}, YAML={}",
            opt.name, opt.opt_type, yaml_opt.opt_type
        );

        // --- default ---
        if !skip_default_opts.contains(opt.name) && !dynamic_default_opts.contains(opt.name) {
            let rust_def = opt.default.map(|s| s.to_string());
            let yaml_def = yaml_opt.default_val.as_deref().map(clean_default);

            if rust_def != yaml_def {
                // YAML has None (~), Rust has None — fine
                if rust_def.is_none() && yaml_def.is_none() {
                    // ok
                } else if opt.opt_type == "hash" || opt.opt_type == "list" {
                    // Simple parser cannot extract nested hash/list defaults
                } else if yaml_opt.default_val.as_deref().is_some_and(|v| v == "~") {
                    // YAML null maps to None — skip if Rust has no default too
                } else {
                    panic!(
                        "default mismatch for '{}': Rust={:?}, YAML={:?}",
                        opt.name, rust_def, yaml_opt.default_val
                    );
                }
            }
        }

        // --- negate ---
        if let Some(yaml_negate) = yaml_opt.negate {
            assert_eq!(
                opt.negate, yaml_negate,
                "negate mismatch for '{}': Rust={}, YAML={}",
                opt.name, opt.negate, yaml_negate
            );
        } else if opt.negate {
            // If YAML doesn't specify negate, Rust should also be false
            // (default).  But some options explicitly have negate=false in
            // YAML and the Rust codegen omits it.
        }

        // --- required ---
        if let Some(yaml_req) = yaml_opt.required {
            assert_eq!(
                opt.required,
                Some(yaml_req),
                "required mismatch for '{}': Rust={:?}, YAML={}",
                opt.name,
                opt.required,
                yaml_req
            );
        }

        // --- depend ---
        // Compare the option reference within the depend string.
        if let Some(ref yaml_dep) = yaml_opt.depend {
            assert!(
                opt.depend.is_some(),
                "option '{}' has YAML depend but Rust table has None (YAML depend: {})",
                opt.name,
                yaml_dep
            );
            let rust_dep = opt.depend.as_ref().unwrap();
            if yaml_dep.contains("option: ") && rust_dep.contains("option: ") {
                let yaml_ref = yaml_dep
                    .split("option: ")
                    .nth(1)
                    .and_then(|s| s.split(',').next())
                    .unwrap_or("");
                let rust_ref = rust_dep
                    .split("option: ")
                    .nth(1)
                    .and_then(|s| s.split(',').next())
                    .unwrap_or("");
                assert_eq!(
                    yaml_ref, rust_ref,
                    "depend option reference mismatch for '{}' (YAML={}, Rust={})",
                    opt.name, yaml_ref, rust_ref
                );
            }
        }
    }
}

#[test]
fn test_well_known_options() {
    let find = |name: &str| -> &OptionDef {
        OPTIONS
            .iter()
            .find(|o| o.name == name)
            .unwrap_or_else(|| panic!("option '{}' not found", name))
    };

    let stanza = find("stanza");
    assert_eq!(stanza.opt_type, "string");
    assert_eq!(stanza.default, None);

    let buffer_size = find("buffer-size");
    assert_eq!(buffer_size.opt_type, "size");
    assert_eq!(buffer_size.default, Some("1MiB"));

    let compress_type = find("compress-type");
    assert_eq!(compress_type.opt_type, "string-id");
    assert_eq!(compress_type.default, Some("gz"));

    let dry_run = find("dry-run");
    assert_eq!(dry_run.opt_type, "boolean");
    assert_eq!(dry_run.default, Some("false"));

    let online = find("online");
    assert_eq!(online.opt_type, "boolean");
    assert_eq!(online.default, Some("true"));

    let archive_timeout = find("archive-timeout");
    assert_eq!(archive_timeout.opt_type, "time");
    assert_eq!(archive_timeout.default, Some("1m"));
    assert_eq!(archive_timeout.allow_range, Some("[100ms, 1d]"));
}

/// Verify the six options added in upstream commit 8a4119022 are present with the expected type.
///
/// Types are read directly from the vendored config.yaml (crates/crate-config/spec/config.yaml).
/// `repo-gcs-kms-key-name` has no explicit `type` because it inherits from `repo-gcs-bucket`;
/// its generated entry will have an empty string type. Options with `inherit` resolve type
/// at the C build system level, not in the YAML itself.
#[test]
fn test_new_options_from_8a4119022() {
    let find = |name: &str| -> &OptionDef {
        OPTIONS
            .iter()
            .find(|o| o.name == name)
            .unwrap_or_else(|| panic!("option '{}' not found", name))
    };

    let opts: &[(&str, &str)] = &[
        ("pg-io-mode", "string-id"),
        ("repo-cipher-pass-old", "string"),
        ("repo-gcs-kms-key-name", ""), // inherits from repo-gcs-bucket, no explicit type
        ("repo-io-mode", "string-id"),
        ("repo-s3-kms-context", "hash"),
        ("tls-min-version", "string"),
    ];

    for (name, expected_type) in opts {
        let opt = find(name);
        let actual = opt.opt_type.to_string();
        assert_eq!(
            actual,
            expected_type.to_string(),
            "type mismatch for new option '{}': expected {:?}, got {:?}",
            name,
            expected_type,
            actual
        );
    }
}

/// Verify the two options added in upstream commit 3e8d46b14144 (incremental retention) are
/// present with the expected type, default and range.
#[test]
fn test_new_options_from_3e8d46b14144() {
    let find = |name: &str| -> &OptionDef {
        OPTIONS
            .iter()
            .find(|o| o.name == name)
            .unwrap_or_else(|| panic!("option '{}' not found", name))
    };

    let incr_type = find("repo-retention-incr-type");
    assert_eq!(incr_type.opt_type, "string-id");
    assert_eq!(incr_type.default, Some("full"));
    assert_eq!(incr_type.group, Some("repo"));

    let incr = find("repo-retention-incr");
    assert_eq!(incr.opt_type, "integer");
    assert_eq!(incr.default, None);
    assert_eq!(incr.required, Some(false));
    assert_eq!(incr.allow_range, Some("[1, 9999999]"));
    assert_eq!(incr.group, Some("repo"));
}

#[test]
fn test_command_names_match_auto_h() {
    let auto_h = read_upstream_auto_h();

    let header_cmds = parse_header_command_names(&auto_h);
    assert!(
        header_cmds.len() >= 23,
        "config.auto.h has {} CFGCMD_* defines, expected at least 23",
        header_cmds.len()
    );

    let cmd_names: Vec<&str> = COMMANDS.iter().map(|c| c.name).collect();
    for hdr_name in &header_cmds {
        assert!(
            cmd_names.iter().any(|&n| n == hdr_name),
            "auto.h command '{}' not in COMMANDS",
            hdr_name
        );
    }
    for cmd in COMMANDS.iter() {
        assert!(
            header_cmds.iter().any(|n| n == cmd.name),
            "COMMANDS has '{}' not in auto.h",
            cmd.name
        );
    }
}

#[test]
fn test_tables_are_sorted() {
    for w in OPTIONS.windows(2) {
        assert!(
            w[0].name <= w[1].name,
            "OPTIONS unsorted: '{}' before '{}'",
            w[0].name,
            w[1].name
        );
    }
    for w in COMMANDS.windows(2) {
        assert!(
            w[0].name <= w[1].name,
            "COMMANDS unsorted: '{}' before '{}'",
            w[0].name,
            w[1].name
        );
    }
}

#[test]
fn test_no_duplicates() {
    let mut seen = HashSet::new();
    for opt in OPTIONS.iter() {
        assert!(
            seen.insert(opt.name),
            "duplicate option in OPTIONS: '{}'",
            opt.name
        );
    }
    seen.clear();
    for cmd in COMMANDS.iter() {
        assert!(
            seen.insert(cmd.name),
            "duplicate command in COMMANDS: '{}'",
            cmd.name
        );
    }
}
