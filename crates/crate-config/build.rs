//! Build script for crate-config.
//!
//! Reads the upstream pgBackRest `build/config.yaml` and generates:
//! - `ConfigCommand` enum (all 22 command variants)
//! - `ConfigOption` enum (all ~202 option variants)
//! - A const array of `OptionMeta` carrying type, default, min/max per option
//! - A `phf_map!` for O(1) option-name → (enum_index, negate, reset, deprecated) lookup

#![allow(
    elided_lifetimes_in_paths,
    unused_must_use,
    clippy::pedantic,
    clippy::single_match_else
)]

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn to_enum_ident(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                Some(ch) => ch.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

fn yaml_as_str(val: &yaml_rust2::Yaml) -> String {
    match val {
        yaml_rust2::Yaml::Real(s) | yaml_rust2::Yaml::String(s) => s.clone(),
        yaml_rust2::Yaml::Integer(i) => i.to_string(),
        yaml_rust2::Yaml::Boolean(b) => b.to_string(),
        yaml_rust2::Yaml::Null => String::new(),
        _ => format!("{val:?}"),
    }
}

fn yaml_bool(val: &yaml_rust2::Yaml) -> Option<bool> {
    match val {
        yaml_rust2::Yaml::Boolean(b) => Some(*b),
        yaml_rust2::Yaml::String(s) => match s.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn hash_get_str(hash: &yaml_rust2::Yaml, key: &str) -> Option<String> {
    let yk = yaml_rust2::Yaml::String(key.into());
    hash.as_hash().and_then(|h| h.get(&yk)).map(yaml_as_str)
}

fn hash_get_bool(hash: &yaml_rust2::Yaml, key: &str) -> Option<bool> {
    let yk = yaml_rust2::Yaml::String(key.into());
    hash.as_hash().and_then(|h| h.get(&yk)).and_then(yaml_bool)
}

fn hash_get<'a>(hash: &'a yaml_rust2::Yaml, key: &str) -> Option<&'a yaml_rust2::Yaml> {
    let yk = yaml_rust2::Yaml::String(key.into());
    hash.as_hash().and_then(|h| h.get(&yk))
}

/// Generate `Some("value")` or `None` for the default_value field (Option<&str>).
fn default_val(hash: &yaml_rust2::Yaml) -> String {
    match hash_get(hash, "default") {
        Some(yaml_rust2::Yaml::String(s)) => format!("Some({s:?})"),
        Some(yaml_rust2::Yaml::Boolean(b)) => {
            format!("Some({:?})", if *b { "true" } else { "false" })
        }
        Some(yaml_rust2::Yaml::Integer(i)) => {
            format!("Some({:?})", i.to_string())
        }
        Some(yaml_rust2::Yaml::Real(r)) => format!("Some({r:?})"),
        Some(yaml_rust2::Yaml::Array(_) | yaml_rust2::Yaml::Hash(_)) => "Some(\"{mapped}\")".into(),
        Some(other) => format!("Some(\"{other:?}\")"),
        None => "None".into(),
    }
}

/// Generate `Some("...")` or `None` for min/max fields.
fn range_val(hash: &yaml_rust2::Yaml) -> (String, String) {
    match hash_get(hash, "allow-range") {
        Some(yaml_rust2::Yaml::Array(arr)) if arr.len() >= 2 => {
            let min = format!("{:?}", yaml_as_str(&arr[0]));
            let max = format!("{:?}", yaml_as_str(&arr[1]));
            (format!("Some({min})"), format!("Some({max})"))
        }
        Some(yaml_rust2::Yaml::Hash(_)) => ("None".into(), "None".into()),
        _ => ("None".into(), "None".into()),
    }
}

fn opt_type_enum(hash: &yaml_rust2::Yaml) -> String {
    match hash_get_str(hash, "type").as_deref() {
        Some("boolean") => "ConfigOptionType::Boolean",
        Some("string") => "ConfigOptionType::String",
        Some("string-id") => "ConfigOptionType::StringId",
        Some("integer") => "ConfigOptionType::Integer",
        Some("size") => "ConfigOptionType::Size",
        Some("time") => "ConfigOptionType::Time",
        Some("path") => "ConfigOptionType::Path",
        Some("hash") => "ConfigOptionType::Hash",
        Some("list") => "ConfigOptionType::List",
        _ => "ConfigOptionType::String",
    }
    .into()
}

fn negate_val(hash: &yaml_rust2::Yaml) -> bool {
    let is_bool = hash_get_str(hash, "type").as_deref() == Some("boolean");
    match hash_get_bool(hash, "negate") {
        Some(v) => v,
        None => is_bool,
    }
}

fn extract_deprecations(opt_name: &str, hash: &yaml_rust2::Yaml) -> Vec<(String, String)> {
    let mut result = Vec::new();
    if let Some(yaml_rust2::Yaml::Hash(dep_map)) = hash_get(hash, "deprecate") {
        for (k, _v) in dep_map {
            result.push((yaml_as_str(k), opt_name.to_string()));
        }
    }
    result
}

fn preprocess_duplicate_keys(text: &str) -> String {
    let mut result = String::new();
    let mut seen: Vec<std::collections::HashMap<String, u32>> = Vec::new();
    let mut indent_stack: Vec<usize> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            result.push_str(line);
            result.push('\n');
            continue;
        }
        let indent = line.len() - trimmed.len();
        while let Some(&last_indent) = indent_stack.last() {
            if last_indent > indent {
                indent_stack.pop();
                seen.pop();
            } else {
                break;
            }
        }
        if let Some(colon_pos) = trimmed.find(':') {
            let key_part = &trimmed[..colon_pos].trim_end();
            let key = key_part.trim_start_matches('-').trim();
            if indent_stack.last() != Some(&indent) {
                indent_stack.push(indent);
                seen.push(std::collections::HashMap::new());
            }
            if let Some(current_map) = seen.last_mut() {
                let count = current_map.entry(key.to_string()).or_insert(0);
                if *count > 0 {
                    let prefix = if key_part.starts_with('-') { "-" } else { "" };
                    let new_line = format!(
                        "{}{}{}-dupe{}{}",
                        " ".repeat(indent),
                        prefix,
                        key,
                        count,
                        &trimmed[colon_pos..]
                    );
                    result.push_str(&new_line);
                    result.push('\n');
                } else {
                    result.push_str(line);
                    result.push('\n');
                }
                *count += 1;
                continue;
            }
        }
        indent_stack.push(indent);
        seen.push(std::collections::HashMap::new());
        result.push_str(line);
        result.push('\n');
    }
    result
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn upstream_path() -> std::path::PathBuf {
    env::var("PGBACKRUST_UPSTREAM")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/root/pgbackrest"))
}

fn main() {
    let upstream = upstream_path();
    let yaml_path = upstream.join("build/config.yaml");
    let raw = fs::read_to_string(yaml_path).expect("failed to read upstream config.yaml");
    let yaml_content = preprocess_duplicate_keys(&raw);

    let docs =
        yaml_rust2::YamlLoader::load_from_str(&yaml_content).expect("failed to parse config.yaml");
    let doc = &docs[0];
    let root = doc.as_hash().expect("root must be a hash");

    let cmd_node = root
        .get(&yaml_rust2::Yaml::String("command".into()))
        .expect("root.command must exist");
    let cmd_hash = cmd_node.as_hash().expect("root.command must be a hash");

    let opt_node = root
        .get(&yaml_rust2::Yaml::String("option".into()))
        .expect("root.option must exist");
    let opt_hash = opt_node.as_hash().expect("root.option must be a hash");

    let command_names: Vec<String> = cmd_hash.keys().map(yaml_as_str).collect();
    assert_eq!(command_names.len(), 22, "expected 22 commands");

    let option_names: Vec<String> = opt_hash.keys().map(yaml_as_str).collect();
    let option_count = option_names.len();

    let mut out = String::new();

    writeln!(
        out,
        "// Automatically generated by build.rs from upstream build/config.yaml."
    )
    .unwrap();
    writeln!(out, "// Do not edit by hand.\n").unwrap();

    writeln!(out, "/// Total number of commands.").unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub const CFG_COMMAND_TOTAL: usize = {};\n",
        command_names.len()
    )
    .unwrap();
    writeln!(out, "/// Total number of options.").unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub const CFG_OPTION_TOTAL: usize = {};\n",
        option_count
    )
    .unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigOptionType {{").unwrap();
    for t in &[
        "Integer", "Size", "Time", "StringId", "String", "Path", "Boolean", "Hash", "List",
    ] {
        writeln!(out, "    {t},").unwrap();
    }
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "impl std::fmt::Display for ConfigOptionType {{").unwrap();

    let display_lines = [
        ("Integer", "integer"),
        ("Size", "size"),
        ("Time", "time"),
        ("StringId", "string-id"),
        ("String", "string"),
        ("Path", "path"),
        ("Boolean", "boolean"),
        ("Hash", "hash"),
        ("List", "list"),
    ];
    writeln!(
        out,
        "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{"
    )
    .unwrap();
    writeln!(out, "        match self {{").unwrap();
    for (var, val) in &display_lines {
        writeln!(out, "            Self::{var} => write!(f, \"{val}\"),").unwrap();
    }
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigCommand {{").unwrap();
    for name in &command_names {
        writeln!(out, "    {},", to_enum_ident(name)).unwrap();
    }
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "impl std::fmt::Display for ConfigCommand {{").unwrap();
    writeln!(
        out,
        "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{"
    )
    .unwrap();
    writeln!(out, "        match self {{").unwrap();
    for name in &command_names {
        writeln!(
            out,
            "            Self::{} => write!(f, \"{name}\"),",
            to_enum_ident(name)
        )
        .unwrap();
    }
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigOption {{").unwrap();
    for (idx, name) in option_names.iter().enumerate() {
        let ident = to_enum_ident(name);
        writeln!(out, "    #[allow(missing_docs)]").unwrap();
        writeln!(out, "    {ident} = {idx},").unwrap();
    }
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "impl std::fmt::Display for ConfigOption {{").unwrap();
    writeln!(
        out,
        "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{"
    )
    .unwrap();
    writeln!(out, "        match self {{").unwrap();
    for name in &option_names {
        writeln!(
            out,
            "            Self::{} => write!(f, \"{name}\"),",
            to_enum_ident(name)
        )
        .unwrap();
    }
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]").unwrap();
    writeln!(out, "pub struct OptionMeta {{").unwrap();
    writeln!(out, "    pub name: &'static str,").unwrap();
    writeln!(out, "    pub opt_type: ConfigOptionType,").unwrap();
    writeln!(out, "    pub default_value: Option<&'static str>,").unwrap();
    writeln!(out, "    pub min: Option<&'static str>,").unwrap();
    writeln!(out, "    pub max: Option<&'static str>,").unwrap();
    writeln!(out, "    pub negate: bool,").unwrap();
    writeln!(out, "    pub reset: bool,").unwrap();
    writeln!(out, "    pub deprecated: bool,").unwrap();
    writeln!(out, "    pub internal: bool,").unwrap();
    writeln!(out, "    pub secure: bool,").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub const OPTION_META: [OptionMeta; CFG_OPTION_TOTAL] = ["
    )
    .unwrap();
    for name in &option_names {
        let Some(opt_yaml) = opt_hash.get(&yaml_rust2::Yaml::String(name.clone())) else {
            panic!("option {name} not found");
        };
        let type_str = opt_type_enum(opt_yaml);
        let default_str = default_val(opt_yaml);
        let (min_str, max_str) = range_val(opt_yaml);
        let negate = negate_val(opt_yaml);
        let reset = hash_get_bool(opt_yaml, "reset").unwrap_or(false);
        let internal = hash_get_bool(opt_yaml, "internal").unwrap_or(false);
        let secure = hash_get_bool(opt_yaml, "secure").unwrap_or(false);
        writeln!(
            out,
            "    OptionMeta {{ name: \"{name}\", opt_type: {type_str}, default_value: {default_str}, min: {min_str}, max: {max_str}, negate: {negate}, reset: {reset}, deprecated: false, internal: {internal}, secure: {secure} }},"
        ).unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();

    // Collect deprecation entries
    let mut deprecate_entries: Vec<(String, String)> = Vec::new();
    for name in &option_names {
        let Some(opt_yaml) = opt_hash.get(&yaml_rust2::Yaml::String(name.clone())) else {
            continue;
        };
        deprecate_entries.extend(extract_deprecations(name, opt_yaml));
    }

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub static OPTION_MAP: phf::Map<&'static str, (ConfigOption, bool, bool, bool)> = "
    )
    .unwrap();
    writeln!(out, "    phf::phf_map! {{").unwrap();
    for name in option_names.iter() {
        let ident = to_enum_ident(name);
        let Some(opt_yaml) = opt_hash.get(&yaml_rust2::Yaml::String(name.clone())) else {
            continue;
        };
        let negate = negate_val(opt_yaml);
        let reset = hash_get_bool(opt_yaml, "reset").unwrap_or(false);
        writeln!(
            out,
            "        \"{name}\" => (ConfigOption::{ident}, {negate}, {reset}, false),"
        )
        .unwrap();
    }
    for (old_name, new_name) in &deprecate_entries {
        if old_name == new_name {
            continue;
        }
        let ident = to_enum_ident(new_name);
        let Some(opt_yaml) = opt_hash.get(&yaml_rust2::Yaml::String(new_name.clone())) else {
            continue;
        };
        let negate = negate_val(opt_yaml);
        let reset = hash_get_bool(opt_yaml, "reset").unwrap_or(false);
        writeln!(
            out,
            "        \"{old_name}\" => (ConfigOption::{ident}, {negate}, {reset}, true),"
        )
        .unwrap();
    }
    writeln!(out, "    }};").unwrap();

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    let out_path = Path::new(&out_dir).join("generated.rs");
    fs::write(&out_path, &out).expect("failed to write generated.rs");

    println!(
        "cargo:info=Generated {} commands, {} options",
        command_names.len(),
        option_count
    );
    println!(
        "cargo:info=Generated {} deprecation entries",
        deprecate_entries.len()
    );
    println!(
        "cargo:rerun-if-changed={}",
        upstream.join("build/config.yaml").display()
    );
}
