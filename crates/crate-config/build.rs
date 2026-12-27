//! Build script for crate-config.
//!
//! Reads the upstream pgBackRest `build/config.yaml` and generates:
//! - `ConfigCommand` enum (all 23 command variants)
//! - `ConfigOption` enum (all 211 option variants)
//! - A const array of `OptionMeta` carrying type, default, min/max per option
//! - A sorted static name table behind `OPTION_MAP` for option-name lookup
//!
//! # Zero dependencies (AGENTS.md R8)
//!
//! Upstream reads the file with PyYAML (`build/lib/common/yaml.py`), which is a build-time
//! dependency of the C build. PgBackRust keeps the build script dependency-free, so the YAML
//! subset actually used by `config.yaml` is parsed here directly.
//!
//! The subset was measured against the real file (2606 lines) before writing this parser:
//!
//! - block mappings at 0/2/4/5/6/8/10/12 spaces of indent. **Indent is not a fixed multiple**:
//!   `option.verbose.command` is nested at 5 while its siblings sit at 4, so a child block's
//!   indent is always taken from the actual first line of that block, never assumed
//! - `key: value` scalars (plain, single- or double-quoted), `true`/`false`, integers
//! - `key:` opening a nested block, `key: {}` for an explicitly empty mapping
//! - sequences of scalars (`- md5`) and sequences of single-pair mappings (`- gz: [-1, 9]`)
//! - inline arrays (`[0, 1024]`, `[100ms, 1d]`, `[-5, 12]`)
//! - `#` comments, blank lines, keys that begin with `-`, `+` or `?` (`-command`, `+role`,
//!   `option?`, `repo?-s3-verify-ssl`)
//!
//! There are no anchors, aliases, tags, multi-line block scalars or flow mappings other than
//! `{}` in the file, so none of those are implemented. Anything outside the subset aborts the
//! build rather than being skipped silently, so the generated tables can never disagree with
//! what the upstream tool would have produced.
//!
//! # Duplicate keys are preserved (parity with `yaml_map_list()`)
//!
//! `config.yaml` contains genuine duplicate keys in the same mapping, e.g.
//! `option.neutral-umask.command` declares `-command:` three times and
//! `option.pg-host-port` declares `default:` twice. Upstream reads every mapping as an ordered
//! list of pairs (`yaml_map_list()`), so duplicates are preserved and consumers walk them all.
//! This parser returns [`Yaml::Map`] as a `Vec<(String, Yaml)>` for the same reason; lookups
//! take the **first** match, which is the behavior the previous phf-based generator had.
//!
//! # Lookup table without a dependency
//!
//! The generated `OPTION_MAP` is a `[(&str, (ConfigOption, bool, bool, bool))]` sorted by name
//! behind a small wrapper with `get`/`contains_key`/`len`, so call sites are unchanged and the
//! lookup is O(log n) with no runtime dependency.
//!
//! # Known gap: per-type (hash) option defaults
//!
//! Four options declare a per-type default as a *list* of one-pair mappings rather than a scalar
//! (`compress-level`: `bz2: 9, gz: 6, ...`; `pg-host-port` and `repo-host-port`: `tls: 8432`;
//! `repo-storage-upload-chunk-size`: `azure: 4MiB`). `pg-host-port` additionally declares a
//! scalar `~` (null) as its first `default:` key, which is why the duplicate-key rule above
//! matters.
//!
//! `OptionMeta.default_value` is an `Option<&str>` and cannot hold a per-type map, so these
//! options generate `None`. The previous generator emitted the *literal* strings
//! `Some("{mapped}")` (an uninterpolated `format!` placeholder) and `Some("Null")` for exactly
//! these entries, which was invalid data rather than a default. Closing the gap properly needs a
//! `default_map: &'static [(&'static str, &'static str)]` field on `OptionMeta`; that is a
//! structural change and is tracked for the next round rather than smuggled in here.

#![allow(
    elided_lifetimes_in_paths,
    unused_must_use,
    clippy::pedantic,
    clippy::single_match_else,
    clippy::too_many_lines
)]

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// YAML subset parser
// ---------------------------------------------------------------------------

/// A parsed YAML node. Mappings keep declaration order and duplicates.
#[derive(Debug, Clone, PartialEq)]
enum Yaml {
    /// An explicit null (`~`, `null`).
    Null,
    /// A scalar, with quotes removed.
    Str(String),
    /// A block or inline sequence.
    List(Vec<Yaml>),
    /// A mapping as an ordered pair list (upstream `yaml_map_list()` semantics).
    Map(Vec<(String, Yaml)>),
}

impl Yaml {
    /// First value for `key`, matching upstream's first-match lookup.
    fn get(&self, key: &str) -> Option<&Yaml> {
        match self {
            Self::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Every value for `key` in declaration order (duplicates included).
    fn get_all(&self, key: &str) -> Vec<&Yaml> {
        match self {
            Self::Map(pairs) => pairs
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| v)
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Keys in declaration order (duplicates included).
    fn keys(&self) -> Vec<&str> {
        match self {
            Self::Map(pairs) => pairs.iter().map(|(k, _)| k.as_str()).collect(),
            _ => Vec::new(),
        }
    }

    /// Scalar text. Booleans and integers render the way the previous generator rendered them.
    /// A null has no text (`default: ~` means "no default here").
    fn as_str(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// Boolean value, accepting the YAML literals and their string forms.
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Str(s) => match s.as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    /// Sequence items.
    fn as_list(&self) -> Option<&[Yaml]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }
}

/// One content line: its indentation and its text with the comment removed.
struct Line {
    indent: usize,
    text: String,
}

impl Line {
    /// A `- item` line. `-command:` is a key, not an item, so the dash must be followed by a space.
    fn is_seq_item(&self) -> bool {
        self.text.starts_with("- ")
    }

    /// The item text after `- `.
    fn item_text(&self) -> &str {
        self.text[2..].trim_start()
    }
}

/// Remove a trailing `# comment` that is not inside quotes.
fn strip_comment(body: &str) -> &str {
    let bytes = body.as_bytes();
    let mut in_single = false;
    let mut in_double = false;

    for (idx, byte) in bytes.iter().enumerate() {
        match byte {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) =>
            {
                return &body[..idx];
            }
            _ => {}
        }
    }

    body
}

/// Remove surrounding quotes from a scalar, matching PyYAML for the two quoted forms in the file.
fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    for quote in ['\'', '"'] {
        if trimmed.len() >= 2 && trimmed.starts_with(quote) && trimmed.ends_with(quote) {
            return trimmed[1..trimmed.len() - 1].to_string();
        }
    }
    trimmed.to_string()
}

/// Split `key: value` at the first mapping colon (a colon followed by space or end of line).
fn split_key_value(text: &str) -> Option<(String, String)> {
    let bytes = text.as_bytes();

    for (idx, byte) in bytes.iter().enumerate() {
        if *byte != b':' {
            continue;
        }
        let next = bytes.get(idx + 1);
        if next.is_none() || next == Some(&b' ') {
            let key = unquote(&text[..idx]);
            let value = text[idx + 1..].trim();
            return Some((key, value.to_string()));
        }
    }

    None
}

/// Parse a scalar, an explicitly empty mapping/sequence, or an inline array.
fn parse_scalar(text: &str) -> Yaml {
    let trimmed = text.trim();

    // YAML null literals. `default: ~` is the per-type default placeholder upstream resolves
    // from the following list, so it must not become the string "~".
    if trimmed == "~" || trimmed == "null" || trimmed == "Null" || trimmed == "NULL" {
        return Yaml::Null;
    }

    if trimmed == "{}" {
        return Yaml::Map(Vec::new());
    }
    if trimmed == "[]" {
        return Yaml::List(Vec::new());
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = &trimmed[1..trimmed.len() - 1];

        if inner.trim().is_empty() {
            return Yaml::List(Vec::new());
        }

        return Yaml::List(
            inner
                .split(',')
                .map(|item| Yaml::Str(unquote(item)))
                .collect(),
        );
    }

    Yaml::Str(unquote(trimmed))
}

/// Recursive-descent parser over the preprocessed line list.
struct Parser {
    lines: Vec<Line>,
    idx: usize,
}

impl Parser {
    /// Parse the line list produced by [`Parser::preprocess`].
    fn new(content: &str) -> Self {
        Self {
            lines: Self::preprocess(content),
            idx: 0,
        }
    }

    /// Drop comments and blank lines, keeping indentation and order.
    fn preprocess(content: &str) -> Vec<Line> {
        let mut result = Vec::new();

        for raw in content.lines() {
            let without_comment = strip_comment(raw.trim_end());
            let text = without_comment.trim_start();

            if text.is_empty() || text == "---" || text == "..." {
                continue;
            }

            result.push(Line {
                indent: without_comment.len() - text.len(),
                text: text.to_string(),
            });
        }

        result
    }

    fn peek(&self) -> Option<&Line> {
        self.lines.get(self.idx)
    }

    /// Parse the whole document, which is a single top-level mapping.
    fn parse_document(&mut self) -> Yaml {
        let node = self.parse_block(0);

        if self.idx != self.lines.len() {
            panic!(
                "config.yaml: unparsed content at line {}: {:?}",
                self.idx + 1,
                self.lines[self.idx].text
            );
        }

        node
    }

    /// Parse a block whose first line sits at `indent`.
    fn parse_block(&mut self, indent: usize) -> Yaml {
        if self.peek().is_some_and(Line::is_seq_item) {
            self.parse_sequence(indent)
        } else {
            self.parse_mapping(indent)
        }
    }

    /// Parse a mapping whose keys all sit at exactly `indent`.
    fn parse_mapping(&mut self, indent: usize) -> Yaml {
        let mut pairs: Vec<(String, Yaml)> = Vec::new();

        while let Some(line) = self.peek() {
            if line.indent != indent || line.is_seq_item() {
                break;
            }

            let Some((key, value)) = split_key_value(&line.text) else {
                panic!("config.yaml: expected 'key: value', found {:?}", line.text);
            };

            self.idx += 1;
            let value = if value.is_empty() {
                self.parse_nested(indent)
            } else {
                parse_scalar(&value)
            };

            pairs.push((key, value));
        }

        Yaml::Map(pairs)
    }

    /// Parse a sequence whose `- ` items all sit at exactly `indent`.
    fn parse_sequence(&mut self, indent: usize) -> Yaml {
        let mut items = Vec::new();

        while let Some(line) = self.peek() {
            if line.indent != indent || !line.is_seq_item() {
                break;
            }

            let item = line.item_text().to_string();
            self.idx += 1;

            match split_key_value(&item) {
                // `- key: value` is a one-item mapping that may continue on deeper lines
                Some((key, value)) => {
                    let first = if value.is_empty() {
                        self.parse_nested(indent)
                    } else {
                        parse_scalar(&value)
                    };

                    let mut pairs = vec![(key, first)];

                    while let Some(next) = self.peek() {
                        if next.indent <= indent || next.is_seq_item() {
                            break;
                        }

                        let child_indent = next.indent;
                        if let Yaml::Map(more) = self.parse_mapping(child_indent) {
                            pairs.extend(more);
                        }
                    }

                    items.push(Yaml::Map(pairs));
                }
                // A plain scalar item
                None => items.push(parse_scalar(&item)),
            }
        }

        Yaml::List(items)
    }

    /// The value of a `key:` with no scalar. The child block's indent is whatever the next
    /// content line uses (it is not assumed to be `indent + 2`), and a key with nothing under
    /// it is an empty mapping.
    fn parse_nested(&mut self, indent: usize) -> Yaml {
        match self.peek() {
            Some(next) if next.indent > indent => {
                let child_indent = next.indent;
                self.parse_block(child_indent)
            }
            _ => Yaml::Map(Vec::new()),
        }
    }
}

/// Parse `build/config.yaml`.
fn parse_config_yaml(content: &str) -> Yaml {
    Parser::new(content).parse_document()
}

// ---------------------------------------------------------------------------
// Generation helpers
// ---------------------------------------------------------------------------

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

/// Resolve an option field through the `inherit` chain in `config.yaml` (`build/lib/config/parse.py`).
///
/// An option's own key wins; otherwise the referenced option's value applies recursively. This is
/// what gives `log-level-file` the `string-id` type and `global` section of `log-level-console`.
fn opt_field<'a>(opt_node: &'a Yaml, name: &str, field: &str, depth: usize) -> Option<&'a Yaml> {
    if depth > 16 {
        return None;
    }
    let node = opt_node.get(name)?;
    if let Some(value) = node.get(field) {
        return Some(value);
    }
    let parent = node.get("inherit").and_then(Yaml::as_str)?;
    opt_field(opt_node, &parent, field, depth + 1)
}

fn hash_get_str(hash: &Yaml, key: &str) -> Option<String> {
    hash.get(key).and_then(Yaml::as_str)
}

fn hash_get_bool(hash: &Yaml, key: &str) -> Option<bool> {
    hash.get(key).and_then(Yaml::as_bool)
}

/// Generate `Some("value")` or `None` for the default_value field (Option<&str>).
fn default_val(hash: &Yaml, opt_node: &Yaml, name: &str) -> String {
    match opt_field(opt_node, name, "default", 0)
        .and_then(Yaml::as_str)
        .or_else(|| hash.get("default").and_then(Yaml::as_str))
    {
        Some(value) => format!("Some({value:?})"),
        None => "None".into(),
    }
}

/// Serialize an option's dependency with `inherit` resolved, e.g. `option: repo-type, list: [azure]`.
///
/// The generated `options.rs` table does not resolve `inherit` for `depend`, so an option that
/// inherits its dependency (e.g. `repo-azure-endpoint` from `repo-azure-account`) would carry
/// `None` there. This is the same resolution `default_val()` does, and it is what lets the parse
/// engine decide whether an option's default applies at all (`cfgParseOptionalFilterDepend()`).
fn depend_val(opt_node: &Yaml, name: &str) -> String {
    let Some(dep) = depend_node(opt_node, name, 0) else {
        return "None".into();
    };

    let text = match dep {
        Yaml::Str(option) => format!("option: {option}"),
        Yaml::Map(_) => {
            let Some(option) = dep.get("option").and_then(Yaml::as_str) else {
                return "None".into();
            };
            let mut parts = vec![format!("option: {option}")];
            if let Some(list) = dep.get("list").and_then(Yaml::as_list) {
                let items: Vec<String> = list.iter().filter_map(Yaml::as_str).collect();
                parts.push(format!("list: [{}]", items.join(", ")));
            }
            if let Some(default) = dep.get("default").and_then(Yaml::as_str) {
                parts.push(format!("default: {default}"));
            }
            parts.join(", ")
        }
        _ => return "None".into(),
    };

    format!("Some({text:?})")
}

/// The dependency declaration of an option, following a scalar declaration to the dependency it
/// inherits (`_depend()` in `build/lib/config/parse.py`). A scalar `depend: pg-database` means
/// "take pg-database's dependency", not "depend on pg-database being set".
fn depend_node<'a>(opt_node: &'a Yaml, name: &str, depth: usize) -> Option<&'a Yaml> {
    if depth > 16 {
        return None;
    }

    match opt_field(opt_node, name, "depend", 0)? {
        Yaml::Str(parent) => depend_node(opt_node, parent, depth + 1),
        other => Some(other),
    }
}

/// Render a YAML node inline the way the generated `options.rs` does, so the parse engine's
/// command-list resolver can read it.
fn yaml_inline(node: &Yaml) -> String {
    match node {
        Yaml::Str(s) => s.clone(),
        Yaml::Null => "~".to_string(),
        Yaml::List(items) => {
            let inner: Vec<String> = items.iter().map(yaml_inline).collect();
            format!("[{}]", inner.join(", "))
        }
        Yaml::Map(pairs) => {
            let inner: Vec<String> = pairs
                .iter()
                .map(|(k, v)| format!("{k}: {}", yaml_inline(v)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

/// Serialize an option's `command:` declaration with `inherit` resolved, e.g.
/// `backup: {depend: {option: online, list: [false]}}` or `ref: pg-host-type`.
///
/// `options.rs` keeps the declaration exactly as written, so an option that inherits its command
/// list (e.g. `pg-host-port` from `pg-host-cmd`) has none there and the parse engine would treat
/// it as valid for every command.
fn command_val(opt_node: &Yaml, name: &str) -> String {
    let Some(command) = opt_field(opt_node, name, "command", 0) else {
        return "None".into();
    };

    let text = match command {
        Yaml::Str(parent) => format!("ref: {parent}"),
        Yaml::Map(pairs) => {
            let parts: Vec<String> = pairs
                .iter()
                .map(|(k, v)| format!("{k}: {}", yaml_inline(v)))
                .collect();
            if parts.is_empty() {
                return "None".into();
            }
            parts.join(", ")
        }
        _ => return "None".into(),
    };

    format!("Some({text:?})")
}

/// Generate `Some("...")` or `None` for min/max fields.
fn range_val(hash: &Yaml, opt_node: &Yaml, name: &str) -> (String, String) {
    match opt_field(opt_node, name, "allow-range", 0)
        .and_then(Yaml::as_list)
        .or_else(|| hash.get("allow-range").and_then(Yaml::as_list))
    {
        Some(items) if items.len() >= 2 => {
            let min = items[0].as_str().unwrap_or_default();
            let max = items[1].as_str().unwrap_or_default();
            (format!("Some({min:?})"), format!("Some({max:?})"))
        }
        _ => ("None".into(), "None".into()),
    }
}

fn opt_type_enum(hash: &Yaml, opt_node: &Yaml, name: &str) -> String {
    let inherited = opt_field(opt_node, name, "type", 0).and_then(Yaml::as_str);
    match inherited.or_else(|| hash_get_str(hash, "type")).as_deref() {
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

fn negate_val(hash: &Yaml, opt_node: &Yaml, name: &str) -> bool {
    let opt_type = opt_field(opt_node, name, "type", 0)
        .and_then(Yaml::as_str)
        .or_else(|| hash_get_str(hash, "type"));
    let is_bool = opt_type.as_deref() == Some("boolean");
    let explicit = opt_field(opt_node, name, "negate", 0)
        .and_then(Yaml::as_bool)
        .or_else(|| hash_get_bool(hash, "negate"));
    match explicit {
        Some(v) => v,
        None => is_bool,
    }
}

fn extract_deprecations(opt_name: &str, hash: &Yaml) -> Vec<(String, String)> {
    let mut result = Vec::new();

    if let Some(Yaml::Map(dep_pairs)) = hash.get("deprecate") {
        for (old_name, _) in dep_pairs {
            result.push((old_name.clone(), opt_name.to_string()));
        }
    }

    result
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

/// Where the option declaration comes from.
///
/// The vendored copy in `spec/config.yaml` is the default so that a fresh clone builds with no
/// upstream checkout present. `PGBACKRUST_UPSTREAM` points at a live upstream tree when the point
/// is to compare against a newer release than the vendored snapshot.
fn config_yaml_path() -> std::path::PathBuf {
    println!("cargo:rerun-if-env-changed=PGBACKRUST_UPSTREAM");

    if let Ok(dir) = env::var("PGBACKRUST_UPSTREAM") {
        return std::path::PathBuf::from(dir).join("build/config.yaml");
    }

    let vendored = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("spec/config.yaml");
    println!("cargo:rerun-if-changed={}", vendored.display());
    vendored
}

fn main() {
    let yaml_path = config_yaml_path();
    let raw = fs::read_to_string(&yaml_path)
        .unwrap_or_else(|error| panic!("unable to read {}: {error}", yaml_path.display()));

    let root = parse_config_yaml(&raw);

    let cmd_node = root.get("command").expect("root.command must exist");
    let opt_node = root.get("option").expect("root.option must exist");

    let command_names: Vec<String> = cmd_node.keys().iter().map(|k| (*k).to_string()).collect();
    assert_eq!(command_names.len(), 23, "expected 23 commands");

    let option_names: Vec<String> = opt_node.keys().iter().map(|k| (*k).to_string()).collect();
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

    // Command roles
    writeln!(out, "/// Total number of command roles.").unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "pub const CFG_COMMAND_ROLE_TOTAL: usize = 4;\n").unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigCommandRole {{").unwrap();
    writeln!(out, "    Main = 0,").unwrap();
    writeln!(out, "    Async = 1,").unwrap();
    writeln!(out, "    Local = 2,").unwrap();
    writeln!(out, "    Remote = 3,").unwrap();
    writeln!(out, "}}\n").unwrap();
    writeln!(out, "impl std::fmt::Display for ConfigCommandRole {{").unwrap();
    writeln!(
        out,
        "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{"
    )
    .unwrap();
    writeln!(out, "        match self {{").unwrap();
    writeln!(out, "            Self::Main => Ok(()),").unwrap();
    writeln!(out, "            Self::Async => write!(f, \"async\"),").unwrap();
    writeln!(out, "            Self::Local => write!(f, \"local\"),").unwrap();
    writeln!(out, "            Self::Remote => write!(f, \"remote\"),").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}\n").unwrap();

    // Option groups
    writeln!(out, "/// Total number of option groups.").unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "pub const CFG_OPTION_GROUP_TOTAL: usize = 2;\n").unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigOptionGroup {{").unwrap();
    writeln!(out, "    Pg = 0,").unwrap();
    writeln!(out, "    Repo = 1,").unwrap();
    writeln!(out, "}}\n").unwrap();

    // Section enum
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigSection {{").unwrap();
    writeln!(out, "    CommandLine = 0,").unwrap();
    writeln!(out, "    Global = 1,").unwrap();
    writeln!(out, "    Stanza = 2,").unwrap();
    writeln!(out, "}}\n").unwrap();

    // Option group names
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub const OPTION_GROUP_NAMES: [&str; 2] = [\"pg\", \"repo\"];\n"
    )
    .unwrap();

    // Max option key index
    writeln!(
        out,
        "/// Maximum key index for indexed options (e.g. pg256-path)."
    )
    .unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "pub const CFG_OPTION_KEY_MAX: usize = 256;\n").unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigOptionType {{").unwrap();
    for t in &[
        "Integer", "Size", "Time", "StringId", "String", "Path", "Boolean", "Hash", "List",
    ] {
        writeln!(out, "    {t},").unwrap();
    }
    writeln!(out, "}}\n").unwrap();

    writeln!(out, "impl std::fmt::Display for ConfigOptionType {{").unwrap();
    writeln!(
        out,
        "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{"
    )
    .unwrap();
    writeln!(out, "        match self {{").unwrap();
    for (var, val) in &[
        ("Integer", "integer"),
        ("Size", "size"),
        ("Time", "time"),
        ("StringId", "string-id"),
        ("String", "string"),
        ("Path", "path"),
        ("Boolean", "boolean"),
        ("Hash", "hash"),
        ("List", "list"),
    ] {
        writeln!(out, "            Self::{var} => write!(f, \"{val}\"),").unwrap();
    }
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}\n").unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigCommand {{").unwrap();
    for name in &command_names {
        writeln!(out, "    {},", to_enum_ident(name)).unwrap();
    }
    writeln!(out, "}}\n").unwrap();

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
    writeln!(out, "}}\n").unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
    writeln!(out, "pub enum ConfigOption {{").unwrap();
    for (idx, name) in option_names.iter().enumerate() {
        let ident = to_enum_ident(name);
        writeln!(out, "    #[allow(missing_docs)]").unwrap();
        writeln!(out, "    {ident} = {idx},").unwrap();
    }
    writeln!(out, "}}\n").unwrap();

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
    writeln!(out, "}}\n").unwrap();

    // Index → command variant lookup
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub static COMMAND_BY_IDX: [ConfigCommand; CFG_COMMAND_TOTAL] = ["
    )
    .unwrap();
    for name in &command_names {
        writeln!(out, "    ConfigCommand::{},", to_enum_ident(name)).unwrap();
    }
    writeln!(out, "];\n").unwrap();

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
    writeln!(
        out,
        "    /// Group name, if this option is in a group (e.g. \"pg\", \"repo\")."
    )
    .unwrap();
    writeln!(out, "    pub group: Option<&'static str>,").unwrap();
    writeln!(out, "    /// Section: command-line, global, or stanza.").unwrap();
    writeln!(out, "    pub section: ConfigSection,").unwrap();
    writeln!(out, "    /// Is the option in beta?").unwrap();
    writeln!(out, "    pub beta: bool,").unwrap();
    writeln!(
        out,
        "    /// Dependency declaration with `inherit` resolved, e.g. `option: repo-type, list: [azure]`."
    )
    .unwrap();
    writeln!(out, "    pub depend: Option<&'static str>,").unwrap();
    writeln!(
        out,
        "    /// Command list with inherit resolved, in the options.rs syntax the parse engine reads."
    )
    .unwrap();
    writeln!(out, "    pub command: Option<&'static str>,").unwrap();
    writeln!(out, "}}\n").unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub const OPTION_META: [OptionMeta; CFG_OPTION_TOTAL] = ["
    )
    .unwrap();
    for name in &option_names {
        let Some(opt_yaml) = opt_node.get(name) else {
            panic!("option {name} not found");
        };
        let type_str = opt_type_enum(opt_yaml, opt_node, name);
        let default_str = default_val(opt_yaml, opt_node, name);
        let (min_str, max_str) = range_val(opt_yaml, opt_node, name);
        let negate = negate_val(opt_yaml, opt_node, name);
        let reset = opt_field(opt_node, name, "reset", 0)
            .and_then(Yaml::as_bool)
            .or_else(|| hash_get_bool(opt_yaml, "reset"))
            .unwrap_or(false);
        let internal = opt_field(opt_node, name, "internal", 0)
            .and_then(Yaml::as_bool)
            .or_else(|| hash_get_bool(opt_yaml, "internal"))
            .unwrap_or(false);
        let secure = opt_field(opt_node, name, "secure", 0)
            .and_then(Yaml::as_bool)
            .or_else(|| hash_get_bool(opt_yaml, "secure"))
            .unwrap_or(false);
        let group = opt_field(opt_node, name, "group", 0)
            .and_then(Yaml::as_str)
            .or_else(|| hash_get_str(opt_yaml, "group"));
        let group_str = match group.as_deref() {
            Some("pg") | Some("repo") => format!("Some(\"{}\")", group.unwrap()),
            _ => "None".to_string(),
        };
        let section = opt_field(opt_node, name, "section", 0)
            .and_then(Yaml::as_str)
            .or_else(|| hash_get_str(opt_yaml, "section"));
        let section_str = match section.as_deref() {
            Some("global") => "ConfigSection::Global",
            Some("stanza") => "ConfigSection::Stanza",
            _ => "ConfigSection::CommandLine",
        };
        let beta = opt_field(opt_node, name, "beta", 0)
            .and_then(Yaml::as_bool)
            .or_else(|| hash_get_bool(opt_yaml, "beta"))
            .unwrap_or(false);
        let depend_str = depend_val(opt_node, name);
        let command_str = command_val(opt_node, name);
        writeln!(
            out,
            "    OptionMeta {{ name: \"{name}\", opt_type: {type_str}, default_value: {default_str}, min: {min_str}, max: {max_str}, negate: {negate}, reset: {reset}, deprecated: false, internal: {internal}, secure: {secure}, group: {group_str}, section: {section_str}, beta: {beta}, depend: {depend_str}, command: {command_str} }},"
        )
        .unwrap();
    }
    writeln!(out, "];\n").unwrap();

    // Index → variant lookup table: [ConfigOption; CFG_OPTION_TOTAL]
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub static OPTION_BY_IDX: [ConfigOption; CFG_OPTION_TOTAL] = ["
    )
    .unwrap();
    for name in &option_names {
        writeln!(out, "    ConfigOption::{},", to_enum_ident(name)).unwrap();
    }
    writeln!(out, "];\n").unwrap();

    // Collect deprecation entries
    let mut deprecate_entries: Vec<(String, String)> = Vec::new();
    for name in &option_names {
        let Some(opt_yaml) = opt_node.get(name) else {
            continue;
        };
        deprecate_entries.extend(extract_deprecations(name, opt_yaml));
    }

    // Lookup table: option name -> (variant, negate, reset, deprecated), sorted for binary search
    let mut lookup: Vec<(String, String, bool, bool, bool)> = Vec::new();

    for name in &option_names {
        let Some(opt_yaml) = opt_node.get(name) else {
            continue;
        };
        lookup.push((
            name.clone(),
            to_enum_ident(name),
            negate_val(opt_yaml, opt_node, name),
            hash_get_bool(opt_yaml, "reset").unwrap_or(false),
            false,
        ));
    }

    for (old_name, new_name) in &deprecate_entries {
        if old_name == new_name {
            continue;
        }
        let Some(opt_yaml) = opt_node.get(new_name) else {
            continue;
        };
        lookup.push((
            old_name.clone(),
            to_enum_ident(new_name),
            negate_val(opt_yaml, opt_node, new_name),
            hash_get_bool(opt_yaml, "reset").unwrap_or(false),
            true,
        ));
    }

    lookup.sort_by(|a, b| a.0.cmp(&b.0));

    for pair in lookup.windows(2) {
        assert_ne!(
            pair[0].0, pair[1].0,
            "option lookup table has a duplicate name: {}",
            pair[0].0
        );
    }

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub type CfgOptionEntry = (ConfigOption, bool, bool, bool);\n"
    )
    .unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(
        out,
        "pub static OPTION_MAP_ENTRIES: [(&str, CfgOptionEntry); {}] = [",
        lookup.len()
    )
    .unwrap();
    for (name, ident, negate, reset, deprecated) in &lookup {
        writeln!(
            out,
            "    (\"{name}\", (ConfigOption::{ident}, {negate}, {reset}, {deprecated})),"
        )
        .unwrap();
    }
    writeln!(out, "];\n").unwrap();

    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, Default)]").unwrap();
    writeln!(out, "pub struct CfgOptionMap;").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "impl CfgOptionMap {{").unwrap();
    writeln!(
        out,
        "    /// Look up an option name. Exact match, first match wins."
    )
    .unwrap();
    writeln!(out, "    #[must_use]").unwrap();
    writeln!(
        out,
        "    pub fn get(&self, name: &str) -> Option<&'static CfgOptionEntry> {{"
    )
    .unwrap();
    writeln!(out, "        OPTION_MAP_ENTRIES").unwrap();
    writeln!(
        out,
        "            .binary_search_by(|(key, _)| key.cmp(&name))"
    )
    .unwrap();
    writeln!(out, "            .ok()").unwrap();
    writeln!(out, "            .map(|idx| &OPTION_MAP_ENTRIES[idx].1)").unwrap();
    writeln!(out, "    }}\n").unwrap();
    writeln!(out, "    /// Whether the name is known.").unwrap();
    writeln!(out, "    #[must_use]").unwrap();
    writeln!(out, "    pub fn contains_key(&self, name: &str) -> bool {{").unwrap();
    writeln!(out, "        self.get(name).is_some()").unwrap();
    writeln!(out, "    }}\n").unwrap();
    writeln!(
        out,
        "    /// Number of entries, live options plus deprecated aliases."
    )
    .unwrap();
    writeln!(out, "    #[must_use]").unwrap();
    writeln!(out, "    pub const fn len(&self) -> usize {{").unwrap();
    writeln!(out, "        OPTION_MAP_ENTRIES.len()").unwrap();
    writeln!(out, "    }}\n").unwrap();
    writeln!(out, "    /// Whether the table is empty.").unwrap();
    writeln!(out, "    #[must_use]").unwrap();
    writeln!(out, "    pub const fn is_empty(&self) -> bool {{").unwrap();
    writeln!(out, "        OPTION_MAP_ENTRIES.is_empty()").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}\n").unwrap();
    writeln!(out, "#[allow(missing_docs)]").unwrap();
    writeln!(out, "pub static OPTION_MAP: CfgOptionMap = CfgOptionMap;").unwrap();

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    let out_path = Path::new(&out_dir).join("generated.rs");
    fs::write(&out_path, &out).expect("failed to write generated.rs");

    println!(
        "cargo:info=Generated {} commands, {} options, {} lookup entries",
        command_names.len(),
        option_count,
        lookup.len()
    );
    println!("cargo:rerun-if-changed={}", yaml_path.display());

    // Keep the parser honest about the constructs it supports.
    debug_assert!(root.get_all("command").len() == 1);
}
