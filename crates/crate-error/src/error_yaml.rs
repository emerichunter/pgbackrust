//! Parser for the pgBackRest error catalogue (`build/error.yaml`).
//!
//! This is the input to the generated error-code table. It reads the YAML subset upstream's file
//! actually uses: block mappings with one nesting level, `#` comments (whole-line or trailing),
//! blank lines and document markers. Implicit typing is disabled, so every scalar stays text and the
//! caller converts it, matching `build/lib/common/yaml.py`.
//!
//! The module lives in `src/` so the library and the integration tests compile it, and `build.rs`
//! pulls the same source in as `mod error_yaml;` so the build and the tests can never disagree about
//! what a valid catalogue is.

/// Error codes an error may use (`CODE_MIN`/`CODE_MAX` in `build/lib/error/parse.py`).
pub const CODE_MIN: i32 = 25;
/// Error codes an error may use (`CODE_MIN`/`CODE_MAX` in `build/lib/error/parse.py`).
pub const CODE_MAX: i32 = 125;

/// One error definition parsed from the catalogue. Mirrors `BldErrError` in the upstream build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BldErrError {
    /// The yaml key, e.g. `file-open`; this is what upstream `errorTypeName()` returns.
    pub name: String,
    /// The numeric error code, copied verbatim from the yaml.
    pub code: i32,
    /// Whether the error is fatal (`fatal: true` in the yaml).
    pub fatal: bool,
}

/// Parse the catalogue into its ordered entries.
///
/// Declaration order is preserved: the upstream generated array is indexed by nothing but position,
/// so the order here is the order of [`crate::ERROR_TYPE_LIST`].
///
/// # Errors
/// A `String` describing the first malformed construct, formatted the way the upstream build tool
/// would report it (the caller prefixes `unable to execute build: `).
pub fn parse_error_yaml(content: &str, path: &str) -> Result<Vec<BldErrError>, String> {
    let item_list = items(content, path)?;
    let mut result: Vec<BldErrError> = Vec::new();
    let mut idx = 0;

    while idx < item_list.len() {
        let item = &item_list[idx];

        if item.indent != 0 {
            return Err(format!(
                "'{path}': unexpected indentation at '{}'",
                item.key
            ));
        }

        if let Some(seen) = result.iter().find(|entry| entry.name == item.key) {
            return Err(format!("'{path}' has duplicate key '{}'", seen.name));
        }

        // Collect the detail items of this entry: everything indented deeper than the entry key.
        let mut code: Option<String> = None;
        let mut fatal: Option<String> = None;
        idx += 1;

        while idx < item_list.len() && item_list[idx].indent > item.indent {
            let detail = &item_list[idx];

            match detail.key {
                "code" => {
                    check_unused(&code, detail.key, path)?;
                    code = Some(detail.value.to_string());
                }
                "fatal" => {
                    check_unused(&fatal, detail.key, path)?;
                    fatal = Some(detail.value.to_string());
                }
                _ => {
                    return Err(format!(
                        "'{path}': unknown error definition '{}'",
                        detail.key
                    ));
                }
            }

            idx += 1;
        }

        if !item.value.is_empty() {
            // A scalar on the entry itself is the code (`name: 26`).
            check_unused(&code, "code", path)?;
            code = Some(item.value.to_string());
        }

        result.push(finish_entry(item.key, code, fatal)?);
    }

    if result.is_empty() {
        return Err(format!("'{path}' does not declare any errors"));
    }

    check_errors(&result)?;

    Ok(result)
}

/// One yaml key/value pair with its indentation, in file order.
struct Item<'a> {
    indent: usize,
    key: &'a str,
    value: &'a str,
}

/// Extract the `key: value` pairs of the block mapping, skipping comments and blank lines.
fn items<'a>(content: &'a str, path: &str) -> Result<Vec<Item<'a>>, String> {
    let mut result = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        if let Some((key, value, indent)) = split_key_value(line, idx + 1, path)? {
            result.push(Item { indent, key, value });
        }
    }

    Ok(result)
}

/// A `key: value` line split into its halves, with comments and quotes removed.
///
/// Returns `Ok(None)` for a blank line, a whole-line comment (indented or not), or a document
/// marker. A line that becomes empty once its trailing comment is stripped is also skipped, so a
/// comment after a bare key never invents a pair. A non-empty content line without a colon is a
/// hard error, naming the file and line, so a generated table can never silently omit an entry.
fn split_key_value<'a>(
    line: &'a str,
    line_no: usize,
    path: &str,
) -> Result<Option<(&'a str, &'a str, usize)>, String> {
    let trimmed = line.trim_end();

    // Indentation is measured on the raw line, before the comment is stripped: it defines the block
    // structure that groups an entry with its `code:`/`fatal:` detail lines.
    let indent = trimmed.len() - trimmed.trim_start().len();
    let body = trimmed.trim_start();

    // A blank line, a comment line, or a document marker carries no content.
    if body.is_empty() || body.starts_with('#') || body == "---" || body == "..." {
        return Ok(None);
    }

    // A `#` only starts a comment when it is outside quotes and preceded by whitespace.
    let content = strip_comment(body).trim();
    if content.is_empty() {
        return Ok(None);
    }

    let Some((key, value)) = content.split_once(':') else {
        return Err(format!(
            "'{path}' line {line_no}: expected a key, found '{content}'"
        ));
    };

    Ok(Some((unquote(key.trim()), unquote(value.trim()), indent)))
}

/// Remove a trailing `# comment` that is not inside quotes.
fn strip_comment(body: &str) -> &str {
    let bytes = body.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut idx = 0;

    while idx < bytes.len() {
        match bytes[idx] {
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

        idx += 1;
    }

    body
}

/// Strip one pair of matching single or double quotes, if present.
fn unquote(value: &str) -> &str {
    for quote in ['\'', '"'] {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            return &value[1..value.len() - 1];
        }
    }

    value
}

/// Upstream `yaml_map_dict()` rejects a duplicate key with "'{path}' has duplicate key '{key}'".
fn check_unused(existing: &Option<String>, key: &str, path: &str) -> Result<(), String> {
    if existing.is_some() {
        return Err(format!("'{path}' has duplicate key '{key}'"));
    }

    Ok(())
}

/// Turn the parsed detail of one entry into a [`BldErrError`], applying `_code_parse()` semantics.
fn finish_entry(
    name: &str,
    code: Option<String>,
    fatal: Option<String>,
) -> Result<BldErrError, String> {
    let Some(code) = code else {
        return Err(format!("error '{name}' requires a code"));
    };

    let parsed = code
        .parse::<i32>()
        .map_err(|_| format!("error '{name}' code '{code}' is not an integer"))?;

    if !(CODE_MIN..=CODE_MAX).contains(&parsed) {
        return Err(format!(
            "error '{name}' code must be >= {CODE_MIN} and <= {CODE_MAX}"
        ));
    }

    let fatal = match fatal.as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(value) => {
            return Err(format!(
                "invalid boolean '{value}' for error '{name}' fatal"
            ));
        }
    };

    Ok(BldErrError {
        name: name.to_string(),
        code: parsed,
        fatal,
    })
}

/// Post-parse invariants. A duplicate code or name cannot be represented by the upstream lookup
/// functions without losing an error type, so it must fail the build.
fn check_errors(error_list: &[BldErrError]) -> Result<(), String> {
    for (idx, entry) in error_list.iter().enumerate() {
        for other in &error_list[idx + 1..] {
            if entry.code == other.code {
                return Err(format!(
                    "error '{}' and '{}' have the same code {}",
                    entry.name, other.name, entry.code
                ));
            }

            if entry.name == other.name {
                return Err(format!("error '{}' is declared twice", entry.name));
            }
        }
    }

    Ok(())
}
