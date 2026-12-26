//! INI Handler — port of pgBackRest `src/common/ini.c` and `ini.h`.
#![allow(clippy::needless_range_loop, clippy::manual_find)]
//!
//! PgBackRest config files use a simple INI-like format with sections,
//! key=value pairs, `#` comments, and blank-line skipping.
//!
//! ## Two modes
//!
//! **Non-strict** (default, used for config files): lines are trimmed,
//! values are plain strings, comments start with `#`.
//!
//! **Strict** (used for info files): lines are NOT trimmed, values must be
//! valid JSON, and if a value fails JSON validation the parser extends the
//! key to the next `=` separator and retries.

use crate_error::{Error, Result, error_type};
use crate_types::String;

// ── Data model ─────────────────────────────────────────────────────

/// A single key-value pair from a parsed INI file.
#[derive(Clone, Debug)]
pub struct IniValue {
    /// Section name.
    pub section: String,
    /// Key name.
    pub key: String,
    /// Value.
    pub value: String,
}

/// A parsed INI file. Sections and keys preserve insertion order.
#[derive(Debug)]
pub struct Ini {
    sections: Vec<Section>,
}

#[derive(Debug)]
struct Section {
    name: String,
    entries: Vec<Entry>,
}

#[derive(Debug)]
struct Entry {
    key: String,
    values: Vec<String>,
}

/// Create a new empty Ini.
#[must_use]
pub fn ini_new() -> Ini {
    Ini {
        sections: Vec::new(),
    }
}

// ── Parsing ────────────────────────────────────────────────────────

/// Parse INI content. When `strict` is true, values must be valid JSON
/// and lines are not trimmed.
pub fn ini_parse(content: &[u8], strict: bool) -> Result<Ini> {
    let mut ini = Ini {
        sections: Vec::new(),
    };
    let mut pos: usize = 0;
    let mut line_idx: u32 = 0;

    while pos < content.len() {
        let line_start = pos;
        while pos < content.len() && content[pos] != b'\n' {
            pos += 1;
        }
        let line_end = pos;
        if pos < content.len() && content[pos] == b'\n' {
            pos += 1;
        }

        line_idx += 1;

        let mut line = String::from_bytes(&content[line_start..line_end]);

        if !strict {
            line.trim();
        }

        if line.size() == 0 {
            continue;
        }

        if !strict && line.bytes()[0] == b'#' {
            continue;
        }

        let line_bytes = line.bytes();

        if line_bytes[0] == b'[' && (!strict || line_bytes[line_bytes.len() - 1] == b']') {
            if !strict && line_bytes[line_bytes.len() - 1] != b']' {
                return Result::Err(Error::throw(
                    error_type("format"),
                    format!(
                        "ini section should end with ] at line {}: {}",
                        line_idx,
                        line.log_text()
                    ),
                ));
            }

            let section_name = String::from_bytes(&line_bytes[1..line_bytes.len() - 1]);

            if section_name.size() == 0 {
                return Result::Err(Error::throw(
                    error_type("format"),
                    format!(
                        "invalid empty section at line {}: {}",
                        line_idx,
                        line.log_text()
                    ),
                ));
            }

            for s in &ini.sections {
                if s.name.eq(&section_name) {
                    return Result::Err(Error::throw(
                        error_type("format"),
                        format!(
                            "section '{}' has already been defined",
                            section_name.log_text()
                        ),
                    ));
                }
            }

            ini.sections.push(Section {
                name: section_name,
                entries: Vec::new(),
            });
            continue;
        }

        if ini.sections.is_empty() {
            return Result::Err(Error::throw(
                error_type("format"),
                format!(
                    "key/value found outside of section at line {}: {}",
                    line_idx,
                    line.log_text()
                ),
            ));
        }

        let equal_pos = find_equal_sign(line_bytes, 0);

        if equal_pos.is_none() {
            return Result::Err(Error::throw(
                error_type("format"),
                format!(
                    "missing '=' in key/value at line {}: {}",
                    line_idx,
                    line.log_text()
                ),
            ));
        }

        let key_end = equal_pos.unwrap();
        let value_start = equal_pos.unwrap() + 1;
        let value_end = line_bytes.len();

        if strict {
            let mut current_key_end = key_end;
            let mut current_value_start = value_start;

            loop {
                let key_str = String::from_bytes(&line_bytes[0..current_key_end]);
                let value_str = String::from_bytes(&line_bytes[current_value_start..value_end]);

                let mut trimmed = value_str.dup();
                trimmed.trim();
                let json_ok = trimmed.size() > 0
                    && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        crate_types::json_validate(&trimmed);
                    }))
                    .is_ok();

                if json_ok {
                    if key_str.size() == 0 {
                        return Result::Err(Error::throw(
                            error_type("format"),
                            format!(
                                "key is zero-length at line {}: {}",
                                line_idx,
                                line.log_text()
                            ),
                        ));
                    }
                    add_entry(&mut ini, &key_str, &value_str);
                    break;
                }

                let next_eq = find_equal_sign(line_bytes, current_key_end + 1);

                if next_eq.is_none() {
                    return Result::Err(Error::throw(
                        error_type("format"),
                        format!(
                            "invalid JSON value at line {} '{}': invalid type at: {}",
                            line_idx,
                            line.log_text(),
                            String::from_bytes(&line_bytes[current_value_start..value_end])
                                .log_text()
                        ),
                    ));
                }

                current_key_end = next_eq.unwrap();
                current_value_start = next_eq.unwrap() + 1;
            }
        } else {
            let mut key_str = String::from_bytes(&line_bytes[0..key_end]);
            key_str.trim();

            let mut value_str = String::from_bytes(&line_bytes[value_start..value_end]);
            value_str.trim();

            if key_str.size() == 0 {
                return Result::Err(Error::throw(
                    error_type("format"),
                    format!(
                        "key is zero-length at line {}: {}",
                        line_idx,
                        line.log_text()
                    ),
                ));
            }

            add_entry(&mut ini, &key_str, &value_str);
        }
    }

    Result::Ok(ini)
}

fn find_equal_sign(bytes: &[u8], start: usize) -> Option<usize> {
    for idx in start..bytes.len() {
        if bytes[idx] == b'=' {
            return Some(idx);
        }
    }
    None
}

fn add_entry(ini: &mut Ini, key: &String, value: &String) {
    if ini.sections.is_empty() {
        return;
    }
    let sec_idx = ini.sections.len() - 1;

    for entry in &mut ini.sections[sec_idx].entries {
        if entry.key.eq(key) {
            entry.values.push(value.dup());
            return;
        }
    }

    ini.sections[sec_idx].entries.push(Entry {
        key: key.dup(),
        values: Vec::new(),
    });
    let last = ini.sections[sec_idx].entries.len() - 1;
    ini.sections[sec_idx].entries[last].values.push(value.dup());
}

// ── Query API ──────────────────────────────────────────────────────

/// Get a value for a section and key.
#[must_use]
pub fn ini_get<'a>(ini: &'a Ini, section: &String, key: &String) -> Option<&'a String> {
    let vals = ini_get_raw(ini, section, key);
    if let Some(v) = vals {
        if !v.is_empty() {
            return Some(&v[0]);
        }
    }
    None
}

/// Get all values for a key (may be a list).
#[must_use]
pub fn ini_get_list<'a>(ini: &'a Ini, section: &String, key: &String) -> Option<&'a Vec<String>> {
    ini_get_raw(ini, section, key)
}

/// Check if a key has multiple values (list).
#[must_use]
pub fn ini_section_key_is_list(ini: &Ini, section: &String, key: &String) -> bool {
    let vals = ini_get_raw(ini, section, key);
    vals.is_some() && vals.unwrap().len() > 1
}

/// List all section names.
#[must_use]
pub fn ini_section_list(ini: &Ini) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    for sec in &ini.sections {
        result.push(sec.name.clone());
    }
    result
}

/// List all keys in a section.
#[must_use]
pub fn ini_section_key_list(ini: &Ini, section: &String) -> Vec<String> {
    for sec in &ini.sections {
        if sec.name.eq(section) {
            let mut result: Vec<String> = Vec::new();
            for entry in &sec.entries {
                result.push(entry.key.clone());
            }
            return result;
        }
    }
    Vec::new()
}

fn ini_get_raw<'a>(ini: &'a Ini, section: &String, key: &String) -> Option<&'a Vec<String>> {
    for sec in &ini.sections {
        if sec.name.eq(section) {
            for entry in &sec.entries {
                if entry.key.eq(key) {
                    return Some(&entry.values);
                }
            }
        }
    }
    None
}

// ── Serialization (writer) ─────────────────────────────────────────

/// Serialize the INI back to bytes, in section order and key order.
#[must_use]
pub fn ini_write(ini: &Ini) -> String {
    let mut result = String::new();
    let mut first = true;

    for sec in &ini.sections {
        if !first {
            result.cat_chr(b'\n');
        }
        first = false;

        result.cat_chr(b'[');
        result.cat(&sec.name);
        result.cat_zn(b"]\n", 2);

        for entry in &sec.entries {
            for val in &entry.values {
                result.cat(&entry.key);
                result.cat_zn(b"=", 1);
                result.cat(val);
                result.cat_zn(b"\n", 1);
            }
        }
    }

    result
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate_types::String;

    fn s(text: &str) -> String {
        String::from_bytes(text.as_bytes())
    }

    #[test]
    fn loose_errors() {
        let r = ini_parse(b"compress=y\n", false);
        assert!(r.is_err(), "should fail without section");

        let r = ini_parse(b"[section\n", false);
        assert!(r.is_err(), "should fail with missing ]");

        let r = ini_parse(b"[section]\nkey", false);
        assert!(r.is_err(), "should fail with missing =");

        let r = ini_parse(b"[section]\n =value", false);
        assert!(r.is_err(), "should fail with zero-length key");
    }

    #[test]
    fn loose_store_and_retrieve() {
        let ini_text = b"# Comment\n[global] \ncompress=y \n repeat = 1 \nrepeat=2\n\n [db]\npg1-path = /path/to/pg";
        let result = ini_parse(ini_text, false);
        assert!(result.is_ok(), "parse failed");
        let ini = result.ok().unwrap();

        let global = s("global");
        let compress = s("compress");
        let val = ini_get(&ini, &global, &compress);
        assert!(val.is_some(), "expected compress key");
        assert_eq!(val.unwrap().bytes(), b"y", "compress value");

        let db = s("db");
        let pg_path = s("pg1-path");
        let val = ini_get(&ini, &db, &pg_path);
        assert!(val.is_some(), "expected pg1-path key");
        assert_eq!(val.unwrap().bytes(), b"/path/to/pg", "pg1-path value");

        let repeat = s("repeat");
        assert!(
            ini_section_key_is_list(&ini, &global, &repeat),
            "repeat should be a list"
        );
        let list = ini_get_list(&ini, &global, &repeat);
        assert!(list.is_some(), "expected repeat list");
        assert_eq!(list.unwrap().len(), 2, "repeat should have 2 values");
        assert_eq!(list.unwrap()[0].bytes(), b"1", "first repeat value");
        assert_eq!(list.unwrap()[1].bytes(), b"2", "second repeat value");

        let sec = s("sec");
        let key = s("key");
        assert!(
            ini_get(&ini, &sec, &key).is_none(),
            "non-existent should be None"
        );

        let sections = ini_section_list(&ini);
        assert_eq!(sections.len(), 2, "should have 2 sections");
        assert_eq!(sections[0].bytes(), b"global");
        assert_eq!(sections[1].bytes(), b"db");

        let keys = ini_section_key_list(&ini, &global);
        assert_eq!(keys.len(), 2, "global should have 2 keys");
        assert_eq!(keys[0].bytes(), b"compress");
        assert_eq!(keys[1].bytes(), b"repeat");

        let bogus = s("bogus");
        let empty = ini_section_key_list(&ini, &bogus);
        assert!(empty.is_empty(), "bogus section should return empty list");
    }

    #[test]
    fn strict_errors() {
        let r = ini_parse(b"key=value\n", true);
        assert!(r.is_err(), "should fail without section in strict mode");

        let r = ini_parse(b"\n[]\n", true);
        assert!(r.is_err(), "should fail with empty section in strict mode");

        let r = ini_parse(b"[section]\nkey", true);
        assert!(r.is_err(), "should fail with missing = in strict mode");
    }

    #[test]
    fn strict_one_section() {
        let ini_text =
            b"[section1]\n key1 =\"value1\"\nkey2=\"value2\"\nkey=3==\"value3\"\n==\"=\"";
        let result = ini_parse(ini_text, true);
        assert!(result.is_ok(), "parse failed");
        let ini = result.ok().unwrap();

        let sec = s("section1");

        let key1 = s(" key1 ");
        let val = ini_get(&ini, &sec, &key1);
        assert!(val.is_some(), "expected ' key1 ' key");
        assert_eq!(val.unwrap().bytes(), b"\"value1\"", "key1 value");

        let key2 = s("key2");
        let val = ini_get(&ini, &sec, &key2);
        assert!(val.is_some(), "expected key2");
        assert_eq!(val.unwrap().bytes(), b"\"value2\"", "key2 value");

        let key3 = s("key=3=");
        let val = ini_get(&ini, &sec, &key3);
        assert!(val.is_some(), "expected 'key=3=' key");
        assert_eq!(val.unwrap().bytes(), b"\"value3\"", "key3 value");

        let eq_key = s("=");
        let val = ini_get(&ini, &sec, &eq_key);
        assert!(val.is_some(), "expected '=' key");
        assert_eq!(val.unwrap().bytes(), b"\"=\"", "eq value");
    }

    #[test]
    fn write_round_trip() {
        let ini_text = b"[global]\ncompress=y\n\n[db]\npg1-path=/path/to/pg";
        let result = ini_parse(ini_text, false);
        assert!(result.is_ok());
        let ini = result.ok().unwrap();

        let written = ini_write(&ini);
        let result2 = ini_parse(written.bytes(), false);
        assert!(result2.is_ok());
        let ini2 = result2.ok().unwrap();

        let global = s("global");
        let compress = s("compress");
        assert_eq!(ini_get(&ini2, &global, &compress).unwrap().bytes(), b"y");
    }

    #[test]
    fn empty_ini() {
        let result = ini_parse(b"", false);
        assert!(result.is_ok());
        let ini = result.ok().unwrap();
        assert!(ini.sections.is_empty());
    }

    #[test]
    fn strict_keeps_carriage_return() {
        // Regression (round 73 fuzz): upstream `ioReadLine()` does not strip a carriage return, so a
        // strict value keeps it and the non-strict trim removes it. The parser used to strip one
        // trailing CR in both modes, which made a parsed document differ from a re-read of our own
        // write for a CRLF input.
        let result = ini_parse(b"[s]\nk=\"v\"\r\n", true);
        assert!(result.is_ok(), "strict parse failed");
        let ini = result.ok().unwrap();
        assert_eq!(
            ini_get(&ini, &s("s"), &s("k")).unwrap().bytes(),
            b"\"v\"\r",
            "strict must keep the CR"
        );

        let result = ini_parse(b"[s]\nk=v\r\n", false);
        assert!(result.is_ok(), "loose parse failed");
        let ini = result.ok().unwrap();
        assert_eq!(
            ini_get(&ini, &s("s"), &s("k")).unwrap().bytes(),
            b"v",
            "loose trims the CR"
        );
    }
}
