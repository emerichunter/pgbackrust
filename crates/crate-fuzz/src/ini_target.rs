//! The INI fuzz target, mirroring upstream `test/fuzz/ini.c`.
//!
//! Upstream reads the input twice: once as strict INI with JSON values (info files, manifests) and
//! once into a store, then asks every section/key/value back. This target does the same against the
//! port's `crate-config` parser and adds the round-trip upstream's `iniTest.c` asserts: writing a
//! parsed document and re-reading it yields the same sections, keys and values.

use crate::Outcome;
use crate_config::ini::{
    Ini, ini_get, ini_get_list, ini_parse, ini_section_key_is_list, ini_section_key_list,
    ini_section_list, ini_write,
};

/// Built-in seeds reproduce upstream's `test/fuzz/corpus/ini/`: a config file and an info file.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    vec![
        include_bytes!("../corpus/ini/config.ini").to_vec(),
        include_bytes!("../corpus/ini/info.ini").to_vec(),
    ]
}

/// A key with all of its values, as a canonical (byte) form.
type CanonicalKey = (Vec<u8>, Vec<Vec<u8>>);

/// A section with its keys, as a canonical (byte) form.
type CanonicalSection = (Vec<u8>, Vec<CanonicalKey>);

/// A section/key/value rendering that ignores nothing: two parsed INIs are equal when this is.
fn canonical(ini: &Ini) -> Vec<CanonicalSection> {
    let mut sections = Vec::new();
    for section in ini_section_list(ini) {
        let mut keys = Vec::new();
        for key in ini_section_key_list(ini, &section) {
            let values = match ini_get_list(ini, &section, &key) {
                Some(values) => values.iter().map(|v| v.bytes().to_vec()).collect(),
                None => Vec::new(),
            };
            keys.push((key.bytes().to_vec(), values));
        }
        sections.push((section.bytes().to_vec(), keys));
    }
    sections
}

/// Ask every section/key/value back through the accessors, as upstream's store loop does. A missing
/// value or a non-list key must not panic; the return values are discarded.
fn exercise_accessors(ini: &Ini) {
    for section in ini_section_list(ini) {
        for key in ini_section_key_list(ini, &section) {
            if ini_section_key_is_list(ini, &section, &key) {
                let _ = ini_get_list(ini, &section, &key);
            } else {
                let _ = ini_get(ini, &section, &key);
            }
        }
    }
}

/// Drive the port's INI parser over `data`.
#[must_use]
pub fn check(data: &[u8]) -> Outcome {
    // Strict pass: values are JSON, lines are not trimmed. Upstream runs `iniValid(..., strict)`.
    if let Ok(ini) = ini_parse(data, true) {
        exercise_accessors(&ini);

        let written = ini_write(&ini);
        match ini_parse(written.bytes(), true) {
            Ok(ini2) if canonical(&ini) == canonical(&ini2) => {}
            Ok(_) => {
                return Outcome::Bug(
                    "strict INI write/read round-trip changed the parsed document".to_string(),
                );
            }
            Err(err) => {
                return Outcome::Bug(format!(
                    "strict INI re-parse of our own write failed: {}",
                    err.message()
                ));
            }
        }
    }

    // Store pass: any error type is fine unless it is fatal, which upstream's `CATCH_FATAL` aborts.
    match ini_parse(data, false) {
        Err(err) if !err.error_type().fatal => Outcome::Expected,
        Err(err) => Outcome::Bug(format!(
            "non-strict INI reader raised a fatal ({}): {}",
            err.error_type().name,
            err.message()
        )),
        Ok(ini) => {
            exercise_accessors(&ini);

            let written = ini_write(&ini);
            match ini_parse(written.bytes(), false) {
                Ok(ini2) if canonical(&ini) == canonical(&ini2) => Outcome::Ok,
                Ok(_) => Outcome::Bug(
                    "non-strict INI write/read round-trip changed the parsed document".to_string(),
                ),
                Err(err) => Outcome::Bug(format!(
                    "non-strict INI re-parse of our own write failed: {}",
                    err.message()
                )),
            }
        }
    }
}
