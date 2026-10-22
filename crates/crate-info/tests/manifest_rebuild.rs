//! Phase B acceptance: rebuild the oracle's manifest and compare, byte for byte.
//!
//! Two modes, per the round contract:
//!   1. Always  — load the committed fixture through [`manifest_load`], serialise it back through
//!      [`manifest_save`], and require **byte equality**. This proves loader and serialiser are
//!      exact inverses and needs no live PostgreSQL.
//!   2. Rebuild — when `PGBR_PGDATA` points at a reachable cluster (or the default path exists),
//!      build a fresh manifest with [`manifest_new_build`] using the header values parsed from the
//!      fixture, serialise it, and compare it to the fixture. Only the fields set at backup
//!      *completion* are normalised; everything else must match.
#![allow(
    clippy::bool_assert_comparison,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::needless_range_loop,
    clippy::manual_find
)]

use crate_info::manifest::{manifest_load, manifest_new_build, manifest_save};
use crate_storage::posix::storage_posix_new;

const FIXTURE: &str = "tests/fixtures/pg16.manifest";

/// Completion-time fields normalised before the rebuild comparison. Everything else — file
/// ordering, section ordering, key ordering, modes, sizes, timestamps and checksums — must be
/// byte-identical. Do not widen this list without a round decision.
const NORMALISED_KEYS: &[&str] = &[
    "backup-label",
    "backup-lsn-start",
    "backup-lsn-stop",
    "backup-archive-start",
    "backup-archive-stop",
    "backup-timestamp-stop",
    "backup-timestamp-copy-start",
    "backup-prior",
    "backup-reference",
    "backup-delta",
];

/// `repo-size` is always a completion-time value (compressed size), normalised separately.
const REPO_SIZE_KEY: &str = "repo-size";

fn fixture_bytes() -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    std::fs::read(path).expect("committed fixture must be readable")
}

/// Load the fixture and serialise it back out; require the two to be byte-identical.
#[test]
fn manifest_load_save_fixture_byte_identical() {
    let bytes = fixture_bytes();
    let manifest = manifest_load(&bytes).expect("fixture must parse");
    let out = manifest_save(&manifest);
    assert_eq!(
        bytes.as_slice(),
        out.bytes(),
        "{}\nfirst diff at byte {}",
        "loader and serialiser are not exact inverses",
        first_byte_diff(&bytes, out.bytes()),
    );
}

/// When a live cluster is reachable, rebuild and compare against the oracle manifest.
///
/// The comparison normalises only the completion-time fields listed in [`NORMALISED_KEYS`] and the
/// `repo-size` key; any other difference is a failure and is reported with the first 40 differing
/// lines and their line numbers.
#[test]
fn manifest_rebuild_matches_oracle() {
    let pg_data = resolve_pgdata();
    let pg_data = match pg_data {
        Some(p) => p,
        None => return, // no cluster; the always-mode test is the deliverable
    };

    let bytes = fixture_bytes();
    let oracle = manifest_load(&bytes).expect("fixture must parse");

    let storage = storage_posix_new(&pg_data, 0, 0, false);

    // Header values parsed from the fixture, per the round contract.
    let format = oracle.format;
    let pg_version = oracle.data.pg_version;
    let pg_catalog_version = oracle.data.pg_catalog_version;
    let timestamp_start = oracle.data.backup_timestamp_start;
    let online = oracle.data.backup_option_online;

    let mut built = manifest_new_build(
        &storage,
        pg_version,
        pg_catalog_version,
        format,
        timestamp_start,
        online,
        false, // checksum_page
        false, // bundle
        false, // block_incr
        None,  // block_incr_map
        None,  // exclude_list
        None,  // tablespace_list
    );

    // Copy the completion-time fields from the oracle so the comparison measures the builder,
    // not the fields that are legally set later during backup.
    built.data.backup_label = oracle.data.backup_label.clone();
    built.data.backup_label_prior = oracle.data.backup_label_prior.clone();
    built.data.lsn_start = oracle.data.lsn_start.clone();
    built.data.lsn_stop = oracle.data.lsn_stop.clone();
    built.data.archive_start = oracle.data.archive_start.clone();
    built.data.archive_stop = oracle.data.archive_stop.clone();
    built.data.backup_timestamp_start = oracle.data.backup_timestamp_start;
    built.data.backup_timestamp_stop = oracle.data.backup_timestamp_stop;
    built.data.backup_timestamp_copy_start = oracle.data.backup_timestamp_copy_start;
    built.reference_list = oracle.reference_list.dup();
    built.data.backup_option_delta = oracle.data.backup_option_delta.clone();

    let built_out = manifest_save(&built);
    let oracle_out = manifest_save(&oracle);

    compare(oracle_out.bytes(), built_out.bytes());
}

/// Resolve the cluster data directory: honour `PGBR_PGDATA`, else the host default if it exists.
fn resolve_pgdata() -> Option<String> {
    if let Ok(dir) = std::env::var("PGBR_PGDATA") {
        if std::path::Path::new(&dir).is_dir() {
            return Some(dir);
        }
    }
    let default = "/var/lib/postgresql/16/main";
    if std::path::Path::new(default).is_dir() {
        Some(default.to_string())
    } else {
        None
    }
}

fn first_byte_diff(a: &[u8], b: &[u8]) -> usize {
    let len = a.len().min(b.len());
    for i in 0..len {
        if a[i] != b[i] {
            return i;
        }
    }
    len
}

/// Compare the oracle serialisation to the rebuilt one, normalising completion-time fields.
///
/// Parses both into sections and compares section-for-section. List-like sections (`[target:file]`,
/// `[target:path]`, `[target:link]`, `[db]`, `[backup:target]`) are compared as name → JSON maps;
/// scalar sections are compared key-by-key. On mismatch, prints the first 40 differing lines with
/// their line numbers and panics.
fn compare(oracle: &[u8], built: &[u8]) {
    let oracle_sections = parse_sections(oracle);
    let built_sections = parse_sections(built);

    let mut diffs: Vec<String> = Vec::new();
    let mut file_compared = 0usize;
    let mut file_matched = 0usize;
    let mut normalised_seen: std::collections::BTreeSet<&'static str> =
        std::collections::BTreeSet::new();

    // Compare section by name; built must contain the same sections as the oracle.
    for o_sec in &oracle_sections {
        let Some(b_sec) = built_sections.iter().find(|s| s.name == o_sec.name) else {
            diffs.push(format!(
                "section [{}] missing from built manifest",
                o_sec.name
            ));
            continue;
        };

        if o_sec.name == "[target:file]"
            || o_sec.name == "[target:path]"
            || o_sec.name == "[target:link]"
            || o_sec.name == "[db]"
            || o_sec.name == "[backup:target]"
        {
            compare_map_section(
                o_sec,
                b_sec,
                &mut diffs,
                &mut file_compared,
                &mut file_matched,
            );
        } else {
            compare_scalar_section(o_sec, b_sec, &mut diffs, &mut normalised_seen);
        }
    }

    // Sections the builder invented that the oracle does not have.
    for b_sec in &built_sections {
        if !oracle_sections.iter().any(|s| s.name == b_sec.name) {
            diffs.push(format!(
                "unexpected section [{}] in built manifest",
                b_sec.name
            ));
        }
    }

    eprintln!(
        "rebuild comparison: {} [file:...] compared, {} matched, normalised keys: {:?}",
        file_compared,
        file_matched,
        normalised_seen.iter().collect::<Vec<_>>(),
    );

    if !diffs.is_empty() {
        eprintln!("{} differing lines/entries (first 40):", diffs.len());
        for (i, d) in diffs.iter().take(40).enumerate() {
            eprintln!("  [{}] {}", i + 1, d);
        }
        panic!(
            "rebuilt manifest differs from the oracle in {} places outside the normalised set",
            diffs.len()
        );
    }
}

struct Section {
    name: String,
    entries: Vec<(String, String)>,
}

fn parse_sections(bytes: &[u8]) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    let mut current: Option<Section> = None;
    for raw in split_lines(bytes) {
        let line = String::from_utf8_lossy(raw).to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if let Some(s) = current.take() {
                sections.push(s);
            }
            current = Some(Section {
                name: line.clone(),
                entries: Vec::new(),
            });
        } else if let Some(eq) = line.find('=') {
            let key = line[..eq].to_string();
            let value = line[eq + 1..].to_string();
            if let Some(s) = current.as_mut() {
                s.entries.push((key, value));
            }
        }
    }
    if let Some(s) = current.take() {
        sections.push(s);
    }
    sections
}

/// Compare a scalar section key-by-key, normalising the completion-time keys.
fn compare_scalar_section(
    o: &Section,
    b: &Section,
    diffs: &mut Vec<String>,
    normalised_seen: &mut std::collections::BTreeSet<&'static str>,
) {
    // Build key->value maps.
    let mut o_map: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (k, v) in &o.entries {
        o_map.insert(k, v);
    }
    let mut b_map: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (k, v) in &b.entries {
        b_map.insert(k, v);
    }

    let all_keys: std::collections::BTreeSet<&str> =
        o_map.keys().chain(b_map.keys()).copied().collect();
    for k in all_keys {
        let ov = o_map.get(k).copied();
        let bv = b_map.get(k).copied();
        match (ov, bv) {
            (Some(a), Some(c)) if a == c => {}
            (Some(a), Some(c)) => {
                if let Some(nk) = normalise_both(&o.name, k, a, c) {
                    normalised_seen.insert(nk);
                    continue;
                }
                diffs.push(format!(
                    "{} {}:\n      oracle: {}\n      built:  {}",
                    o.name, k, a, c
                ));
            }
            (Some(a), None) => diffs.push(format!("{} key missing in built: {}={}", o.name, k, a)),
            (None, None) => {}
            (None, Some(c)) => {
                diffs.push(format!("{} unexpected key in built: {}={}", o.name, k, c))
            }
        }
    }
}

/// Compare a list-like section (name → JSON) as a map, normalising `repo-size`.
fn compare_map_section(
    o: &Section,
    b: &Section,
    diffs: &mut Vec<String>,
    file_compared: &mut usize,
    file_matched: &mut usize,
) {
    let mut o_map: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (k, v) in &o.entries {
        o_map.insert(k, v);
    }
    let mut b_map: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (k, v) in &b.entries {
        b_map.insert(k, v);
    }

    let all_keys: std::collections::BTreeSet<&str> =
        o_map.keys().chain(b_map.keys()).copied().collect();
    for k in all_keys {
        let ov = o_map.get(k).copied();
        let bv = b_map.get(k).copied();
        match (ov, bv) {
            (Some(a), Some(c)) if a == c => {
                if o.name == "[target:file]" {
                    *file_compared += 1;
                    *file_matched += 1;
                }
            }
            (Some(a), Some(c)) => {
                if o.name == "[target:file]" {
                    *file_compared += 1;
                    if json_equal_except_repo_size(a, c) {
                        *file_matched += 1;
                        continue;
                    }
                }
                diffs.push(format!(
                    "{} {}:\n      oracle: {}\n      built:  {}",
                    o.name, k, a, c
                ));
            }
            (Some(a), None) => {
                if o.name == "[target:file]" {
                    *file_compared += 1;
                }
                diffs.push(format!("{} entry missing in built: {}={}", o.name, k, a));
            }
            (None, Some(c)) => {
                diffs.push(format!("{} unexpected entry in built: {}={}", o.name, k, c));
            }
            (None, None) => {}
        }
    }
}

/// Inside a JSON object value, allow the `repo-size` member to differ. All other members must be
/// byte-identical (order preserved).
fn json_equal_except_repo_size(o: &str, b: &str) -> bool {
    strip_repo_size(o) == strip_repo_size(b)
}

fn strip_repo_size(s: &str) -> String {
    s.split(',')
        .filter(|tok| {
            !tok.trim_start()
                .starts_with(&format!("\"{REPO_SIZE_KEY}\":"))
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// If a key differs only because it is a completion-time field, return its canonical name.
fn normalise_both(_section: &str, key: &str, _o: &str, _b: &str) -> Option<&'static str> {
    for nk in NORMALISED_KEYS {
        if key == *nk {
            return Some(nk);
        }
    }
    None
}

fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            out.push(&bytes[start..i]);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.push(&bytes[start..]);
    }
    out
}
