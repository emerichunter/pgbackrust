//! Golden parity tests against the real pgBackRest binary.
//!
//! `fixtures/upstream-info.json` was produced by pgBackRest 2.60.0dev built from
//! `/root/pgbackrest` (source commit 4c65010e7) with:
//!
//! ```text
//! pgbackrest --config=/tmp/pgbr-oracle/pgbackrest.conf --stanza=test --allow-root \
//!     info --output=json
//! ```
//!
//! It is the reference for R1 (read compatibility) and R5 (no behaviour drift): we must parse
//! what the real binary emits, and re-emitting it must reproduce the same bytes.

use crate_types::json::{json_from_var, json_to_var};
use crate_types::string::String;

/// `info --output=json` output for an empty stanza, captured verbatim.
const UPSTREAM_INFO: &[u8] = include_bytes!("fixtures/upstream-info.json");

#[test]
fn parses_upstream_info_json() {
    let text = String::from_bytes(UPSTREAM_INFO);

    let value = json_to_var(&text).expect("real pgBackRest JSON must parse");

    // The document is a one-element array holding the stanza object.
    let rendered = json_from_var(Some(&value));
    assert!(
        !rendered.empty(),
        "re-emitting an upstream document must produce output"
    );
}

#[test]
fn reemits_upstream_info_json_byte_identically() {
    let text = String::from_bytes(UPSTREAM_INFO);
    let value = json_to_var(&text).expect("real pgBackRest JSON must parse");

    let rendered = json_from_var(Some(&value));

    assert_eq!(
        rendered.bytes(),
        UPSTREAM_INFO,
        "our writer must reproduce the reference bytes exactly.\n\
         ours:     {}\n\
         upstream: {}",
        rendered.log_text(),
        text.log_text()
    );
}

#[test]
fn upstream_json_has_no_trailing_newline() {
    // Guards the fixture itself: if the capture ever gains a newline, the byte comparison above
    // would silently start testing something else.
    assert_eq!(UPSTREAM_INFO.last(), Some(&b']'));
}
