//! Error-code parity tests: the generated table must match the upstream yaml byte for byte.
//!
//! The generated table lives in OUT_DIR and is compiled into crate-error. These tests re-parse the
//! same catalogue the build script reads — the vendored `crates/crate-error/error.yaml`, or a live
//! checkout when `PGBACKREST_SOURCE` is set — with the same parser (`crate_error::error_yaml`, which
//! `build.rs` compiles as its own module) and compare every field. This is the round-1 instantiation
//! of AGENTS.md R4/R5: error codes are a compatibility surface.

use std::path::PathBuf;

use crate_error::error_yaml::parse_error_yaml;
use crate_error::{
    ERROR_MESSAGE_MAX, ERROR_TYPE_LIST, ERROR_TYPE_TOTAL, Error, error_type_by_code,
    error_type_by_name, error_type_from_code, throw_code,
};

/// Locate the error catalogue, same resolution as build.rs: vendored by default, overridable with
/// `PGBACKREST_SOURCE`.
fn error_yaml_path() -> PathBuf {
    if let Ok(root) = std::env::var("PGBACKREST_SOURCE") {
        if !root.trim().is_empty() {
            return PathBuf::from(root).join("build/error.yaml");
        }
    }

    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("error.yaml")
}

/// `bld_enum()` from upstream build/lib/common/render.py (dash deleted, next char upper-cased).
fn bld_enum(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    let mut upper = true;

    for char in value.chars() {
        if char == '-' {
            upper = true;
            continue;
        }

        if upper {
            result.extend(char.to_uppercase());
        } else {
            result.push(char);
        }

        upper = false;
    }

    result
}

fn err_ident(name: &str) -> String {
    bld_enum(name) + "Error"
}

#[test]
fn parity_with_upstream_error_yaml() {
    let path = error_yaml_path();
    let yaml = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("error catalogue {} readable: {error}", path.display()));
    let entries =
        parse_error_yaml(&yaml, &path.display().to_string()).expect("catalogue must parse");
    assert!(!entries.is_empty(), "yaml must declare errors");

    // Total and order must match exactly (declaration order is the upstream array order).
    assert_eq!(
        ERROR_TYPE_TOTAL,
        entries.len(),
        "ERROR_TYPE_TOTAL must equal yaml entry count"
    );
    assert_eq!(ERROR_TYPE_LIST.len(), entries.len());

    for (idx, entry) in entries.iter().enumerate() {
        let generated = ERROR_TYPE_LIST[idx];
        assert_eq!(
            generated.code, entry.code,
            "entry {idx} '{}': code mismatch",
            entry.name
        );
        assert_eq!(
            generated.name, entry.name,
            "entry {idx} (code {}): name mismatch",
            entry.code
        );
        assert_eq!(
            generated.ident,
            err_ident(&entry.name),
            "entry {idx} '{}': C identifier mismatch",
            entry.name
        );
        assert_eq!(
            generated.fatal, entry.fatal,
            "entry {idx} '{}': fatal mismatch",
            entry.name
        );
    }
}

/// An indented whole-line comment, an indented blank line, and a comment after a value all parse.
///
/// This is the build.rs `split_key_value` defect: an indented comment (or a whitespace-only line)
/// used to reach `split_once(':')` with empty content and abort the build with "expected a key".
#[test]
fn indented_comments_blank_lines_and_inline_comments_parse() {
    let yaml = concat!(
        "# Error Definitions\n",
        "\n",
        "# a top-level comment\n",
        "assert:\n",
        "  code: 25\n",
        "  fatal: true\n",
        "\n",
        "  # an indented comment inside the assert block\n",
        "\n",
        "checksum: 26   # an inline comment after a value\n",
        "   \n",
        "file-open: 41\n",
    );

    let entries = parse_error_yaml(yaml, "fixture.yaml").expect("fixture must parse");
    assert_eq!(entries.len(), 3, "three entries expected: {entries:?}");

    assert_eq!(entries[0].name, "assert");
    assert_eq!(entries[0].code, 25);
    assert!(entries[0].fatal);

    assert_eq!(entries[1].name, "checksum");
    assert_eq!(entries[1].code, 26);
    assert!(
        !entries[1].fatal,
        "an inline comment must not become part of the value"
    );

    assert_eq!(entries[2].name, "file-open");
    assert_eq!(entries[2].code, 41);
}

/// A comment-only catalogue is rejected as empty rather than silently accepted, which also proves
/// the indented comment line was skipped instead of being reported as a malformed pair.
#[test]
fn comment_only_catalogue_is_rejected() {
    let error = parse_error_yaml("# only comments\n\n   # indented\n", "fixture.yaml")
        .expect_err("an empty catalogue must be rejected");
    assert!(
        error.contains("does not declare any errors"),
        "got: {error}"
    );
}

/// A genuinely malformed content line is rejected, and the message names the file and line.
#[test]
fn malformed_line_is_rejected_with_its_position() {
    let missing = parse_error_yaml("assert 25\n", "fixture.yaml").expect_err("must reject");
    assert!(
        missing.contains("'fixture.yaml' line 1"),
        "message must name the file and line: {missing}"
    );
    assert!(
        missing.contains("expected a key"),
        "message must say what was expected: {missing}"
    );
    assert!(
        missing.contains("assert 25"),
        "message must name the offending content: {missing}"
    );
}

#[test]
fn every_code_resolves_and_round_trips() {
    for entry in ERROR_TYPE_LIST {
        let found = error_type_by_code(entry.code)
            .unwrap_or_else(|| panic!("code {} '{}' must resolve", entry.code, entry.name));
        assert_eq!(found, *entry);
        let by_name = error_type_by_name(entry.name)
            .unwrap_or_else(|_| panic!("name '{}' must resolve", entry.name));
        assert_eq!(by_name, *entry);
    }
}

#[test]
fn unknown_code_falls_back_to_unknown() {
    // Upstream errorTypeFromCode() falls back to UnknownError (125) for an unknown code.
    let fallback = error_type_from_code(9999);
    assert_eq!(fallback.name, "unknown");
    assert_eq!(fallback.code, 125);

    // throw_code() with an unknown code throws the unknown error, not a lookup failure.
    let error = throw_code(9999, "boom");
    assert_eq!(error.code(), 125);
    assert_eq!(error.name(), "unknown");
}

#[test]
fn unknown_name_raises_assert() {
    let error = error_type_by_name("no-such-error").expect_err("unknown name must fail");
    assert_eq!(error.code(), 25, "upstream raises AssertError");
    assert_eq!(error.name(), "assert");
    assert!(error.fatal(), "assert is a fatal error type");
}

#[test]
fn message_is_clamped_to_buffer_size() {
    // errorInternalThrowFmt() formats into an 8192-byte buffer, so 8191 bytes survive and the 8192nd
    // is dropped (error.c:93-97 defines ERROR_MESSAGE_BUFFER_SIZE 8192; error.c:452-462 uses it).
    assert_eq!(ERROR_MESSAGE_MAX, 8191);

    let fits = "x".repeat(ERROR_MESSAGE_MAX);
    let error = Error::throw(
        error_type_by_name("file-open").expect("file-open exists"),
        fits.clone(),
    );
    assert_eq!(error.message(), fits, "8191 bytes must survive intact");

    let too_long = "y".repeat(ERROR_MESSAGE_MAX + 1);
    let error = Error::throw(
        error_type_by_name("file-open").expect("file-open exists"),
        too_long,
    );
    assert_eq!(error.message().len(), ERROR_MESSAGE_MAX);
    assert!(
        error.message().bytes().all(|byte| byte == b'y'),
        "truncation must keep the first 8191 bytes"
    );
}

#[test]
fn throw_sys_formats_like_c() {
    // errorInternalThrowSys(): "{message}: [{errNo}] {strerror}" for a non-zero errno.
    let error = Error::throw_sys(
        error_type_by_name("file-open").expect("file-open exists"),
        2,
        "boom",
    );
    assert!(
        error
            .message()
            .starts_with("boom: [2] No such file or directory"),
        "unexpected message: {}",
        error.message()
    );
}

#[test]
fn exit_status_is_the_code() {
    let error = throw_code(26, "checksum failure");
    assert_eq!(error.to_exit_status(), 26);
}

#[test]
fn error_renders_as_name_colon_message() {
    let error = Error::throw(
        error_type_by_name("checksum").expect("checksum exists"),
        "bad sum",
    );
    assert_eq!(error.to_string(), "checksum: bad sum");
}
