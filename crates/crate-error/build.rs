//! Build script for `crate-error`: generates the error-code table from the vendored error catalogue,
//! `crates/crate-error/error.yaml` — a byte-identical copy of upstream `build/error.yaml`.
//!
//! This is the Rust equivalent of the upstream build task
//! `build/error.yaml` → `build/lib/error/render.py`, which renders `src/common/error/error.auto.h`
//! and `src/common/error/error.auto.c.inc`. Parity points:
//!
//! - **Declaration order is the order.** `build/lib/error/parse.py:1-6`: "The order they are
//!   declared in is the order they are rendered in, since the generated array is indexed by nothing
//!   but position". The emitted [`ERROR_TYPE_LIST`] keeps that order.
//! - **Numeric codes are copied verbatim** from the yaml, so a code can only drift if upstream
//!   changes it (and then the daily upstream sync duty, AGENTS.md section 7, notices).
//! - **Name mangling** is `bld_enum()` from `build/lib/common/render.py:39-59` plus the `"Error"`
//!   suffix from `build/lib/error/render.py:17-21`: a dash is deleted and upper-cases only the
//!   character immediately after it, e.g. `file-open` → `FileOpenError`.
//! - **Validation** mirrors `build/lib/error/parse.py`: `CODE_MIN`/`CODE_MAX` are 25/125, a
//!   non-integer code, a missing code, an unknown definition key, and a non-boolean `fatal` are all
//!   hard failures that stop the build, and the messages are byte-identical to the upstream
//!   `ToolError` messages so a bad yaml fails the same way in both tools.
//!
//! The YAML subset parser itself lives in the library at [`error_yaml`], shared with the parity
//! tests, so the build and the tests cannot disagree about what a valid catalogue is.
//!
//! ## Provenance
//!
//! `error.yaml` is vendored from upstream commit `3e8d46b14144eb5bd673563b223b86b1e62ecd82`
//! (path `build/error.yaml`, sha256 `85eaab7a335d00aa2e8270348c2f1b5daf359b7017a60cdcc1bf6ba86c76ee4e`).
//! Vendoring it means a fresh clone builds with no pgBackRest checkout present. Setting
//! `PGBACKREST_SOURCE` to a pgBackRest tree reads that tree's `build/error.yaml` instead (the
//! upstream build harness convention), for cross-checking a newer upstream revision.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "src/error_yaml.rs"]
mod error_yaml;

use error_yaml::{BldErrError, parse_error_yaml};

/// The upstream commit the vendored `error.yaml` was taken from.
///
/// `RUSTC_ERROR_YAML_COMMIT` is compiled into the crate so the provenance is queryable at runtime.
const UPSTREAM_ERROR_YAML_COMMIT: &str = "3e8d46b14144eb5bd673563b223b86b1e62ecd82";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-env=RUSTC_ERROR_YAML_COMMIT={UPSTREAM_ERROR_YAML_COMMIT}");

    let path = error_yaml_path();
    println!("cargo:rerun-if-changed={}", path.display());

    let content = fs::read_to_string(&path).unwrap_or_else(|error| {
        fail(&format!(
            "unable to read error declarations from '{}': {error}",
            path.display()
        ));
    });

    let error_list = parse_error_yaml(&content, &path.display().to_string())
        .unwrap_or_else(|error| fail(&error));

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR is always set for a build script");
    let dest = Path::new(&out_dir).join("error_code_table.rs");
    let rendered = render(&error_list, &path);

    fs::write(&dest, rendered)
        .unwrap_or_else(|error| fail(&format!("unable to write '{}': {error}", dest.display())));
}

/// Locate the error declarations, i.e. the single source of truth for error codes.
///
/// The default is the vendored copy next to this build script, so a fresh clone builds with no
/// pgBackRest checkout. `PGBACKREST_SOURCE` overrides with a live upstream tree (`--pgbackrest-source`
/// is exported by the real build harness and used here by the golden tests). A missing file is a
/// clear error naming the path, never a silent fallback to one machine's directory layout.
fn error_yaml_path() -> PathBuf {
    if let Ok(root) = env::var("PGBACKREST_SOURCE") {
        if !root.trim().is_empty() {
            let path = PathBuf::from(&root).join("build/error.yaml");

            if !path.is_file() {
                fail(&format!(
                    "error declarations not found at '{}' (from PGBACKREST_SOURCE='{root}')",
                    path.display()
                ));
            }

            return path;
        }
    }

    let vendored = Path::new(env!("CARGO_MANIFEST_DIR")).join("error.yaml");

    if !vendored.is_file() {
        fail(&format!(
            "vendored error declarations not found at '{}'; the repository is incomplete. \
             Restore it from upstream commit {UPSTREAM_ERROR_YAML_COMMIT}, or set \
             PGBACKREST_SOURCE to a pgBackRest tree",
            vendored.display()
        ));
    }

    vendored
}

/// Abort the build with the message the upstream build tool would report.
fn fail(message: &str) -> ! {
    // Upstream renders a tool failure as "unable to execute build: {message}" on stderr
    // (build/lib/exec/error.yaml:121-124).
    eprintln!("Error: unable to execute build: {message}");
    eprintln!("build failed");
    std::process::exit(1);
}

/// `bld_enum(None, value)` / `bld_enum(Some(""), value)` from `build/lib/common/render.py:39-59`.
///
/// A dash is deleted and upper-cases the character that follows it; every other character is passed
/// through unchanged. Only the character immediately after a dash is capitalized.
fn bld_enum(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    let mut upper = true; // prefix is not None for _err_name(), so the first char is upper-cased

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

/// `_err_name()` from `build/lib/error/render.py:17-21`: "file-open" becomes "FileOpenError".
fn err_name(name: &str) -> String {
    bld_enum(name) + "Error"
}

/// Render the generated table. Emitted with the entries in declaration order.
fn render(error_list: &[BldErrError], path: &Path) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "// Generated by build.rs from {} -- DO NOT EDIT.\n\
         //\n\
         // Equivalent to upstream src/common/error/error.auto.h + error.auto.c.inc. See build.rs\n\
         // for the parity rules that produced this file.\n\n",
        path.display()
    ));

    out.push_str(
        "/// Every error type in declaration order, i.e. the upstream `errorTypeList[]`.\n",
    );
    out.push_str("pub static ERROR_TYPE_LIST: &[crate::ErrorTypeDef] = &[\n");

    for entry in error_list {
        let mut line = String::new();
        let parent = if entry.name == "runtime" {
            "None"
        } else {
            "Some(\"runtime\")"
        };
        writeln!(
            &mut line,
            "    crate::ErrorTypeDef {{ code: {}, name: \"{}\", ident: \"{}\", fatal: {}, parent_name: {parent} }},",
            entry.code,
            entry.name,
            err_name(&entry.name),
            entry.fatal
        )
        .expect("writing to a String cannot fail");
        out.push_str(&line);
    }

    out.push_str("];\n\n");

    out.push_str("/// Total number of error types declared upstream.\n");
    writeln!(
        out,
        "pub const ERROR_TYPE_TOTAL: usize = {};\n",
        error_list.len()
    )
    .expect("writing to a String cannot fail");

    // Per-error code constants, so Rust code can reference a code the way C references AssertError.code
    out.push_str("/// Error codes, one constant per upstream error type.\n");
    out.push_str("pub mod code {\n");

    for entry in error_list {
        writeln!(
            out,
            "    /// `{}` -> upstream `{}`.",
            entry.name,
            err_name(&entry.name)
        )
        .expect("writing to a String cannot fail");
        writeln!(
            out,
            "    pub const {}: i32 = {};",
            entry.name.replace('-', "_").to_uppercase(),
            entry.code
        )
        .expect("writing to a String cannot fail");
    }

    out.push_str("}\n\n");

    // Per-error name constants (upstream errorTypeName() result, i.e. the yaml key)
    out.push_str("/// Error names as reported by upstream `errorTypeName()`.\n");
    out.push_str("pub mod name {\n");

    for entry in error_list {
        writeln!(out, "    /// Upstream `{}`.", err_name(&entry.name))
            .expect("writing to a String cannot fail");
        writeln!(
            out,
            "    pub const {}: &str = \"{}\";",
            entry.name.replace('-', "_").to_uppercase(),
            entry.name
        )
        .expect("writing to a String cannot fail");
    }

    out.push_str("}\n");

    out
}
