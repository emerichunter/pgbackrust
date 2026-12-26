//! Seed-corpus loading for the fuzz targets.
//!
//! Upstream ships a seed corpus under `test/fuzz/corpus/<target>/`; this crate mirrors it, reusing
//! fixtures the project already has where one exists. A run starts from valid input so the parser
//! is exercised along its real paths instead of only on noise.
//!
//! # Seed provenance
//!
//! Every committed seed is a valid input, not generated noise:
//!
//! - `crate-fuzz/corpus/json/object.json` and `value.json`: copied byte-for-byte from upstream
//!   commit `4c65010e7` `test/fuzz/corpus/json/`.
//! - `crate-fuzz/corpus/ini/config.ini` and `info.ini`: copied byte-for-byte from upstream commit
//!   `4c65010e7` `test/fuzz/corpus/ini/`.
//! - `crate-fuzz/corpus/pack/packtest.bin`: the golden pack of upstream `packTest.c` (the hex it
//!   asserts is decoded to bytes).
//! - `crate-types/tests/fixtures/upstream-info.json`: the info document this project already
//!   captured from the reference binary, reused as the JSON seed.

use std::fs;
use std::path::Path;

/// Load every regular file under `dir` (recursively) as one seed. Returns an empty vector when the
/// directory does not exist, so a target can still run on its built-in seeds.
#[must_use]
pub fn load_dir(dir: &Path) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    collect(dir, &mut seeds);
    seeds
}

/// Walk `dir`, appending the bytes of every file found. Directories are recursed; read errors are
/// ignored because a missing or unreadable corpus is not a parser bug.
fn collect(dir: &Path, seeds: &mut Vec<Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, seeds);
        } else if let Ok(bytes) = fs::read(&path) {
            seeds.push(bytes);
        }
    }
}
