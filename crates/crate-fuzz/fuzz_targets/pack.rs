#![no_main]
//! cargo-fuzz entry point for the pack target (upstream `test/fuzz/pack.c`).
//!
//! `scripts/fuzz.sh` generates the cargo-fuzz project and copies this file into it; the target body
//! lives in `crate-fuzz` so the committed engine and libFuzzer run the same code.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    crate_fuzz::fuzz_target(crate_fuzz::Target::Pack, data);
});
