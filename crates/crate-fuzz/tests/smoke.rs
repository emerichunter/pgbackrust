//! Short smoke run of every fuzz target, inside `cargo test --workspace`.
//!
//! The long run is the runner (`cargo run -p crate-fuzz --bin fuzz-runner`) or libFuzzer via
//! `scripts/fuzz.sh`; this test proves the targets build, their seeds are valid inputs, and a
//! bounded run finds nothing, without slowing the suite down.

use crate_fuzz::{Outcome, Target, check, fuzz_target, run_iterations, seeded_corpus};

/// The libFuzzer entry point must accept every seed without panicking: this is the function the
/// `cargo-fuzz` targets call, so a target that aborts on valid input would be a false crash.
#[test]
fn fuzz_entry_point_accepts_seeds() {
    for target in Target::all() {
        for seed in target.seeds() {
            fuzz_target(target, &seed);
        }
    }
}

/// Every built-in seed must be a valid input: a seed the parser rejects would make the fuzzer start
/// from noise instead of from valid input.
#[test]
fn seeds_are_valid() {
    for target in Target::all() {
        for (index, seed) in target.seeds().iter().enumerate() {
            match check(target, seed) {
                Outcome::Ok => {}
                Outcome::Expected => {
                    panic!(
                        "seed {index} of {} was rejected by the parser",
                        target.name()
                    );
                }
                Outcome::Bug(reason) => {
                    panic!("seed {index} of {} found a bug: {reason}", target.name());
                }
            }
        }
    }
}

/// A bounded run of each target must find nothing. The iteration count is small on purpose: the
/// suite pays for it, and the long run is the runner's job.
#[test]
fn smoke_run_finds_no_bug() {
    for target in Target::all() {
        let corpus = seeded_corpus(target, None);
        if let Some(bug) = run_iterations(target, &corpus, 2_000, 0x5eed) {
            panic!("{}", bug.describe());
        }
    }
}
