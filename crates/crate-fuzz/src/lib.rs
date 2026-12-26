//! Fuzz targets for the PgBackRust parsers that read bytes we did not write.
//!
//! Upstream fuzzes three parsers in `test/fuzz/`: the manifest JSON reader, the INI configuration
//! reader, and the protocol pack reader. This crate reproduces each target's input construction and
//! assertions against the port's own parsers (`crate-types` json, `crate-config` ini, `crate-pack`),
//! so a bug the upstream target would find, this one finds too.
//!
//! # Engine
//!
//! `scripts/fuzz.sh` runs the targets under libFuzzer (cargo-fuzz) when that toolchain is present.
//! When it is not, the committed runner (`cargo run -p crate-fuzz --bin fuzz-runner`) drives the
//! same targets with the deterministic mutation engine in [`engine`], which keeps the shipped
//! workspace free of a fuzzing dependency (AGENTS.md R8): the libFuzzer engine is generated on
//! demand and is never committed.
//!
//! # Regression safety
//!
//! `tests/smoke.rs` runs a short, bounded number of iterations of each target inside
//! `cargo test --workspace`, so a target that stops compiling or starts finding a bug fails the
//! suite without making it minutes slower.

pub mod corpus;
pub mod engine;
pub mod ini_target;
pub mod json_target;
pub mod pack_target;
pub mod silent;

use std::path::Path;

use engine::{Rng, mutate};

/// Which parser a run or a check drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// The manifest/info JSON reader (`crate-types::json`).
    Json,
    /// The INI configuration reader (`crate-config::ini`).
    Ini,
    /// The protocol pack reader (`crate-pack`).
    Pack,
}

impl Target {
    /// The target name as upstream names its fuzz binaries (`fuzz-json`, `fuzz-ini`, `fuzz-pack`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Ini => "ini",
            Self::Pack => "pack",
        }
    }

    /// All targets, in the order upstream's workflow runs them.
    #[must_use]
    pub const fn all() -> [Self; 3] {
        [Self::Ini, Self::Json, Self::Pack]
    }

    /// The built-in seeds for this target (upstream's `test/fuzz/corpus/<name>/`).
    #[must_use]
    pub fn seeds(self) -> Vec<Vec<u8>> {
        match self {
            Self::Json => json_target::seeds(),
            Self::Ini => ini_target::seeds(),
            Self::Pack => pack_target::seeds(),
        }
    }
}

/// The result of running one input through one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The parser accepted the input and every round-trip assertion held.
    Ok,
    /// The parser rejected the input the way it is meant to (a non-fatal error or a known reader
    /// message); this is the expected result for a malformed input, not a bug.
    Expected,
    /// The parser panicked unexpectedly, raised a fatal error, or failed a self-consistency check.
    Bug(String),
}

/// Drive one target over one input. Never panics; an unexpected panic is returned as
/// [`Outcome::Bug`] with the panic message.
#[must_use]
pub fn check(target: Target, data: &[u8]) -> Outcome {
    // Wrap the whole check, not only the caught calls: the INI parser's strict mode runs the JSON
    // reader under its own `catch_unwind`, and an expected rejection there must be quiet too.
    silent::quiet(|| match target {
        Target::Json => json_target::check(data),
        Target::Ini => ini_target::check(data),
        Target::Pack => pack_target::check(data),
    })
}

/// A bug found by a run, with the input that triggered it and how to reproduce it.
#[derive(Clone, Debug)]
pub struct BugRecord {
    /// The target that found the bug.
    pub target: Target,
    /// The iteration index (0-based) within the run.
    pub iteration: u64,
    /// The seed the run used; re-running the same target with this seed and iteration reproduces.
    pub seed: u64,
    /// The input that triggered the bug.
    pub input: Vec<u8>,
    /// The panic message or assertion that failed.
    pub reason: String,
}

impl BugRecord {
    /// A multi-line report: the reason, the location, and the input as hex and as escaped text.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "target={} seed={} iteration={}\nreason: {}\ninput ({} bytes) hex: {}\ninput text: {:?}",
            self.target.name(),
            self.seed,
            self.iteration,
            self.reason,
            self.input.len(),
            hex(&self.input),
            std::string::String::from_utf8_lossy(&self.input),
        )
    }
}

/// Build the seed corpus for a target: the built-in seeds plus every file under `dir` (when given).
#[must_use]
pub fn seeded_corpus(target: Target, dir: Option<&Path>) -> Vec<Vec<u8>> {
    let mut corpus = target.seeds();
    if let Some(dir) = dir {
        corpus.extend(corpus::load_dir(dir));
    }
    corpus
}

/// Run `iterations` mutated inputs through `target`, returning the first bug found.
///
/// The mutation stream is a pure function of `seed`, so a reported [`BugRecord`] reproduces: the
/// same `target`, `seed` and `iteration` regenerate the exact input. This is the committed engine
/// used when libFuzzer is unavailable; see `scripts/fuzz.sh`.
#[must_use]
pub fn run_iterations(
    target: Target,
    corpus: &[Vec<u8>],
    iterations: u64,
    seed: u64,
) -> Option<BugRecord> {
    let mut rng = Rng::new(seed);

    for iteration in 0..iterations {
        let input = if rng.below(10) == 0 && !corpus.is_empty() {
            // Splice two seeds: the interesting parts of two inputs in one.
            let first = &corpus[rng.below(corpus.len())];
            let second = &corpus[rng.below(corpus.len())];
            let mut joined = first.clone();
            joined.extend_from_slice(second);
            joined
        } else if corpus.is_empty() {
            mutate(&mut rng, &[])
        } else {
            let base = &corpus[rng.below(corpus.len())];
            mutate(&mut rng, base)
        };

        if let Outcome::Bug(reason) = check(target, &input) {
            return Some(BugRecord {
                target,
                iteration,
                seed,
                input,
                reason,
            });
        }
    }

    None
}

/// The libFuzzer (cargo-fuzz) entry point body: run one input through a target and panic on a bug.
///
/// The committed `crates/crate-fuzz/fuzz_targets/*.rs` call this from their `fuzz_target!`
/// closures. An expected rejection returns normally; a bug panics, which is exactly what libFuzzer
/// records as a crash. The panic hook is restored after `check`, so the message is printed.
pub fn fuzz_target(target: Target, data: &[u8]) {
    if let Outcome::Bug(reason) = check(target, data) {
        panic!("fuzz bug in {} target: {reason}", target.name());
    }
}

/// Lowercase hex rendering of a byte slice.
#[must_use]
pub fn hex(bytes: &[u8]) -> std::string::String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = std::string::String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
