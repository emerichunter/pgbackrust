//! The committed fuzz runner: mutate the seed corpus and drive the three targets.
//!
//! `scripts/fuzz.sh` prefers libFuzzer (cargo-fuzz) when it is installed; this binary is the
//! fallback that always works, so the targets can be run without a nightly toolchain or a new
//! dependency. It reads no environment variable: every input is a command-line argument, so the
//! gate never skips it.
//!
//! ```text
//! fuzz-runner pack  --iterations 5000000 --seed 73
//! fuzz-runner json  --corpus crates/crate-fuzz/corpus/json
//! fuzz-runner ini   --file /path/to/one/input
//! ```

use std::path::PathBuf;
use std::process::ExitCode;

use crate_fuzz::{Outcome, Target, check, hex, run_iterations, seeded_corpus};

/// Parsed command line.
struct Args {
    target: Target,
    iterations: u64,
    seed: u64,
    corpus: Option<PathBuf>,
    file: Option<PathBuf>,
}

/// Parse `json|ini|pack` into a target.
fn parse_target(name: &str) -> Option<Target> {
    match name {
        "json" => Some(Target::Json),
        "ini" => Some(Target::Ini),
        "pack" => Some(Target::Pack),
        _ => None,
    }
}

/// Print usage and return a failure code.
fn usage() -> ExitCode {
    eprintln!(
        "usage: fuzz-runner <json|ini|pack> [--iterations N] [--seed N] [--corpus DIR] [--file PATH]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(target_name) = args.next() else {
        return usage();
    };
    let Some(target) = parse_target(&target_name) else {
        return usage();
    };

    let mut parsed = Args {
        target,
        iterations: 1_000_000,
        seed: 0,
        corpus: None,
        file: None,
    };

    let rest: Vec<std::string::String> = args.collect();
    let mut idx = 0;
    while idx < rest.len() {
        match rest[idx].as_str() {
            "--iterations" => {
                idx += 1;
                let Some(value) = rest.get(idx) else {
                    return usage();
                };
                match value.parse() {
                    Ok(value) => parsed.iterations = value,
                    Err(_) => return usage(),
                }
            }
            "--seed" => {
                idx += 1;
                let Some(value) = rest.get(idx) else {
                    return usage();
                };
                match value.parse() {
                    Ok(value) => parsed.seed = value,
                    Err(_) => return usage(),
                }
            }
            "--corpus" => {
                idx += 1;
                let Some(value) = rest.get(idx) else {
                    return usage();
                };
                parsed.corpus = Some(PathBuf::from(value));
            }
            "--file" => {
                idx += 1;
                let Some(value) = rest.get(idx) else {
                    return usage();
                };
                parsed.file = Some(PathBuf::from(value));
            }
            _ => return usage(),
        }
        idx += 1;
    }

    if let Some(path) = parsed.file {
        return run_one(parsed.target, &path);
    }

    let default_corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(parsed.target.name());
    let corpus = seeded_corpus(parsed.target, Some(&default_corpus));

    println!(
        "fuzz target={} corpus={} seeds iterations={} seed={}",
        parsed.target.name(),
        corpus.len(),
        parsed.iterations,
        parsed.seed,
    );

    let start = std::time::Instant::now();
    if let Some(bug) = run_iterations(parsed.target, &corpus, parsed.iterations, parsed.seed) {
        println!("\nBUG FOUND\n{}", bug.describe());
        println!(
            "\nreproduce: fuzz-runner {} --seed {} --iterations {}",
            bug.target.name(),
            bug.seed,
            bug.iteration + 1
        );
        return ExitCode::FAILURE;
    }

    let elapsed = start.elapsed();
    println!(
        "no bug in {} iterations of {} ({} ms)",
        parsed.iterations,
        parsed.target.name(),
        elapsed.as_millis(),
    );
    ExitCode::SUCCESS
}

/// Run a single input file and report the outcome.
fn run_one(target: Target, path: &std::path::Path) -> ExitCode {
    let input = match std::fs::read(path) {
        Ok(input) => input,
        Err(err) => {
            eprintln!("cannot read {}: {err}", path.display());
            return ExitCode::from(2);
        }
    };
    match check(target, &input) {
        Outcome::Ok => {
            println!("ok ({} bytes, {})", input.len(), hex(&input));
            ExitCode::SUCCESS
        }
        Outcome::Expected => {
            println!("expected rejection ({} bytes)", input.len());
            ExitCode::SUCCESS
        }
        Outcome::Bug(reason) => {
            println!("BUG: {reason}\ninput hex: {}", hex(&input));
            ExitCode::FAILURE
        }
    }
}
