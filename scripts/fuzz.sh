#!/usr/bin/env bash
# Run the PgBackRust parser fuzz targets (round 73).
#
# The targets live in crates/crate-fuzz and drive the port's own parsers: the manifest/info JSON
# reader (upstream test/fuzz/json.c), the INI reader (test/fuzz/ini.c) and the pack reader
# (test/fuzz/pack.c). Each target follows the shape of its upstream counterpart and adds the
# round-trip assertions the upstream unit tests carry.
#
# Two engines, same targets:
#
#   * libFuzzer (cargo-fuzz) when `cargo fuzz` and a nightly toolchain are installed. This is the
#     D4 engine; it is coverage-guided. Its one dependency, libfuzzer-sys, is generated into the
#     throw-away project below and is never committed, so it does not enter the workspace graph or
#     the shipped binary (AGENTS.md R8; the gate's dependency check rejects an unapproved crate).
#   * the committed std runner (`crate-fuzz`'s `fuzz-runner` binary) otherwise. Deterministic, no
#     dependency, and the engine behind the findings recorded in docs/FEATURE_PARITY.md.
#
# Usage: scripts/fuzz.sh [json|ini|pack ...]        (default: ini json pack)
#
# Environment (shell only; the crate reads none):
#   FUZZ_WORK          scratch dir for the generated cargo-fuzz project (default: /tmp/pgbr-fuzz)
#   FUZZ_SECONDS        per-target libFuzzer wall time, seconds (default: 120)
#   ITERATIONS         iterations per target for the std runner (default: 1000000)
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO" || exit 2
export PATH="/root/.cargo/bin:$PATH"

targets=("$@")
if [ "${#targets[@]}" -eq 0 ]; then
    targets=(ini json pack)
fi

# Prefer libFuzzer when both the tool and a nightly toolchain are present.
engine=std
if cargo fuzz --version >/dev/null 2>&1 && rustup run nightly rustc --version >/dev/null 2>&1; then
    engine=libfuzzer
fi

if [ "$engine" = "libfuzzer" ]; then
    work="${FUZZ_WORK:-/tmp/pgbr-fuzz}"
    rm -rf "$work"
    mkdir -p "$work/fuzz/fuzz_targets"
    cp "$REPO"/crates/crate-fuzz/fuzz_targets/*.rs "$work/fuzz/fuzz_targets/"

    # The generated fuzz crate detaches from the PgBackRust workspace with its own empty [workspace]
    # table; its only external dependency is libfuzzer-sys, fetched from crates.io.
    {
        printf '%s\n' \
            '[package]' \
            'name = "pgbr-fuzz"' \
            'version = "0.0.0"' \
            'edition = "2021"' '' \
            '[package.metadata]' \
            'cargo-fuzz = true' '' \
            '[dependencies]' \
            'libfuzzer-sys = "0.4"' \
            "crate-fuzz = { path = \"$REPO/crates/crate-fuzz\" }" '' \
            '[[bin]]' 'name = "json"' 'path = "fuzz_targets/json.rs"' 'test = false' 'doc = false' 'bench = false' '' \
            '[[bin]]' 'name = "ini"' 'path = "fuzz_targets/ini.rs"' 'test = false' 'doc = false' 'bench = false' '' \
            '[[bin]]' 'name = "pack"' 'path = "fuzz_targets/pack.rs"' 'test = false' 'doc = false' 'bench = false' '' \
            '[workspace]'
    } > "$work/fuzz/Cargo.toml"

    # A shim package so `cargo metadata` finds a project at the working directory.
    printf '%s\n' \
        '[package]' \
        'name = "pgbr-fuzz-shim"' \
        'version = "0.0.0"' \
        'edition = "2021"' \
        'publish = false' > "$work/Cargo.toml"
    mkdir -p "$work/src"
    printf '//! Shim package so cargo fuzz finds a project.\n' > "$work/src/lib.rs"

    # Seed corpus: upstream's test/fuzz/corpus/<target>/.
    for target in "${targets[@]}"; do
        mkdir -p "$work/fuzz/corpus/$target"
        cp "$REPO"/crates/crate-fuzz/corpus/"$target"/* "$work/fuzz/corpus/$target/" 2>/dev/null || true
    done

    seconds="${FUZZ_SECONDS:-120}"
    cd "$work" || exit 2
    for target in "${targets[@]}"; do
        echo "=== libFuzzer: $target for ${seconds}s ==="
        cargo +nightly fuzz run "$target" -- \
            -max_total_time="$seconds" -rss_limit_mb=2560 \
            -artifact_prefix="fuzz/artifacts/$target-" "fuzz/corpus/$target" || exit 1
    done
else
    echo "cargo-fuzz or nightly missing; running the committed std runner instead"
    iterations="${ITERATIONS:-1000000}"
    for target in "${targets[@]}"; do
        echo "=== std runner: $target ${iterations} iterations ==="
        cargo run -q -p crate-fuzz --bin fuzz-runner -- "$target" --iterations "$iterations" || exit 1
    done
fi
