#!/usr/bin/env bash
# The checklist an agent must pass before it commits, using the same measurements the gate uses.
#
# Why: a round that implements 7 of 33 functions compiles, tests green, and looks finished from the
# inside. The agent had no way to discover the gap. This script gives it the same view the gate has,
# so it can close the gap itself instead of being told after the fact.
#
# Usage: scripts/round-selfcheck.sh [upstream header or .c ...]
#   With no arguments, reads sources from .round/sources (one per line, # comments allowed).
#
# Exit: 0 when everything passes. Non-zero on the first failure, with the reason printed.

set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO" || exit 2
export PATH="/root/.cargo/bin:$PATH"

# --fast: the between-steps check. Format, compile, surface. Seconds, not minutes. The full check
# (clippy + the whole suite) is for the moment before committing, because running it after every
# edit spends the step budget on verification instead of on code.
FAST=0
_args=()
for a in "$@"; do
  case "$a" in
    --fast) FAST=1 ;;
    *) _args+=("$a") ;;
  esac
done
set -- ${_args[@]+"${_args[@]}"}
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/root/.hermes/cache/scratch/pgbr-verify}"

fail=0
note() { printf 'FAIL  %-22s %s\n' "$1" "${2:-}"; fail=1; }
ok()   { printf 'PASS  %-22s %s\n' "$1" "${2:-}"; }

# 1. Formatting
if fmt="$(cargo fmt --check 2>&1)"; then
    ok "cargo fmt"
else
    note "cargo fmt" "run: cargo fmt"
fi

# 1b. Compile (fast mode only; clippy below compiles anyway)
if [ "$FAST" -eq 1 ]; then
    if cargo check --workspace --all-targets >/dev/null 2>&1; then
        ok "cargo check" "clean"
    else
        note "cargo check" "does not compile"
    fi
fi

# 2. Lints
if [ "$FAST" -eq 0 ]; then
    clip="$(cargo clippy --workspace --all-targets 2>&1)"
    bad="$(printf '%s' "$clip" | grep -cE '^(error|warning)(\[|:)')"
    if [ "$bad" -eq 0 ]; then ok "clippy" "0 diagnostics"; else
        note "clippy" "$bad diagnostics"
        printf '%s\n' "$clip" | grep -E '^(error|warning)' -A3 | head -30
    fi
else
    ok "clippy" "skipped (--fast)"
fi

# 3. Tests
if [ "$FAST" -eq 1 ]; then
    ok "tests" "skipped (--fast)"
    t=""
else
t="$(cargo test --workspace 2>&1)"
if printf '%s' "$t" | grep -q 'test result: FAILED'; then
    note "tests" "failures"
    printf '%s\n' "$t" | grep -E '^(failures:|---- )' -A4 | head -30
else
    passed="$(printf '%s' "$t" | grep -oE 'test result: ok\. [0-9]+ passed' | awk '{s+=$4} END {print s+0}')"
    ignored="$(printf '%s' "$t" | grep -oE '[0-9]+ ignored' | awk '{s+=$1} END {print s+0}')"
    if [ "${ignored:-0}" -gt 0 ]; then note "tests" "$ignored ignored; the gate rejects ignored tests"
    else ok "tests" "$passed passed"; fi
fi
fi

# 4. Ported surface
sources=("$@")
if [ "${#sources[@]}" -eq 0 ] && [ -f .round/sources ]; then
    mapfile -t sources < <(grep -vE '^\s*(#|$)' .round/sources)
fi
if [ "${#sources[@]}" -gt 0 ]; then
    echo
    if bash scripts/parity-status.sh "${sources[@]}"; then
        ok "surface" "complete"
    else
        note "surface" "functions missing, see the list above"
    fi
else
    echo
    echo "note: no sources given and no .round/sources file, so the surface is NOT checked"
fi

echo
if [ "$fail" -eq 0 ]; then
    echo "SELFCHECK PASS: you may commit now."
    exit 0
fi
echo "SELFCHECK FAIL: fix the items above and run this again. Do not commit yet."
exit 1
