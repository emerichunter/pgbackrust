#!/usr/bin/env bash
# Single entry point for the end-to-end harness.
#
# Adopted from the second independent review, 27 December 2026. Runs the scenarios in order and
# exits non-zero on the first failing scenario; each scenario itself continues through its steps so
# a red run still prints the complete list of OK/FAIL steps with their scenario names.
#
# Environment (all optional, see x.sh/README.md): C_BIN, R_BIN, E2E_ROOT, PG_BIN, E2E_TZ,
# SRC_PORT, RESTORE_PORT_BASE.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/x.sh
. "$SCRIPT_DIR/x.sh"

cleanup() {
    if [ -d "$E" ]; then
        while IFS= read -r pidfile; do
            local dir
            dir="$(dirname "$pidfile")"
            run_pg "$PG_BIN/pg_ctl" -D "$dir" -m immediate -w stop >/dev/null 2>&1 || true
        done < <(find "$E" -name postmaster.pid 2>/dev/null)
    fi
}
trap cleanup EXIT

CIPHER_PASS='SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY='
BUNDLE_ZST=$'repo1-bundle=y\nrepo1-block=y\ncompress-type=zst'

run_scenario() {
    local name="$1"
    shift
    echo
    echo "=== scenario: $name ==="
    if "$@"; then
        echo "SCENARIO OK: $name"
    else
        local rc=$?
        echo "E2E FAILED SCENARIO: $name (exit $rc)"
        exit "$rc"
    fi
}

echo "=== setup ==="
if ! bash "$SCRIPT_DIR/setup.sh"; then
    echo "E2E FAILED SCENARIO: setup"
    exit 1
fi

# The scenarios of closed bugs come first: the first failure ends the run, and the ones below still
# fail on open bugs.
run_scenario "tablespace" \
    bash "$SCRIPT_DIR/tablespace.sh" tablespace

run_scenario "cipher-full-by-c" \
    env FULL=C bash "$SCRIPT_DIR/cipher.sh" cipher-c \
    repo1-cipher-type=aes-256-cbc \
    "repo1-cipher-pass=$CIPHER_PASS" \
    compress-type=zst

run_scenario "cipher-full-by-r-resume" \
    env FULL=R RES=1 bash "$SCRIPT_DIR/cipher.sh" cipher-r \
    repo1-cipher-type=aes-256-cbc \
    "repo1-cipher-pass=$CIPHER_PASS" \
    compress-type=zst

run_scenario "cipher-bundle-block" \
    env FULL=C bash "$SCRIPT_DIR/cipher.sh" cipher-bundle-block \
    repo1-cipher-type=aes-256-cbc \
    "repo1-cipher-pass=$CIPHER_PASS" \
    compress-type=zst repo1-bundle=y repo1-block=y

run_scenario "croise-plain" \
    bash "$SCRIPT_DIR/test-croise.sh" plain 6100 ""

run_scenario "croise-bundle-block-zst" \
    bash "$SCRIPT_DIR/test-croise.sh" bundle-block-zst 6110 "$BUNDLE_ZST"

run_scenario "iso-encrypted" \
    env SEQ=C,R RES=1 bash "$SCRIPT_DIR/iso.sh" iso-enc \
    repo1-cipher-type=aes-256-cbc \
    "repo1-cipher-pass=$CIPHER_PASS" \
    compress-type=zst

run_scenario "p4-tablespace-expire-pitr-resume" \
    bash "$SCRIPT_DIR/p4.sh" p4

run_scenario "p5-cross-chain-encrypted" \
    env XO="--repo1-bundle=y --repo1-block=y" PASS=nope \
    bash "$SCRIPT_DIR/p5.sh" p5 \
    repo1-cipher-type=aes-256-cbc \
    "repo1-cipher-pass=$CIPHER_PASS" \
    compress-type=zst
