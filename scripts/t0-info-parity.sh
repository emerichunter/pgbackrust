#!/usr/bin/env bash
# T0 — read compatibility. Does PgBackRust produce byte-identical `info` output for a repository
# that the real pgBackRest binary wrote?
#
# This is the cheapest real test of R1 (never break read compatibility) and it needs no backup
# code: the oracle writes the repository, we only read it.
#
# Three fixtures, each a different shape of repository:
#   1. empty        — no stanza at all. Really tests [] vs null and the empty-container rules.
#   2. stanza-only  — stanza created, no backup yet. Tests archive and stanza sections.
#   3. with-backup  — one full backup. Tests the manifest-derived fields. Needs a live PostgreSQL.
#
# Exit: 0 all comparable fixtures match. 1 a comparison differed. 2 nothing could be compared
# (no binary, no oracle). Never exit 0 on an empty run.
#
# Usage: scripts/t0-info-parity.sh [candidate-binary]
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ORACLE="${PGBACKREST_ORACLE:-/root/.hermes/tools/pgbackrest-oracle}"
CANDIDATE="${1:-${PGBACKRUST_BIN:-$REPO_ROOT/target/debug/pgbackrust}}"
WORK="${T0_DIR:-/tmp/pgbr-t0}"
PG_PATH="${PG_PATH:-/var/lib/postgresql/16/main}"
PG_PORT="${PG_PORT:-5432}"

pass=0; fail=0; skip=0; ran=0

say()  { printf '%s\n' "$*"; }
fail_on() { say "FAIL  $*"; fail=$((fail + 1)); }
skip_on() { say "SKIP  $*"; skip=$((skip + 1)); }

[ -x "$ORACLE" ] || { say "cannot run: oracle missing at $ORACLE"; exit 2; }
[ -x "$CANDIDATE" ] || { say "cannot run: candidate binary missing at $CANDIDATE"; exit 2; }

mkdir -p "$WORK"

# Compare one fixture across both binaries and both output formats. Byte equality is the standard:
# a reordered key is a different document to every consumer that diffs or hashes it.
compare() {
    local name="$1" repopath="$2"
    local conf="$WORK/$name.conf"

    cat > "$conf" <<EOF
[global]
repo1-path=$repopath
log-path=$WORK/log
lock-path=$WORK/lock

[test]
pg1-path=$PG_PATH
pg1-port=$PG_PORT
EOF

    local fmt
    for fmt in json text; do
        local want="$WORK/$name.$fmt.oracle" got="$WORK/$name.$fmt.rust"
        "$ORACLE" --config="$conf" --stanza=test --allow-root info --output="$fmt" > "$want" 2>"$WORK/$name.$fmt.oracle.err"
        local orc=$?
        "$CANDIDATE" --config="$conf" --stanza=test --allow-root info --output="$fmt" > "$got" 2>"$WORK/$name.$fmt.rust.err"
        local crc=$?

        if [ "$orc" -ne 0 ] && [ "$crc" -ne 0 ]; then
            skip_on "$name/$fmt: both binaries errored"
            continue
        fi
        if [ "$orc" -ne 0 ]; then
            skip_on "$name/$fmt: oracle errored ($(tail -1 "$WORK/$name.$fmt.oracle.err"))"
            continue
        fi
        ran=$((ran + 1))
        if [ "$crc" -ne 0 ]; then
            fail_on "$name/$fmt: candidate exited $crc: $(tail -1 "$WORK/$name.$fmt.rust.err")"
            continue
        fi
        if cmp -s "$want" "$got"; then
            say "PASS  $name/$fmt  $(wc -c < "$want") bytes identical"
            pass=$((pass + 1))
        else
            fail_on "$name/$fmt: differs — oracle $(wc -c < "$want") bytes, candidate $(wc -c < "$got") bytes"
            diff -u "$want" "$got" | head -20 | sed 's/^/        /'
        fi
    done
}

# ── Fixture 1: empty repository. No stanza, no data directory, nothing.
rm -rf "$WORK/empty"; mkdir -p "$WORK/empty/repo"
compare empty "$WORK/empty/repo"

# ── Fixture 2: stanza created, no backup.
if pg_isready -q -p "$PG_PORT" 2>/dev/null; then
    rm -rf "$WORK/stanza"; mkdir -p "$WORK/stanza/repo"
    stanza_conf="$WORK/stanza.conf"
    cat > "$stanza_conf" <<EOF
[global]
repo1-path=$WORK/stanza/repo
log-path=$WORK/log
lock-path=$WORK/lock

[test]
pg1-path=$PG_PATH
pg1-port=$PG_PORT
EOF
    if "$ORACLE" --config="$stanza_conf" --stanza=test --allow-root stanza-create >"$WORK/stanza.create.log" 2>&1; then
        compare stanza "$WORK/stanza/repo"
    else
        skip_on "stanza: stanza-create failed: $(tail -1 "$WORK/stanza.create.log")"
    fi

    # ── Fixture 3: one full backup. Slow but it is the only fixture where the manifest matters.
    if [ "${T0_WITH_BACKUP:-0}" = "1" ]; then
        # --no-archive-check because the cluster is shared: its archive_command points at the
        # fixture repository, which this script deletes and recreates on every run, so WAL pushes
        # fail between runs and a plain backup would time out waiting for a segment. The backup
        # itself is genuine — manifest, checksums and all — only the archive check is skipped.
        if "$ORACLE" --config="$stanza_conf" --stanza=test --allow-root backup --type=full --no-archive-check >"$WORK/backup.log" 2>&1; then
            compare with-backup "$WORK/stanza/repo"
        else
            skip_on "with-backup: backup failed: $(tail -1 "$WORK/backup.log")"
        fi
    else
        skip_on "with-backup: set T0_WITH_BACKUP=1 to include it"
    fi
else
    skip_on "stanza: PostgreSQL not reachable on port $PG_PORT"
    skip_on "with-backup: needs PostgreSQL"
fi

say ""
say "T0: $pass passed, $fail failed, $skip skipped (${ran} comparisons run)"
if [ "$ran" -eq 0 ]; then
    say "T0 INCONCLUSIVE: no comparison could be made"
    exit 2
fi
[ "$fail" -eq 0 ] || exit 1
exit 0
