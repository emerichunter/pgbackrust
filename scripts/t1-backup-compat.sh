#!/usr/bin/env bash
# T1 — write compatibility. Does the real pgBackRest accept a repository that PgBackRust wrote?
#
# The acceptance question is not "can we read our own output" but "can the reference binary read
# it". A repository only one implementation understands is a fork, not a drop-in replacement.
#
# Both directions are tested, because they fail for different reasons:
#   A. PgBackRust writes  -> pgBackRest verifies it.  Proves R2. The one that matters.
#   B. pgBackRest writes  -> PgBackRust reads it, byte-identical to pgBackRest's own info.
#
# A repository is only accepted when the reference binary exits 0 on `info` AND `verify`. An
# `info` that prints something is not an acceptance: verify walks the manifests and the checksums.
#
# Exit: 0 both directions pass. 1 a step failed. 2 cannot run (binary, oracle or PostgreSQL).
#
# Usage: scripts/t1-backup-compat.sh [candidate-binary]
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ORACLE="${PGBACKREST_ORACLE:-/root/.hermes/tools/pgbackrest-oracle}"
CANDIDATE="${1:-${PGBACKRUST_BIN:-$REPO_ROOT/target/debug/pgbackrust}}"
WORK="${T1_DIR:-/tmp/pgbr-t1}"
PG_PATH="${PG_PATH:-/var/lib/postgresql/16/main}"
PG_PORT="${PG_PORT:-5432}"

[ -x "$ORACLE" ] || { echo "cannot run: oracle missing at $ORACLE"; exit 2; }
[ -x "$CANDIDATE" ] || { echo "cannot run: candidate binary missing at $CANDIDATE"; exit 2; }
pg_isready -q -p "$PG_PORT" || { echo "cannot run: PostgreSQL not reachable on $PG_PORT"; exit 2; }

fail=0
step() { printf '\n== %s\n' "$*"; }
ok()   { printf 'PASS  %s\n' "$*"; }
bad()  { printf 'FAIL  %s\n' "$*"; fail=$((fail + 1)); }

mkconf() {
    local path="$1" conf="$2"
    cat > "$conf" <<EOF
[global]
repo1-path=$path
log-path=$WORK/log
log-level-console=warn

[test]
pg1-path=$PG_PATH
pg1-port=$PG_PORT
EOF
}

rm -rf "$WORK"; mkdir -p "$WORK"/{ours,theirs,log}

# ── Direction A: PgBackRust writes, pgBackRest verifies.
step "A. PgBackRust writes a repository"
mkconf "$WORK/ours" "$WORK/ours.conf"

"$CANDIDATE" --config="$WORK/ours.conf" --stanza=test --allow-root stanza-create >"$WORK/a-create.log" 2>&1 \
    && ok "stanza-create" || bad "stanza-create: $(tail -1 "$WORK/a-create.log")"

# --no-archive-check: the cluster's archive_command points at a different repository, so the
# start segment can never appear in the repo under test and both binaries would sit out the 60s
# timeout. Archiving has its own test (T2); this one measures whether the written bytes are valid.
"$CANDIDATE" --config="$WORK/ours.conf" --stanza=test --allow-root backup --type=full --no-archive-check >"$WORK/a-backup.log" 2>&1 \
    && ok "backup --type=full" || bad "backup: $(tail -1 "$WORK/a-backup.log")"

step "A. pgBackRest reads what we wrote"
"$ORACLE" --config="$WORK/ours.conf" --stanza=test --allow-root info --output=json >"$WORK/a-info.json" 2>"$WORK/a-info.err" \
    && ok "oracle info --output=json ($(wc -c < "$WORK/a-info.json") bytes)" \
    || bad "oracle info: $(tail -1 "$WORK/a-info.err")"

"$ORACLE" --config="$WORK/ours.conf" --stanza=test --allow-root verify >"$WORK/a-verify.log" 2>&1 \
    && ok "oracle verify" || bad "oracle verify: $(tail -1 "$WORK/a-verify.log")"

# ── Direction B: pgBackRest writes, PgBackRust reads.
step "B. pgBackRest writes a repository, PgBackRust reads it"
mkconf "$WORK/theirs" "$WORK/theirs.conf"

"$ORACLE" --config="$WORK/theirs.conf" --stanza=test --allow-root stanza-create >"$WORK/b-create.log" 2>&1 \
    && ok "oracle stanza-create" || bad "oracle stanza-create: $(tail -1 "$WORK/b-create.log")"

"$ORACLE" --config="$WORK/theirs.conf" --stanza=test --allow-root backup --type=full --no-archive-check >"$WORK/b-backup.log" 2>&1 \
    && ok "oracle backup --type=full" || bad "oracle backup: $(tail -1 "$WORK/b-backup.log")"

"$ORACLE" --config="$WORK/theirs.conf" --stanza=test --allow-root info --output=json >"$WORK/b-info.oracle" 2>/dev/null
"$CANDIDATE" --config="$WORK/theirs.conf" --stanza=test --allow-root info --output=json >"$WORK/b-info.rust" 2>"$WORK/b-info.err"
if cmp -s "$WORK/b-info.oracle" "$WORK/b-info.rust"; then
    ok "info --output=json is byte-identical ($(wc -c < "$WORK/b-info.oracle") bytes)"
else
    bad "info differs — oracle $(wc -c < "$WORK/b-info.oracle") bytes, ours $(wc -c < "$WORK/b-info.rust") bytes"
    diff -u "$WORK/b-info.oracle" "$WORK/b-info.rust" | head -20 | sed 's/^/        /'
fi

printf '\n'
if [ "$fail" -eq 0 ]; then
    echo "T1 PASS: both directions accepted by the reference binary"
    exit 0
fi
echo "T1 FAIL: $fail step(s) failed — see $WORK"
exit 1
