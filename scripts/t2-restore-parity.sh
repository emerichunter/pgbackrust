#!/usr/bin/env bash
# T2 — restore parity. Does our restore produce the same tree as the real pgBackRest?
#
# The question is not "does it start" but "are the bytes identical". A restore that silently
# drops a file, a mode bit or an mtime is a data-loss bug, and only a byte comparison finds it.
#
# Method: restore the same repository twice — once with the oracle, once with our binary — into
# two empty directories, then compare the trees and their metadata.
#
# Usage: t2-restore-parity.sh <repo1-path> <stanza> <work-dir> [set-label]
# Exit: 0 identical, 1 differences, 2 cannot run.
set -uo pipefail

ORACLE="${PGBACKREST_ORACLE:-/root/.hermes/tools/pgbackrest-oracle}"
CANDIDATE="${PGBACKRUST_BIN:-/root/pgbackrust/target/release/pgbackrust}"
REPO="${1:?usage: t2-restore-parity.sh <repo1-path> <stanza> <work-dir> [set-label]}"
STANZA="${2:?stanza}"
WORK="${3:?work dir}"
SET="${4:-}"

[ -x "$ORACLE" ] || { echo "cannot run: oracle missing"; exit 2; }
[ -x "$CANDIDATE" ] || { echo "cannot run: candidate missing at $CANDIDATE"; exit 2; }
[ -d "$REPO" ] || { echo "cannot run: repository $REPO missing"; exit 2; }

rm -rf "$WORK"; mkdir -p "$WORK"/{a,b,log}
cat > "$WORK/c.conf" <<EOF
[global]
repo1-path=$REPO
log-path=$WORK/log
log-level-console=warn

[$STANZA]
pg1-path=$WORK/a
EOF

fail=0
ok() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }

set_arg=(); [ -n "$SET" ] && set_arg=(--set="$SET")
# --type=none on both sides: this script measures file materialisation. Recovery configuration is
# a separate round, and our binary refuses to guess at it rather than write a wrong one.
type_arg=(${RESTORE_ARGS:---type=none})

# --- A: the oracle restores first, into $WORK/a
"$ORACLE" --config="$WORK/c.conf" --stanza="$STANZA" --allow-root restore "${set_arg[@]}" "${type_arg[@]}" \
  >"$WORK/a.log" 2>&1 && ok "oracle restore" || bad "oracle restore: $(tail -1 "$WORK/a.log")"

# --- B: ours restores into $WORK/b
sed "s#pg1-path=$WORK/a#pg1-path=$WORK/b#" "$WORK/c.conf" > "$WORK/c2.conf"
"$CANDIDATE" --config="$WORK/c2.conf" --stanza="$STANZA" --allow-root restore "${set_arg[@]}" "${type_arg[@]}" \
  >"$WORK/b.log" 2>&1 && ok "our restore" || bad "our restore: $(tail -1 "$WORK/b.log")"

# --- C: compare, with a floor so two empty trees cannot pass
count_a=$(find "$WORK/a" -mindepth 1 | wc -l)
count_b=$(find "$WORK/b" -mindepth 1 | wc -l)
[ "$count_a" -gt 200 ] && ok "tree is not empty ($count_a entries)" || bad "oracle tree has only $count_a entries"
[ "$count_a" -eq "$count_b" ] && ok "entry count matches ($count_a)" || bad "entry count differs: oracle $count_a, ours $count_b"

if diff -r --no-dereference "$WORK/a" "$WORK/b" > "$WORK/diff.txt" 2>&1; then
  ok "trees are byte-identical"
else
  bad "trees differ: $(head -3 "$WORK/diff.txt" | tr '\n' ' ')"
fi

# metadata: mode and mtime per path, compared as text
( cd "$WORK/a" && find . -mindepth 1 -printf '%p %m %T@\n' | sort ) > "$WORK/meta-a.txt"
( cd "$WORK/b" && find . -mindepth 1 -printf '%p %m %T@\n' | sort ) > "$WORK/meta-b.txt"
if cmp -s "$WORK/meta-a.txt" "$WORK/meta-b.txt"; then
  ok "modes and mtimes match"
else
  bad "modes/mtimes differ: $(diff "$WORK/meta-a.txt" "$WORK/meta-b.txt" | head -4 | tr '\n' ' ')"
fi

printf '\nT2 %s — %d failure(s)\n' "$([ "$fail" -eq 0 ] && echo PASS || echo FAIL)" "$fail"
exit $([ "$fail" -eq 0 ] && echo 0 || echo 1)
