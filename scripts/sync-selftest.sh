#!/usr/bin/env bash
#
# Self-test for scripts/upstream-sync.sh. It builds a throwaway upstream repository under a temporary
# directory, points the sync at it, and checks three things:
#
#   1. a commit that only touches src/protocol/ is no longer stamped SECURITY (it was, because the
#      classifier tested the pattern "protocol" against the whole path, so every protocol change
#      arrived as a security escalation);
#   2. a real security commit still is, both by path (crypto) and by subject (a CVE marker), and the
#      report prints what matched;
#   3. the report warns when the sync state was rewound since the previous run, and stays quiet when
#      the two agree.
#
# It never touches the port repository: everything happens under a temporary directory. Run it after
# changing the classifier or the report writer; it takes a couple of seconds.
#
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="${TMPDIR:-/tmp}/upstream-sync-selftest.$$"

fail() { echo "SELFTEST FAIL: $*" >&2; exit 1; }
pass() { echo "SELFTEST PASS: $*"; }

cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

rm -rf "$TMP"
mkdir -p "$TMP/scripts" "$TMP/.upstream/reports" "$TMP/up"
ln -s "$REPO/crates" "$TMP/crates"
cp "$REPO/scripts/upstream-sync.sh" "$TMP/scripts/"
cp "$REPO/.upstream/modules.json" "$TMP/.upstream/"

cd "$TMP/up" || fail "cannot enter the scratch upstream"
git init -q .
git config user.email selftest@localhost
git config user.name selftest
git remote add origin "$TMP/up"
mkdir -p src/crypto src/protocol src/command/info
echo a > src/crypto/a.c; echo x > src/protocol/parallel.c; echo y > src/command/info/x.c
git add -A && git commit -qm "root commit"
BASE="$(git rev-parse HEAD)"
echo b > src/protocol/parallel.c; git add -A
git commit -qm "Fix an availability bug in the parallel executor"
echo c > src/crypto/a.c; git add -A
git commit -qm "Fix CVE-2026-1234: reject a truncated crypto header"
echo d > src/command/info/x.c; git add -A
git commit -qm "Fix CVE-9999-1 in the info reader"
git branch -M master
git fetch origin -q
TIP="$(git rev-parse master)"

seed_state() {
  python3 - "$TMP" "$BASE" <<'PY'
import json, sys
json.dump({"upstream_repo": "selftest", "last_processed": sys.argv[2], "last_fetched": "2026-12-30",
           "processed_count": 1}, open(sys.argv[1] + "/.upstream/state.json", "w"))
PY
}
prev_report() {  # $1 = the tip to record in the previous day's report
  printf '## 2026-12-30\n\n- upstream tip: %s (2026-12-30 10:00:00 +0000)\n- new commits since seed: 0\n' "$1" \
    > "$TMP/.upstream/reports/2026-12-30.md"
}
run() { UPSTREAM_REPO="$TMP/up" bash "$TMP/scripts/upstream-sync.sh" 2>&1; }
report() { cat "$TMP/.upstream/reports/$(date -u +%F).md"; }

bash -n "$REPO/scripts/upstream-sync.sh" || fail "the sync script does not parse"

# 1 and 2: classification, on a state that was rewound, which is also case 3's positive branch.
seed_state; prev_report "$TIP"
out="$(run)" || fail "the sync script exited non-zero"
rep="$(report)"

# The mapping decides whether a ported area reports PORTED or PENDING; what this test pins is that a
# directory name is not a security signal, and that the commit still lands on the right crate.
grep -qE "^- \[(PORTED|PENDING)\] .*Fix an availability bug in the parallel executor" <<<"$rep" \
  || { echo "$rep"; fail "a protocol-only commit was classified neither PORTED nor PENDING"; }
grep -q "crate: crate-protocol" <<<"$rep" \
  || { echo "$rep"; fail "the protocol commit did not land on crate-protocol"; }
grep -q "matched: path 'crypto' in src/crypto/a.c" <<<"$rep" \
  || { echo "$rep"; fail "a crypto path did not produce a SECURITY match, or the reason is not printed"; }
grep -q "matched: subject 'cve-'" <<<"$rep" \
  || { echo "$rep"; fail "a CVE in the subject did not produce a SECURITY match, or the reason is not printed"; }
grep -q "WARNING: the base of this run .* is not the tip of the previous report" <<<"$rep" \
  || { echo "$rep"; fail "a rewound state produced no warning"; }
grep -q "SECURITY: 2" <<<"$rep" || { echo "$rep"; fail "expected exactly two security rows"; }
pass "classification and the rewound-state warning"

# 3, negative branch: a state that agrees with the previous report must not warn.
seed_state; prev_report "$BASE"
out="$(run)" || fail "the sync script exited non-zero on the second pass"
rep="$(report)"
grep -q "WARNING" <<<"$rep" && { echo "$rep"; fail "a consistent state still produced a warning"; }
pass "no warning when the state agrees with the previous report"

echo "SELFTEST OK"
