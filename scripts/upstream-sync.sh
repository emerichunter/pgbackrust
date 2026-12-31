#!/usr/bin/env bash
#
# PgBackRust upstream sync. Fetch pgBackRest. classify new commits. write report.
# Never writes to the upstream repo. Never commits. Never pushes.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM="${UPSTREAM_REPO:-/root/pgbackrest}"
STATE="$ROOT/.upstream/state.json"
MODULES="$ROOT/.upstream/modules.json"
REPORTS="$ROOT/.upstream/reports"
STAMP="$(date -u +%Y-%m-%d)"
REPORT="$REPORTS/$STAMP.md"

# ---------------------------------------------------------------- fetch upstream
if [ ! -d "$UPSTREAM/.git" ]; then
  echo "ERROR: upstream repo not found at $UPSTREAM" >&2
  exit 1
fi

git -C "$UPSTREAM" fetch origin --quiet 2>/dev/null || git -C "$UPSTREAM" fetch --quiet
UPSTREAM_BRANCH="$(git -C "$UPSTREAM" symbolic-ref refs/remotes/origin/HEAD 2>/dev/null | sed 's|refs/remotes/||' || echo origin/master)"
TIP="$(git -C "$UPSTREAM" rev-parse "$UPSTREAM_BRANCH")"
TIP_DATE="$(git -C "$UPSTREAM" log -1 --format=%ci "$TIP")"

# ------------------------------------------------------------------ load state (python3: state.json + modules.json)
eval "$(python3 - "$STATE" "$TIP" "$STAMP" <<'PYEOF'
import json, sys, datetime
state_path, tip, stamp = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(state_path) as f: state = json.load(f)
except Exception:
    state = {"last_processed": None}
last = state.get("last_processed")
print(f'LAST_PROCESSED={last or ""}')
print(f'PREV_COUNT={state.get("processed_count", 0)}')
PYEOF
)"

# ------------------------------------------------------------------ no new commits?
if [ "$LAST_PROCESSED" = "$TIP" ]; then
  echo "Up to date at $TIP (no new upstream commits)"
  python3 - "$STATE" "$TIP" "$STAMP" "$PREV_COUNT" <<'PYEOF'
import json, sys
state_path, tip, stamp, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
state = json.load(open(state_path))
state["last_fetched"] = stamp
json.dump(state, open(state_path, "w"), indent=2)
PYEOF
  exit 0
fi

# ------------------------------------------------------------------ classify commits
python3 - "$UPSTREAM" "$LAST_PROCESSED" "$TIP" "$MODULES" "$REPORT" <<'PYEOF'
import json, subprocess, sys, os

upstream, last, tip, modules_path, report_path = sys.argv[1:6]
mod = json.load(open(modules_path))
mapping = mod["mapping"]

# A mapping that points at a crate which does not exist classifies every change under it as
# PENDING, silently. That is how 38 of 40 patterns rotted. Refuse to classify instead.
crate_root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(modules_path))), "crates")
existing = set(os.listdir(crate_root)) if os.path.isdir(crate_root) else set()
broken = [m for m in mapping if m["crate"] not in existing and not m.get("planned")]
if broken:
    for m in broken:
        print(f"MAPPING ERROR: {m['pattern']} -> {m['crate']} (no such crate, and not planned)",
              file=sys.stderr)
    print(f"{len(broken)} broken mapping entr(y/ies); classification aborted", file=sys.stderr)
    sys.exit(3)

def matched(f):
    """First entry whose pattern prefixes the path. Order is specific-first by convention."""
    for m in mapping:
        if f.startswith(m["pattern"]):
            return m
    return None
security_pat = mod.get("security_patterns", [])
security_msg_pat = mod.get("security_message_patterns", [])
ignored_pat = mod.get("ignored_paths", [])
import re
ignored_re = [re.compile(p) for p in ignored_pat]

def security_hit(subject, f):
    """What made this a security candidate, or None: a path match first, else a subject match.

    A directory name is not a signal. Testing "protocol" against every path stamped every protocol
    change SECURITY, which is how an availability fix arrived as a security escalation. The reason is
    returned and printed, so a false positive is visible without opening the diff.
    """
    for p in security_pat:
        if p in f.lower():
            return f"path '{p}' in {f}"
    for p in security_msg_pat:
        if p in subject.lower():
            return f"subject '{p}'"
    return None

def classify(subject, files):
    # Precedence: SECURITY > PORTED > PENDING > INFRA. A commit that touches a ported crate
    # must surface as PORTED even when it also edits a not-started command; otherwise the ported
    # touch is silently filed PENDING and never raises a port plan (this hid d43655685c61,
    # ade74042adca and 66351527593f). The order of files inside the commit must not decide the
    # kind, and the matched entry decides the crate, not any entry sharing the crate name.
    ported = None
    pending = None
    for f in files:
        if any(r.search(f) for r in ignored_re):
            continue
        sec = security_hit(subject, f)
        hit = matched(f)
        if not hit and not sec:
            continue
        if sec:
            return ("SECURITY", hit["crate"] if hit else None, sec)
        if hit["status"] == "ported":
            if ported is None:
                ported = hit
        elif pending is None:
            pending = hit
    if ported is not None:
        return ("PORTED", ported["crate"], None)
    if pending is not None:
        return ("PENDING", pending["crate"], None)
    return ("INFRA", None, None)

if not last:
    print("No baseline. Seeding state to tip. Run again tomorrow for a delta report.")
    base = tip + "^"  # seed: show nothing
else:
    base = last

out = subprocess.run(
    ["git", "-C", upstream, "log", "--name-only", "--format=%H%x09%s", f"{base}..{tip}"],
    capture_output=True, text=True, check=True).stdout

rows = []
cur = None
for line in out.splitlines():
    if not line.strip():
        continue
    if "\t" in line:
        parts = line.split("\t", 1)
        if len(parts) == 2 and len(parts[0]) == 40:
            cur = {"hash": parts[0][:12], "subject": parts[1], "files": [], "kind": "INFRA"}
            rows.append(cur)
            continue
    if cur is not None:
        cur["files"].append(line.strip())

counts = {"PORTED": 0, "PENDING": 0, "SECURITY": 0, "INFRA": 0}
for r in rows:
    kind, crate, why = classify(r["subject"], r["files"])
    r["kind"], r["crate"], r["why"] = kind, crate, why
    counts[kind] = counts.get(kind, 0) + 1

# The sync state is deliberately untracked now (see .gitignore): this repository is worked on with git,
# and a checkout or a reset --hard rewinds tracked files. When that happened on 2026-12-30 and again on
# 2026-12-31, the state silently fell back a day and the same commit was reported twice without a word.
# Compare this run's base with the previous report's tip, and say so in the report when they disagree.
prev_tip = None
try:
    rdir = os.path.dirname(report_path)
    others = sorted(p for p in os.listdir(rdir) if p.endswith(".md") and os.path.join(rdir, p) != report_path)
    if others:
        with open(os.path.join(rdir, others[-1])) as g:
            for line in g:
                if line.startswith("- upstream tip: "):
                    prev_tip = line.split()[3].strip()
                    break
except Exception:
    prev_tip = None

os.makedirs(os.path.dirname(report_path), exist_ok=True)
with open(report_path + ".tmp", "w") as f:
    f.write(f"## {os.path.basename(report_path)[:-3]}\n\n")
    f.write(f"- upstream tip: {tip[:12]} ({subprocess.run(['git','-C',upstream,'log','-1','--format=%ci',tip],capture_output=True,text=True).stdout.strip()})\n")
    f.write(f"- new commits since {last or 'seed'}: {len(rows)}\n")
    if prev_tip and last and not last.startswith(prev_tip):
        f.write(f"- WARNING: the base of this run ({last[:12]}) is not the tip of the previous report "
                f"({prev_tip[:12]}). The state was rewound between the two runs, so a commit may be "
                f"reported twice. Look for a git operation on this repository (checkout, reset --hard).\n")
    f.write(f"- PORTED: {counts.get('PORTED',0)} | PENDING: {counts.get('PENDING',0)} | SECURITY: {counts.get('SECURITY',0)} | INFRA: {counts.get('INFRA',0)}\n\n")
    if not rows:
        f.write("No commits classified (baseline seed).\n")
    for r in rows:
        f.write(f"- [{r['kind']}] {r['hash']} {r['subject']}\n")
        if r["crate"]:
            f.write(f"  - crate: {r['crate']}\n")
        if r["kind"] == "PORTED":
            f.write("  - ACTION: port. parity both directions. benchmark. commit.\n")
        if r["kind"] == "SECURITY":
            f.write(f"  - matched: {r.get('why') or 'no rule matched'}\n")
            f.write("  - ACTION: assess immediately. escalate to user.\n")
os.replace(report_path + ".tmp", report_path)
print(f"report: {report_path}")
print(f"counts: {counts}")
PYEOF

# ------------------------------------------------------------------ update state
python3 - "$STATE" "$TIP" "$STAMP" "$PREV_COUNT" "$(python3 - "$REPORT" <<'PYEOF'
import json, sys
# count only classified commit rows ("- [KIND] ...")
rows = sum(1 for line in open(sys.argv[1]) if line.startswith("- ["))
print(rows)
PYEOF
)" <<'PYEOF'
import json, sys
state_path, tip, stamp, prev, added = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
try:
    state = json.load(open(state_path))
except Exception:
    state = {}
state["last_processed"] = tip
state["last_fetched"] = stamp
state["processed_count"] = prev + added
json.dump(state, open(state_path, "w"), indent=2)
print(f"state updated: last_processed={tip[:12]} total={state['processed_count']}")
PYEOF