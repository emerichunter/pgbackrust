#!/usr/bin/env bash
# Print the ported surface of one or more upstream headers against the Rust tree.
#
# The gate measures this; so should the agent, before it decides it is finished. A round that
# implements 7 of 33 functions compiles, tests green, and looks complete from the inside.
#
# The upstream surface is read THROUGH GIT at the synced tip, never from the mirror's working
# tree. The checkout is pinned at 4c65010e and predates 2.60, so a header that upstream has since
# trimmed (interface.h still declared pgWalName/pgWalPath/pgXactPath/pgLsnName) would otherwise be
# demanded of a round whose whole job is to delete them. Reading the tip makes a removal round
# measurable instead of impossible.
#
# Usage: scripts/parity-status.sh src/info/manifest/manifest.h [more.h ...]
# Exit: 0 when every FN_EXTERN function has a Rust counterpart, 1 otherwise.

set -uo pipefail

UPSTREAM="${UPSTREAM:-/root/pgbackrest}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO" || exit 2

if [ "$#" -eq 0 ]; then
    echo "usage: $0 <upstream header or .c> [...]" >&2
    exit 2
fi

# --------------------------------------------------------------------------- reference resolution
# Prefer the tip the sync last processed (the commit the ledger is written against), then
# origin/HEAD. An unresolvable ref falls back to the working tree, which is stale but better than
# measuring nothing.
UPSTREAM_REF="${UPSTREAM_REF:-}"
if [ -z "$UPSTREAM_REF" ]; then
    UPSTREAM_REF="$(python3 -c 'import json,sys
try:
    print(json.load(open(sys.argv[1])).get("last_processed") or "")
except Exception:
    print("")' "$REPO/.upstream/state.json" 2>/dev/null)"
fi
if [ -z "$UPSTREAM_REF" ]; then
    UPSTREAM_REF="$(git -C "$UPSTREAM" symbolic-ref refs/remotes/origin/HEAD 2>/dev/null | sed 's|refs/remotes/||')"
fi
if [ -n "$UPSTREAM_REF" ] && ! git -C "$UPSTREAM" cat-file -e "$UPSTREAM_REF^{commit}" 2>/dev/null; then
    UPSTREAM_REF=""
fi

exists() { # <path> — is the file present at the reference (or in the working tree)?
    if [ -n "$UPSTREAM_REF" ] && git -C "$UPSTREAM" cat-file -e "$UPSTREAM_REF:$1" 2>/dev/null; then
        return 0
    fi
    [ -f "$UPSTREAM/$1" ]
}

show() { # <path> — print the file content from the reference, else the working tree.
    if [ -n "$UPSTREAM_REF" ] && git -C "$UPSTREAM" cat-file -e "$UPSTREAM_REF:$1" 2>/dev/null; then
        git -C "$UPSTREAM" show "$UPSTREAM_REF:$1"
    else
        cat "$UPSTREAM/$1"
    fi
}

total_all=0
missing_all=0
for src in "$@"; do
    # A YAML source is a declaration, not a header: the surface is the number of options it
    # declares, compared against the generated Rust table. Same principle, different artefact.
    case "$src" in
      *.yaml)
        declared="$(show "$src" | python3 -c 'import sys, yaml; print(len(yaml.safe_load(sys.stdin).get("option", {})))')"
        built="$(grep -c 'OptionDef {' crates/crate-config/src/options.rs 2>/dev/null || echo 0)"
        printf '%-52s %3d/%-3d options in table' "$src" "$built" "$declared"
        if [ "${built:-0}" -lt "${declared:-0}" ]; then
            printf '  MISSING: %d options\n' "$((declared - built))"
            total_all=$((total_all + declared)); missing_all=$((missing_all + declared - built))
        else
            printf '  complete\n'
            total_all=$((total_all + declared))
        fi
        continue ;;
    esac
    # A .c file declares its interface in the sibling header, and C signatures there are split
    # across two lines (FN_EXTERN void\ncfgParse(...)), which the extractor below cannot see.
    # Measure the header when there is one; fall back to the .c for header-less modules.
    measure="$src"
    if [ "${src%%.c}" != "$src" ]; then
        hdr="${src%%.c}.h"
        exists "$hdr" && measure="$hdr"
    fi
    if ! exists "$measure"; then
        echo "skip: $src not found"
        continue
    fi
    module="$(basename "$measure" | sed -E 's/\.(c|h)$//')"
    total=0
    missing=()

    while read -r fn; do
        [ -n "$fn" ] || continue
        total=$((total + 1))

        # both accepted idioms: free function, or method with the module prefix stripped
        full="$(printf '%s' "$fn" | sed -E 's/([a-z0-9])([A-Z])/\1_\2/g' | tr 'A-Z' 'a-z')"
        if grep -rqE "fn[[:space:]]+${full}[[:space:]]*[(<]" crates/*/src/ 2>/dev/null; then
            continue
        fi
        rest="${fn#"$module"}"
        if [ -n "$rest" ] && [ "$rest" != "$fn" ]; then
            short="$(printf '%s' "$rest" | sed -E 's/([a-z0-9])([A-Z])/\1_\2/g' | tr 'A-Z' 'a-z')"
            if grep -rqE "fn[[:space:]]+${short}[[:space:]]*[(<]" crates/*/src/ 2>/dev/null; then
                continue
            fi
        fi
        if grep -qE "^${fn}[[:space:]]*\|" .gate/parity-exceptions.txt 2>/dev/null; then
            continue
        fi
        missing+=("$fn")
    done < <(show "$measure" | perl -ne 'print "$1\n" if /^\s*FN_EXTERN\b.*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/')

    present=$((total - ${#missing[@]}))
    printf '%-52s %2d/%-2d present' "$src" "$present" "$total"
    if [ "${#missing[@]}" -gt 0 ]; then
        printf '  MISSING: %s\n' "${missing[*]}"
    else
        printf '  complete\n'
    fi

    total_all=$((total_all + total))
    missing_all=$((missing_all + ${#missing[@]}))
done

echo
if [ "$missing_all" -eq 0 ]; then
    echo "SURFACE COMPLETE: $total_all/$total_all"
    exit 0
fi
echo "SURFACE INCOMPLETE: $((total_all - missing_all))/$total_all, $missing_all missing"
exit 1
