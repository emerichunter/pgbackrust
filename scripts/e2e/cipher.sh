#!/usr/bin/env bash
# Bug 1: every backup of an encrypted set must use the key of that set. A full backup, then an
# incremental and a differential by R, each restored by both binaries with PostgreSQL started and
# the data compared. RES=1 adds a full backup by R that is interrupted, resumed and restored.
#
# Usage: FULL=C|R [RES=1] cipher.sh <name> [option=value ...]
#
# --no-archive-check: an online encrypted backup by R fails its archive check (bug 9).
# RES=1 needs FULL=R: after a full by C, R refuses a new full because its label is UTC (bug 10).

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/x.sh"

FULL="${FULL:-C}"
RES="${RES:-}"
export BUG4_WORKAROUND=1

init_case "$@"
set_archive_command_c || step_fail "could not configure archive_command for the source cluster"

mod() {
    run_pg "$PG_BIN/pgbench" -n -c1 -t 100 -h "$E" -p "$SRC_PORT" b >/dev/null 2>&1 &&
        run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -qc \
            "update t2 set v=v||'x' where id%97=0" >/dev/null 2>&1 ||
        step_fail "could not modify the source data"
}

restore_both() {
    restore_and_verify C "$1" "$2"
    restore_and_verify R "$1" "$2"
}

X C stanza-create
X "$FULL" --no-archive-check --type=full backup

for type in incr diff; do
    sleep 1
    mod
    if X R --no-archive-check --type="$type" backup; then
        restore_both "$(latest_label)" "$(srcsum)"
    fi
done

if [ -n "$RES" ] && interrupt_and_resume_full --no-archive-check; then
    restore_both "$RESUMED_LABEL" "$(srcsum)"
fi

scenario_exit
