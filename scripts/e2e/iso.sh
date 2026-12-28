#!/usr/bin/env bash
# Isolate bug 1 (encrypted incremental/resumed backups) and bug 10 (non-UTC labels): a full
# backup, then optional incrementals, each restored by both binaries with PostgreSQL started and
# the data compared; RES=1 adds an interrupted full backup that must resume before restoring.
#
# Adopted from the second independent review, 27 December 2026 (iso.sh). The review's `--type=none`
# restores are replaced by real restores + PostgreSQL start + data comparison.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/x.sh"

SEQ="${SEQ:-C,R}"
RES="${RES:-}"

init_case "$@"
set_archive_command_c || step_fail "could not configure archive_command for the source cluster"

Y() {
    local b="$1"
    shift
    X "$b" --no-archive-check "$@"
}

restore_both() {
    local set="$1"
    local expected="$2"
    restore_and_verify C "$set" "$expected"
    restore_and_verify R "$set" "$expected"
}

mod() {
    run_pg "$PG_BIN/pgbench" -n -c1 -t 100 -h "$E" -p "$SRC_PORT" b >/dev/null 2>&1 || true
    run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -qc \
        "update t2 set v=v||'x' where id%97=0" >/dev/null 2>&1 || true
}

X C stanza-create

IFS=, read -r f i i2 <<<"$SEQ"
if [ -n "${f:-}" ]; then
    Y "$f" --type=full backup
    expected="$(srcsum)"
    if [ -n "${i:-}" ]; then
        sleep 1
        mod
        Y "$i" --type=incr backup
        expected="$(srcsum)"
        set="$(latest_label)"
        if [ -n "$set" ]; then
            restore_both "$set" "$expected"
        else
            step_fail "no backup label found after $i incremental"
        fi
    fi
    if [ -n "${i2:-}" ]; then
        sleep 1
        mod
        Y "$i2" --type=incr backup
        expected="$(srcsum)"
        set="$(latest_label)"
        if [ -n "$set" ]; then
            restore_both "$set" "$expected"
        else
            step_fail "no backup label found after $i2 incremental"
        fi
    fi
fi

if [ -n "$RES" ]; then
    sleep 1
    expected="$(srcsum)"
    (
        run_pg timeout 60 "$E/bin/R" --config="$W/c.conf" --stanza=db --no-archive-check \
            --type=full --compress-level=9 backup >"$W/k" 2>&1
    ) &
    killer_pid=$!
    sleep 0.8
    pkill -KILL -f "$E/bin/R --config=$W/c.conf" >/dev/null 2>&1 || true
    wait "$killer_pid" 2>/dev/null || true
    sleep 1

    if Y R --type=full backup; then
        if grep -Rqs "backup will resume" "$W/log"; then
            step_ok "R resumed the interrupted full backup"
        else
            step_fail "R did not log that the interrupted full backup resumed"
        fi
        set="$(latest_label)"
        if [ -n "$set" ]; then
            restore_both "$set" "$expected"
        else
            step_fail "no backup label found after resumed full"
        fi
    fi
fi

scenario_exit
