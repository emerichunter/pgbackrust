#!/usr/bin/env bash
# Scenario for tablespaces, expire-after-backup, PITR, and resume.
#
# Adopted from the second independent review, 27 December 2026 (p4.sh). The review's PITR restore
# only grepped postgresql.auto.conf; here PostgreSQL is started for every restore and the data is
# compared, `--type=none` does not appear, and the restore_command written by the restoring binary
# is never rewritten.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/x.sh"

init_case "$@"
set_archive_command_c || step_fail "could not configure archive_command for the source cluster"

S="$(srcsum)"

X R stanza-create

echo "## R full (tablespace=ts1)"
X R --type=full backup
F="$(latest_label)"
if [ -n "$F" ]; then
    if grep -q 'pg_tblspc' "$W/repo/backup/db/$F/backup.manifest" 2>/dev/null; then
        step_ok "manifest mentions tablespace path"
    else
        step_fail "manifest has no pg_tblspc entry"
    fi
else
    step_fail "no backup label after R full"
fi
X R verify
X C verify

if [ -n "$F" ]; then
    for b in C R; do
        restore_and_verify "$b" "$F" "$S"
    done
fi

echo "## expire-auto: 2 more fulls with retention 1"
sleep 1
X R --repo1-retention-full=1 --type=full backup
count_r="$(ls -1d "$W/repo/backup/db"/2* 2>/dev/null | wc -l)"
if [ "$count_r" -eq 1 ]; then
    step_ok "R expire-auto kept 1 full backup"
else
    step_fail "R expire-auto kept $count_r full backups (expected 1)"
fi

sleep 1
X C --repo1-retention-full=1 --type=full backup
count_c="$(ls -1d "$W/repo/backup/db"/2* 2>/dev/null | wc -l)"
if [ "$count_c" -eq 1 ]; then
    step_ok "C expire-auto kept 1 full backup"
else
    step_fail "C expire-auto kept $count_c full backups (expected 1)"
fi

echo "## PITR"
# Give the latest backup at least two whole seconds of margin: pgBackRest stores the stop timestamp
# in whole seconds and refuses a target whose second equals the backup stop second. Use
# clock_timestamp(), not now(), because now() is the transaction start time and ignores the sleep.
T="$(run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d postgres -Atc \
    "select clock_timestamp() + interval '2 seconds'" | tail -1)"
sleep 3
run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -qc \
    "create table after_t as select 1" >/dev/null
run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d postgres -qAtc \
    "select pg_switch_wal()" >/dev/null
sleep 1

for b in C R; do
    P="$W/p_$b"
    PTS="$W/pts_$b"
    PORT_PITR=$((RESTORE_PORT_BASE + 10))
    rm -rf "$P" "$PTS"
    mkdir -m 700 "$P" "$PTS"
    chown_pg "$P" "$PTS"

    if X "$b" --pg1-path="$P" --tablespace-map="ts1=$PTS" --type=time \
        "--target=$T" --target-action=promote restore; then
        if grep -q '^recovery_' "$P/postgresql.auto.conf" 2>/dev/null; then
            step_ok "$b PITR wrote recovery settings"
        else
            step_fail "$b PITR wrote no recovery_ settings"
        fi
        {
            printf '\nport=%s\n' "$PORT_PITR"
            printf "unix_socket_directories='%s'\n" "$W"
            printf 'archive_mode=off\n'
            printf "timezone='%s'\n" "$E2E_TZ"
        } >>"$P/postgresql.auto.conf"
        chown_pg "$P"

        if run_pg "$PG_BIN/pg_ctl" -D "$P" -l "$W/p_$b.log" -w -t 90 start >/dev/null 2>&1; then
            for _ in $(seq 1 150); do
                if [ "$(run_pg "$PG_BIN/psql" -h "$W" -p "$PORT_PITR" -d postgres -Atqc \
                    'select pg_is_in_recovery()' 2>/dev/null)" = "f" ]; then
                    break
                fi
                sleep 0.2
            done
            got="$(sumdb "$W" "$PORT_PITR" b)"
            if [ "$got" = "$S" ]; then
                step_ok "$b PITR restored the pre-target data"
            else
                step_fail "$b PITR data $got expected $S"
            fi
            after="$(run_pg "$PG_BIN/psql" -h "$W" -p "$PORT_PITR" -d b -Atqc \
                "select to_regclass('after_t') is null" 2>&1)"
            if [ "$after" = "t" ]; then
                step_ok "$b PITR stopped before after_t"
            else
                step_fail "$b PITR result for after_t: $after"
            fi
            if run_pg "$PG_BIN/pg_amcheck" -h "$W" -p "$PORT_PITR" -a --install-missing \
                >"$W/am_$b" 2>&1; then
                step_ok "$b PITR pg_amcheck"
            else
                step_fail "$b PITR pg_amcheck failed"
                head -3 "$W/am_$b" | sed 's/^/    /'
            fi
            run_pg "$PG_BIN/pg_ctl" -D "$P" -m fast -w stop >/dev/null 2>&1 || true
            if run_pg "$PG_BIN/pg_checksums" --check -D "$P" >"$W/cs_$b" 2>&1; then
                step_ok "$b PITR pg_checksums"
            else
                step_fail "$b PITR pg_checksums failed"
                head -3 "$W/cs_$b" | sed 's/^/    /'
            fi
        else
            step_fail "$b PITR did not start PostgreSQL"
            tail -5 "$W/p_$b.log" 2>/dev/null | sed 's/^/    /'
            run_pg "$PG_BIN/pg_ctl" -D "$P" -m immediate -w stop >/dev/null 2>&1 || true
        fi
    fi
done

run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -qc \
    "drop table after_t" >/dev/null 2>&1 || true

echo "## resume R"
sleep 1
expected="$(srcsum)"
(
    run_pg timeout 90 "$E/bin/R" --config="$W/c.conf" --stanza=db \
        --type=full --compress-level=9 backup >"$W/k" 2>&1
) &
killer_pid=$!
sleep 0.9
pkill -KILL -f "$E/bin/R --config=$W/c.conf" >/dev/null 2>&1 || true
wait "$killer_pid" 2>/dev/null || true
sleep 1

if X R --type=full backup; then
    if grep -Rqs "backup will resume" "$W/log"; then
        step_ok "R resumed the interrupted full backup"
    else
        step_fail "R did not log that the interrupted full backup resumed"
    fi
    K="$(latest_label)"
    if [ -n "$K" ]; then
        restore_and_verify C "$K" "$expected"
    else
        step_fail "no backup label after resumed full"
    fi
fi

scenario_exit
