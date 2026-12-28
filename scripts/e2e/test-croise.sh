#!/usr/bin/env bash
# Cross restore pgBackRest <-> PgBackRust, with a real archived cluster, a tablespace, a non-UTC
# timezone, and PostgreSQL started after every restore so the data is actually compared.
#
# Adopted from the second independent review, 27 December 2026 (test-croise.sh in the review's
# message). Run via run.sh or directly as root:
#   C_BIN=... R_BIN=... bash scripts/e2e/test-croise.sh plain 6100 "optional options"
#
# The WAL is archived by the reference binary into both repositories (as in the review), so this
# scenario isolates restore/verify compatibility rather than archive-push.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/x.sh"

N="$1"
PORT="$2"
OPTIONS="${3:-}"
SCENARIO="croise-$N"
export SCENARIO
W="$E/x_$N"

C_RESOLVED="$(resolve_bin "$C_BIN")" || {
    echo "reference binary not found: C_BIN=$C_BIN" >&2
    exit 2
}
R_RESOLVED="$(resolve_bin "$R_BIN")" || {
    echo "PgBackRust binary not found: R_BIN=$R_BIN" >&2
    exit 2
}

rm -rf "$W"
mkdir -p "$W/log" "$W/lock" "$W/ts" "$W/pg"
install -m 0755 "$C_RESOLVED" "$W/pgbackrest"
ln -s pgbackrest "$W/c"
install -m 0755 "$R_RESOLVED" "$W/r"
chown_pg "$W"

for t in c r; do
    {
        printf '[global]\n'
        printf 'repo1-path=%s\n' "$W/repo_$t"
        printf 'log-path=%s\n' "$W/log"
        printf 'lock-path=%s\n' "$W/lock"
        printf 'repo1-retention-full=2\n'
        printf 'start-fast=y\n'
        printf 'archive-timeout=10\n'
        printf 'log-level-console=warn\n'
        if [ -n "$OPTIONS" ]; then printf '%s\n' "$OPTIONS"; fi
        printf '[d]\n'
        printf 'pg1-path=%s\n' "$W/pg"
        printf 'pg1-port=%s\n' "$PORT"
        printf 'pg1-socket-path=%s\n' "$W"
    } >"$W/$t.conf"
done
chown_pg "$W"

step() {
    local n="$1"
    shift
    local out
    if out="$(run_pg "$@" 2>&1)"; then
        step_ok "$n"
    else
        step_fail "$n: $(printf '%s' "$out" | tail -4 | cut -c1-400)"
    fi
}

step "initdb" "$PG_BIN/initdb" -k -D "$W/pg"
cat >>"$W/pg/postgresql.conf" <<P
port=$PORT
listen_addresses=''
unix_socket_directories='$W'
shared_buffers=16MB
archive_mode=on
archive_command='$W/pgbackrest --config=$W/c.conf --stanza=d archive-push %p && $W/pgbackrest --config=$W/r.conf --stanza=d archive-push %p'
max_wal_size=2GB
timezone='$E2E_TZ'
log_timezone='$E2E_TZ'
P
chown_pg "$W/pg/postgresql.conf"

step "C stanza-create" "$W/pgbackrest" --config="$W/c.conf" --stanza=d --no-online stanza-create
step "R stanza-create" "$W/r" --config="$W/r.conf" --stanza=d --no-online stanza-create
step "start source" "$PG_BIN/pg_ctl" -D "$W/pg" -l "$W/l" -w start

Q() {
    run_pg "$PG_BIN/psql" -h "$W" -p "$PORT" -d postgres -Atqc "$1"
}

step "create tablespace and data" bash -c "
    $PG_BIN/psql -h '$W' -p '$PORT' -d postgres -qc \"create tablespace ts1 location '$W/ts'\" &&
    $PG_BIN/psql -h '$W' -p '$PORT' -d postgres -qc \"create table t as select i, md5(i::text) m from generate_series(1,100000) i\" &&
    $PG_BIN/psql -h '$W' -p '$PORT' -d postgres -qc \"create table t2 tablespace ts1 as select i, md5(i::text) m from generate_series(1,10000) i\"
"

for t in c r; do
    name=$([ "$t" = c ] && echo C || echo R)
    step "$name full" "$W/$t" --config="$W/$t.conf" --stanza=d --type=full backup
done

step "modify data" bash -c "
    $PG_BIN/psql -h '$W' -p '$PORT' -d postgres -qc \"update t set m=0 where i<500; insert into t select i,1 from generate_series(1,1000) i\" &&
    $PG_BIN/psql -h '$W' -p '$PORT' -d postgres -qc \"update t2 set m='x' where i<100\"
"
for t in c r; do
    name=$([ "$t" = c ] && echo C || echo R)
    step "$name incr" "$W/$t" --config="$W/$t.conf" --stanza=d --type=incr backup
done

step "insert final row" bash -c "
    $PG_BIN/psql -h '$W' -p '$PORT' -d postgres -qc 'insert into t values(-1,2)' &&
    $PG_BIN/psql -h '$W' -p '$PORT' -d postgres -Atqc 'select pg_switch_wal()' >/dev/null
"
sleep 2

DATA_Q="select (select count(*)||':'||coalesce(sum(hashtext(x::text)::bigint),0) from t x) || '|' || (select count(*)||':'||coalesce(sum(hashtext(x::text)::bigint),0) from t2 x)"
WANT="$(run_pg "$PG_BIN/psql" -h "$W" -p "$PORT" -d postgres -Atqc "$DATA_Q")"

step "stop source" "$PG_BIN/pg_ctl" -D "$W/pg" -m fast -w stop

i=0
for p in "c r" "r c"; do
    set -- $p
    repo="$1"
    bin="$2"
    i=$((i + 1))
    D="$W/d_$repo"
    TS="${D}_ts"
    P=$((PORT + i))
    rm -rf "$D" "$TS"
    mkdir -m 700 "$D" "$TS"
    chown_pg "$D" "$TS"

    step "repo written by $repo, verify by $bin" \
        "$W/$bin" --config="$W/$repo.conf" --stanza=d verify
    step "repo written by $repo, restore by $bin" \
        "$W/$bin" --config="$W/$repo.conf" --stanza=d --pg1-path="$D" \
        --tablespace-map="ts1=$TS" restore

    if [ ! -f "$D/PG_VERSION" ]; then
        step_fail "repo written by $repo, restore by $bin produced no data directory"
        continue
    fi

    # The restore_command written by the restoring binary is left untouched: PostgreSQL must be
    # able to start with exactly what restore wrote (bug 4 otherwise stays hidden).
    if grep -q '^restore_command' "$D/postgresql.auto.conf" 2>/dev/null; then
        echo "     restore_command: $(grep '^restore_command' "$D/postgresql.auto.conf" | head -1)"
    fi
    printf '\narchive_mode=off\n' >>"$D/postgresql.auto.conf"
    chown_pg "$D"

    if run_pg "$PG_BIN/pg_ctl" -D "$D" -o "-p $P" -l "$W/l_$repo" -w -t 60 start >/dev/null 2>&1; then
        for _ in $(seq 1 100); do
            if [ "$(run_pg "$PG_BIN/psql" -h "$W" -p "$P" -d postgres -Atqc \
                'select pg_is_in_recovery()' 2>/dev/null)" = "f" ]; then
                break
            fi
            sleep 0.2
        done
        GOT="$(run_pg "$PG_BIN/psql" -h "$W" -p "$P" -d postgres -Atqc "$DATA_Q")"
        if [ "$GOT" = "$WANT" ]; then
            step_ok "data identical for $bin restoring $repo ($GOT)"
        else
            step_fail "data for $bin restoring $repo: got $GOT wanted $WANT"
        fi
        if run_pg "$PG_BIN/pg_amcheck" -h "$W" -p "$P" -a --install-missing >"$W/am_$repo" 2>&1; then
            step_ok "pg_amcheck for $bin restoring $repo"
        else
            step_fail "pg_amcheck for $bin restoring $repo"
            head -3 "$W/am_$repo" | sed 's/^/    /'
        fi
        run_pg "$PG_BIN/pg_ctl" -D "$D" -m fast -w stop >/dev/null 2>&1 || true
        if run_pg "$PG_BIN/pg_checksums" --check -D "$D" >"$W/cs_$repo" 2>&1; then
            step_ok "pg_checksums for $bin restoring $repo"
        else
            step_fail "pg_checksums for $bin restoring $repo"
            head -3 "$W/cs_$repo" | sed 's/^/    /'
        fi
    else
        step_fail "start PostgreSQL after $bin restored $repo"
        tail -5 "$W/l_$repo" 2>/dev/null | sed 's/^/    /'
        run_pg "$PG_BIN/pg_ctl" -D "$D" -m immediate -w stop >/dev/null 2>&1 || true
    fi
done

scenario_exit
