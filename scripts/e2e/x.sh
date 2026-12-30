#!/usr/bin/env bash
# Common helpers for the end-to-end harness.
#
# Adopted from the second independent review, 27 December 2026. The review's scripts used
# machine-local paths (/tmp/e2e, /tmp/h, /home/user/pgbackrust, /tmp/h/bld); here every path comes
# from the environment:
#
#   C_BIN          reference pgBackRest binary (default: pgbackrest in PATH)
#   R_BIN          PgBackRust binary (default: <repo>/target/release/pgbackrust)
#   E2E_ROOT       work root, erased and recreated by setup.sh (default: /tmp/e2e)
#   PG_BIN         PostgreSQL binaries directory (default: /usr/lib/postgresql/16/bin)
#   E2E_TZ         cluster/process timezone, deliberately not UTC (default: Europe/Paris)
#   SRC_PORT       source cluster port (default: 5599)
#   RESTORE_PORT_BASE  first restore cluster port (default: 5600)
#
# The scripts are meant to run as root (they use `su postgres`, as the review's scripts did) or as
# the postgres user. They never touch /root/pgbackrest.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

export E2E_ROOT="${E2E_ROOT:-/tmp/e2e}"
E="$E2E_ROOT"
export PG_BIN="${PG_BIN:-/usr/lib/postgresql/16/bin}"
export E2E_TZ="${E2E_TZ:-Europe/Paris}"
export SRC_PORT="${SRC_PORT:-5599}"
export RESTORE_PORT_BASE="${RESTORE_PORT_BASE:-5600}"
export C_BIN="${C_BIN:-pgbackrest}"
export R_BIN="${R_BIN:-${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/pgbackrust}"
export SUMDB_TABLES="${SUMDB_TABLES:-pgbench_accounts pgbench_branches pgbench_history pgbench_tellers t2 small}"

SCENARIO="${SCENARIO:-}"
FAILURES="${FAILURES:-0}"
W="${W:-}"

resolve_bin() {
    local bin="$1"
    if [ -x "$bin" ]; then
        readlink -f "$bin"
    elif command -v "$bin" >/dev/null 2>&1; then
        readlink -f "$(command -v "$bin")"
    else
        return 1
    fi
}

if [ "$(id -u)" -eq 0 ]; then
    run_pg() {
        local cmd
        printf -v cmd '%q ' "$@"
        su postgres -c "TZ=$(printf '%q' "$E2E_TZ") $cmd"
    }
    chown_pg() {
        chown -R postgres "$@"
    }
else
    run_pg() {
        TZ="$E2E_TZ" "$@"
    }
    chown_pg() {
        :
    }
fi

step_ok() {
    echo "OK   [$SCENARIO] $*"
}

step_fail() {
    echo "FAIL [$SCENARIO] $*"
    FAILURES=$((FAILURES + 1))
}

scenario_exit() {
    if [ "$FAILURES" -gt 0 ]; then
        echo "SCENARIO FAIL [$SCENARIO] ($FAILURES failing step(s))"
        exit 1
    fi
    echo "SCENARIO OK   [$SCENARIO]"
    exit 0
}

# Create a per-case repository/config tree under E2E_ROOT/<name>. Extra arguments are appended to
# the [global] section of the generated configuration, one option per line.
init_case() {
    local name="$1"
    shift
    SCENARIO="${SCENARIO_PREFIX:-}${name}"
    W="$E/$name"
    rm -rf "$W"
    mkdir -p "$W/repo" "$W/log" "$W/lock" "$W/spool"
    {
        printf '[global]\n'
        printf 'repo1-path=%s\n' "$W/repo"
        printf 'log-path=%s\n' "$W/log"
        printf 'lock-path=%s\n' "$W/lock"
        printf 'spool-path=%s\n' "$W/spool"
        printf 'log-level-console=warn\n'
        printf 'start-fast=y\n'
        printf 'repo1-retention-full=2\n'
        printf 'archive-timeout=15\n'
        local opt
        for opt in "$@"; do
            printf '%s\n' "$opt"
        done
        printf '[db]\n'
        printf 'pg1-path=%s\n' "$E/pg"
        printf 'pg1-port=%s\n' "$SRC_PORT"
        printf 'pg1-socket-path=%s\n' "$E"
    } >"$W/c.conf"
    chown_pg "$W"
    export PGHOST="$E" PGPORT="$SRC_PORT"
}

# Run a pgBackRest/PgBackRust operation as postgres, record OK/FAIL with the scenario name, and
# keep the last output in $W/out for diagnostics (or in $OUT if overridden).
X() {
    local b="$1"
    shift
    local out="${OUT:-$W/out}"
    local rc
    if run_pg timeout 180 "$E/bin/$b" --config="$W/c.conf" --stanza=db "$@" >"$out" 2>&1; then
        step_ok "$b $*"
        return 0
    else
        rc=$?
        step_fail "$b $* (exit $rc)"
        head -c 1200 "$out" | sed 's/^/    /'
        echo
        return "$rc"
    fi
}

# Like X but does not classify the result; the caller asserts on the exit status.
X_raw() {
    local b="$1"
    shift
    run_pg timeout 180 "$E/bin/$b" --config="$W/c.conf" --stanza=db "$@" >"${OUT:-$W/out}" 2>&1
}

latest_label() {
    local d
    d="$(ls -1dt "$W/repo/backup/db"/2* 2>/dev/null | head -1)"
    if [ -n "$d" ]; then
        basename "$d"
    fi
}

# Stable checksum of every table in SUMDB_TABLES. The caller supplies the socket directory, port
# and database. Any psql error is folded into the output, so it cannot produce a false match.
sumdb() {
    local sock="$1"
    local port="$2"
    local db="${3:-b}"
    local t
    for t in $SUMDB_TABLES; do
        run_pg "$PG_BIN/psql" -h "$sock" -p "$port" -d "$db" -Atc \
            "select '$t',count(*),md5(string_agg(x::text,'|' order by x::text)) from $t x" 2>&1
    done | md5sum | awk '{print $1}'
}

# Checksum of the source cluster's dataset.
srcsum() {
    sumdb "$E" "$SRC_PORT" b
}

set_archive_command() {
    local cmd="$1"
    run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d postgres -qc \
        "alter system set archive_command='$cmd'" >/dev/null || return 1
    run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d postgres -qAtc \
        "select pg_reload_conf()" >/dev/null || return 1
    sleep 0.3
}

set_archive_command_c() {
    set_archive_command "$E/bin/pgbackrest --config=$W/c.conf --stanza=db archive-push %p"
}

# Restore a backup set with binary $1, start PostgreSQL without rewriting restore_command, compare
# the data checksum with $3, run pg_amcheck and pg_checksums, then stop the restored server.
# Extra arguments after the checksum are passed to `restore` (for example tablespace maps).
#
# BUG4_WORKAROUND=1 is the one exception to "without rewriting": PgBackRust writes an invalid
# restore_command (docs/BUGS.md, bug 4), so PostgreSQL cannot start from its restores and nothing
# else about them could be proved. With the variable set, and only for restores by R, the line is
# replaced by the reference's archive-get. Remove the variable from the scenarios when bug 4 closes.
restore_and_verify() {
    local b="$1"
    local set="$2"
    local expected="$3"
    shift 3
    local r="$W/r"
    local rts="$W/rts"
    local port="${RESTORE_PORT_BASE:-5600}"

    rm -rf "$r" "$rts"
    mkdir -m 700 "$r" "$rts"
    chown_pg "$r" "$rts"

    if ! X "$b" --pg1-path="$r" --tablespace-map="ts1=$rts" --set="$set" \
        --type=immediate --target-action=promote restore "$@"; then
        return 1
    fi

    if [ ! -f "$r/postgresql.auto.conf" ]; then
        : >"$r/postgresql.auto.conf"
    fi
    if [ "$b" = R ] && [ "${BUG4_WORKAROUND:-}" = 1 ]; then
        echo "     bug 4 workaround: restore_command replaced after the restore by R"
        sed -i '/^restore_command/d' "$r/postgresql.auto.conf"
        printf "restore_command = '%s --config=%s --stanza=db --pg1-path=%s archive-get %%f \"%%p\"'\n" \
            "$E/bin/pgbackrest" "$W/c.conf" "$r" >>"$r/postgresql.auto.conf"
    fi
    {
        printf '\nport=%s\n' "$port"
        printf "unix_socket_directories='%s'\n" "$W"
        printf 'archive_mode=off\n'
        printf "timezone='%s'\n" "$E2E_TZ"
    } >>"$r/postgresql.auto.conf"
    chown_pg "$r"

    if ! run_pg "$PG_BIN/pg_ctl" -D "$r" -l "$W/r.log" -w -t 90 start >/dev/null 2>&1; then
        step_fail "$b restore $set did not start PostgreSQL"
        tail -8 "$W/r.log" 2>/dev/null | sed 's/^/    /'
        run_pg "$PG_BIN/pg_ctl" -D "$r" -m immediate -w stop >/dev/null 2>&1 || true
        return 1
    fi

    local i
    for i in $(seq 1 100); do
        if [ "$(run_pg "$PG_BIN/psql" -h "$W" -p "$port" -d postgres -Atc \
            'select pg_is_in_recovery()' 2>/dev/null)" = "f" ]; then
            break
        fi
        sleep 0.2
    done

    local got
    got="$(sumdb "$W" "$port" b)"
    if [ "$got" = "$expected" ]; then
        step_ok "$b restores $set with identical data"
    else
        step_fail "$b restores $set: data $got expected $expected"
    fi

    if run_pg "$PG_BIN/pg_amcheck" -h "$W" -p "$port" -a --install-missing >"$W/am" 2>&1; then
        step_ok "$b restore $set pg_amcheck"
    else
        step_fail "$b restore $set pg_amcheck failed"
        head -4 "$W/am" | sed 's/^/    /'
    fi

    run_pg "$PG_BIN/pg_ctl" -D "$r" -m fast -w stop >/dev/null 2>&1 || true

    if [ -f "$r/postgresql.auto.conf" ] && \
        run_pg "$PG_BIN/pg_checksums" --check -D "$r" >"$W/cs" 2>&1; then
        step_ok "$b restore $set pg_checksums"
    else
        step_fail "$b restore $set pg_checksums check failed"
        [ -f "$W/cs" ] && head -4 "$W/cs" | sed 's/^/    /'
    fi
}

# Print the files of a backup set as "inode mtime path", without the manifests.
backup_files() {
    find "$W/repo/backup/db/$1" -type f ! -name 'backup.manifest*' -printf '%i %T@ %P\n' | sort
}

# Interrupt a full backup by R after it has stored several files, then run it again. The kill waits
# for stored files instead of a fixed delay, and the step fails unless the second run resumed the
# same set and kept files written by the first: without reuse, a resume proves nothing about the key
# those files were encrypted with. Only files whose checksum reached backup.manifest.copy are reused,
# so --manifest-save-threshold makes the first run save that copy often.
# Leaves the label in $RESUMED_LABEL. Arguments go to both runs.
RESUMED_LABEL=""
interrupt_and_resume_full() {
    local set="" kept=0 pid
    RESUMED_LABEL=""
    sleep 1
    run_pg timeout 120 "$E/bin/R" --config="$W/c.conf" --stanza=db "$@" --type=full \
        --compress-level="${SLOW_LEVEL:-9}" --manifest-save-threshold=1B backup >"$W/k" 2>&1 &
    pid=$!
    for _ in $(seq 1 600); do
        set="$(latest_label)"
        if [ -n "$set" ] && [ ! -f "$W/repo/backup/db/$set/backup.manifest" ] &&
            [ -f "$W/repo/backup/db/$set/backup.manifest.copy" ] &&
            [ "$(backup_files "$set" | wc -l)" -ge 20 ]; then
            break
        fi
        set=""
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.05
    done
    pkill -KILL -f "$E/bin/R --config=$W/c.conf" >/dev/null 2>&1 || true
    wait "$pid" 2>/dev/null || true
    if [ -z "$set" ] || [ -f "$W/repo/backup/db/$set/backup.manifest" ]; then
        step_fail "could not interrupt the full backup by R"
        head -c 600 "$W/k" | sed 's/^/    /'
        return 1
    fi
    backup_files "$set" >"$W/before"
    sleep 1
    X R "$@" --type=full backup || return 1
    if [ "$(latest_label)" != "$set" ]; then
        step_fail "R did not resume $set"
        return 1
    fi
    kept="$(backup_files "$set" | comm -12 "$W/before" - | wc -l)"
    if [ "$kept" -gt 0 ]; then
        step_ok "R resumed $set and reused $kept file(s)"
    else
        step_fail "R resumed $set but reused no file"
    fi
    RESUMED_LABEL="$set"
}
