#!/usr/bin/env bash
# Benchmark cluster setup: create a dedicated, reproducible PostgreSQL instance and load the
# AGENTS.md §9 dataset into it.
#
# This companion to scripts/gen-benchmark-dataset.sh:
#   1. initialises a private cluster (data checksums on, fsync on) in BENCH_PGDATA
#   2. starts it on BENCH_PORT
#   3. runs scripts/gen-benchmark-dataset.sh against it so the dataset is the committed generator's
#      output, not an ad-hoc load
#
# Environment:
#   BENCH_ROOT     work root (default /var/lib/postgresql/16/bench)
#   BENCH_PORT     cluster port (default 55433)
#   BENCH_DB       database name (default bench)
#   BENCH_SIZE_GB  target size in GB (default 2)
#   PG_BIN         PostgreSQL binaries (default /usr/lib/postgresql/16/bin)
#
# Runs as root and drops to the postgres user for initdb/pg_ctl, exactly like scripts/e2e does.
set -euo pipefail

PG_BIN="${PG_BIN:-/usr/lib/postgresql/16/bin}"
BENCH_ROOT="${BENCH_ROOT:-/var/lib/postgresql/16/bench}"
BENCH_PORT="${BENCH_PORT:-55433}"
BENCH_DB="${BENCH_DB:-bench}"
BENCH_SIZE_GB="${BENCH_SIZE_GB:-2}"
BENCH_PGDATA="$BENCH_ROOT/data"
BENCH_SOCK="$BENCH_ROOT"
BENCH_CONF="$BENCH_ROOT/bench.conf"

is_root() { [ "$(id -u)" -eq 0 ]; }
run_pg() {
    if is_root; then
        local cmd
        printf -v cmd '%q ' "$@"
        su postgres -c "$cmd"
    else
        "$@"
    fi
}

case "$BENCH_ROOT" in
    "" | "/" | "/var" | "/var/lib") echo "refusing unsafe BENCH_ROOT='$BENCH_ROOT'" >&2; exit 2;;
esac

if [ -f "$BENCH_PGDATA/postmaster.pid" ]; then
    run_pg "$PG_BIN/pg_ctl" -D "$BENCH_PGDATA" -m immediate -w stop >/dev/null 2>&1 || true
fi

# Fresh data directory. The dataset is regenerated from a fixed seed, so erasing here does not
# change the bytes; it only guarantees a clean, checksummed cluster to measure.
if [ -d "$BENCH_PGDATA" ]; then
    find "$BENCH_PGDATA" -mindepth 1 -delete
fi
mkdir -p "$BENCH_ROOT"
chown -R postgres "$BENCH_ROOT"

run_pg "$PG_BIN/initdb" -k -D "$BENCH_PGDATA" >/dev/null

cat >>"$BENCH_PGDATA/postgresql.conf" <<CONF
port=$BENCH_PORT
listen_addresses=''
unix_socket_directories='$BENCH_SOCK'
archive_mode=off
fsync=on
full_page_writes=on
max_wal_size=2GB
checkpoint_timeout=30min
shared_buffers=256MB
CONF
chown postgres "$BENCH_PGDATA/postgresql.conf"

run_pg "$PG_BIN/pg_ctl" -D "$BENCH_PGDATA" -l "$BENCH_ROOT/pg.log" -w start >/dev/null

# The benchmark binaries run as root, so pgBackRest/PgBackRust connect over the local socket as the
# OS user `root`. A fresh initdb cluster has only `postgres`; create a superuser `root` role so the
# connection matches the OS user, as the frozen fixture cluster does. (Peer auth maps the OS user.)
run_pg "$PG_BIN/psql" -h "$BENCH_SOCK" -p "$BENCH_PORT" -d postgres -qc \
    "do \$\$ begin if not exists (select from pg_roles where rolname='root') then create role root superuser login; end if; end \$\$" >/dev/null

# Root connects as the postgres superuser via peer auth (initdb default), which the generator
# uses through the normal socket; point it at the benchmark cluster explicitly.
export PGHOST="$BENCH_SOCK" PGPORT="$BENCH_PORT" PGUSER=postgres

if ! bash "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/gen-benchmark-dataset.sh" "$BENCH_SIZE_GB" "$BENCH_DB"; then
    echo "dataset generation failed" >&2
    exit 1
fi

# Freeze the cluster in a clean checkpointed state so every measurement starts from the same
# disk image (page cache is warmed identically by the first backup of each series).
run_pg "$PG_BIN/psql" -h "$BENCH_SOCK" -p "$BENCH_PORT" -d "$BENCH_DB" -qc "checkpoint" >/dev/null

echo "setup OK: cluster at $BENCH_PGDATA (port $BENCH_PORT, db $BENCH_DB, checksums on, fsync on)"
echo "  size: $(run_pg "$PG_BIN/psql" -h "$BENCH_SOCK" -p "$BENCH_PORT" -d "$BENCH_DB" -tAc "select pg_size_pretty(pg_database_size('$BENCH_DB'))")"
