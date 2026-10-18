#!/usr/bin/env bash
# Generate the benchmark dataset. AGENTS.md §9 requires a real PostgreSQL dataset, not a file
# tree, and it must be the same shape every time so runs stay comparable.
#
# Determinism: every table's content derives from a fixed seed passed to setseed(), so the same
# target size produces the same bytes on any machine. A benchmark on content that changes between
# runs measures the content, not the code.
#
# Size: the goal is a data directory around TARGET_GB (default 2). Actual size is measured and
# printed at the end; the script never claims a size it did not reach.
#
# Usage: target size in GB is the first argument, database name the second.
#   scripts/gen-benchmark-dataset.sh 2 bench
#
# Connection: uses PGDSN if set (e.g. "postgresql://postgres@127.0.0.1:5432/postgres"),
# otherwise the local socket as the current user. It does not use sudo and does not guess
# credentials.
set -uo pipefail

TARGET_GB="${1:-2}"
DBNAME="${2:-bench}"
PGDSN="${PGDSN:-}"

psql_cmd() {
    if [ -n "$PGDSN" ]; then
        psql "$PGDSN" -v ON_ERROR_STOP=1 "$@"
    else
        psql -v ON_ERROR_STOP=1 "$@"
    fi
}

psql_cmd -d postgres -c "select 1" >/dev/null 2>&1 || {
    echo "cannot run: no PostgreSQL connection. Set PGDSN or run as a role with access."
    exit 2
}

# Rows per table chosen so that ~8 tables land near the target size. Each row is roughly 1 KB of
# payload (md5 text plus a repeat), so rows = target_bytes / 1024 / table_count.
tables=8
target_bytes=$(( TARGET_GB * 1024 * 1024 * 1024 ))
rows=$(( target_bytes / 1024 / tables ))

echo "target: ${TARGET_GB}GB across $tables tables, $rows rows each"

psql_cmd -d postgres -c "drop database if exists $DBNAME" >/dev/null
psql_cmd -d postgres -c "create database $DBNAME" >/dev/null
psql_cmd -d "$DBNAME" -c "create extension if not exists pgcrypto" >/dev/null

for i in $(seq 1 "$tables"); do
    echo "  loading bench_$i"
    psql_cmd -d "$DBNAME" >/dev/null <<SQL
select setseed(0.4242 + $i * 0.001);
create table if not exists bench_$i (
    id      bigserial primary key,
    grp     int not null,
    label   text not null,
    payload text not null,
    stamp   timestamptz not null default now()
);
insert into bench_$i (grp, label, payload)
select
    (g % 97),
    'row-' || g,
    repeat(md5(g::text || '$i'), 32)
from generate_series(1, $rows) g;
create index on bench_$i (grp);
SQL
    [ $? -ne 0 ] && { echo "load failed on bench_$i"; exit 1; }
done

echo
psql_cmd -d "$DBNAME" -c "vacuum analyze" >/dev/null

echo "=== result ==="
psql_cmd -d "$DBNAME" -tAc "select pg_size_pretty(pg_database_size('$DBNAME'))"
psql_cmd -d "$DBNAME" -tAc "select relname || ': ' || n_live_tup from pg_stat_user_tables order by relname"
psql_cmd -d "$DBNAME" -tAc "select 'checksum: ' || sum(hashtext(t::text)) from bench_1 t" 2>/dev/null | head -1
