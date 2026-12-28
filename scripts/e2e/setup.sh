#!/usr/bin/env bash
# End-to-end test cluster setup.
#
# Adopted from the second independent review, 27 December 2026. Creates a PostgreSQL 16 cluster
# with:
#   - data checksums (initdb -k),
#   - archive_mode=on (kept on, unlike the old differential fixtures),
#   - a tablespace ts1 containing table t2,
#   - a timezone that is deliberately not UTC (bug 10 is invisible under UTC),
#   - pgbench scale 20 data plus the small witness table.
#
# Configuration comes from the environment (see x.sh); E2E_ROOT is erased and recreated.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/x.sh
. "$SCRIPT_DIR/x.sh"

case "$E" in
    "" | "/" | "/root" | "/home" | "/tmp")
        echo "refusing to use unsafe E2E_ROOT='$E'" >&2
        exit 2
        ;;
esac

if [ -f "$E/pg/postmaster.pid" ]; then
    run_pg "$PG_BIN/pg_ctl" -D "$E/pg" -m immediate -w stop >/dev/null 2>&1 || true
fi

C_RESOLVED="$(resolve_bin "$C_BIN")" || {
    echo "reference binary not found: C_BIN=$C_BIN" >&2
    exit 2
}
R_RESOLVED="$(resolve_bin "$R_BIN")" || {
    echo "PgBackRust binary not found: R_BIN=$R_BIN" >&2
    exit 2
}

rm -rf "$E"
mkdir -p "$E/bin" "$E/log" "$E/lock" "$E/spool" "$E/pg" "$E/ts"
install -m 0755 "$C_RESOLVED" "$E/bin/C"
ln -sf C "$E/bin/pgbackrest"
install -m 0755 "$R_RESOLVED" "$E/bin/R"
chown_pg "$E"

run_pg "$PG_BIN/initdb" -k -D "$E/pg" >/dev/null

cat >>"$E/pg/postgresql.conf" <<P
port=$SRC_PORT
listen_addresses=''
unix_socket_directories='$E'
archive_mode=on
archive_command='/bin/true'
max_wal_size=2GB
timezone='$E2E_TZ'
log_timezone='$E2E_TZ'
P
chown_pg "$E/pg/postgresql.conf"

mkdir -p "$E/ts"
chown_pg "$E/ts"
run_pg "$PG_BIN/pg_ctl" -D "$E/pg" -l "$E/pg.log" -w start >/dev/null

run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d postgres -qc \
    "create tablespace ts1 location '$E/ts'" >/dev/null
run_pg "$PG_BIN/createdb" -h "$E" -p "$SRC_PORT" b
run_pg "$PG_BIN/pgbench" -h "$E" -p "$SRC_PORT" -qi -s 20 b >/dev/null 2>&1
run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -qc \
    "create table t2 tablespace ts1 as select g id, md5(g::text) v from generate_series(1,200000) g; create table small as select 1; checkpoint" >/dev/null

echo "setup OK: cluster at $E/pg (port $SRC_PORT, TZ $E2E_TZ, archive_mode=on, tablespace ts1)"
