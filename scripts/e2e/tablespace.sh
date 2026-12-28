#!/usr/bin/env bash
# Bug 2: the manifest of a cluster with tablespaces must describe them as the reference does. Full,
# incremental and resumed backups by R: the target, link and path sections are compared with those
# of a backup of the same cluster by C, then each backup is restored by both binaries with
# PostgreSQL started and the data compared.
#
# A second tablespace is added for the scenario, with a directory left by another PostgreSQL
# version, which must not be backed up.
#
# Usage: tablespace.sh <name> [option=value ...]

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/x.sh"

export BUG4_WORKAROUND=1
OTHER_VERSION=PG_15_202209061

init_case "$@"
set_archive_command_c || step_fail "could not configure archive_command for the source cluster"

sql() {
    run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -v ON_ERROR_STOP=1 -qc "$1" >/dev/null ||
        step_fail "source cluster: $1"
}

drop_ts2() {
    run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -qc "drop table if exists t3" \
        -c "drop tablespace if exists ts2" >/dev/null 2>&1 || true
}
trap drop_ts2 EXIT

mkdir -p "$W/ts2" "$W/repo_c"
chown_pg "$W/ts2" "$W/repo_c"
sql "create tablespace ts2 location '$W/ts2'"
sql "create table t3 tablespace ts2 as select g id, md5(g::text) v from generate_series(1,50000) g"
sql "checkpoint"
mkdir -p "$W/ts2/$OTHER_VERSION/5"
echo other >"$W/ts2/$OTHER_VERSION/5/9"
chown_pg "$W/ts2/$OTHER_VERSION"
export SUMDB_TABLES="$SUMDB_TABLES t3"

# Sections of a manifest that describe targets, links and paths, with their defaults. Owners are left
# out: R does not record user and group names yet (docs/DECISION_LEDGER.md, D6).
layout() {
    awk '/^\[/ { on = /^\[(backup:target|target:link|target:path)(:default)?\]$/ } on && NF' "$1" |
        sed -E '/^(user|group)=/d; s/"(user|group)":("[^"]*"|false),?//g; s/,\}$/}/'
}

check_layout() {
    if diff <(layout "$W/c.manifest") <(layout "$W/repo/backup/db/$1/backup.manifest") >"$W/diff"; then
        step_ok "$2: targets, links and paths match the reference"
    else
        step_fail "$2: targets, links or paths differ from the reference (< C, > R)"
        head -20 "$W/diff" | sed 's/^/    /'
    fi
}

# ts2 is mapped with --tablespace-map-all: R keeps only one of several --tablespace-map options
# (docs/BUGS.md, bug 21).
restore_both() {
    local b
    for b in C R; do
        rm -rf "$W/rts_all"
        mkdir -m 700 "$W/rts_all" "$W/rts_all/ts2"
        chown_pg "$W/rts_all"
        restore_and_verify "$b" "$1" "$2" --tablespace-map-all="$W/rts_all"
        if [ -e "$W/rts_all/ts2/$OTHER_VERSION" ]; then
            step_fail "$b restored the directory of another PostgreSQL version"
        fi
    done
}

# The reference manifest comes from a repository of its own. It is never restored, so it needs no WAL.
X C --repo1-path="$W/repo_c" stanza-create
X C --repo1-path="$W/repo_c" --no-archive-check --type=full backup
cp "$W/repo_c/backup/db/latest/backup.manifest" "$W/c.manifest" ||
    step_fail "no reference manifest"

X R stanza-create
for type in full incr; do
    if X R --no-archive-check --type="$type" backup; then
        set="$(latest_label)"
        check_layout "$set" "$type"
        restore_both "$set" "$(srcsum)"
    fi
    sleep 1
    sql "update t2 set v=v||'x' where id%97=0"
    sql "update t3 set v=v||'x' where id%97=0"
done

if interrupt_and_resume_full --no-archive-check; then
    check_layout "$RESUMED_LABEL" "resumed full"
    restore_both "$RESUMED_LABEL" "$(srcsum)"
fi

scenario_exit
