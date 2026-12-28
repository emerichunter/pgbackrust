#!/usr/bin/env bash
# Full cross-chain scenario: full/differential/incremental backups by both binaries in the same
# repository, cross restores with PostgreSQL started and data compared, resume, wrong passphrase,
# archive-push of a real WAL segment, odd repository types and the `server` command.
#
# Adopted from the second independent review, 27 December 2026 (p5.sh). Paths come from the
# environment; restores use `restore_and_verify` (no `--type=none`).

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/x.sh"

init_case "$@"
set_archive_command_c || step_fail "could not configure archive_command for the source cluster"

XO="${XO:-}"
PASS="${PASS:-}"

mod() {
    run_pg "$PG_BIN/pgbench" -n -c2 -t 300 -h "$E" -p "$SRC_PORT" b >/dev/null 2>&1 || true
    run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d b -qc \
        "update t2 set v=v||'x' where id%97=0" >/dev/null 2>&1 || true
}

check_latest_restore() {
    local set="$1"
    local expected="$2"
    shift 2
    if [ -z "$set" ]; then
        step_fail "no backup label available for restore"
        return
    fi
    for b in "$@"; do
        restore_and_verify "$b" "$set" "$expected"
    done
}

X C stanza-create
S="$(srcsum)"

if X R $XO --type=full backup; then
    F="$(latest_label)"
    check_latest_restore "$F" "$S" C R
fi

mod
S="$(srcsum)"
if X C --type=incr backup; then
    I="$(latest_label)"
    check_latest_restore "$I" "$S" R
fi

mod
S="$(srcsum)"
if X R $XO --type=incr --process-max=2 backup; then
    J="$(latest_label)"
    check_latest_restore "$J" "$S" C R
fi

sleep 1
expected="$(srcsum)"
(
    run_pg timeout 90 "$E/bin/R" --config="$W/c.conf" --stanza=db $XO \
        --type=full --compress-level=9 backup >"$W/k" 2>&1
) &
killer_pid=$!
sleep 0.8
pkill -KILL -f "$E/bin/R --config=$W/c.conf" >/dev/null 2>&1 || true
wait "$killer_pid" 2>/dev/null || true
sleep 1

if X R $XO --type=full backup; then
    if grep -Rqs "resumable backup .* will resume" "$W/log"; then
        step_ok "R logged the resumed full backup"
    else
        step_fail "R did not log the resumed full backup"
    fi
    K="$(latest_label)"
    check_latest_restore "$K" "$expected" C
fi
X C verify
X R verify

if [ -n "$PASS" ]; then
    echo "## wrong pass"
    for b in C R; do
        if OUT="$W/wrong_$b" X_raw "$b" --repo1-cipher-pass=nope info; then
            step_fail "$b accepted a wrong cipher passphrase"
        else
            if [ -s "$W/wrong_$b" ]; then
                step_ok "$b rejected a wrong cipher passphrase"
            else
                step_fail "$b rejected a wrong cipher passphrase with no message"
            fi
        fi
    done
fi

echo "## R archive-push of a real WAL segment"
set_archive_command '/bin/true' || step_fail "could not set archive_command=/bin/true"
segfile="$(run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d postgres -Atqc \
    "select pg_walfile_name(pg_current_wal_lsn())" 2>/dev/null | head -1)"
run_pg "$PG_BIN/psql" -h "$E" -p "$SRC_PORT" -d postgres -qAtc \
    "select pg_switch_wal()" >/dev/null 2>&1 || true
sleep 0.5
if [ -n "$segfile" ] && [ -f "$E/pg/pg_wal/$segfile" ]; then
    rm -rf "$W/seg"
    mkdir -p "$W/seg"
    cp "$E/pg/pg_wal/$segfile" "$W/seg/$segfile"
    chown_pg "$W/seg"
    X R archive-push "$W/seg/$segfile"
else
    step_fail "could not stage a real WAL segment for archive-push"
fi
set_archive_command_c || step_fail "could not restore archive_command for the source cluster"

echo "## odd repository types"
idx=0
while IFS= read -r o; do
    [ -z "$o" ] && continue
    idx=$((idx + 1))
    printf '     %s\n' "$o"
    for b in C R; do
        rm -rf "$W/alt"
        mkdir -p "$W/alt"
        {
            printf '[global]\n'
            printf 'repo1-path=%s\n' "$W/alt"
            printf 'log-path=%s\n' "$W/log"
            printf 'lock-path=%s\n' "$W/lock"
            printf 'log-level-console=warn\n'
            # Word splitting of $o is intentional: it is a list of config options.
            # shellcheck disable=SC2086
            printf '%s\n' $o
            printf '[db]\n'
            printf 'pg1-path=%s\n' "$E/pg"
            printf 'pg1-port=%s\n' "$SRC_PORT"
            printf 'pg1-socket-path=%s\n' "$E"
        } >"$W/alt.conf"
        chown_pg "$W/alt" "$W/alt.conf"
        if run_pg timeout 60 "$E/bin/$b" --config="$W/alt.conf" --stanza=db \
            stanza-create >"$W/out_alt_${b}_$idx" 2>&1; then
            step_fail "$b accepted remote repository options ($o) and wrote locally"
        else
            step_ok "$b rejected remote repository options ($o)"
        fi
    done
done <<'EOF'
--repo1-type=s3 --repo1-s3-bucket=b --repo1-s3-endpoint=127.0.0.1:1 --repo1-s3-region=r --repo1-s3-key=k --repo1-s3-key-secret=s --io-timeout=2
--repo1-host=127.0.0.1 --repo1-host-user=nobody --io-timeout=2 --protocol-timeout=5
EOF

echo "## server command"
if run_pg timeout 10 "$E/bin/R" --config="$W/c.conf" server >"$W/server" 2>&1; then
    step_ok "R server command accepted"
else
    if grep -q "server command requires option" "$W/server" 2>/dev/null; then
        step_ok "R server command recognized"
    else
        step_fail "R server command refused: $(tail -2 "$W/server" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
    fi
fi

scenario_exit
