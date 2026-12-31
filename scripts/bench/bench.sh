#!/usr/bin/env bash
# Benchmark driver for AGENTS.md section 9.
#
# Measures pgBackRust (R) against the pinned reference (C) on the committed dataset, across the
# five axes. Output is a line-oriented capture meant to be transcribed into docs/BENCHMARKS.md;
# each CELL line is one timed backup/restore run:
#
#   CELL <axis> <bin:R|C> <codec> <level> run=<n> wall=<s> cpu_user=<s> cpu_sys=<s> rss_kb=<kb> repo_kb=<kb>
#
# Repetitions are medians-as-recorded (every run is printed; medians are computed by the reader,
# never silently dropped here). A fresh repository per run so a run measures the full write.
#
# Environment:
#   R_BIN          PgBackRust binary (REQUIRED unless a release build is found)
#   C_BIN          reference pgBackRest (default /root/.hermes/tools/pgbackrest-oracle)
#   BENCH_ROOT     cluster work root (default /var/lib/postgresql/16/bench)
#   BENCH_PORT     cluster port (default 55433)
#   BENCH_DB       database name (default bench)
#   BENCH_RUNS     repetitions per cell (default 3)
#   BENCH_AXES     axes to run, space separated (default "9.1 9.2 9.3 9.4 9.5")
#   BENCH_CODECS   codecs to sweep (default "none gz bz2 lz4 zst")
#   BENCH_WORK     ephemeral repository root (default /tmp/pgbr-bench)
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BENCH_ROOT="${BENCH_ROOT:-/var/lib/postgresql/16/bench}"
BENCH_PORT="${BENCH_PORT:-55433}"
BENCH_DB="${BENCH_DB:-bench}"
BENCH_RUNS="${BENCH_RUNS:-3}"
BENCH_AXES="${BENCH_AXES:-9.1 9.2 9.3 9.4 9.5}"
BENCH_CODECS="${BENCH_CODECS:-none gz bz2 lz4 zst}"
BENCH_BINS="${BENCH_BINS:-R C}"
BENCH_WORK="${BENCH_WORK:-/tmp/pgbr-bench}"
C_BIN="${C_BIN:-/root/.hermes/tools/pgbackrest-oracle}"
R_BIN="${R_BIN:-}"
if [ -z "$R_BIN" ]; then
    for c in "$REPO/target/release/pgbackrust" "${CARGO_TARGET_DIR:-/root/.hermes/cache/scratch/pgbr-verify}/release/pgbackrust"; do
        [ -x "$c" ] && { R_BIN="$c"; break; }
    done
fi

PGDATA="$BENCH_ROOT/data"
SOCK="$BENCH_ROOT"
[ -x "$R_BIN" ] || { echo "R_BIN not found (tried $R_BIN)"; exit 2; }
[ -x "$C_BIN" ] || { echo "C_BIN not found: $C_BIN"; exit 2; }
command -v /usr/bin/time >/dev/null || { echo "/usr/bin/time required"; exit 2; }

have_axis() { local a; for a in $BENCH_AXES; do [ "$a" = "$1" ] && return 0; done; return 1; }
have_bin() { local b; for b in $BENCH_BINS; do [ "$b" = "$1" ] && return 0; done; return 1; }

# wall clock in seconds as a plain float, robust to coreutils mm:ss.ff format
to_secs() {
    local v="$1"
    if [[ "$v" == *:* ]]; then
        local m="${v%%:*}" s="${v#*:}"
        awk -v m="$m" -v s="$s" 'BEGIN{ printf "%.3f", m*60 + s }'
    else
        printf '%s' "$v"
    fi
}

# run_timed <outfile> <cmd...>  -> prints "wall=<s> cpu_user=<s> cpu_sys=<s> rss_kb=<kb> status=<n>"
run_timed() {
    local out="$1"; shift
    local tf="$out.time"
    /usr/bin/time -v -o "$tf" "$@" >"$out" 2>&1
    local rc=$?
    awk -v rc="$rc" '
        /Elapsed \(wall clock\)/ { w=$NF }
        /User time/      { u=$NF }
        /System time/    { s=$NF }
        /Maximum resident set size/ { rss=$NF }
        END { printf "wall=%s cpu_user=%s cpu_sys=%s rss_kb=%s status=%s\n", w, u, s, rss, rc }
    ' "$tf"
}

repo_kb() { du -sk "$1" 2>/dev/null | awk '{print $1}'; }

mkconf() {
    local w="$1"
    cat >"$w/conf" <<CONF
[global]
repo1-path=$w/repo
log-path=$w/log
log-level-console=warn
start-fast=y
repo1-retention-full=2

[bench]
pg1-path=$PGDATA
pg1-port=$BENCH_PORT
pg1-socket-path=$SOCK
CONF
}

run_cell() {
    local axis="$1" name="$2" w="$3" codec="$4" level="$5"; shift 5
    local b
    [ "$name" = R ] && b="$R_BIN" || b="$C_BIN"
    mkdir -p "$w/repo" "$w/log"
    mkconf "$w"
    local i
    for i in $(seq 1 "$BENCH_RUNS"); do
        # fresh repository: clear it, re-create the stanza (untimed setup), then time the backup
        find "$w/repo" -mindepth 1 -delete
        "$b" --config="$w/conf" --stanza=bench --allow-root stanza-create >/dev/null 2>&1
        local res tw tu ts tr tk
        res="$(run_timed "$w/out" \
            "$b" --config="$w/conf" --stanza=bench --allow-root \
            backup --type=full --no-archive-check "$@")"
        tw="$(to_secs "$(echo "$res" | grep -oP 'wall=\K[^ ]+')")"
        tu="$(to_secs "$(echo "$res" | grep -oP 'cpu_user=\K[^ ]+')")"
        ts="$(to_secs "$(echo "$res" | grep -oP 'cpu_sys=\K[^ ]+')")"
        tr="$(echo "$res" | grep -oP 'rss_kb=\K[^ ]+')"
        tk="$(repo_kb "$w/repo")"
        printf 'CELL axis=%s bin=%s codec=%s level=%s run=%d wall=%s cpu_user=%s cpu_sys=%s rss_kb=%s repo_kb=%s\n' \
            "$axis" "$name" "$codec" "$level" "$i" "$tw" "$tu" "$ts" "$tr" "$tk"
    done
}

echo "# pgbackrust benchmark $(date -Iseconds)"
echo "# machine: $(uname -m) $(nproc) vcpus, $(free -m | awk '/Mem:/{print $2" MB RAM"}')"
echo "# R_BIN=$R_BIN"
echo "# C_BIN=$C_BIN ($($C_BIN version 2>&1 | head -1))"
echo "# dataset: db $BENCH_DB at $PGDATA port $BENCH_PORT"

# ── 9.1 out-of-the-box (defaults: gz level 6) ──
if have_axis 9.1; then
    have_bin R && run_cell 9.1 R "$BENCH_WORK/r-9.1" gz 6
    have_bin C && run_cell 9.1 C "$BENCH_WORK/c-9.1" gz 6
fi

# ── 9.2 compression at default level per codec ──
if have_axis 9.2; then
    for ct in none gz bz2 lz4 zst; do
        case "$ct" in
            none) lvl=0 opt="--compress-type=none" ;;
            gz)   lvl=6 opt="--compress-type=gz" ;;
            bz2)  lvl=9 opt="--compress-type=bz2" ;;
            lz4)  lvl=1 opt="--compress-type=lz4" ;;
            zst)  lvl=3 opt="--compress-type=zst" ;;
        esac
        case " $BENCH_CODECS " in *" $ct "*) ;; *) continue ;; esac
        have_bin R && run_cell 9.2 R "$BENCH_WORK/r-9.2-$ct" "$ct" "$lvl" $opt
        have_bin C && run_cell 9.2 C "$BENCH_WORK/c-9.2-$ct" "$ct" "$lvl" $opt
    done
fi

# ── 9.3 compression at maximum level per codec ──
if have_axis 9.3; then
    for ct in gz bz2 lz4 zst; do
        case "$ct" in
            gz)  lvl=9 opt="--compress-type=gz --compress-level=9" ;;
            bz2) lvl=9 opt="--compress-type=bz2 --compress-level=9" ;;
            lz4) lvl=12 opt="--compress-type=lz4 --compress-level=12" ;;
            zst) lvl=22 opt="--compress-type=zst --compress-level=22" ;;
        esac
        case " $BENCH_CODECS " in *" $ct "*) ;; *) continue ;; esac
        have_bin R && run_cell 9.3 R "$BENCH_WORK/r-9.3-$ct" "$ct" "$lvl" $opt
        have_bin C && run_cell 9.3 C "$BENCH_WORK/c-9.3-$ct" "$ct" "$lvl" $opt
    done
fi

echo "# done"
