# Benchmarks

Performance is a feature (AGENTS.md R6). The measurement protocol is AGENTS.md section 9. This file
holds the results. Every entry states the commit it belongs to, the machine, the dataset and the
command line. Numbers taken on different machines or datasets are not comparable and must be
regenerated, not compared.

## How to read this file

Each table is a snapshot at a named commit. Superseded tables stay in place with their commit, so a
regression shows up as a change between two dated sections instead of a silent overwrite.

Five axes are required for every command that becomes runnable end to end:

1. Out-of-the-box performance, defaults, pgBackRest vs PgBackRust
2. Compression at default level per algorithm (gz, bz2, lz4, zst) plus the uncompressed baseline
3. Compression at maximum level per algorithm, with the delta against default
4. Per-artifact coverage: full / diff / incr backups, WAL segments, manifests and info files
5. Restore speed **and** restore reliability, into a separate cluster instance

## Reference machine

Recorded once here, and restated in every result section so a table is never orphaned from the
hardware it came from.

- CPU: AMD EPYC 9354P, 2 vCPU allocated
- RAM: 7 GB
- Disk: 96 GB total, about 21 GB free. Filesystem to be recorded with the first run
- PostgreSQL: 16.15, server binaries from the distribution package
- pgBackRest: 2.60.0dev, built as described in `docs/GOLDEN_ORACLE.md`
- PgBackRust: the commit under test

This is a small machine. Two vCPU and 7 GB mean the absolute numbers will be modest and subject to
contention, so the useful signal is the **ratio** between the two binaries measured back to back,
not raw MB/s. Any number published outside this repository states the machine it came from.

## Dataset

Our own PostgreSQL instance. A backup of a toy file tree measures startup cost rather than backup
throughput, so the dataset is a real cluster with a schema that stresses the parts that matter.

Planned shape, frozen with the first run:

- A source cluster created with `initdb` in its own data directory and port
- A schema mixing the things that actually stress a backup: a large heap table with TOAST data, an
  index-heavy table, a wide table, and a small hot-update table that generates WAL continuously
- Size target: 2 GB on disk, chosen to leave room for the repository, a second restore cluster and
  working copies inside the ~21 GB available
- Generated reproducibly by a committed generator, so a fresh machine can rebuild the identical
  dataset
- Source cluster and restore cluster are **separate instances**, on different ports and different
  data directories

## Restore verification

A restore counts as successful only when it has been verified:

- restored into a separate cluster instance, never over the source
- `pg_checksums` clean on the restored cluster
- per-table row counts compared against the source
- a query touching every table returns the expected checksum
- at least 3 consecutive restores, with the success rate reported
- at least one cross-binary restore: pgBackRest restoring a PgBackRust-written repository, and
  PgBackRust restoring a pgBackRest-written repository

Restore speed is recorded twice: time until the cluster accepts queries, and time until full
verification passes. Those are different moments and both matter.

## Results

### 2026-10-22 — first end-to-end run: `backup --type=full`, axis 9.1 only

**Status of this entry: partial.** Axis 9.1 (out-of-the-box defaults) is measured. Axes 9.2 to 9.5
are not, and the dataset is the host cluster rather than the frozen 2 GB generator dataset — the
generator exists (`scripts/gen-benchmark-dataset.sh`) and has never been run. These numbers are a
first datapoint and are **not** the baseline that R6 will be judged against.

- PgBackRust: `09d0c6c`, release build (`cargo build --release`)
- pgBackRest: 2.60.0dev, upstream `2e1c4f2b`
- Machine: AMD EPYC 9354P, 2 vCPU, 7,940 MB RAM, ext4 on `/dev/sda1`, repository under `/tmp`
- Dataset: host cluster, PostgreSQL 16.15, `base/` 30 MB, `pg_wal` excluded by the walk,
  1,261 files, 30,837,772 bytes of source data
- Command, identical for both binaries, fresh repository each run:
  `backup --type=full --no-archive-check`, config `[global] repo1-path=… log-level-console=warn`,
  `[test] pg1-path=/var/lib/postgresql/16/main pg1-port=5432`

| run | PgBackRust wall | PgBackRust peak RSS | pgBackRest wall | pgBackRest peak RSS |
|-----|-----------------|---------------------|-----------------|---------------------|
| 1   | 3.78 s | 7,508 KB | 3.80 s | 18,816 KB |
| 2   | 8.96 s | 7,456 KB | 3.96 s | 18,944 KB |
| 3   | 4.82 s | 7,484 KB | 3.67 s | 17,792 KB |
| **median** | **4.82 s** | **7,484 KB** | **3.80 s** | **18,816 KB** |

Repository size for the same backup: 9,224 KB (ours) against 9,120 KB (oracle), +1.1%.

Reading:

- **Wall clock: +27% at the median, but the spread is the story.** One run took 8.96 s against
  3.78 s for the same work, so the median hides a bimodal distribution. That shape points at I/O
  behaviour (buffer size, read-ahead, no `O_DIRECT`), not at CPU cost — this is the first thing to
  investigate before any throughput claim.
- **Peak RSS is 2.5x lower** (7.5 MB against 18.8 MB). Upstream's memory is its own design choice,
  not a target, but the difference is large enough to be a real property of this implementation.
- **Repository 1.1% larger** for the same input. Compressed bytes are allowed to differ (AGENTS.md
  R2 is mutual decompressibility, not byte identity), but a consistent 1% is worth understanding
  before it becomes a space regression.

Contiguity with the earlier numbers in this file: none. No previous run measured an end-to-end
command, and this one uses a different dataset from the one planned above.

### 2026-10-22 — axes 9.2 and 9.3: compression at default and maximum level

- PgBackRust: HEAD release build (`65c13e9`), pgBackRest: 2.60.0dev `2e1c4f2b`
- Same machine and cluster as the entry above; fresh repository per run, 3 runs each,
  `backup --type=full --no-archive-check --compress-type=<ct> [--compress-level=N]`
- Default levels: gz 6, bz2 9, lz4 1, zst 3. Maximum: gz 9, bz2 9, lz4 12, zst 22.
  bz2's default and maximum are the same level, so 9.3 has no delta for it by definition.

Medians of three runs. Wall and CPU in seconds, RSS in KB, repository after the run in KB.

| ct | lvl | ours wall | oracle wall | ours cpu | oracle cpu | ours RSS | oracle RSS | ours repo | oracle repo |
|----|-----|-----------|-------------|----------|------------|----------|------------|-----------|-------------|
| none | – | 3.24 | 2.94 | 0.61 | 0.70 | 20,648 | 17,408 | 38,672 | 38,660 |
| gz | 6 | 3.86 | 3.28 | 1.12 | 1.40 | 34,896 | 19,200 | 12,376 | 12,348 |
| gz | 9 | 4.72 | 6.77 | 1.79 | 4.84 | 35,148 | 18,944 | 12,316 | 12,244 |
| bz2 | 9 | 5.19 | 4.50 | 2.58 | 2.30 | 39,480 | 24,192 | 10,776 | 10,772 |
| lz4 | 1 | 3.05 | 2.91 | 0.69 | 0.76 | 47,656 | 19,456 | 16,080 | 16,048 |
| lz4 | 12 | 2.86 | 5.99 | 0.68 | 3.77 | 47,656 | 19,772 | **16,080** | **14,052** |
| zst | 3 | 2.73 | 2.07 | 0.73 | 0.73 | 37,308 | 21,272 | 11,400 | 11,396 |
| zst | 22 | 737.09 | 690.79 | 731.52 | 685.44 | 763,372 | 690,688 | 10,528 | 10,592 |

Compression ratio against the uncompressed run: gz 3.12x ours / 3.13x oracle, bz2 3.59x / 3.59x,
lz4 2.40x / 2.41x, zst 3.39x / 3.39x. **At default levels the ratios match the oracle to two
decimal places**, which is the part that matters for space parity.

### Three defects this measurement found

1. **`--compress-level` did nothing for lz4 — FIXED 2026-10-22 (`dde3d96`).** Level 1 and level 12
   produced byte-for-byte the same repository (16,080 KB) and the same CPU time (0.68 s), while the
   oracle dropped from 16,048 KB to 14,052 KB. A maximum-compression run that is *faster* than the
   default is not compressing harder; it was ignoring the option. Cause: `lz4_flex` has no level
   API. Replacement: `lzzzz`, which passes the signed level to the LZ4 frame API exactly as
   upstream does. Measured after the swap, three runs each:

   | level | wall (median) | CPU (median) | repository | oracle repository |
   |-------|---------------|--------------|------------|-------------------|
   | 1     | 3.53 s        | 0.93 s       | 16,060 KB  | 16,048 KB         |
   | 12    | 6.43 s        | 3.90 s       | 14,084 KB  | 14,052 KB         |
   | −5    | —             | —            | 16,784 KB  | 16,7xx KB         |

   Level 12 is now slower than level 1 and 0.2% from the oracle's size: the signature of a real
   HC encoder. `-5` produces a *larger* repository than level 1, which is the correct direction for
   the fast end of the range. `--compress-level=13` exits 32 with upstream's message and hint.
2. **zstd level 22 is slow — and that is not our defect.** Corrected: I first recorded this as
   pathological after killing a run at 400 s. Measured properly, the oracle needs 690.79 s for the
   same backup and ours needs 737.09 s, +6.7%. Level 22 on 30 MB with two vCPU is simply an
   eleven-minute operation. Repository size is 10,528 KB against the oracle's 10,592 KB, and peak
   RSS 763 MB against 691 MB — both within 11%. The correction stands in the record because a
   wrong defect claim is worse than no claim: it sends the next round chasing compression code
   that is behaving correctly.
3. **Peak RSS regressed between D2 and D3.** The D2 entry measured 7,508 KB for a default backup
   at `09d0c6c`. The same measurement at `65c13e9` is 35,016 KB, a 4.6x increase with no change to
   the compression path. Whatever the chain code added, it is resident during a full backup too.
   Investigate before the next benchmark entry; a memory footprint this size on a 7 GB machine is
   not yet a problem, but the direction is wrong and it is unexplained, which is worse.

### 2026-10-22 — RSS regression fixed (`a1d698d`)

The defect recorded above was real and is closed. Same command, same cluster, release build,
three runs:

| run | wall | peak RSS |
|-----|------|----------|
| 1 | 4.04 s | 7,744 KB |
| 2 | 4.12 s | 7,748 KB |
| 3 | 42.62 s | 7,548 KB |

Peak RSS is back to **7.5–7.7 MB** from 35,016 KB — the D2 figure, not a new floor. The fix
streams backup files instead of buffering them whole; wall clock at 4.04–4.12 s is at or slightly
better than the D2 median of 4.82 s.

The 42.62 s run is the first run after a rebuild, contending with compilation on a two-vCPU box.
It is recorded rather than discarded because dropping inconvenient runs is how medians become
fiction; the three reported medians elsewhere in this file are medians of their own runs, not of
this one.

`scripts/t1-backup-compat.sh` passes both directions at this commit.

### 2026-10-23 — restore, axis 9.5 speed (partial)

- PgBackRust `eea111d` release build against pgBackRest 2.60.0dev, same repository
  (`/tmp/t2-full/repo`), `restore --type=none`, fresh target directory per run, 3 runs.

| run | ours | oracle |
|-----|------|--------|
| 1 | 2.22 s / 14,780 KB | 6.61 s / 19,328 KB |
| 2 | 2.60 s / 14,960 KB | 2.94 s / 19,328 KB |
| 3 | 2.56 s / 14,748 KB | 2.45 s / 19,456 KB |
| **median** | **2.56 s / 14,780 KB** | **2.94 s / 19,328 KB** |

Reliability, partially: the restored trees are byte-identical to the oracle's for a full backup, a
diff/incr chain and an oracle-written repository (`scripts/t2-restore-parity.sh`). Directory
timestamps differ on 26 of 1,294 entries.

**This is not the full 9.5.** The reliability protocol requires a restore that is then *started* as
a separate cluster instance with `pg_checksums` and per-table verification, and a cross-binary
restore count. None of that is possible until recovery configuration exists — the restored
directory is a file tree, not yet a cluster. The speed figure is also flattered by that gap, since
we skip the recovery-config write the oracle performs. Both are recorded here so the number is not
quoted as parity later.
