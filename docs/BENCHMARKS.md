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
