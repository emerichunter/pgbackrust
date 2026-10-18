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

No end-to-end command exists yet, so there is nothing legitimate to measure. The first entry will
be `info`, then `backup`, then `restore`.

Writing a number here before a command runs end to end would be inventing data, which is worse than
an empty table.
