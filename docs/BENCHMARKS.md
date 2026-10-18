# Benchmarks

Performance is a feature (AGENTS.md R6), and the measurement protocol is defined in AGENTS.md
section 9. This file holds the results. Every entry states the commit it belongs to, the machine,
the dataset and the command line; numbers taken on different machines or datasets are not
comparable and must be regenerated rather than compared.

## How to read this file

Each table is a snapshot at a named commit. Superseded tables stay in place with their commit, so a
regression is visible as a change between two dated sections rather than as a silent overwrite.

Required axes for every command that becomes runnable end to end:

1. Out-of-the-box performance, defaults, pgBackRest vs PgBackRust
2. Compression at default level per algorithm (gz, bz2, lz4, zst) plus the uncompressed baseline
3. Compression at maximum level per algorithm, with the delta against default
4. Per-artifact coverage: full / diff / incr backups, WAL segments, manifests and info files,
   and the restore path — size and time with and without compression

## Reference machine

To be recorded with the first benchmark run:

- CPU model and core count
- RAM
- Disk type and filesystem
- Kernel
- pgBackRest version and commit
- PgBackRust commit

## Results

No end-to-end command exists yet, so there is nothing legitimate to measure. The first entry will
be the `info` command, followed by `backup` and `restore`.

Writing a number here before a command runs end to end would be inventing data, which is worse than
an empty table.
