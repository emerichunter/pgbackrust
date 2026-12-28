# End-to-end harness

Adopted from the second independent review (27 December 2026), whose scripts are preserved in
`.hermes/plans/2026-12-27-review/` in the working history. They exercise a **real** PostgreSQL 16
cluster: `archive_mode=on`, a tablespace (`ts1`), a non-UTC timezone (default `Europe/Paris`), and
`pgbench` data plus a witness table. Every restore is followed by starting PostgreSQL and comparing
the data, `pg_amcheck` and `pg_checksums`; `--type=none` is not used anywhere in this harness.

## Environment

All paths are supplied through the environment — there are no machine-local paths baked in:

| Variable | Meaning | Default |
| --- | --- | --- |
| `C_BIN` | reference pgBackRest binary | `pgbackrest` in `PATH` |
| `R_BIN` | PgBackRust binary | `<repo>/target/release/pgbackrust` |
| `E2E_ROOT` | work root (erased and recreated by `setup.sh`) | `/tmp/e2e` |
| `PG_BIN` | PostgreSQL 16 binaries | `/usr/lib/postgresql/16/bin` |
| `E2E_TZ` | cluster and process timezone (must not be UTC) | `Europe/Paris` |
| `SRC_PORT` | source cluster port | `5599` |
| `RESTORE_PORT_BASE` | base port for restored clusters | `5600` |

The scripts run as root (they use `su postgres`, as the review's scripts did) or as the `postgres`
user. `setup.sh` erases `$E2E_ROOT`; point `E2E_ROOT` at a throwaway directory.

## Bug 4 workaround

Scenarios that set `BUG4_WORKAROUND=1` replace the `restore_command` that PgBackRust writes, which is
invalid until bug 4 is fixed, by the reference's `archive-get`. This applies only to restores by R.
All other scenarios leave `restore_command` untouched and fail on bug 4. Remove the variable when
bug 4 closes.

## Scripts

- `setup.sh` — creates the test cluster: `initdb -k` (data checksums), `archive_mode=on`, a
  tablespace `ts1` holding table `t2`, `TZ` set to a non-UTC zone, and `pgbench -s 20` data plus
  `small`. Leaves the cluster running.
- `x.sh` — common configuration, `su postgres` execution, `init_case`, `X` (run a command and
  print `OK`/`FAIL` with the scenario name), `sumdb`, `restore_and_verify` (restore, start
  PostgreSQL without rewriting `restore_command`, compare data, `pg_amcheck`, stop,
  `pg_checksums`).
- `test-croise.sh` — cross restore: two repositories written by the reference binary (which also
  archives WAL into both), full + incremental by C and R, `verify` both ways, restore by both
  binaries into an isolated cluster with `restore_command` untouched, start PostgreSQL, compare
  `t` and `t2` (tablespace) data, `pg_amcheck`, `pg_checksums`. Reproduces bugs 4 and 9.
- `iso.sh` — isolates bug 1 (encrypted incremental / resumed backups) and bug 10 (non-UTC labels):
  full then incremental backups, restored by both binaries; with `RES=1`, interrupts a full backup
  and checks the resumed backup's restore. Environment: `SEQ=C,R` and `RES=1`.
- `cipher.sh` — bug 1: in an encrypted repository, a full by C or R (`FULL`), then an incremental and
  a differential by R, each restored by both binaries. `RES=1` adds a full by R that is interrupted
  and resumed, and fails unless files of the interrupted run were reused. Sets `BUG4_WORKAROUND=1`.
- `tablespace.sh` — bug 2: a full, an incremental and a resumed backup by R of a cluster with two
  tablespaces. The target, link and path sections of each manifest are compared with those of the
  reference (owners excepted), then each backup is restored by both binaries. Sets
  `BUG4_WORKAROUND=1`.
- `p4.sh` — tablespace backup/restore, `verify` by both binaries, expire-after-backup with
  `repo1-retention-full=1`, point-in-time restore to a target time (started and checked, including
  absence of the post-target table), and interrupted/resumed full backup restored by the reference
  binary.
- `p5.sh` — same-repository full/differential/incremental chain by both binaries, cross restores,
  resume, `verify` by both, wrong passphrase, a real WAL segment through `archive-push`, odd
  repository types (`repo1-type=s3`, `repo1-host`) which must fail loudly instead of writing
  locally, and the `server` command. Environment: `XO` (extra options) and `PASS` (enables the
  wrong-passphrase check).
- `run.sh` — the single entry point. Runs setup then every scenario in order and exits non-zero on
  the first failing scenario; each scenario prints its own `OK`/`FAIL` steps with the scenario
  name, so a red run is the to-do list.

Example:

```bash
C_BIN=/path/to/pgbackrest R_BIN=/path/to/pgbackrust bash scripts/e2e/run.sh
```

A single scenario can be run after `setup.sh`:

```bash
C_BIN=/path/to/pgbackrest R_BIN=/path/to/pgbackrust bash scripts/e2e/iso.sh iso-enc \
  repo1-cipher-type=aes-256-cbc repo1-cipher-pass=... compress-type=zst
```
