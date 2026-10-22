# The write path to a first oracle-verified backup

Measured 2026-10-20 at `8f87654`. Every number below is from `wc -l` on `/root/pgbackrest`, not an
estimate.

## What exists today

`info` is complete: five repository shapes byte-identical, one accepted gap (G1). That is the read
path, and it is done.

The write path is not started. What is actually in the tree:

| Layer | Upstream C | Ours | State |
|---|---|---|---|
| manifest save/load | `src/backup/manifest.c` (part of 1,346 with info) | `crate-info/src/manifest.rs` | save/load works; build-from-storage implemented (round 10b) — `manifest_new_build` walks the pg data dir, `manifest_save_to_storage` writes atomically through StorageWrite |
| POSIX storage write | `src/storage/posix/*.c` 1,235 | `crate-storage` 721 | **read-only.** `storage_local_write()` is a constructor returning a struct with a write flag — there is no `storagePut`, no temp file, no fsync, no rename |
| PostgreSQL interface | `src/postgres/` 1,381 | — | none. No crate, no client, no pg_control reader |
| backup command | `src/command/backup/` 1,978 | — | none |
| protocol | `src/protocol/` 2,624 | — | none, and not needed for a local cluster |
| verify command | `src/command/verify/` 2,054 | — | none, and **not needed: the oracle verifies our output** |

So the honest position: we can read everything pgBackRest writes and we cannot write anything.

## The ladder

Each phase ends with something measurable, and no phase depends on the ones after it.

### Phase A — storage write side (~1–2 rounds)

`storageNewWrite`, `storagePut`, temporary file + atomic rename, `fsync` on file and on directory,
file mode bits, and the write side of the compression filter chain.

Acceptance: a file written through the filter chain decompresses with the real `gzip`/`bzip2`/
`zstd` CLI; a crash-truncated temp file is never visible under its final name; mode bits match
upstream (0600 for repo files, 0640 for info files).

Excluded: remote storage, `readMulti`, sparse files, `O_DIRECT`.

### Phase B — manifest built from storage (~1–2 rounds) — VERIFIED

`manifestNewBuild` over a real directory tree, per-file checksums, the `[target:...]` and
`[file:...]` sections, and `manifestSave` writing bytes rather than returning a `String`.

**Status 2026-10-21 (`ab0eeb8`):** verified. `manifest_rebuild_matches_oracle` rebuilds the 163,065-byte
oracle manifest from the live data directory and compares **963** `[file:...]` sections: 958 match
byte for byte, 5 are listed as volatile by name (`backup_label`, `pg_control`, `pg_xact/0000`,
`pg_multixact/offsets/0000`, `replorigin_checkpoint` — files PostgreSQL rewrites continuously), and
no completion field needed normalising. Before the fix the same comparison reported 1,008
differences because the builder emitted `mode:"0000"` and no `checksum`/`rck`/`repo-size`.

Acceptance, and this is the strongest cheap test available: take a backup written by the **oracle**,
load its `backup.manifest` with our loader, rebuild it with our builder from the same source tree,
and require byte equality with the oracle's manifest. That proves the builder and the writer without
a single line of backup code.

### Phase C — PostgreSQL interface, local only (~2–3 rounds) — C1 + C2 VERIFIED (PostgreSQL 16)

**Status 2026-10-22 (`755a90c`, hardened in `377fcfc`, C2 this round):** `crate-postgres` exists
with a `pg_control` reader (355 lines) and a v3 Unix-socket client (419). Verified against the live
cluster: `system_identifier`, `wal_segment_size` (16 MB), `block_size` (8192) and the control
version (1300) all equal what SQL reports; `SELECT 1` and the `pg_database` listing match `psql`;
a failing query returns the server's message. The control file's CRC32C is validated, so a wrong
layout fails loudly instead of misreading. **Only PostgreSQL 16 is verified** — the layout table
carries rows for 13–19 as transcribed data, not proven.

C2 completes the interface: `Db::backup_start`/`Db::backup_stop` issue `pg_backup_start`/
`pg_backup_stop` (version-branched for ≤14) and parse the returned LSN into an `Lsn` struct, not a
string; the returned `backup_label` text is the file the backup command will write into the
repository. A `Drop` guard stops a backup left open when the session drops. `databases()` and
`tablespaces()` return `(oid, name)` pairs. Live-cluster tests in `tests/backup_point.rs` and
`tests/catalogue.rs` prove the round trip (LSN non-zero, label names it, a second stop errors
"backup is not in progress"), the guard, and the catalogue walk. Note for PG 15+: the
exclusive-backup API — and `pg_is_in_backup()` — was removed, so "backup stopped" is asserted with
the server's own "not in progress" error rather than that function.

Upstream implements the wire protocol itself; we do too, but only what a local cluster needs:
startup packet, `pg_hba` peer auth over a Unix socket, simple query, `pg_control` file reader,
`pg_start_backup`/`pg_stop_backup`, and the tablespace and database list.

Acceptance: connect to the local cluster, read `pg_control` version and system identifier, take and
release a backup start point, list databases. Compared against the same values from `psql`.

Excluded: SSL, replication protocol, remote clusters.

#### D1 VERIFIED — `stanza-create` writes a repository pgBackRest accepts (2026-10-22, `2e29e7f`)

The first time this binary wrote into a repository, and the reference binary read it back:

```
pw -> stanza-create                                  rc=0
files: backup/test/backup.info{,.copy} archive/test/archive.info{,.copy}
oracle 2.60.0 -> info --output=json                   rc=0
  system-id 7696811664993587904, version "16", db-id 1, repo-key 1,
  cipher none, status "no valid backups"
```

Stronger than the ticket asked for: the two info files are **byte-identical** to the ones the
oracle creates for the same cluster (`diff` empty on both), not merely parseable.

Ticket correction: I specified that a second `stanza-create` must fail. Upstream does not — it is
idempotent and exits 0 on a valid stanza. The agent followed the oracle over my text, which is the
right order of authority, and the suite pins both behaviours (`second_stanza_create_on_a_valid_stanza_is_idempotent_like_upstream`,
`second_stanza_create_reports_corruption_with_upstream_message_not_a_panic`,
`non_empty_stanza_directory_without_info_files_fails_like_upstream`).

Cost, same round on the new tiering: 204K input + 22K output tokens for **$0.0945**, zero repairs.
Round 12 spent $3.31 on one Pro repair session at comparable volume.

## Phase D — full backup, local, uncompressed (~3–5 rounds)

The command itself: label generation, walking `PGDATA`, copying each file with checksums into the
repository, writing the manifest, appending to `backup.info` under a lock, writing the backup label
and `backup.manifest`, and reporting the same messages.

Acceptance — **T1**: `scripts/t1-backup-compat.sh` runs our `backup`, then the oracle runs
`info` and `verify` against the repository we wrote, and both must succeed with no repairs.

Excluded: block incremental, resume, WAL archiving (the fixture uses `--no-archive-check`).

### Phase E — the option matrix (~3–5 rounds)

Compression per algorithm, encryption, differential and incremental (which needs `backup.info`
prior-backup lookup and the reference logic), then block incremental (`blockIncr.c` 497 lines and
`blockMap.c`, the hardest single piece in the backup command).

## Realistic total

**8 to 12 rounds** to a backup the oracle accepts, of which Phase D is the majority of the risk. A
round here is not a `info` round: Phase A is a few hundred lines with clear acceptance, Phase D is a
thousand lines across a dozen files where a wrong byte in the manifest fails the oracle's `verify`
with a message that points at the symptom rather than the cause.

## Ordering rule

Do not start Phase D before Phase B's acceptance passes. A backup that produces a manifest the
oracle rejects is a backup that has to be rebuilt from the storage layer up, and the manifest test is
an afternoon of work by comparison.

## What is explicitly not in scope yet

WAL archiving (`archive-push`), `restore`, `expire`, `check`, `stanza-*` beyond create, remote
storage (S3/Azure/SFTP/CIFS), protocol-based parallel workers, resume, and the `verify` command. Each
gets its own plan when the first backup exists.
