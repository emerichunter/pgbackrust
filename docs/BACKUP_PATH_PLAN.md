# The write path to a first oracle-verified backup

Measured 2026-10-20 at `8f87654`. Every number below is from `wc -l` on `/root/pgbackrest`, not an
estimate.

## Encryption prerequisites (recorded 2026-10-26, not started)

Backup encryption is not implemented, and three requirements are now on record so the work cannot
be declared done without them. They come from upstream's passphrase-redaction change
(`7320d787e91e`) and from the shape of our own manifests:

1. **Write a `[cipher]` section into every manifest.** Our `manifest_save` emits none today, so an
   upstream `restore` of a PgBackRust-written encrypted backup would find no sub-passphrase for the
   data files. Encryption without this is a round-trip failure that only shows up when someone
   tries to restore with the other binary.
2. **Redact the passphrase where it outlives the backup.** `backup.history` entries and the
   PGDATA `backup.manifest` copy must be written with the cipher spec cleared, exactly as
   `manifestCipherSpecSet(manifest, NULL)` does upstream.
3. **Keep the in-memory spec a distinct object from the saved one.** Upstream takes
   `cipherSpecDupP` at load precisely so clearing the copy cannot free the spec still needed to
   decrypt. A shared reference here is a use-after-free in C and a logic bug in Rust.

A manifest without `[cipher]` also means our `info` output for encrypted repositories is
incomplete today — recorded in `docs/FEATURE_PARITY.md` rather than discovered later.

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

#### D2 VERIFIED — `backup --type=full`, accepted by the oracle (2026-10-22, `09d0c6c`)

`scripts/t1-backup-compat.sh` passes in **both directions**:

```
A. PgBackRust writes a repository
PASS  stanza-create
PASS  backup --type=full
PASS  oracle info --output=json (797 bytes)
PASS  oracle verify
B. pgBackRest writes a repository, PgBackRust reads it
PASS  oracle stanza-create / oracle backup
PASS  info --output=json is byte-identical (797 bytes)
T1 PASS: both directions accepted by the reference binary
```

`verify` is the claim that matters: it recomputes every checksum in our manifest against the bytes
we wrote, and it exits 0. R2 now holds for full backups with default options.

Manifest comparison against an oracle backup of the same cluster: **1,261 files on both sides, the
same file set, 1,259 identical checksums.** The two that differ are `pg_control` and `backup_label`,
which change on every backup by definition.

Measured: 4.82 s median wall against the oracle's 3.80 s, 7.5 MB peak RSS against 18.8 MB,
repository 1.1% larger. Recorded in `docs/BENCHMARKS.md` as axis 9.1 only — the compression axes
and the frozen dataset are still outstanding.

Script fix required to get here: T1 ran both backups without `--no-archive-check`, and this
cluster's `archive_command` points at a different repository, so both binaries sat out a 60 s WAL
timeout and T1 "failed" for a reason that had nothing to do with either implementation. Archive
push is its own test; T1 measures written bytes.

### D3 VERIFIED — differential and incremental backups (2026-10-22, `6349675`)

A three-deep chain written by our binary, read as a chain by the oracle:

```
20261022-201823F                     1268 files  10,700 KB
20261022-201823F_…_201854D              7 files   2,980 KB
20261022-201823F_…_201922I             12 files   3,872 KB

oracle info --output=json
  full  ref=None                                            prior=None
  diff  ref=['20261022-201823F']                             prior=20261022-201823F
  incr  ref=['20261022-201823F','20261022-201823F_…D']       prior=…D
oracle verify                                              rc=0
```

Only changed files are stored; every unchanged manifest entry carries `reference`; the directory
naming `<full>_<own>D` / `I` matches upstream. `verify` passes across the whole chain, which is the
part that would fail if a reference pointed at bytes that are not there.

Round also produced `23d79c4`, a deterministic replacement for a flaky ciphertext-padding test
(the old one relied on random padding failing to validate, roughly 1 run in 256).

Harness correction: the review pane was told to review "the last commit", so it reviewed the
crypto fix and never saw the backup-chain commit. The runner now records the round's base and
passes `git diff <base>..HEAD` to the reviewer, with the reason stated.

### D4 VERIFIED (content) — `restore` reproduces the oracle's tree byte-for-byte (2026-10-23, `eea111d`)

`scripts/t2-restore-parity.sh` restores the same repository twice — once with pgBackRest, once with
ours — and compares. Three repositories, all `--type=none` on both sides:

```
1. full backup we wrote          1294 entries   trees byte-identical
2. our full → diff → incr chain  1294 entries   trees byte-identical   (reference resolution)
3. full backup the oracle wrote  1294 entries   trees byte-identical   (read compatibility)
```

Case 2 is the one that matters most: restoring the incr pulls unchanged files through `reference`
back to the full, and a wrong reference yields either a missing file or a wrong one. Case 3 is the
migration promise — a user switching binaries can restore what pgBackRest wrote.

`diff -r --no-dereference` is empty for all three, and the entry count is asserted above 200 so
two empty trees cannot pass.

**Two known gaps, both stated rather than papered over:**

1. **Directory mtimes are not restored.** 26 of the 1,294 entries differ, all directories, plus
   their `%T@` fractions. File contents, modes and file mtimes match exactly. Upstream applies
   directory timestamps after populating them; we set them at creation and the children then move
   them. Cosmetic for PostgreSQL, but it is a real difference and the next round closes it.
2. **Recovery configuration is not implemented.** `restore` refuses with
   `ERROR: [67]: restore recovery configuration is not implemented yet; use --type=none` rather
   than writing a `postgresql.auto.conf` it would have to guess at. Deliberate: a wrong recovery
   config produces a cluster that starts and then does the wrong thing, which is worse than an
   error. This is the next round, along with `--delta` and tablespace remapping.

Measured speed (`--type=none`, 3 runs, same repo): median 2.56 s against the oracle's 2.94 s,
peak RSS 14.8 MB against 19.3 MB. Ours is faster partly because it does not write recovery
configuration — the comparison becomes honest once gap 2 is closed.

## Phase E — the option matrix (~3–5 rounds)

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
