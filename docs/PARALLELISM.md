# Parallel worker design (`--process-max`)

Design for round 71 (P4). Base: the tip of round 70. Upstream reference: the synced tip recorded in
`.upstream/state.json` (`1d7f3846367e`); the checkout head is `4c65010e7`. Every line number below is
from `git -C /root/pgbackrest show <tip>:<path>`.

This round is a **design round**. It fixes one wrong message that the option's validation emits and
it ports the queue-split helpers (the part of the worker design the sequential executor can already
host), but it does **not** yet run the backup copy on N workers. The subset is named in section 11
and in the ledger. The point of the document is that the next round has a specification, not a
paragraph.

## 1. The option: `--process-max`

**Declaration** (`build/config.yaml`, synced tip:889-898):

```
process-max:
  section: global
  type: integer
  default: 1
  allow-range: [1, 999]
  command:
    +role: local
  command-role:
    async: {}
    main: {}
```

The generated rule (`src/config/parse.auto.c.inc`, `opt/process-max`) adds `RESET` and `REQUIRED`,
and lists the commands/roles it is valid for:

- `main`: `archive-get`, `archive-push`, `backup`, `restore`, `verify`.
- `async`: `archive-get`, `archive-push`.
- Local role (`+role: local`): every command that forks a local helper — so `archive-get`,
  `archive-push`, `backup`, `restore`, `verify` again, and the `local` worker role itself.
- It is **not** valid for `expire`, `check`, `info`, `annotate`, `manifest`, `stanza-*`,
  `repo-*`, `server-*`, `start`, `stop`, `help`, `version`, `local`, `remote`. Those commands must
  stay sequential (section 7).

**Resolution.** `cfgOptionUInt(cfgOptProcessMax)` — the single read site for the worker count.
`load.c:66` reads it once at startup to size the log process column (`logProcessMax`); every command
reads it again to decide how many clients to add.

**Validation.** There is exactly one bound check and no clamp in this tip:

- Non-numeric: `convert_value` fails the `cvtZToInt64` and throws
  `OptionInvalidValueError: '<v>' is not valid for 'process-max' option` (`parse.c:2628-2633`).
- Out of range: `cfgParseOptionValue` compares against the `allow-range` and throws
  `OptionInvalidValueError` with the message and a hint (`parse.c:2646-2656`):

  ```
  '0' is out of range for 'process-max' option
  HINT: allowed range is 1 to 999 inclusive
  ```

  (Upstream vectors: `test/src/module/config/parseTest.c:1379-1440`.)

**What each bound means.**

- **1 (lower).** The minimum is 1 because each worker is a process/thread with a real protocol
  client; the parent is always one of them (for backup the pg client that gets the backup point is
  added *in addition*, see below). `--process-max=0` is rejected, never clamped.
- **99 → 100.** At 100 the log process-id column widens from 2 to 3 characters
  (`log.c:163`, `logProcessSize = logProcessMax > 99 ? 3 : 2`). This is why `load.c:66` reads the
  option before any worker starts: the width must be fixed before the first line is written.
- **999 (upper).** The absolute maximum; `logInit` asserts `processId <= 999` and
  `logProcessMax <= 999` (`log.c:155-156`). Values above 999 are rejected at parse
  (`'65536' is out of range …`) so the assert is unreachable from the CLI.

There is **no** clamp anywhere for `process-max`: the value is either accepted in `[1, 999]` or
rejected at parse. The executor's only "clamp-like" behaviour is benign: when a client has no more
jobs the provider returns `NULL` and the client is freed (`parallel.c:226-230`), so a
`--process-max` larger than the number of queues does not error — the extra workers spawn, take a
noop, and exit. A design that instead rejected `process-max > queueTotal` would deviate.

## 2. The split

### 2.1 Queues

`backupProcessQueue()` (`process.c.inc:476`) builds one queue per backup target, with the `pg_data`
target always first:

```
targetList = [ "pg_data/", "<tablespace-target>/" … ]           // one per tablespaceId != 0
```

When `--backup-standby` is in use one extra queue is prepended (`queueOffset = 1`,
`process.c.inc:508`): queue 0 is "files that must come from the primary", queues `1..` are the normal
targets. Each file goes to the target whose prefix it starts with; a file the standby expression
says must come from the primary always goes to queue 0.

The port already does this: `backup.rs::queue_prefixes()` builds `["pg_data/", …]` and
`copy_manifest_files()` assigns each scheduled `CopyJob` to the first matching queue. The standby
`queueOffset` is not modelled (the port routes a standby file by source path, not by a separate
queue) — a named gap for the parallel round.

### 2.2 Queue order

`backupProcessQueueComparator()` (`process.c.inc:397-459`) orders each queue once, before jobs are
drawn:

- unbundled files first, largest first, then by name;
- bundled files by the prior backup they reference, then prior bundle id, then prior offset;
- new bundled files by age ascending;
- name as the final tie-break.

The port has this as `queue_compare()` and `plan_queue()` (round 62). It is the ordering that makes
the split deterministic: two runs with the same input split the same way.

### 2.3 Who takes which queue

A worker is identified by its **client index**, 0-based, and its **process id**, which is
`clientIdx + 1` (`parallel.c:218`). The queue a worker starts on and the direction it scans are pure
functions of the client index:

```
queueOffset = backupStandby && clientIdx > 0 ? 1 : 0
queueIdx    = backupStandby && clientIdx == 0 ? 0
              : clientIdx % (lstSize(queueList) - queueOffset)          // process.c.inc:651-653
queueEnd    = queueIdx

next(clientIdx, queueIdx, queueTotal):
    queueIdx += clientIdx % 2 ? -1 : 1                                    // process.c.inc:620
    if queueIdx < 0:            return queueTotal - 1
    if queueIdx == queueTotal:  return 0
    return queueIdx
```

So even-numbered workers scan forward (queue 0, 1, 2 …) and odd-numbered workers scan backward
(queue *n-1*, *n-2* …); each worker walks the whole ring and stops when it returns to `queueEnd`.
Each `backupJobCallback` call takes **one** job: either the next unbundled file, or a whole bundle's
worth of files closed when the cumulative `sizeOriginal` reaches `repo-bundle-size`
(`process.c.inc:655-745`). A bundle never spans a queue, and a bundle id is allocated once per job
that is bundled (`jobData->bundleId++`, `process.c.inc:756`).

This is the part the port now implements directly: §8 adds `backup_job_queue_next()` and a
client→queue start mapping, and drives the existing sequential loop through them with client 0.
Client 0 starts at queue 0 and scans forward, so the port's streaming order is byte-for-byte the
sequential order it produced before — the property the round-62 bundle tests pin.

## 3. What stays ordered

The manifest is **not** concurrent. A worker copies bytes and returns a per-file result; the parent
applies every result to the manifest, in result order, on one thread. Everything that would race if a
worker touched the manifest is defined to happen in the parent:

- **Per-file bookkeeping.** `backupJobResult()` (`process.c.inc:101`) reads each result field and
  calls `manifestFileUpdate()` (`process.c.inc:307`). `size`, `sizeRepo`, `checksumSha1`,
  `checksumRepoSha1`, `reference = NULL`, the page-checksum error fields, `bundleId`/`bundleOffset`,
  and `blockIncrMapSize` are set here and nowhere else. In the port the same fields are set in
  `copy_file`/`copy_standalone_file`/`copy_bundle`; a parallel port must move only the *copy* to the
  worker and keep the `manifest.file_update()` call in the parent.
- **Bundle write ordering.** Bundle members are written in `backupFileComparator()` order
  (`protocol.c:63-104`) and the offset carried in each result is assigned by the worker as it streams
  the bundle (`offset += repo_size`, `process.c.inc` result path). Bundle ids are allocated by the
  parent in the order callback jobs are drawn; two runs draw in the same order because the split is
  deterministic, so ids are stable.
- **Resume bookkeeping.** The periodic `backup.manifest.copy` save happens in the parent loop
  (`process.c.inc:933-938`), every `max(sizeTotal/100, --manifest-save-threshold)` bytes of completed
  work, not in a worker. A worker never writes the manifest.
- **Backup point.** The start/stop point is taken before any worker is spawned (`cmdBackup`,
  `backup.c`) and the post-copy ping (`backupDbPing`, `process.c.inc:931`) runs in the parent loop,
  so LSN/WAL decisions stay single-threaded.
- **File removal and the reference/hardlink pass.** Files the database removed during the copy are
  collected into `fileRemove` and removed from the manifest only after all jobs finish
  (`process.c.inc:953-956`) — deleting while jobs hold manifest pointers would invalidate them. The
  reference/hardlink pass and the per-path `pathSync` likewise run after the loop
  (`process.c.inc:958-1001`).

The invariant to test: a repository produced by N workers must have the same file names, sizes and
checksums, and a manifest whose per-file records are equal, as the one-worker run (section 10).

## 4. The worker lifecycle

1. **Build the queues** in the parent (`backupProcessQueue`).
2. **Create the executor**: `protocolParallelNew(protocolTimeout/2, backupJobCallback, &jobData)`
   (`process.c.inc:877-878`).
3. **Add the primary client first**: `protocolParallelClientAdd(protocolLocalGet(pg, pgIdxPrimary,
   1))` (`process.c.inc:881`). This client is always process 1 and always on the primary, so
   `pg_control` (and any primary-only file) is read by a worker that is guaranteed to be the primary.
4. **Add the rest**: for standby backups the workers run on the standby's index; the primary client
   is *not* counted in `process-max` (`processMax = cfgOptionUInt(process-max) +
   (backupStandby ? 1 : 0)`, `process.c.inc:899`).
5. **Drive** `protocolParallelProcess` until `protocolParallelDone`, processing the results each
   iteration (`process.c.inc:912-944`).
6. **Reap**. A client whose provider returns `NULL` is freed inside the executor
   (`parallel.c:226-230` → `protocolHelperFree` → `protocolHelperClientFree`,
   `helper.c:288-317`), which sends the protocol exit request, then `execFree` waits for the child
   with `waitpid(WNOHANG)` up to `protocolTimeout` and throws `"<name> did not exit when expected"`
   if it does not (`exec.c:71-107`). `protocolFree` (`helper.c:902`) drains any client left in the
   cache; it runs from the process exit path, so a throw in the middle of `backupProcess` still
   reaps every worker. There is **no** signal sent: the child exits because the parent closed the
   protocol, and the parent waits. The port's equivalent is `protocol_helper_free`, which drops the
   client (sending the exit) and **joins** the worker thread.

**Spawned, not forked (this port).** Upstream forks and execs a `pgbackrest local` process per worker
(`protocolLocalExec`, `helper.c:196-242`, with `fork()` in `exec.c`). PgBackRust does not fork: the
local worker is a thread over a `UnixStream::pair()` (round 28, `crate-protocol/src/helper.rs`),
registered with `protocol_local_worker_set`. The lifecycle contract is identical — one peer per
client, a noop handshake to catch start-up errors, an exit request on free, and a join/reap — but
the peer is a thread in the same address space. This is the architecture decision in AGENTS.md
section 3 ("threads for local parallelism") and must stay explicit: it is why "no orphaned worker
processes" is asserted in the port as "every worker thread joined", and why the port never needs
`SIGTERM`/`SIGKILL`.

## 5. The worker's own log

Each worker's lines carry its identity. Upstream uses the `LOG_*_PID_FMT` family with
`protocolParallelJobProcessId(job)` (= `clientIdx + 1`):

- `backupJobResult` logs every copied/reused/removed file with `LOG_DETAIL_PID_FMT(processId, …)`
  (`process.c.inc:60-215`) — `backup file …`, `match file from prior backup …`,
  `checksum resumed file …`, `skip file removed by database …`, `store truncated file …`, the
  bundle id/offset, and the resume-corruption warning.
- `backupJobResult`'s page-checksum warning is `LOG_WARN` (no pid) because it is a property of the
  file, not of a worker.

The port already has the primitive: `crate_log::handler::process().log(level, process_id, …)` and
the `log_detail_pid`/`log_warn_pid` wrappers in `archive.rs`. The backup port currently emits
`log_file_copied`/`log_checksum_resumed` with the *process's own* id (0 in a single-process run)
instead of the worker's. Wiring the worker id into those two calls is part of the parallel round; it
is a log-surface change and needs a differential (section 10).

**Determinism.** Worker lines interleave nondeterministically once N > 1: worker A and worker B can
both be mid-file. Upstream makes no ordering promise between workers, so the differential must
normalise the **order** of worker lines, in addition to round 50's set (timestamp, process id,
exec id, elapsed ms). This is called out deliberately in the commit message rather than hidden in a
tolerance.

## 6. The protocol

A worker is **not** in-process in either binary: it speaks the ported protocol. Job command
`PROTOCOL_COMMAND_BACKUP_FILE` (`STRID5("bp-f", 0x36e020)`, `protocol.h`) is handled by
`backupFileProtocol` (`protocol.c:99`):

- The parent packs the shared options once per job (`process.c.inc:663-696`): repo file path and
  bundle id, `bundleRaw`, the block-incremental reference, compress type/level, the cipher spec,
  page size, `--pg-version-force`.
- Then one record per file (`process.c.inc:698-734`): path, delta, ignore-missing, size,
  size-original, copy-exact-size, source checksum, page-checksum flag, `--page-header-check`, the
  block-incremental size/checksum-size/super and the prior-map location/offset/size, manifest name,
  repo checksum/size, resume, has-reference.
- The worker unpacks the list, **sorts it with `backupFileComparator`** (block-incremental first,
  then prior-map locality, then size ascending, then name), copies, and returns one result record per
  file (`protocol.c:189-215`): manifest name, copy result, repo-invalid, copy size, bundle offset,
  block-incr map size, repo size, copy checksum, repo checksum, page-checksum result.

The executor, the local/remote roles, the socket/TLS transports and the pack format are already
ported (rounds 25-29, 40, 41). The backup port today runs the same logic in-process
(`copy_standalone_file`, `copy_bundle`, `write_block_incr_stream`); making it a worker means moving
those calls behind a `bp-f` handler and returning the result pack `backupFileProtocol` returns. That
is the next round's body of work; it is not started here.

## 7. Where `--process-max` applies

| Command | Uses workers? | Site |
|---|---|---|
| backup | yes | `process.c.inc:877-902` (clients on primary/standby) |
| restore | yes | `restore.c:189-193` |
| verify | yes | `verify.c:1783-1787` |
| archive-push (`--archive-async`) | yes | `push.c:866-870` |
| archive-get (`--archive-async`) | yes | `get.c:975-979` |
| every other command | **no** | option not valid; sequential |

The port's status: archive-push-async and verify already drive `protocol_local_get` per `process-max`
(`archive.rs`, `verify.rs`); backup and restore do not; archive-get-async is not ported. This round
does not add parallelism to any command upstream leaves sequential, and does not remove it from any
command that has it.

## 8. What this round implements

1. **The option's message.** `crate-config/src/parse_config.rs::check_range` emitted only
   `'<v>' is out of range for '<opt>' option`; upstream appends
   `\nHINT: allowed range is <min> to <max> inclusive` (`parse.c:2646-2656`). Fixed, with tests for
   `process-max` (integer), `manifest-save-threshold` (size), and `protocol-timeout` (time), covering
   every rendering the hint needs.
2. **The split.** `backup.rs` gains `backup_job_queue_next()` (upstream `backupJobQueueNext`,
   `process.c.inc:611-625`) and `backup_job_queue_start()` (the `clientIdx % queueTotal` start), and
   `copy_manifest_files` drives the queue ring through them with client 0. Client 0 scans
   `0, 1, …, n-1` exactly, so the produced repository is unchanged (the round-62 bundle tests pin
   this); the helpers are what the multi-client callback will call next.
3. **The design** (this document) and the ledger row.

## 9. The parallel round to follow (not this round)

1. Split the copy functions into a pure `backup_file_worker(repo_file, bundle_id, …, file_list) ->
   results` (the `backupFile` half) and a parent `backup_job_result(manifest, job)` (the
   `backupJobResult` half). The worker must not touch `Manifest`.
2. Register a `bp-f` handler on the local role that runs `backup_file_worker` and returns the result
   pack; the port already has the handler plumbing (`cmdLocal`, the `ap-f`/`rs-f` handlers).
3. Implement `BackupJobData` + `backupJobCallback` as a `ProtocolParallelJobProvider` that owns the
   queue list, mirroring `process.c.inc:633-771` (drain the current queue, allocate a bundle id per
   bundled job, rotate with `backup_job_queue_next`, add the primary client first and the standby
   offset).
4. Move `size_progress`, `warning_total`, `manifest_save_last` into the parent's result loop;
   allocate `bundle_id` in the parent.
5. Pass `job.process_id()` into the per-file log calls.
6. Add the tests in section 10.
7. Consider the restore job callback (`restoreJobCallback`) — the ledger names the parallel restore
   protocol client separately, so it is not automatically in scope.

## 10. Tests the parallel round must pass

- **Byte-identical repository.** `--process-max=1` vs `--process-max=N` (N≥4) on a fixture with
  several queues (a tablespace so there are ≥2 targets, and enough files to make several bundles):
  equal file names, sizes and checksums, and equal manifest per-file records. Run it more than once —
  a race must not pass on a small fixture or a single lucky ordering.
- **Correctness under failure.** Make one source file unreadable so exactly one worker fails. The run
  must fail with the worker's error code and message (the parent re-throws `THROW_CODE(code, message)`,
  `process.c.inc:327`), leave no partially-written repository that the next backup trips over (the
  manifest is only published after processing), and leave no worker thread unjoined — asserted.
- **The differential.** Console and log output with N workers, ours against the oracle, normalising
  timestamp, process id, exec id and elapsed ms (round 50's rule) **and the order of worker lines**
  (nondeterministic interleaving, section 5). The commit message must state the order normalisation
  and why.
- **The job count is honoured.** N workers on a fixture with more queues than N, and
  `--process-max=1` behaves exactly like today's sequential path.

## 11. Status

Round 71: the option's validation message, the queue-split helpers driven by client 0, this design,
the ledger row.

Round 72 (this round): the copy phase of a backup runs on `--process-max` workers, and the
repository it produces is byte-identical to the one-worker repository.

- **The workers run.** `crate-command/src/backup.rs` builds the per-target queues and plans each
  into jobs (an unbundled file or a bundle) with a bundle id fixed before any worker starts.
  `BackupJobProvider` implements `ProtocolParallelJobProvider` and hands one job per client with the
  `backupJobQueueNext` ring scan; `run_copy_workers` registers a local worker (`bp-f`,
  `backupFileProtocol`) over the port's thread-per-client `UnixStream::pair()` mechanism, adds
  `process-max` clients and drives `protocol_parallel_process`.
- **What crosses the wire.** The per-job queue crosses the protocol pack; the job-invariant copy
  options (storages, compression, cipher, page size, `bundleRaw`, the block-incremental reference)
  are the worker's own environment held in `WorkerOptions` behind an `Arc`, the port equivalent of
  the values the upstream worker process re-resolves from its config. The worker returns one result
  record per file (`backup_file_worker`), the parent's `backup_job_result` records them.
- **What stays in the parent.** Every manifest write, the periodic `backup.manifest.copy` save, the
  `size_progress` accounting, file-removal collection and the summary warning. Bundle ids are fixed
  deterministically (queue order, then plan order) so `bundle/<id>` names are identical for any
  worker count — the one deliberate deviation from upstream's draw-order allocation, which is
  deterministic only for a single worker.
- **Workers carry their identity.** `log_file_copied`/`log_checksum_resumed`/the `skip file` line
  take the job's `process_id` (`clientIdx + 1`) and log through `log(...pid...)`.
- **Failure.** A worker error is re-thrown with its code and message; `run_copy_workers` reaps every
  worker through `protocol_free()` on both paths and **asserts** `workers_active == 0` before it
  returns; the final manifest is only published by `finish_manifest` after a successful copy.
- **Tests.** `backup::tests::parallel_copy_matches_one_worker_repository` (one worker vs four,
  twice: repository bytes and manifest per-file records equal, over a fixture with two queues and
  several bundles), `parallel_copy_failure_fails_the_run_and_reaps_workers`,
  `parallel_copy_one_worker_processes_every_queue`.

Not done in this round (kept in the design and the ledger): restore and archive-get-async worker
execution (separate ledger rows), the standby `queueOffset` (files are routed by source path), and
the `--process-max=1` *log* comparison against the reference binary's worker lines (the existing
backup oracle differentials normalise process id and pass with `process-max=1`). No repository bytes
change for the existing single-worker tests.

