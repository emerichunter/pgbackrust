# Performance and efficiency

Two different claims get confused in this project, so they are separated here.

**Speed:** finishing the same backup sooner. On a machine where disk and compression dominate,
the honest expectation is parity with the C implementation, not a multiple.

**Efficiency:** producing the same backup for less CPU, less memory, and less disturbance to the
system it runs on. This is where a rewrite can win, and in an era where people pay for cores and
for cache misses, "same result, less cost" is a stronger argument than "10% faster".

This document is the working plan for both. Every number in it is a hypothesis with a stated
mechanism until `docs/BENCHMARKS.md` says otherwise. Nothing here goes into a benchmark table before
it is measured on the recorded machine.

---

## 1. Where the time actually goes

A full backup of a database is roughly this, per byte:

1. read the source block, from page cache or from disk
2. hash it (block checksum)
3. compress it
4. encrypt it, if enabled
5. write it to the repository
6. fsync, at the end of each file

Compression dominates CPU on any real dataset. Hashing is second. Syscalls and buffer copies are a
surprisingly large share of wall clock when blocks are small, and nearly invisible when blocks are
1 MB and the disk is the bottleneck.

The point of writing this down is that it predicts where a rewrite can and cannot win:

- Steps 2 and 3 are library calls. Our libraries are the same family as upstream's (zstd is
  literally the same C library), so there is no free win there, only engine choices.
- Step 1 and 5 are syscalls. Here a different IO model (io_uring, copy_file_range) can win.
- Step 6 is a policy question: how many fsyncs, batched how, with what durability guarantee.
- Everything between is buffer management, and that is where Rust is genuinely good.

## 2. What we will measure

Efficiency needs its own numbers, not a wall clock. These are the ones this project commits to
publishing alongside throughput:

- **CPU-seconds per GB stored.** The primary efficiency number. A backup that takes the same wall
  time but burns half the CPU is a real win on a shared host, and it shows up immediately here.
- **Wall seconds per GB**, split into read, compress, write and fsync time, so a regression has an
  address rather than a smell.
- **Peak RSS**, per worker and per backup. Upstream forks a process per worker, so its floor is
  process image × workers.
- **Copy amplification**: bytes moved through userspace per byte stored. Every avoidable copy is
  memory bandwidth and cache pollution, and it is invisible in wall clock on a fast machine.
- **Syscalls per MB.** Cheap to measure with `strace -c`, and it is the honest way to show an
  io_uring win instead of claiming one.
- **Page-cache pollution**: bytes of the source still resident after the backup, via `cachestat`.
  A backup that evicts the database's working set costs the database more than the backup cost.
  This is the metric nobody publishes and every DBA feels.
- **p50 and p99 WAL archive latency**, because archiving is latency sensitive in a way that bulk
  backup is not.

## 3. Levers, ranked

Ranked by expected value on this project, not by novelty. Each one states its mechanism, its
expected band, its cost, and how it would be falsified.

### L1. Threads instead of a process per worker

**Already the architecture, listed because it is the largest structural efficiency win and it costs
nothing to keep.**

Upstream forks. Each worker is a full address space, paid for in RSS, in page tables and in COW
faults, and results come back over pipes. Threads share the address space and hand results over in
memory.

- Expected: RSS per worker falls sharply (the process image is not duplicated), fork cost
  disappears, queueing gets cheaper. Throughput neutral to +5% locally, better at 8+ cores.
- Falsified by: RSS measuring worse than upstream, which would mean we are holding per-worker
  copies we should share.

### L2. Page-cache citizenship

The cheapest real win available, and the one with the best story.

A backup reads the source sequentially, once. Those pages do not need to stay in cache afterwards:
nothing will read them again, and keeping them displaces the database's own working set. On a busy
primary this is the difference between a backup that is invisible and one that causes an incident.

- `posix_fadvise(SEQUENTIAL)` before reading, `DONTNEED` after the range is consumed.
- `RWF_DONTCACHE` on repository writes where the kernel supports it (6.14+, per-I/O bypass), so a
  streamed backup does not evict the workload either.
- `O_DIRECT` only where alignment is known and the benefit is measured. It is not a default: it
  bypasses the cache for reads that may be warm, and it turns a partial-block read into an error.

- Expected: wall time unchanged, **system-level cost materially lower**, measurable as fewer
  evicted pages and less read amplification for the database afterwards.
- Compatibility: none. The bytes in the repository are identical.
- Falsified by: `cachestat` showing no difference, meaning the kernel was already doing it.

### L3. io_uring for the IO path

Batched submission, registered buffers, optionally a kernel-side poller.

- Mechanism: one syscall submits 32 to 64 reads instead of 64 syscalls, buffers are registered once
  instead of pinned per call, and the queue depth actually reached matches what an NVMe device can
  serve. The win is mostly queue depth and context switching, not the syscall count.
- Expected: 5 to 20% wall on IO-bound phases, near zero when compression dominates.
- Cost: one new module behind a safe interface, a runtime probe, and a fallback. Some hardened
  kernels disable io_uring via `kernel.io_uring_disabled`, so the fallback is not optional.
- Sync-first compatible: submit a batch, then wait. No async runtime, no runtime change in the rest
  of the code.
- Falsified by: syscalls/MB and wall clock unchanged, which is likely on a 2 vCPU box where the
  disk is not the bottleneck.

### L4. Zero-copy for the uncompressed path

When compression is off, the backup is a file copy and we should not pretend otherwise.

- `copy_file_range` for same-filesystem copies (and server-side on some network filesystems),
  `splice` where a pipe is already in the path.
- Expected: 10 to 30% on uncompressed full backups, nothing on compressed ones, because compressed
  data has to be transformed and cannot be moved opaquely.
- Cost: low. Risk: low.

### L5. Reflink for unchanged blocks (opt-in, later)

Block-incremental backups copy unchanged blocks from the previous backup. On XFS and btrfs,
`FICLONE` makes that copy metadata-only.

- Expected: incrementals on lightly-changed datasets become dramatically cheaper in both time and
  space until the blocks diverge.
- Cost and risk: **high**. The repository becomes dependent on a reflink-capable filesystem and on
  the prior backup staying referenced, which changes what `expire` may safely delete. It is a
  deviation from upstream behaviour and needs explicit approval under R5 before it ships, plus a
  documented interaction with `expire`.
- Note: it does not break byte compatibility, because file contents remain identical. That is
  exactly why it is tempting and exactly why the expire semantics need care.

### L6. Compression engine choice

Compressed bytes do not need to be identical to upstream's, only mutually decompressible, because
checksums are computed over raw blocks before compression. That opens a door upstream does not have.

- `libdeflate` (via `libdeflater`) is typically well ahead of zlib at the same level for gzip, in
  both directions, at equal or better ratio. ISA-L is in the same class for deflate.
- zstd keeps its own multithreaded compressor while staying wire-compatible.
- Constraint: `libdeflate` is C. It would be the third C dependency, so it needs a decision on the
  same terms as the others: isolated, vendored, replaceable.
- Expected: 1.5 to 2.5× on the gzip CPU share, which is the single largest CPU consumer in a
  default configuration.
- Falsified by: measuring our current zlib-rs path first. If it is already within 10%, the C
  dependency is not worth it.

### L7. Hash and crypto engines

- SHA-256 through SHA-NI, AES through AES-NI: both already available in the RustCrypto stack, both
  worth confirming as actually engaged rather than silently falling back to portable code.
- **One pass, two hashes.** The block checksum and the manifest checksum are computed over the same
  bytes. Reading the buffer twice doubles the memory traffic for nothing.
- Expected: 5 to 10% CPU.

### L8. Allocation and memory discipline

- Per-worker reusable buffers, sized once from the block size, not allocated per block.
- Arena allocation per backup, freed at once, instead of thousands of small allocations.
- `MADV_HUGEPAGE` (or synchronous `MADV_COLLAPSE`, 6.1+) on the large buffers, to cut TLB misses on
  multi-megabyte scans.
- Expected: 2 to 5% CPU, 10 to 20% lower RSS.
- Falsified by: allocation profiling showing the hot path is already allocation free.

### L9. Fewer syscalls in metadata walks

`info`, `expire` and `verify` walk repositories with many small files. `readdir` already returns
`d_type`, so the `stat` that follows every entry is usually redundant. Batched `statx` and a large
`getdents64` buffer cut the rest.

- Expected: 10 to 30% on metadata-heavy commands. Low risk, no compatibility impact.

### L10. Compression policy, published

The ratio/time curve for each algorithm at each level is measured anyway for AGENTS.md section 9.
Publishing it turns an internal benchmark into operator guidance: which level costs what, and where
the knee is. Defaults stay identical to upstream; the guidance is how a user chooses otherwise.

### L11. WAL archiving latency

`archive-push` is latency critical. Options worth measuring: batching segment fsyncs, keeping the
write path free of unnecessary allocations, and `RWF_ATOMIC` (6.11+) for torn-write protection on
the repository file. The last one is durability, not speed, and belongs in the same conversation
because it changes how many fsyncs a commit path needs.

### L12. Scheduler and NUMA

EEVDF (6.6) changed how CPU shares are handed out and sched_ext (6.12) allows a BPF scheduler.
Both matter for p99 latency under contention, neither matters for throughput on an idle box. NUMA
binding matters on large sockets and not at all on this machine. Documented, not implemented.

## 4. Kernel watchlist

Dated, version-floored, and feature-detected at runtime. Nothing here becomes a hard requirement:
the binary must run on an old kernel and use whatever the kernel offers.

- **6.1** — `MADV_COLLAPSE` (synchronous hugepage collapse), `statx` direct-IO alignment
  (`STATX_DIOALIGN`), which tells us the alignment before we attempt `O_DIRECT` instead of guessing
- **6.5** — `cachestat`, the only honest way to measure page-cache pollution
- **6.6** — EEVDF scheduler
- **6.8** — `statmount`/`listmount`
- **6.10** — `mseal`, memory sealing for read-only structures
- **6.11** — block atomic writes (`RWF_ATOMIC`) on NVMe and SCSI, torn-write protection
- **6.12** — sched_ext, XFS block sizes larger than the page size
- **6.14** — `RWF_DONTCACHE`, per-I/O cache bypass, the single most relevant kernel feature for
  this project's efficiency story
- **6.15** — io_uring zero-copy receive (network path, matters when the repository is remote)
- **7.3** — `RWF_DONTCACHE` extended to block devices

**This machine runs 6.8.** Everything from 6.10 onward is unavailable locally, so the local
benchmark cannot show the `RWF_DONTCACHE` or atomic-write wins. That is a limitation to state in
`docs/BENCHMARKS.md` rather than to paper over: those levers get measured on a newer kernel or not
at all.

Policy: probe (`statx`, `uname`, a trial `io_uring_setup`), then choose a path, then **log which
path ran**. A benchmark that does not say which IO path it took is not reproducible.

## 5. The efficiency argument

For the blog post, and for anyone choosing a backup tool:

- **CPU-seconds per GB** is the cost that shows on a cloud bill and on a shared host.
- **RSS per worker** decides whether a backup fits next to the database or forces a bigger instance.
- **Cache pollution** decides whether the backup is invisible or is an incident.
- **Archive latency p99** decides whether the WAL directory grows during a busy hour.

A tool that produces byte-identical repositories, at the same speed, for 40% less CPU and half the
memory, and without evicting the database's working set, is a better tool. That claim does not
require beating upstream on throughput, and it is measurable with the instruments listed in
section 2.

## 6. Roadmap

**Now (before any of this):** finish `info`, `backup`, `restore`. Measure the baseline honestly.
Nothing below is worth a line of code until there is a number to improve.

**Next, cheap and low risk:** L2 `fadvise` and cache discipline, L8 buffer reuse, L9 `d_type` walks.
These cost little, cannot break compatibility, and improve the efficiency numbers immediately.

**Next, medium:** L3 io_uring behind a probe, L4 `copy_file_range` for the uncompressed path, L7
single-pass hashing.

**Later, needs a decision:** L5 reflink for incrementals (deviation, needs approval), L6
`libdeflate` (third C dependency, only if measured to matter).

**Documented only:** L11 atomic WAL writes, L12 scheduler and NUMA.

## 7. What would make us slower than upstream

Stated up front, because it is the realistic risk:

- missing years of micro-optimisation on hot paths
- bounds checks in inner loops that upstream's C does not pay for
- accidental extra copies between the read buffer, the compression input and the write buffer
- allocation in per-block paths
- UTF-8 conversions on data that is not UTF-8 (already avoided by the byte-oriented string type)
- premature abstraction that costs a virtual call per block

The 5% regression rule in AGENTS.md exists for exactly this, and the answer to any of them is a
profile, not an opinion.

## 8. Anti-goals

- Do not trade compatibility for speed. Ever. A fast backup that pgBackRest cannot read is a data
  loss bug with a stopwatch.
- Do not add a C dependency for a 2% gain.
- Do not implement io_uring before a single command runs end to end.
- Do not publish a number that was not measured three times on a stated machine.
- Do not optimise what has not been profiled.
