# PgBackRust

A Rust reimplementation written from [pgBackRest](https://github.com/pgbackrest/pgbackrest)'s
source, aiming for **byte-level compatibility**.

- **Read compatibility**: it must read every artifact pgBackRest has ever written.
- **Write compatibility**: everything it writes must be readable by pgBackRest ≥ 2.59.
- **Shared repositories**: both binaries can operate on the same repository during a migration.
- **One-for-one parity**: no feature dropped, none silently altered.

Start here: [AGENTS.md](AGENTS.md) — the operating manual, and mandatory reading before any change.

- [Feature parity ledger](docs/FEATURE_PARITY.md) — what is ported, what is not, measured in lines
- [Compatibility contract](docs/COMPATIBILITY_CONTRACT.md) — approved deviations and baselines
- [Dependencies and security](docs/DEPENDENCIES_AND_SECURITY.md) — every dependency, why it exists, what stays ours
- [Golden oracle](docs/GOLDEN_ORACLE.md) — how the real pgBackRest binary is built and used as a test oracle
- [How this was built](docs/AGENT_JOURNEY.md) — a field record of porting with autonomous agents, including what failed
- [The coding-agent harness](docs/AGENT_HARNESS.md) — how the agent is wired, why each guardrail exists, and how to reproduce it on another project
- [Performance and efficiency](docs/PERFORMANCE_AND_EFFICIENCY.md) — where a rewrite can win, the kernel features worth waiting for, and the cost model behind both
- [Benchmarks](docs/BENCHMARKS.md) — the measurement protocol results, once a command runs end to end
- [Upstream sync](docs/UPSTREAM_SYNC.md) — the daily duty of tracking upstream changes
- [Security policy](docs/SECURITY.md) — how to report a vulnerability privately, and what is in scope
- [Known bugs](docs/BUGS.md) — the second review's defect list, status and attribution
- [End-to-end harness](scripts/e2e/README.md) — the real-cluster cross-restore scenarios and their configuration

## Status

In development, with the command surface ported: `info`, `stanza-create`, `stanza-delete`,
`stanza-upgrade`, `backup` (full, differential and incremental, including bundles, block
incremental, hardlinks, encryption and resume), `restore`, `verify`, `expire`, `archive-push`,
`archive-get`, `check`, `annotate`, `manifest`, the `repo-*` commands, `start`/`stop`, `server`
and `help`. The foundation layer (crypto byte-identical against the `openssl` CLI, IO and
compression interoperable in both directions with `gzip`, `bzip2`, `lz4` and `zstd`, the type
layer, JSON, format detection, time/exec/encode, storage) is proven by the workspace suite.

The known defects and their status live in [docs/BUGS.md](docs/BUGS.md). The end-to-end harness
(`scripts/e2e/`) runs a real archived cluster with a tablespace and a non-UTC timezone, restores
with both binaries and starts PostgreSQL to compare the data; it is the instrument that keeps
those defects fixed.

## License

PgBackRust is licensed under the MIT License (`LICENSE`), the same license as pgBackRest.
Upstream's license and copyright notice are preserved unmodified in `LICENSE.pgbackrest`.

## Design in one paragraph

Depend where the bytes are defined by someone else's standard; write it ourselves where the bytes
are defined by pgBackRest. Compression, cryptographic primitives and TLS come from libraries.
The manifest format, cipher block framing, pack wire codec and repository layout are our code and
are verified against a real pgBackRest binary built from source. `unsafe` is forbidden
workspace-wide, there is no async runtime, and outside the crypto and compression exceptions the
workspace has zero external dependencies. Details and the full inventory:
[docs/DEPENDENCIES_AND_SECURITY.md](docs/DEPENDENCIES_AND_SECURITY.md).

## Layout

- `AGENTS.md` — operating manual: iron rules, definition of done, commit conventions
- `docs/` — parity ledger, compatibility contract, dependency and security notes, oracle, sync process
- `crates/` — the Rust workspace, one crate per upstream module group
- `scripts/upstream-sync.sh` — daily upstream mirror and impact classification
- `.upstream/` — sync state and reports

## Watch item: lz4 compression levels (LZ4HC)

pgBackRest compresses lz4 through the **LZ4 frame API with a signed level in −5..12**
(`src/common/compress/lz4/compress.c`), where levels ≥ 3 select **LZ4HC**. That distinction
matters: HC is a different algorithm, not a tuning knob, and it is the difference between a
16,080 KB and a 14,052 KB repository at level 12 on our benchmark cluster.

**No pure-Rust crate implements it.** `lz4_flex` has no level API — its issue #21 "lz4hc
compression support" has been open since 2021-08-09, and two complete pull requests (#191 in
August 2025, #209 in March 2026) were closed unmerged. `lz-fear` is block-only and unmaintained
since February 2024. `lz4r` is a port of the command-line programs, not a library.

So the lz4 path currently uses **`lzzzz` 2.0.0**, a thin binding to liblz4 with the signed level
parameter and frame preferences we need. This is a C dependency, taken deliberately and narrowly:
it is the one API that makes `--compress-level` mean anything for lz4, and it is the same position
as `zstd`, which was approved for the same reason.

**We switch back to pure Rust when a released crate supports LZ4HC with frame preferences and
signed levels** — at that point `lz4_flex` (or whatever has become the standard Rust lz4) replaces
`lzzzz` inside `crate-io`, and the interop tests already in place prove the swap. Until then the
rule is: watch, do not build. Writing an encoder ourselves was considered and rejected — a subtle
HC bug produces frames that decompress without error to *different bytes*, which is the worst
failure mode a backup tool can have.

Tracking: `crates.io/crates/lz4_flex`, `github.com/pseitz/lz4_flex/issues/21`, and
`docs/DEPENDENCIES_AND_SECURITY.md`.

## Upstream sync

pgBackRest keeps moving, so this project tracks it daily: fetch upstream, classify each commit
against the crate map, and report the impact for review. The sync job never commits, pushes or
merges — it reports, a human decides. See [docs/UPSTREAM_SYNC.md](docs/UPSTREAM_SYNC.md).
