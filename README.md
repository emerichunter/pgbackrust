# PgBackRust

A from-scratch Rust rewrite of [pgBackRest](https://github.com/pgbackrest/pgbackrest), built for
**byte-level compatibility** rather than rough equivalence.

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

## Status

In development. The foundation layer is ported and tested: crypto (byte-identical against the
`openssl` CLI), IO and compression (interoperable in both directions with `gzip`, `bzip2` and
`zstd`), the type layer including a byte-oriented `String` type, JSON (byte-identical against
output captured from the real binary), format detection, time/exec/encode, and storage.

No command is runnable end to end yet — that is the next milestone, starting with `info`.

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

## Upstream sync

pgBackRest keeps moving, so this project tracks it daily: fetch upstream, classify each commit
against the crate map, and report the impact for review. The sync job never commits, pushes or
merges — it reports, a human decides. See [docs/UPSTREAM_SYNC.md](docs/UPSTREAM_SYNC.md).
