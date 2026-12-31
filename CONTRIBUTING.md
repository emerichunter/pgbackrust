# Contributing to PgBackRust

Thanks for reading this before opening anything. PgBackRust is a one-for-one Rust reimplementation
of [pgBackRest](https://github.com/pgbackrest/pgbackrest), aiming for **byte-level compatibility**.
The bar for a change is correspondingly specific, and this file is the shortest path from "I cloned
this" to "my change is provable". Read [AGENTS.md](AGENTS.md) if you want the full reasoning behind
every rule here.

## Branching

- `main` is the only long-lived branch. It is linear and moves in **round-sized commits** — each
  round is a self-contained port of some upstream surface, committed by the maintainer's own
  automation. Don't be surprised when `main` jumps by dozens of files at once: that is the history
  the parity ledger and the gate are measured against.
- `main` is protected: no force pushes, no deletion, and a pull request is required for anyone
  without bypass. The maintainer's round runner keeps its direct push path, because it is the
  automation that writes the history the ledger measures.
- Everyone else works on a short-lived branch and opens a pull request. Branch names follow the
  commit convention the project already uses: `fix/…`, `feat/…`, `chore/…`, `docs/…`.
- There is no `develop`, no `next`, no release branch. There is one release shape, so none are
  needed. External contributors fork: your branch does not exist in this repository at all, it
  exists in your fork.

## Build

The toolchain is pinned in `rust-toolchain.toml` (rustc 1.100.1, rustfmt, clippy). rustup selects it
for you on the first `cargo` invocation in the tree; the workspace `rust-version` (1.85) is the
minimum supported Rust, not the version to develop against.

```bash
cargo build --workspace --all-targets
```

Upstream pgBackRest is a build-time and test-time dependency, built from source (meson + ninja).
The end-to-end scenarios and the `*_oracle` tests run the **real** reference binary, so a full
verification needs the build dependencies listed in [docs/GOLDEN_ORACLE.md](docs/GOLDEN_ORACLE.md).

## The checks that must pass before a pull request

Run these in order; the workflow runs the same ones:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Then the end-to-end harness, a real PostgreSQL 16 cluster with a tablespace, a non-UTC timezone and
`pgbench` data, where every backup is restored by both binaries and PostgreSQL is started to compare
the data:

```bash
C_BIN=/path/to/ref/pgbackrest \
R_BIN=/path/to/target/release/pgbackrust \
PG_BIN=/usr/lib/postgresql/16/bin \
bash scripts/e2e/run.sh
```

`E2E_ROOT` defaults to `/tmp/e2e` and is erased and recreated; point it at a throwaway directory if
you care about its contents. See [scripts/e2e/README.md](scripts/e2e/README.md) for every variable
and what each scenario proves.

## The one project-specific rule

Byte-level compatibility with pgBackRest on the pinned reference commit is the criterion for
acceptance, not "reasonable", not "equivalent", not "an improvement". If your change alters any
output, any manifest field, any info-file field, any log line or any exit code, the pull request
carries the **differential that proves it matches** — a side-by-side run of the reference binary and
PgBackRust on the same inputs, with the diff — not a paragraph explaining why the new behaviour
should be considered fine. A change with no observable difference needs no differential, but anyone
reviewing it should be able to see that it has none.

## The gate is ours, not theirs

The maintainer's gate (`scripts/pgbackrust-verify.sh`) needs the internal oracle binary, its golden
fixtures and its sync state file, none of which live in a fork. You cannot run it; don't try. The
subset you *can* run is everything above — fmt, clippy, the workspace tests, the harness — and the
pull-request CI. We run the rest (the oracle differentials and the full round acceptance) on our
side, and the checks you can run are designed to fail before that gate ever sees the change.

## Licence

MIT, the same licence as pgBackRest. Upstream's copyright notice stays in `LICENSE.pgbackrest`,
unchanged. There is **no CLA** and no copyright assignment: submitting a patch under the project's
licence is the whole agreement, and you keep your copyright.

## What a good report contains

The state the project most wants in a bug report or a reproduction is the *restore*, not the backup,
because the defects that matter most are the ones where a backup succeeds and then cannot be
restored. A complete report has:

- the `--version` string of **both** binaries (the reference pgBackRest and PgBackRust),
- the exact command line, with the repository and stanza configuration,
- the backup **and** the restore, each with its output and exit code,
- whether the reference binary's `verify` accepts the result — because the worst defects here are
  the ones `verify` accepts.

Templates that walk through exactly this live in [`.github/ISSUE_TEMPLATE/bug_report.md`](.github/ISSUE_TEMPLATE/bug_report.md)
and [`.github/pull_request_template.md`](.github/pull_request_template.md).
