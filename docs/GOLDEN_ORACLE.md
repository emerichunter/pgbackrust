# The golden oracle

R4 requires that ported modules are verified against golden artifacts produced by the **real
pgBackRest binary**, not against our own expectations. This file records where that binary lives
and how to regenerate anything derived from it.

## Where it is

```
/root/.hermes/tools/oracle-build/src/pgbackrest
/root/.hermes/tools/pgbackrest-oracle -> that path (symlink)
```

Version: `pgBackRest 2.60.0dev`, built from the read-only mirror at `/root/pgbackrest`
(commit `4c65010e7`). `/root/pgbackrest` itself is never built in place and never modified.

**The build lives outside `~/.hermes/cache/scratch` on purpose.** It was there once, and the
scratch pruner removed entries idle for 24 hours — which silently deleted the oracle and left a
dangling symlink. Anything T0 or T1 depends on must not live in a directory that cleans itself.

## Why it is not installed system-wide

It is a development snapshot taken to produce golden artifacts. Installing it would put a
`pgbackrest` on `PATH` that could be mistaken for a release build, and the repo forbids modifying
the upstream tree, so the build lives outside it.

## How it was built

The upstream tree uses meson, and it ships a source directory literally named `build/`
(its yaml definitions). Configure into a different directory or meson will appear to succeed while
ninja finds no `build.ninja`:

```bash
meson setup /root/.hermes/tools/oracle-build /root/pgbackrest -Dbuildtype=debugoptimized
ninja -C /root/.hermes/tools/oracle-build
ln -sfn /root/.hermes/tools/oracle-build/src/pgbackrest /root/.hermes/tools/pgbackrest-oracle
```

Out-of-tree: meson writes nothing into `/root/pgbackrest`.

Build dependencies that had to be installed: `libbz2-dev libssl-dev libxml2-dev zlib1g-dev
liblz4-dev libzstd-dev libyaml-dev libpq-dev cmake` plus `meson`, `ninja` and PyYAML in the
Python that meson selects.

`bash /root/.hermes/scripts/build-upstream-oracle.sh` automates the above.

## Generating a fixture

Run the binary against a throwaway config and stanza, and redirect stdout. Do not let a shell add
a trailing newline: several upstream outputs end without one, and a fixture that gains a newline
silently stops testing byte equality.

```bash
pgbackrest --config=/tmp/pgbr-oracle/pgbackrest.conf --stanza=test --allow-root \
    info --output=json
```

Commands that refuse to run as root need `--allow-root`; `version` rejects that flag.

Every committed fixture states, in the test file that uses it, the exact command that produced it.
Regeneration is a deliberate act: regenerate, diff, and review the diff before committing.

## Current fixtures

- `crates/crate-types/tests/fixtures/upstream-info.json` — `info --output=json` for a stanza with a
  missing repository path. Used by `tests/json_oracle.rs`, which asserts we parse it and reproduce
  it byte for byte.

## What this found immediately

On first use the oracle rejected our JSON writer: we emitted `null` for an empty array, an empty
object and an empty string, where upstream emits `[]`, `{}` and `""`. Every unit test we had wrote
and read our own output, so they all passed. Only the real binary could see the difference.
