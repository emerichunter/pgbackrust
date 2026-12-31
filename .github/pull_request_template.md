<!--
Thanks for the pull request. Byte-level compatibility with pgBackRest on the pinned reference
commit is the acceptance criterion; see CONTRIBUTING.md for the full path from clone to provable
change.
-->

## What this changes

<!-- One paragraph: the surface it touches and why. -->

## Checklist (all of these, or a reason why not)

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] The end-to-end harness (`scripts/e2e/run.sh` with `C_BIN`, `R_BIN`, `PG_BIN` set) passes,
      including the scenario that covers this change
- [ ] Verified against the reference binary `/root/pgbackrest`-built pgBackRest on the pinned
      commit (not just against our own output)

## Output-change proof

<!-- If this changes any output — a manifest field, an info-file field, a log line, an exit code,
or bytes on disk — paste or link the differential that proves it matches the reference binary.
If it changes no output, say so and why. -->

## Verification

<!-- Exact commands run and their results, including the version strings of both binaries. -->
