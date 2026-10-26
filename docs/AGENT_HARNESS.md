# The coding-agent harness

How this repository drives a coding agent, why each piece exists, and how to reproduce it on
another project. Read this with `docs/AGENT_JOURNEY.md`, which records the rounds that produced
each rule; this document is the operating manual, that one is the history.

Everything here is built on **opencode** (1.19.3 at the time of writing). Nothing here is
PgBackRust-specific except the paths, the upstream module names and the C surface extractor.

## 1. What the problem actually is

A coding agent will happily report success on work that is a third finished. Measured on this
project, not assumed:

- A round implemented **7 of 33** public functions, with green tests and a clean commit, and
  described itself as complete.
- The same work, with the missing functions **named in the ticket**, produced **31 of 33**.
  Same agent, same model, 4.4× the delivery. The difference was the measurement, not the effort.
- An earlier round left a file half-written and exited 0 with a tree that did not compile.

So the harness has one job: **make the surface measurable, and refuse to accept a round that
cannot show it.** Everything below serves that.

## 2. The six layers

```
AGENTS.md            rules the agent reads every round (in the repo)
opencode.json        what the agent may not do (permissions, doom-loop, agent prompt)
runner .sh           orchestrates one round: preflight, repair, gate, re-prompt, ledger
parity-status.sh     measures the surface: which upstream functions have no counterpart
round-selfcheck.sh   the agent's own pre-commit check (--fast between steps)
verify.sh            the gate: 21 independent checks, the only thing that can ACCEPT
rounds.csv           one row per round: model, repairs, surface at start, verdict, tests
```

The gate is deliberately outside the repository. An agent that can edit its own acceptance test
will eventually do so.

## 3. `opencode.json` — permissions first

45 lines, at `~/.config/opencode/opencode.json`. Specific denies beat a broad allow.

```json
"permission": {
  "doom_loop": "deny",
  "bash": {
    "*": "allow",
    "rm -rf *": "deny", "rm -fr *": "deny", "rm -r /*": "deny",
    "sudo *": "deny", "su *": "deny", "systemctl *": "deny",
    "docker *": "deny", "kill *": "deny", "reboot*": "deny", "shutdown*": "deny",
    "git push*": "deny", "git remote *": "deny", "git reset --hard*": "deny",
    "curl *": "deny", "wget *": "deny",
    "chmod *": "deny", "chown *": "deny"
  },
  "edit": { "*": "allow", "/root/pgbackrest/*": "deny" },
  "webfetch": "deny"
}
```

Why each one, in this project's terms:

- **`doom_loop: deny`** — a previous agent repeated the same tool call until its budget died.
- **`git push` / `git remote` / `git reset --hard`** — the agent commits locally; publishing and
  history rewriting are human acts. This is also why every commit from an agent is local only.
- **`rm -rf` / `sudo` / `systemctl` / `docker` / `kill`** — a coding round has no business
  controlling the host. Rounds run as root here, so this is not theoretical.
- **`curl` / `wget` / `webfetch`** — the specification is on disk. An agent fetching instructions
  from the network is an injection path, and an agent fetching a dependency is how a "zero
  dependency" project stops being one.
- **`chmod` / `chown`** — file permissions are a compatibility surface here. They change in the
  code, not by hand.
- **`edit /root/pgbackrest/*: deny`** — the upstream reference is read-only. This rule is
  duplicated in the gate (`upstream untouched`) because a permission rule is a prompt, and the
  gate is a measurement.

Verified behaviour: explicit `deny` entries survive `--auto` (tested live — a `docker ps` was
refused in an unattended run). opencode has **no OS sandbox**; this is a permission model, not
isolation. If you need isolation, run the whole thing in a container or a separate user.

## 4. The `porter` agent

A primary agent defined in the same file, with the protocol in its system prompt rather than in
each ticket. Its prompt says, in order:

1. **What done means** — every `FN_EXTERN` in the upstream header has a Rust counterpart; measure
   with `scripts/parity-status.sh`, do not estimate.
2. **Forbidden shortcuts** — do not rename a function to satisfy the checker, do not add lines to
   the exceptions file, do not weaken or delete a test, do not `todo!()` a function and call it
   present. Each of these has happened once, which is why each is named.
3. **How to work** — read the C in full, including upstream's tests; work in steps small enough
   to compile; commit early enough that partial work survives; if the budget runs out, make it
   compile, commit, and say exactly what is missing.
4. **Before committing** — `round-selfcheck.sh` must exit 0, then the commit message follows the
   repository's convention.

The agent also gets a narrow permission grant (`git commit`, `cargo`, `bash scripts/*`) layered
on the global denies.

## 5. The runner — one round, six stages

`pgbackrust-opencode.sh <ticket.md> [model] [max_repairs] [max_complete]`

| stage | trigger | what it does |
|---|---|---|
| 1. preflight | always | measures the surface **now** and appends it to the opening prompt, plus the cheap and full self-check commands |
| 2. initial run | always | `opencode run --auto -m <model> --agent porter` |
| 3. abort retry | non-zero exit | one fresh session, never resuming the poisoned one |
| 4. compile repair | tree does not compile or is unformatted | re-prompts with the first 80 lines of errors only, `--continue`, max 2 |
| 5. gate | compile clean | runs all 21 checks |
| 6. completeness repair | gate failed on `parity surface` | re-prompts with the **missing function names**, re-gates, max 2 (1 if more than 15 are missing) |

Exit codes: `0` accept, `3` repair budget exhausted, `4` **proposal pending review**.

Three behaviours worth copying:

- **Surface preflight.** The agent is handed the measurement, not just the instruction. This is
  the single highest-leverage line in the harness.
- **Proposal instead of contortion.** If an agent concludes a function should not exist in the
  target language (a C cursor API replaced by an iterator), it commits and writes
  `Parity exceptions proposed:` with a reason. The runner detects this and exits 4 for a human
  instead of re-prompting — because re-prompting pushes it to invent code or contort the design.
  A deliberate omission is not a defect; a fake implementation is.
- **Budget by gap size.** More than 15 missing functions means the round was mis-sized. One more
  pass, then stop. Chasing twenty functions twice produces rushed code.

Model selection is by purpose: a `Tier: design` line in the ticket selects the stronger model,
anything else the cheap one. **Use concrete provider-qualified ids** (`openrouter/deepseek/...`).
A bare alias (`~deepseek/...`, which works in other clients) fails with `ProviderModelNotFound`
and the round dies at step zero — this happened once.

## 6. The ticket contract

A ticket is a specification for one round. It must contain:

1. **`Tier: design`** on its own line if the round needs judgement rather than translation.
2. **The upstream sources by path** (`src/info/manifest.c`). The runner extracts these to measure
   the surface; no path, no measurement. A `.c` path is measured through its sibling `.h`.
3. **The complete function list, by name.** Enumerating the names is what produced 31/33 instead
   of 7/33.
4. **Out of scope**, explicitly, so adjacent work does not get absorbed.
5. **Hard rules** — no new dependencies, no renaming, no exceptions file, no push.
6. **The fallback** — "if you cannot finish, compile, commit, and state what is missing".

## 7. Measuring the surface (`scripts/parity-status.sh`)

Parses every `FN_EXTERN` from an upstream header and looks for a matching Rust function, in two
accepted idioms: snake_case free function (`info_backup_load_file`) or method with the module
prefix stripped (`InfoBackup::load_file`). Names listed in `.gate/parity-exceptions.txt` are
skipped, and **every exception line must carry a reason** — an exception with an empty reason is
a lie with a format.

Two traps, both encountered:

- **A `.c` file's declarations are split across two lines** in pgBackRest (`FN_EXTERN void`, then
  `cfgParse(...)`). An extractor that wants the name on the same line as the macro finds nothing
  and reports `0/0 complete` — a perfect score for zero work. Map `.c` to its header.
- **Non-function surfaces need their own measure.** The config round's surface is 202 declared
  options, not C functions; the script counts `OptionDef` rows against `build/config.yaml`
  instead. Every declaration source needs a count, or the gate is blind to it.

## 8. The gate (`pgbackrust-verify.sh`) — 21 checks

Grouped by what they prevent:

- **Provenance** — clean working tree, a new commit exists, commit type follows the convention,
  the round stays inside `crates/ docs/ scripts/ Cargo.* .gate/`, upstream untouched.
- **Delivery** — the parity surface is complete; the option table is complete; the expected crate
  actually appears in the diff; the round added code.
- **Honesty** — no new `todo!()`/`unimplemented!()`; no `#[allow(...)]` without a reason; no
  unknown lint names; no `#[ignore]`; the test count did not drop.
- **Hygiene** — no `unsafe` outside the designated module; no `Command::new` in library code;
  `cargo fmt --check`; clippy with zero diagnostics; tests compile and pass.
- **Dependencies** — every added dependency has an approved commit hash in `.gate/deps-approved`.
  Workspace-member additions and path deps are not dependency changes.

The gate is **guilty until calibrated**. It rejected good work four times before it was trusted:
wrong idiom matcher, wrong commit range, human commits charged to the agent, and a `description`
key read as a dependency. Every rule now names the failure it prevents, and there are negative
and positive controls (`gate-parity-test.sh`) for the surface check itself.

## 9. Porting this to another project

1. **Install and pin opencode.** Record the version; the config schema moves.
2. **Copy `opencode.json`.** Replace `/root/pgbackrest` with your read-only reference and keep
   every deny. Add the two rules your project needs (for a database project: no `psql` writes
   against production, no `pg_dump` into the repo).
3. **Write your `AGENTS.md`.** The agent reads it every round. Rules, not aspirations.
4. **Write your surface extractor.** Generalise `parity-status.sh`: the concept is "every public
   symbol in the reference has a counterpart here". The regex is language-specific; the two-idiom
   matcher and the exceptions file are not.
5. **Write your gate.** Start from the four groups above. Keep `clean tree`, `new commit`, `scope`,
   `surface complete`, `no stubs`, `test count`, `reference untouched`. Calibrate it on one
   known-good and one known-bad commit before trusting it.
6. **Copy the runner.** Parameterise `REPO`, `SCRATCH`, model ids and the agent name. Keep the
   preflight, the abort retry, the two repair loops and the proposal exit.
7. **Start the ledger on round one.** `date, ticket, model, tier, repairs, completeness,
   surface_at_start, verdict, commit, tests`. It is the only way to know whether a harness change
   helped.
8. **Write the first ticket** with the function names enumerated.

## 10. Pitfalls, in the order they bit

- **Never edit the runner or the gate while a round is running.** A mid-flight edit produced a
  round that reported a false 14/26 and had to be discarded.
- **Commit human work before launching a round.** An agent running `git add -A` will absorb your
  edits into its `feat` commit. A `Human-Authored: true` trailer protects the scope check, not the
  staging.
- **Verify model ids, do not assume them.** Aliases from other clients do not exist here.
- **Do not let the agent's own self-check become the acceptance test.** `round-selfcheck.sh` is
  the agent's convenience; `verify.sh` is the verdict, and the agent cannot edit it.
- **A green suite is not delivery.** Every false acceptance in this project's history had passing
  tests.
- **Give the agent the measurement.** The difference between 7/33 and 31/33 was a list of names.
- **Never run cargo against the gate's target directory while a round or gate is running.** Two
  concurrent `cargo test --workspace` runs on `pgbr-verify` left the gate with no test output at
  all, which it then reported as "the test count collapsed to 0". Use a separate
  `CARGO_TARGET_DIR` for ad-hoc work, and let the gate hold its own `flock`.

## 11. Executor head-to-head: Cline's second chance (round 9a-d)

Cline was demoted after round 8c (237 iterations, 0/5 symbols, self-revert, no commit). Round 9a-d
was the deliberate retest on the smallest ticket in the project: one document, two committed byte
fixtures, no generated tables, no file over 400 lines. Both runners now carry identical pressure
caps (`nice -n 10`, `CARGO_BUILD_JOBS=2`) so the comparison measures the executor, not the
scheduler.

| | Cline 3.0.73 | opencode |
|---|---|---|
| iterations | 46 (38 then abort, 8 repair) | — |
| input tokens | 1.93M, 1.80M of them cache reads | — |
| cost | $0.057 | — |
| lines produced | **20**, all type scaffolding and doc comments | — |
| behaviour change | **none**: `info` output unchanged, T0 still 2/6 | — |
| tests added | **0** (466 before, 466 after) | — |

Verdict: **retired from the rotation.** Two rounds, two nulls, on opposite ends of the size
spectrum — 8c was the largest ticket ever written and produced a self-revert; 9a-d is the smallest
and produced unused structs. The common factor is not difficulty, it is that Cline answers
"compile clean" instead of "behaviour correct", and our gate now measures behaviour.

Keep it installed. It remains the cheapest thing to run a probe on, and the CPU/RSS advantage it
showed earlier is real. It is not an executor for byte-compatibility work.

## 12. Round runtime: plain runner vs herdr

Two runners, same gate. The gate is the only authority in both; neither runner may accept a round.

**`pgbackrust-opencode.sh` — default.** One process, one prompt, gate, exit. When the gate rejects,
the round is over and the next one is a fresh session. Everything up to round 10b ran this way.
Simple, and its failure mode is a wasted round, not a corrupt tree.

**`pgbackrust-herdr.sh` — for rounds expected to need repair.** herdr (0.9.5, installed) owns PTYs
and keeps agents alive between prompts. The runner creates a workspace at the repo, starts an
`impl` pane and a `review` pane (model pinned on both), prompts `impl` with the ticket, runs the
gate, and feeds the exact FAIL lines back into the same session for up to two repairs. Only when
the gate passes does it prompt `review`, whose only job is to audit the committed diff against the
C source and report — dead code, missing callers, tests that assert nothing, acceptance quietly
widened. The review agent is explicitly forbidden from editing; its output is advisory.

Use it when a round is likely to need more than one attempt (a new subsystem, a builder with a byte
comparison, anything where the first gate pass is expected to fail), or when you want an
independent read of a passing diff. Use the plain runner for small, well-bounded rounds: it has no
daemon, no panes to leak, and one less thing to misconfigure.

Operational facts, from herdr 0.9.5 on this host:

- The server must be running with provider keys in **its** environment (`herdr status` →
  `server: status: running`). Panes inherit the server's env, not your shell's.
- `-- --model provider/model` is mandatory. An unpinned pane can resume a stale default and fail in
  a way that reads like an agent bug.
- The first prompt after `agent start` can be swallowed before the TUI is ready. Check
  `agent read --source visible`; an empty input box means retrying is safe.
- `blocked` does not mean an approval dialog. Read it before reacting, and never auto-answer one.
- **A read wider than the pane returns empty, not an error.** `herdr agent read --lines 40` on a
  29-row pane yields no output at all, which is indistinguishable from "the agent rendered nothing".
  It aborted two healthy rounds at the model assertion before the cause was found. Ask for fewer
  lines than the viewport has rows (20 on this host) and fall back to a bare read.
- `herdr server stop` kills every non-agent process in every pane. Close workspaces individually
  (`herdr workspace close wN`), and never stop the server mid-round.

## 12a. Model tiering and key routing (cost)

Model choice is per role, not per round, and the runner asserts the choice on every pane.

- **Implementation: `deepseek/deepseek-flash`.** Porting is volume work — hundreds of mechanical
  lines traced from a C reference. Running Pro for that is what cost ~$9.40 on 2026-10-21 and
  again on 2026-10-22, roughly ten times what the work needed.
- **Review: `deepseek/deepseek-v4-pro`.** Judgement over a finished diff, one prompt per round,
  so the expensive model is used where the tokens are few.
- Prices on 2026-10-22: Pro $0.443/M prompt and $0.885/M completion; Flash $0.091/M and $0.182/M.
  A round that consumed 273K tokens on Pro cost $3.31; the same volume on Flash is about $0.35.
- **Keys.** OpenRouter traffic is bound to the OpenHands key, which had $0 of its $10 daily limit
  used while the local Hermes key carried $213 of lifetime usage and was capped daily. Direct
  DeepSeek is primary because it has no daily ceiling; OpenRouter is the fallback.
- **Enforcement.** After starting a pane the runner reads its banner and aborts unless the model
  label matches what was requested (`Build auto · DeepSeek V4.1 Flash 1017`). A silent fallback to
  Pro at Flash-tier volume is a 10x invoice surprise, not a rounding difference.
- Every round appends `impl_model`, `review_model` and the pane's reported cost to
  `rounds-herdr.csv`, so the ledger answers "what ran and what did it cost" without archaeology.

## 13. What this harness does not do

- No OS-level isolation. Denies are enforced by the tool's permission layer, not the kernel.
- No guarantee that a single run is complete. The surface check catches missing symbols, not
  wrong ones. Reading the diff remains the human's job.
- No protection against an agent that satisfies a checker by renaming. The idioms matcher accepts
  free functions and methods; both are legitimate, and the reviewer is still the last line.
