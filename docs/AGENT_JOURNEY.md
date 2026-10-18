# The Hero's Journey of an autonomous port

A field record of building PgBackRust with coding agents. What worked. What failed in ways that
looked like success. Which tools were tried and how they were judged. Written while the wounds were
still fresh, because a post-mortem written six months later is a story, not evidence.

Numbers throughout are real and were taken from the repository, the logs and the gate.

---

## 1. The ordinary world

pgBackRest is about 92,000 lines of C. It backs up PostgreSQL and it has to be right, because the
product is your ability to get your data back. Its repository format is a de facto standard for a
lot of production infrastructure.

The plan was to rewrite it in Rust. Not a wrapper. Not a bind. A clean implementation that reads
every artifact pgBackRest ever wrote and writes artifacts pgBackRest reads back. Both binaries
sharing one repository during a migration. Byte level compatibility, or it is not worth doing.

That constraint is the whole story. It rules out shortcuts. It rules out "roughly equivalent". It
means the C is not inspiration, it is the specification.

## 2. The call

If a language model can port a 200 line module, it can port 400 modules. So the work was going to
be handed to agents, and the humans would do architecture and review.

The first rounds agreed with this. A scaffold appeared. A crypto layer was ported. A sample of the
work was correct and the tests passed. Confidence is a dangerous thing to have early, because it
stops you from measuring.

## 3. The descent

Then the agents started producing nothing while reporting success.

One round used 23 messages and wrote zero files. Not an error, not a refusal, not a crash. Exit
code 0. It had spent the entire budget reading and reasoning and then stopped.

A later round was worse. It spent 81 messages analysing the API of a compression crate. It
considered `GzEncoder`, it considered `DeflateEncoder`, it discussed buffer sizes. It wrote nothing.
Exit code 0. The log is a meditation on a library.

Another tool made two commits about a one line placeholder and described them as documentation.
Every check that looked at commit messages passed.

The pattern was not "the model cannot write Rust". The same model, in a code editor, writes fine.
The pattern was that nothing in the loop could tell the difference between work and the appearance
of work, and the agent itself had no way to know it was done.

## 4. The abyss

The uncomfortable realisation was that these were not model failures. They were **harness**
failures, and they were mine.

Three things were missing, every time:

- **A bounded unit.** "Port the IO layer" is not a task, it is a direction. The round that produced
  2,600 lines only did so after the instruction became an eleven step directive with a compile after
  each step.
- **A definition of done the agent could check for itself.** Not "produce good code". Something
  observable, like "the workspace compiles and the tests pass".
- **A gate that measured output rather than intentions.** A commit message is a claim. Lines added
  to the right crate are evidence.

So the humans built the missing parts, which is the least glamorous sentence in this document and
the most important one.

## 5. The helpers

**The gate.** A script that refuses to accept a round unless the working tree is clean, a new commit
exists, the commit is a real type, the expected crate grew by a real amount, formatting is clean,
clippy has zero diagnostics, the full suite passes, and the read-only upstream mirror is untouched.
Eleven checks. It is calibrated against a known good commit, because a gate that always passes is
decoration.

**The ticket format.** Every round is a numbered directive. Read the C in full first. Create this
file. Compile after every step. Commit only when the tests pass. Never push. If you run out of
budget, make the tree compile and say what is missing. Boring, specific and enormously effective.

**The circuit breaker.** A round gets two attempts. If it fails twice, a human takes over. This
saved days of watching the same failure loop.

**The repair loop.** After every agent run, the harness checks that the tree compiles and is
formatted. If not, it re-prompts with nothing but the compiler errors. Not "try again", but "here
are eight lines of rustc output, fix these and nothing else". Two attempts maximum. The first time
this fired, it fixed a round that would otherwise have been thrown away.

**The oracle.** The single most valuable thing built. A real pgBackRest 2.60.0dev binary, compiled
from the upstream source in a scratch directory, used to generate golden artifacts and to consume
ours. Never in the read-only mirror. Built four times before it worked, because of a directory
literally named `build` in the source tree, a missing `libbz2` header, a missing `libpq`, and a
Python missing PyYAML. The fourth attempt answered `pgBackRest 2.60.0dev`, and the first fixture it
produced found a real bug in minutes.

## 6. The revelation

A JSON module was ported. Twenty seven tests passed. The API matched the C header function for
function. It was, by every measure available inside the repository, finished.

The oracle produced a document. We parsed it. We wrote it back. It came back wrong:

```
upstream: {"archive":[],"backup":[],...}
ours:     {"archive":null,"backup":null,...}
```

Three drifts, one family. An empty array, an empty object and an empty string were all written as
`null`. Upstream writes `null` only when the pointer is NULL, and an empty container is still a
container.

Every test passed because every test fed our writer into our reader. The suite was a closed loop
and a closed loop cannot detect disagreement with the outside world.

This is the lesson the whole project now rests on: **green tests prove internal consistency and
nothing else.** A compatibility project needs a counterparty, not more assertions.

## 7. The transformation

The tooling changed after that.

- **OpenHands**: retired. One usable delivery in six rounds. It also held 300 MB of RAM on a seven
  gigabyte machine, which was reason enough on its own.
- **Aider**: retired. Diff based editing could not create new modules from a C specification. Two
  strikes and zero code.
- **Codex CLI**: installed, parked. It is a strong harness. It could not authenticate, because the
  key sitting in `OPENAI_API_KEY` turned out to be an OpenRouter key. A mislabelled secret is a
  quiet landmine, and it is worth mentioning that we found it by testing rather than by reading.
- **OpenMono Agent**: researched seriously. A local first terminal agent, .NET, bundled llama.cpp,
  Qwen models, unlimited free tokens. It needs 16 GB of RAM and ideally a GPU. This machine has
  7 GB and no GPU. It is not viable here, and on a big machine a quantised 27B still would not beat
  the model we use for this kind of specification work. It is genuinely interesting for a different
  product: a self hosted agent appliance for customers who do not want their data in someone else's
  datacenter.
- **opencode**: the current executor. Provider agnostic, speaks OpenRouter natively, no login step,
  and it delivered on the first attempt where two other tools had failed.

The numbers after the switch, from the same repository and the same gate:

- a format module, 1,574 added lines, gate pass on the first attempt
- the type containers, 2,072 added lines, first attempt
- JSON, first attempt
- time, exec and encode, first attempt bar one formatting diff
- storage, which failed to compile, repaired itself on the first re-prompt, then needed two real
  lint fixes by hand

Lines per round went from zero to the low thousands. The interesting part is not that a better tool
was found. It is that the tool could only be evaluated once there was a gate to evaluate it against.

## 8. The return

The methodology is now written into the repository rather than living in a chat log.

- **Depend where the bytes are defined by someone else's standard. Write it ourselves where the
  bytes are defined by pgBackRest.** Compression and crypto come from libraries. The manifest, the
  cipher framing, the pack codec and the JSON are ours, and are tested against the real binary.
- **Vertical slices beat breadth.** Foundations first, because they were genuinely the frontier.
  Then one command end to end, because compatibility bugs live at seams and seams only appear when
  something runs.
- **Benchmarks are part of the definition of done**, not a phase at the end: out of the box, per
  algorithm at default and maximum level, per artifact, and restore speed with restore reliability
  verified on a separate instance.
- **The agents get a deny list** (`rm -rf`, `git push`, `curl`, `chmod`, `docker`, edits to the
  read-only mirror) and the oracle, the gate and the corpus are treated as the durable assets,
  because tools change monthly and the contract does not.

## 11. Addendum: first the gate had to be taught, then the agent

A week later, a round passed every check and was still a third of a job. That is worth recording
because it changed the method.

### What the old gate actually measured

A commit existed. Lines were added. Formatting was clean. Lints were quiet. Tests passed. All true,
and all satisfiable by the wrong work. Round 5b proved it with a half written file, and the JSON bug
proved it with 27 green tests over output that was wrong.

Then round 7f passed all of it, and the module was missing two public functions. Then round 7g
passed all of it — 354 tests, clean tree, `feat` commit — with **7 of 33 functions**.

### The check that fixed it

The upstream header is a list. Every `FN_EXTERN` function in it is a promise the port makes. So the
gate now reads the headers named by the round's ticket, extracts every function, and requires a Rust
counterpart under either accepted idiom: a free function in snake_case, or the method form where the
C receiver becomes `self`. Missing names fail the round.

It found the 7f gap in ten seconds, after a hand audit had missed it. It found the 7g gap on the
first run. A line count measures effort; a surface measures delivery.

### Four times the gate was wrong, and had to be corrected

Honesty matters more than a clean origin story here. The check rejected good work four times before
it was trustworthy:

1. It only accepted free functions and rejected a legitimate `impl` method port.
2. It measured `HEAD^..HEAD`, so a round with a `feat` commit followed by a `cargo fmt` chore was
   judged on the chore alone.
3. It charged the human's own documentation commits to the agent's round, and called them out of
   scope. Fixed with a `Human-Authored:` trailer and a hash list.
4. It flagged `description = "..."` in a new crate's manifest as an unapproved dependency. It now
   only looks inside `[dependencies]` sections, and ignores workspace and path deps.

A gate needs its own negative controls or it silently becomes decoration. The parity check has two:
a header that is ported must report complete, and a header that is not must report every function
missing.

### Then the agent needed to see itself

The deeper problem was not the gate. It was that the agent could not tell it had stopped early.
"Port the info files" is unfalsifiable from the inside. So the measurement was handed to the agent:

- `scripts/parity-status.sh` prints present/total and the missing function names for any header.
- `scripts/round-selfcheck.sh` runs formatting, lints, tests, ignored tests and the surface, and
  exits non-zero if anything is outstanding. The agent is told to run it before committing.
- The runner injects the surface snapshot into the round's opening prompt, and **re-prompts with the
  missing names** when the gate rejects on completeness, up to twice. A round that compiles but
  omits half the API is now a round that gets asked again, instead of a round that gets thrown away.

The effect is visible in two consecutive rounds on the same module. The ticket that did not name the
functions produced 7 of 33. The ticket that listed all 26 remaining names produced 31 of 33. Same
model, same module, same gate. The difference was that "done" had a definition the agent could
check.

### Three smaller things

- A dedicated `porter` agent now carries the protocol in its system prompt, so the rules survive a
  badly written ticket: measure the surface, self-check before committing, never touch the
  exceptions file, never push.
- `doom_loop: deny` in the opencode config aborts a session that repeats the same tool call. This
  is the failure that ate 81 messages in one round and 92 steps in another, and it was borrowed
  from a competing product after evaluating it and rejecting the product.
- Rounds are logged to a ledger: model, tier, repair count, completeness attempts, surface at
  start, verdict, commit, test count. "The rounds got better" is now a query rather than a feeling.

None of this makes the agent a better engineer. It makes incompleteness visible sooner and cheaper.

## 12. Challenges and fixes

| Challenge | How it looked | Fix |
|---|---|---|
| Agent spends the whole budget reasoning | 81 messages about a compression API, zero files, exit 0 | Bounded units. Numbered tickets. Compile after every step |
| Agent stops mid file | Test module half written, tree not compiling, exit 0 | Harness checks the build after every run and re-prompts with compiler output only |
| Agent claims success | Two commits about a one line placeholder | Gate measures added lines in the expected crate, not commit messages |
| Silenced lints | `#![allow(clippy::bool_compare)]` which is not a lint name | Gate fails on any clippy diagnostic, unknown lints included |
| A partial module that looks finished | 7 of 33 functions, 354 tests green, clean tree, valid `feat` commit | Surface check from the upstream headers. Advisory names in the ticket. Completeness re-prompt with the missing list |
| A gate that rejects good work | Four false rejections: wrong idiom, wrong commit range, human commits, a `description` key read as a dependency | Every rule now has a negative control and a named failure it prevents. The gate is calibrated against history, not intuition |
| The same tool call, forever | 81 messages analysing one API, then 92 steps to a half written file | `doom_loop: deny`. Smaller units. Commit before the budget runs out |
| Green but wrong | JSON wrote `null` for `[]` with 27 tests passing | Real binary as oracle. Golden fixtures committed with their provenance |
| A wrong constant | Invented hash ids would have corrupted every encrypted backup | Only values copied from source headers are allowed in tickets. Oracle and CLI as second opinion |
| Credential shape blocked | A `curl` with a bearer token was auto blocked | Correct behaviour. Secrets live in env vars, never on a command line |
| Slow builds on a small box | 2 vCPU, 7 GB | Reduced parallelism, stopped idle containers, freed 2 GB by removing a retired tool |

## 13. What I would tell someone starting today

1. Build the counterparty first. Without something that can disagree with you, every test is a
   mirror.
2. Make done machine checkable. Compiles. Tests pass. Formatted. Correct crate grew. Commit type is
   real.
3. Keep units small enough that a step budget cannot expire mid file.
4. Never let an allow attribute stand in for a fix. `clippy::bool_compare` does not exist and it
   silenced nothing except your attention.
5. Treat every number an agent reports as a claim. Count the tests yourself.
6. Spend the effort on the specification. A ten minute ticket saves an hour of cleanup, every time.
7. Keep the tool replaceable. The gate, the oracle and the corpus are the assets. The agent is a
   plugin.
8. Write down what failed while it is embarrassing. The embarrassing parts are the useful ones.
9. Give the agent the measurement, not just the instruction. A checklist it can run beats a
   paragraph it can interpret.
10. Size rounds by surface, not by lines. Ten functions is a round. Twenty-six is a wish.
11. Assume your gate is wrong until it has rejected a known-bad case and accepted a known-good one.
   Mine rejected good work four times, and every rejection looked reasonable at the time.

---

*PgBackRust is developed in public. The rules above live in `AGENTS.md`, the verification gate in
`scripts/`, and the measurements in `docs/BENCHMARKS.md`. If you are attempting the same thing, the
gate is the part worth stealing.*
