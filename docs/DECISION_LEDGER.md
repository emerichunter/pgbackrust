# Decision ledger: dependencies versus parity

This document exists because three goals in this project pull against each other, and pretending
otherwise produces bad decisions.

1. **One-for-one parity with pgBackRest** (R3). Every feature, every format, every behaviour.
2. **Zero C dependency.** The original motivation for a Rust rewrite was memory safety.
3. **Near-zero Rust package dependency.** Small surface, auditable, cheap to keep current.

They cannot all be maximised at once. This file states the frontier, the decisions still open, the
alternatives for each, and where each choice leaves us on all three axes.

## Where we actually are, measured

Taken from `cargo tree --workspace` on the current tree, not from intention:

- **C libraries linked: 2** — `libzstd` and `liblz4`, both vendored, compiled from source and
  isolated behind one module each.
- **Direct external Rust crates: 12** — `thiserror`, `aes`, `cbc`, `hmac`, `sha2`, `sha1`, `md-5`,
  `xxhash-rust`, `flate2`, `bzip2`, `lzzzz`, `zstd`.
- **External crates in the whole graph, including transitive: 42.** The gap between 12 and 42 is
  almost entirely the zstd/lz4 build chain (`zstd-sys`, `cc`, `jobserver`, `shlex`, `pkg-config`,
  `find-msvc-tools`) plus RustCrypto internals (`digest`, `cipher`, `crypto-common`, …).
- **`libc` is already in the graph**, pulled in transitively by the zstd build. It is a set of FFI
  declarations, not C code compiled into our binary, and we do not currently use it.

So the honest starting position is not "zero dependencies". It is: two C libraries, twelve direct
crates, and a build chain that already drags a C toolchain onto the machine.

## The frontier, stated plainly

**Zero C dependency and full parity are mutually exclusive today.** Two things force it:

- **zstd.** There is no pure-Rust zstd *encoder* at the levels pgBackRest exposes. `ruzstd` decodes
  only. The choice is one C library or no `zst` repositories.
- **TLS.** Every mature Rust TLS stack uses a C or assembly crypto backend. `rustls`' default
  provider is **aws-lc-rs**, which is AWS-LC, which is C. `ring` is C and assembly too. Claiming
  "rustls is pure Rust" is a common and consequential mistake.

So the realistic long-term target is not zero C. It is:

> **No C in code we own. Every C dependency isolated behind a safe Rust interface, auditable,
> vendored where possible, and replaceable without touching the compatibility contract.**

That is achievable and defensible. "Zero C" is a slogan that dies at the first https repository.

## Open decisions

### D1. POSIX syscall layer — needed next, blocks the storage round

`std` cannot express: `flock`, `utimensat`, `fchmod`, `fchown`, `fgetxattr`/`fsetxattr`,
`sync_file_range`, `posix_fadvise`, `O_DIRECT`, `statx`. pgBackRest uses most of these.

**Option A — `rustix` (APPROVED, user decision 2026-10-18).** Pure Rust syscalls with a safe API.
Covers `flock`, `fchmod`, `fchown`, `utimensat`/`futimens`, the xattr family, `fadvise`,
`O_DIRECT` flags, on the Linux raw-syscall backend. No C compiled. Costs roughly four to six
transitive crates (`rustix`, `linux-raw-sys`, `errno`, `bitflags`, `libc` already present).
Confined to `crate-system::os` behind a safe interface, so no other module carries `unsafe` or
platform branches. Recorded in AGENTS.md section 3.

- Parity: **full** for the file layer.
- C: none added.
- Crates: +4 to +6 direct and transitive.

**Option B — `libc` in one designated crate with `unsafe`.** Minimal new crates (libc is already
in the graph), maps one-to-one onto the C, and gives exact behaviour including the ugly corners.

- Parity: **full**.
- C: none added.
- Crates: +0 (already present).
- Cost: it breaks the workspace `unsafe_code = forbid` rule, requires a documented exception and
  every call site carries a soundness argument. It also puts hand-written FFI in the code path that
  handles untrusted paths.

**Option C — `std` only, ship the gaps.** No new dependencies at all.

- Parity: **broken**. No `flock` means concurrent backup safety differs. No `utimensat` means
  restored mtimes drift, which matters for incremental correctness and for anything that compares
  timestamps. No `O_DIRECT`, no xattr, no ownership.
- C: none. Crates: none.
- Verdict: **rejected**. This is the option that looks cleanest and quietly produces a backup tool
  that cannot be trusted.

**Decision: rustix**, in one module (`crate-system::os`) exposing a safe interface, so the rest of
the workspace stays free of both `unsafe` and platform branching.

### D2. TLS — needed at the protocol round, not before

**Option A — `rustls` with the default `aws-lc-rs` provider (fallback).**

- Parity: full (TLS 1.2/1.3, client and server).
- C: **+1** (AWS-LC, C and assembly), plus its build chain.
- Crates: roughly +15 transitive.
- Note: aws-lc-rs is FIPS-capable, which is a selling point for the kind of user who buys backups.

**Option B — `openssl` crate.** Matches upstream's TLS stack exactly, so behavioural quirks agree
by construction.

- Parity: full, and closest to upstream.
- C: +1 (system OpenSSL), and a system-library dependency rather than a vendored one.
- Crates: +2.
- Downside: the C we would be linking is the thing the rewrite exists to avoid, and it brings
  version drift across distributions.

**Option C — `rustls` with a pure-Rust provider** (`rustls-rustcrypto` and friends).

- Parity: probably full, but immature and not what production runs on.
- C: none.
- Crates: +20 or so.
- Downside: a security-critical path on an experimental crypto provider. That is a worse trade than
  two vendored C libraries.

**Option D — no TLS.** Parity broken for https repositories, TLS protocol mode, S3, Azure.
**Rejected.**

**Decision (user, 2026-11-27): Option B, the `openssl` crate, with Option A as the fallback.**

The deciding fact is `tls-cipher-12` / `tls-cipher-13`. Upstream applies them through
`SSL_CTX_set_cipher_list()` and `SSL_CTX_set_ciphersuites()` (`src/common/io/tls/common.c:263-277`):
they are OpenSSL cipher strings. rustls does not accept them — its TLS 1.2 suites are a fixed set
and it exposes no equivalent — so choosing rustls would force a documented deviation in
`docs/COMPATIBILITY_CONTRACT.md` on two operator-visible options. `openssl` is the same stack as
upstream, so the cipher-list semantics and their quirks agree by construction.

Accepted cost, recorded rather than softened: the **third** C dependency, and a **system** OpenSSL
rather than a vendored one, which brings version drift across distributions. Option A
(`rustls` + `aws-lc-rs`) stays as the fallback if that system dependency proves unworkable; it is
isolated and well-audited and would buy FIPS-capable crypto, at the price of the documented
deviation above.

### D3. XML — decided, wiring pending

`quick-xml` (pure Rust, reader and writer), recorded in AGENTS.md section 3.

- Parity: full for `info --output=xml` and the S3/Azure protocol bodies.
- C: none.
- Crates: +2 (`quick-xml`, `memchr`).
- The alternative, hand-rolling a parser for untrusted remote XML with namespaces, trades one small
  dependency for a security liability. libxml2 would add a third C library for the surface we
  understand least. Neither is a good trade.

### D4. SSH and SFTP — needed only for `sftp://` repositories

**Option A — `russh` (pure Rust) plus a hand-written SFTP v3 client.** SFTP v3 is a small,
well-specified protocol: open, read, write, stat, rename, remove, list. A few hundred lines.

- Parity: full, including the operations storage needs.
- C: none.
- Crates: +10 or so for russh and its crypto deps.

**Option B — `libssh2`.** Exactly what upstream uses.

- Parity: full by construction.
- C: +1.
- Crates: +1.

**Option C — shell out to `ssh` and `sftp` binaries.** Zero new crates, and the host almost certainly
has them already, but error mapping, exit-code semantics and partial-transfer handling become
string parsing. This is the option that works until it does not.

**Recommendation: defer.** SFTP is an optional backend. Choose `russh` when the round arrives, and
note that this is the one place where a pure-Rust stack is clearly available and worth the crate
count.

### D5. Local timezone rendering — low stakes, decide late

Upstream renders log timestamps in local time via the C library. `std` has no timezone database.

**Option A — read TZif files from `/usr/share/zoneinfo` ourselves.** Pure, no crates, a few hundred
lines, matches the system's own data. **Option B — a `jiff` or `chrono`-style crate.** Pure Rust,
correct, but a large dependency for one formatting concern. **Option C — UTC only.** Drift in
operator-visible logs. Rejected.

**Recommendation: TZif reader**, since a civil-calendar conversion already exists in `crate-log`.

### D6. User and group names for `StorageInfo`

Manifests and `info` output carry owner and group. Names come from the system user database, which
may be NSS, LDAP or systemd-homed, not just `/etc/passwd`.

**Option A — parse `/etc/passwd` and `/etc/group`.** Pure, no crates, correct on most machines and
wrong on exactly the machines big enough to care. **Option B — `getpwuid_r` via rustix or libc.**
Correct everywhere. rustix does not expose the user database, so this needs libc or a small
dedicated crate.

**Recommendation: numeric IDs first** (which is what the formats actually store), names resolved
through `/etc/passwd` where available, and a documented gap for NSS-only users. Revisit if a user
hits it.

### D7. License — CLOSED: MIT (user decision, 2026-12-27)

**Decision: MIT**, the same license as upstream pgBackRest (`meson.build`: `license: 'MIT'`),
final unless the user says otherwise. `LICENSE` carries the MIT text with PgBackRust's own
copyright line; upstream's license and copyright notice are preserved unmodified in
`LICENSE.pgbackrest` (the whole obligation of MIT on a derived work). There is no `NOTICE`
file: MIT has no such concept, and adding one would create ceremony without a legal purpose.

Reason: there is no commercial intent — this is a drop-in replacement for pgBackRest — and a
merge upstream is a real possibility. Apache-2.0 would turn that merge into a per-contributor
consent problem; with MIT on both sides, upstream's notice intact, a merge is a file move rather
than a legal negotiation. The project is a Rust reimplementation written from pgBackRest's source
and claims no clean-room provenance.

## Where each decision leaves us

Reading the three axes together:

- **D1 rustix**: parity full, C unchanged, +4 to +6 crates. This is the highest-value dependency in
  the project, because it is what makes the storage layer a real replacement rather than a
  lookalike.
- **D2 openssl (rustls + aws-lc-rs as fallback)**: parity full, including the `tls-cipher-12` /
  `tls-cipher-13` cipher-string options. C goes from two libraries to three (OpenSSL or AWS-LC) and
  a system library enters the graph. Unavoidable for https and TLS protocol mode.
- **D3 quick-xml**: parity full for XML surfaces, C unchanged, +2 crates.
- **D4 russh**: parity full for sftp, C unchanged, +10 crates.
- **D5 TZif reader**: parity full, no cost.
- **D6 numeric IDs + passwd lookup**: parity full in practice, one documented edge case.

If every recommendation is taken, the end state is roughly: **three C libraries (libzstd, liblz4, and
OpenSSL), a few dozen external crates in the graph, and complete one-for-one parity.** No C in code
we own, no async runtime, no serde in the wire formats, and the compatibility surfaces still our own.

The alternative end state, with zero C and near-zero crates, is a backup tool missing zst
repositories, https repositories, TLS protocol mode, S3, Azure, sftp, `flock` safety and mtime
preservation. That is not a drop-in replacement. It is a demonstration.

## Sequencing

Decisions are made when the round needs them, never in advance, and never silently:

- **D1** — next storage round, this week. Blocks real posix parity.
- **D3** — when xml output or the S3 backend is ported.
- **D2** — protocol round. Decided 2026-11-27 (openssl, rustls + aws-lc-rs as fallback). It is the
  third C dependency and a system-library dependency, so the choice is recorded rather than assumed.
- **D4** — sftp backend round.
- **D5, D6** — whenever the affected output is first rendered.
- **D7** — closed 2026-12-27: MIT, with upstream's license preserved in `LICENSE.pgbackrest`.
