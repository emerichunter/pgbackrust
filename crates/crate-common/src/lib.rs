//! # crate-common — the shared pgBackRest `src/common` helpers
//!
//! The ledger row `Lock/wait/stat/time` names this crate as the shared home for four upstream
//! `src/common` modules that had been re-derived locally in the port. Each module keeps upstream's
//! file as its specification:
//!
//! | module | upstream | what it is |
//! |---|---|---|
//! | [`lock`] | `src/common/lock.c` | the repository lock: a `flock(2)` on a `.lock` file, its `{"execId","pid",...}` JSON, and the read/write/release half |
//! | [`wait`] | `src/common/wait.c` | the Fibonacci-backoff wait handler used by the archive status loops |
//! | [`stat`] | `src/common/stat.c` | the cumulative statistics collector rendered as JSON |
//! | [`time`] | `src/common/time.c` | `TimeMSec` and `timeMSec()`/`sleepMSec()` (the implementation stays in `crate-system`, per `.upstream/modules.json`; re-exported here so the shared module exposes it too) |
//!
//! ## The lock is interoperability, not existence
//!
//! The lock matters because it is *the same lock* the reference pgBackRest binary takes: the file
//! name (`<stanza>-<type>-<repo>.lock` under `lock-path`), the `flock(2)` advisory lock, and the
//! `.lock` file's JSON payload are the contract between two processes, so a run of the reference
//! program and a run of this port exclude each other on a shared repository. The mechanism is
//! reproduced byte for byte rather than replaced with a private scheme that only our own runs
//! respect.
//!
//! Upstream's `lockAcquire()` does **not** wait: it tries `flock(fd, LOCK_EX | LOCK_NB)` and, on
//! `EWOULDBLOCK`, either returns `false` (when `returnOnNoLock` is set) or throws
//! `LockAcquireError` with the `HINT: is another pgBackRest process running?` line. A lock left
//! behind by a killed process is not permanent — the kernel drops the `flock` when the process
//! dies, so the stale file is simply unlocked and the next run takes it. That rule is reproduced,
//! not invented.
//!
//! ## Dependencies
//!
//! `crate-error`, `crate-types` (the JSON writer for the lock/stat output) and `crate-system`
//! (`timeMSec`/`sleepMSec`, and the `flock(2)` primitive behind its safe `os` interface). No
//! external crates.

pub mod lock;
pub mod stat;
pub mod wait;

/// The time module, re-exported from `crate-system` (the crate `.upstream/modules.json` maps
/// `src/common/time.c` to) so the shared module exposes `timeMSec()`/`sleepMSec()` too.
pub use crate_system::time;
