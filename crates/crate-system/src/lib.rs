//! Time and exec modules ported from pgBackRest `src/common/{time,exec}.c`.
//!
//! ## Time
//!
//! - `TimeMSec` type and all `time.h` functions: `timeMSec`, `sleepMSec`, date/time/tz-part
//!   validation, `yearIsLeap`, `dayOfYear`, `epochFromParts`.
//! - `epochToParts` reverse direction used by `cvtTimeToZ` in crate-types.
//!
//! ## Exec
//!
//! - `Exec` struct, `execNew`, `execOpen`, `execOne`.
//! - Uses `std::process::Command` (no fork/execvp). Gaps: process-group management, kill-on-timeout,
//!   and the IO-reader/writer wrappers that require crate-io types are not implemented. The public
//!   `execOne` and exec-ownership lifecycle (name, timeout, error text) reproduce upstream behaviour.
//!
//! ## Dependencies
//!
//! `crate-error` only (for error codes and type lookup). No external crates.
//!
//! ## Known gaps
//!
//! - `execOpen` does not create IoRead/IoWrite wrappers (they live in crate-io, which this round
//!   may not modify). The process is spawned via std process::Command, pipes are not exposed as
//!   crate-io filters. The interactive read/write lifecycle (execRead/execWrite/execEof) is not
//!   wired. `execOne` works fully.
//! - Timeout is implemented as `std::process::Command::timeout` (wall-clock limit for the entire
//!   command). Upstream per-I/O-operation timeout is not reproduces without POSIX
//!   `setrlimit`/`alarm`. Documented deviation.

pub mod exec;
pub mod os;
pub mod reg_exp;
pub mod time;
