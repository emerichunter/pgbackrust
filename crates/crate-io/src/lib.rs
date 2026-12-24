//! PgBackRust port of pgBackRest `src/common/io` — the core layer only.
//!
//! This crate reproduces the behavior of the upstream C modules:
//!
//! | module | upstream source |
//! | --- | --- |
//! | [`read`] | `src/common/io/read.c`, `read.h`, `read.intern.h` |
//! | [`mod@write`] | `src/common/io/write.c`, `write.h`, `write.intern.h` |
//! | [`io`] | `src/common/io/io.c`, `io.h` |
//! | [`buffer_read`] | `src/common/io/bufferRead.c` |
//! | [`buffer_write`] | `src/common/io/bufferWrite.c` |
//! | [`limit_read`] | `src/common/io/limitRead.c` |
//! | [`fd_read`] | `src/common/io/fdRead.c` |
//! | [`fd_write`] | `src/common/io/fdWrite.c` |
//! | fd helpers | `src/common/io/fd.c` |
//! | [`socket`] | `src/common/io/socket/address.c`, `client.c`, `server.c`, `session.c` |
//! | [`tls`] | `src/common/io/tls/common.c`, `client.c`, `server.c`, `session.c` |
//!
//! # Scope and tracked gaps
//!
//! IO filters (`src/common/io/filter/*`) are deliberately **out of scope** (round 5). The
//! extension point is the driver traits [`read::IoReadDriver`] and [`write::IoWriteDriver`]:
//! a future filter driver wraps an inner [`Read`]/[`Write`] and implements the interface
//! without changing the public [`io::IoRead`]/[`io::IoWrite`] API. The point inside
//! [`read::read_internal`] where upstream inserts `ioFilterGroupProcess()` is marked with a
//! comment; the no-filter behavior (an implicit "copy" filter) is reproduced exactly.
//!
//! Tracked gaps (documented deviations, see the individual modules):
//!
//! - **O_DIRECT**: upstream opens repository files with `O_DIRECT`. `std::fs::OpenOptions`
//!   cannot express it and libc is not approved, so [`io::OpenFlags::O_DIRECT`] is present in
//!   the enum but open helpers reject it with an explicit error (never silently ignored).
//! - **Timeouts**: `io_timeout_ms()`/`io_timeout_ms_set()` reproduce `ioTimeoutMs()`, and the
//!   value is threaded into [`fd_read::FdRead`]/[`fd_write::FdWrite`], but blocking std I/O
//!   cannot honor it for sockets/pipes (there is no `poll()` without libc). The `ready()`
//!   drivers therefore report ready immediately; the limitation is flagged in
//!   [`fd_read`] and [`fd_write`].
//! - **`io_read_drain`** uses a read loop instead of a sink filter (which is a filter).
//! - **`io_fd_write_one_str`** and data-path read/write errors render errno text through
//!   `crate_error::Error::throw_sys`, which appends ` (os error n)` to the libc `strerror`
//!   text; see the crate-error documented deviation.
//! - **`Buffer` append cannot move bytes within the buffer**, so the line-read compact step
//!   (upstream `memmove`) is expressed as copy-out/append, which is observably identical.
//!
//! # Thread safety
//!
//! Upstream is synchronous and fork-based; PgBackRust uses threads, so the `ioBufferSize`
//! and `ioTimeoutMs` process-wide globals are `AtomicUsize`/`AtomicU64`. The C semantics
//! (one value per process, set during tests) are preserved.
//!
//! # Panics (state assertions)
//!
//! Upstream asserts on programming errors such as "read after close" (`ASSERT` becomes an
//! `AssertError` in debug builds). The port uses `assert!` with a matching message, so the
//! error paths "read after close" and "write after close" panic. Method contract failures
//! (e.g. calling `read_line` on an unopened stream) panic the same way.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod buffer_read;
pub mod buffer_write;
pub mod compress;
pub mod fd;
pub mod fd_read;
pub mod fd_write;
pub mod filter;
pub mod filter_buffer;
pub mod filter_group;
pub mod filter_sink;
pub mod filter_size;
pub mod http;
pub mod io;
pub mod limit_read;
pub mod read;
pub mod socket;
pub mod tls;
pub mod write;

pub use crate_error::{Error, Result};
pub use crate_types::Buffer;
pub use io::{IoRead, IoWrite};
pub use read::Read;
pub use write::Write;
