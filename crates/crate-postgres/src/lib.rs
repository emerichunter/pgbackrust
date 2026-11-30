//! PostgreSQL interface ported from pgBackRest `src/postgres/interface`.
//!
//! Round 11: `pg_control` reader (PG 13–19) and Unix-socket client (v3 protocol, peer auth).
//!
//! Parity notes (AGENTS.md R5):
//! - Version detection from `pg_control` first 16 bytes (system_identifier, pg_control_version,
//!   catalog_version_no) matching the `PgControlCommon` approach in `interface.c:91-96`.
//! - Per-version field offsets derived from `version.vendor.h` struct layouts, verified against
//!   the C compiler's `offsetof()` (x86-64 Linux, GCC).
//! - CRC32C table and algorithm from `crc32.c:9-53`.
//! - v3 protocol startup and simple-query flow from `client.c` (libpq-using upstream) but
//!   implemented directly on the protocol wire; no `libpq` dependency.

pub mod client;
pub mod control;
pub mod db;
pub mod lsn;
pub mod page;
pub mod version;
pub mod wal;
