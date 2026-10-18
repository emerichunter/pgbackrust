#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(clippy::ok_expect)]
#![allow(clippy::manual_flatten)]

//! PgBackRust port of pgBackRest `src/storage` — storage interface, helpers and POSIX backend.
//!
//! This crate reproduces the behavior of the upstream C modules:
//!
//! | module | upstream source |
//! | --- | --- |
//! | [`storage`] | `src/storage/storage.intern.h`, `src/storage/storage.h` |
//! | [`helper`] | `src/storage/helper.c` |
//! | [`posix`] | `src/storage/posix/storage.c`, `posix/read.c`, `posix/write.c` |
//!
//! # Dependencies
//!
//! `crate-error` and `crate-types` only. No external crates (AGENTS.md R8).
//!
//! # Design
//!
//! The [`Storage`] trait defines the interface every storage driver must implement.
//! The [`PosixStorage`] struct in [`posix`] is the local-filesystem backend over `std::fs`.
//! Helpers in [`helper`] provide convenience constructors matching `helper.c`.
//!
//! # Known gaps vs upstream
//!
//! - **File mode bits.** Rust `std::fs::Permissions` does not expose raw POSIX mode bits.
//!   `StorageInfo.mode` is approximated from `Permissions.readonly()` and will not match upstream
//!   byte-for-byte (e.g. `0640` vs `0600`).
//! - **User/group names and IDs.** `std::fs::Metadata` does not expose `st_uid`/`st_gid`.
//!   `user_id`, `group_id`, `user`, `group` are set to `0`/`None`.
//! - **`chown` on write.** Not implemented. The `user`/`group` write options are accepted but
//!   ignored. Upstream uses `chown()` at `src/storage/posix/write.c:144-146`.
//! - **`utime` on close.** Not implemented. `time_modified` is accepted but ignored.
//! - **Path fsync.** `sync_dir()` is a no-op. Upstream opens dir fd and calls `fsync()`.
//! - **Hard links.** Not implemented (std has no portable link API).
//! - **Syscall errno.** Errno constants use raw numbers (ENOENT=2, EEXIST=17) since libc crate
//!   is not available.

pub mod helper;
pub mod posix;
pub mod storage;
