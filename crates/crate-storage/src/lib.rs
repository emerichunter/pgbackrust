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
//! | [`versioned`] | `src/storage/storage.c` (target-time reads), `src/storage/readMulti.c` |
//! | [`write`] | `src/storage/write.c`, `src/storage/posix/write.c` |
//! | [`helper`] | `src/storage/helper.c` |
//! | [`posix`] | `src/storage/posix/storage.c`, `posix/read.c`, `posix/write.c` |
//! | [`remote`] | `src/storage/remote/storage.c`, `remote/protocol.c`, `remote/read.c`, `readMulti.c`, `write.c` |
//! | [`sftp`] | `src/storage/sftp/storage.c`, `read.c`, `write.c`, `helper.c` |
//!
//! # Dependencies
//!
//! `crate-error` and `crate-types`, plus `ssh2` for the [`sftp`] driver (AGENTS.md R8 approved
//! exception: it is the Rust binding for the same libssh2 upstream links — see [`sftp`]).
//!
//! # Design
//!
//! The [`Storage`] trait defines the interface every storage driver must implement.
//! The [`PosixStorage`] struct in [`posix`] is the local-filesystem backend over `std::fs`.
//! Helpers in [`helper`] provide convenience constructors matching `helper.c`.
//! The [`sftp`] driver is a libssh2 client through the `ssh2` crate, exactly as
//! `src/storage/sftp/storage.c` is; see [`sftp`] for the transport design and limitations.
//!
//! # Known gaps vs upstream
//!
//! - **File mode bits (read direction).** Rust `std::fs::Permissions` does not expose raw POSIX
//!   mode bits, so [`storage::StorageInfo::mode`] from `info()`/`info_list()` is approximated
//!   from `Permissions.readonly()` and will not match upstream byte-for-byte (e.g. `0640` vs
//!   `0600`). The **write** direction is unaffected: files and directories are created with the
//!   exact upstream mode (`storagePosixNew`/`storageWritePosixNew`).
//! - **User/group names and IDs.** `std::fs::Metadata` does not expose `st_uid`/`st_gid`.
//!   `user_id`, `group_id`, `user`, `group` are set to `0`/`None`.
//! - **`chown` on write.** Not implemented. The `user`/`group` write options are accepted but
//!   ignored. Upstream uses `chown()` at `src/storage/posix/write.c:144-146`.
//! - **Hard links.** Implemented over `std::fs::hard_link`; a storage that does not carry the
//!   `HardLink` feature (the CIFS driver) reports it off through
//!   [`storage::Storage::storage_feature`] and refuses the operation. Symlinks and hard links are
//!   separate features, as upstream defines them.
//! - **Syscall errno.** Errno constants use raw numbers (ENOENT=2, EEXIST=17, EXDEV=18,
//!   EISDIR=21, EPERM=1) since the libc crate is not available.

pub mod cifs;
pub mod helper;
pub mod iterator;
pub mod posix;
pub mod read_multi;
pub mod remote;
pub mod sftp;
pub mod storage;
pub mod versioned;
pub mod write;

/// Shared lock for unit tests that publish to the process-wide config (`cfg_init`). The POSIX
/// family tests (`cifs`, `sftp`) live in one test binary, so without a common lock a parallel
/// `cfg_init` in one test would be observed by another.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Mutex;

    /// Serialises every test that calls `cfg_init`.
    pub(crate) static CONFIG_TEST_LOCK: Mutex<()> = Mutex::new(());
}
