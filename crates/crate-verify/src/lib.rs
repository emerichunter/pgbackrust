//! PgBackRust port of pgBackRest `src/command/verify/` — the repository integrity command.
//!
//! `verify` walks every backup set, manifest and archive file in a repository, checks each file's
//! existence, size and checksum, checks the cross-references between a differential/incremental
//! backup and the backups it references, and checks the archive against the WAL range a backup
//! needs to be consistent. It then reports what is missing or corrupt and selects an exit code:
//! a repository that fails verification is a `command` error, a repository that cannot be read at
//! all (no usable `backup.info`/`archive.info`) is reported the same way, while the individual
//! findings are logged with upstream's messages and counts.
//!
//! # Modules
//! - [`file`] — the per-file check (`verifyFile`, `src/command/verify/file.c`).
//! - [`protocol`] — the worker wrapper (`verifyFileProtocol`, `src/command/verify/protocol.c`).
//! - [`verify`] — the command itself (`cmdVerify`, `src/command/verify/verify.c`).
//!
//! # Slice boundary
//! This round ports the command and its file-checking half for a local repository: the info and
//! manifest loads, the per-file checksum/size check, the prior-backup cross-reference check and
//! the archive/WAL check, driven through the parallel executor with the `vf-f` worker. Remote
//! repositories, the `--output=json` document and the archive-vs-backup WAL reconciliation the
//! upstream source marks with `???` are later slices.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod file;
pub mod protocol;
mod repo;
pub mod verify;

pub use file::{VerifyFileParam, VerifyResult, verify_file};
pub use protocol::verify_file_protocol;
pub use verify::{cmd_verify, verify_process};
