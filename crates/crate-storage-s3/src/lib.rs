#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! PgBackRust port of pgBackRest `src/storage/s3` — the S3 storage driver.
//!
//! This crate reproduces the upstream S3 driver without an SDK: it signs its own
//! `AWS4-HMAC-SHA256` requests, speaks the crate's HTTP/1.1 client, and maps a failed request
//! through `httpRequestError()` so the error text is byte-identical to the reference binary.
//!
//! | module | upstream source |
//! | --- | --- |
//! | [`storage`] | `src/storage/s3/storage.c` — driver, signing, request/response, list/info/remove |
//! | [`read`] | `src/storage/s3/read.c` — `storageReadS3New` |
//! | [`write`] | `src/storage/s3/write.c` — `storageWriteS3New` and multipart upload |
//! | [`helper`] | `src/storage/s3/helper.c` — `storageS3Helper` |
//! | [`xml`] | the `src/common/type/xml.c` subset the driver uses |
//! | [`common`] | hashing/encoding/time helpers shared by the modules |
//!
//! # Dependencies
//!
//! `crate-io` (HTTP/TLS/socket), `crate-crypto` (HMAC-SHA256/SHA-256/MD5), `crate-storage` (the
//! `Storage` trait), `crate-config` (the `repo-s3-*` options) and `crate-system` (`regExpPrefix`,
//! `execOne`). No SDK and no HTTP crate, matching AGENTS.md section 3 and R8.
//!
//! # Named gaps (see `docs/FEATURE_PARITY.md`)
//!
//! - The read operation issues one ranged `GET` and materialises the body; upstream streams it
//!   through the `IoRead` interface. The `Storage` trait's whole-buffer `open_read` is the seam, as
//!   it is for the remote driver.
//! - `repo-storage-tag`, `repo-s3-kms-context` and the credential-process command come from config
//!   list/key-value accessors that are still stubs, so the helper passes empty values; the driver
//!   itself takes the fully-resolved pairs.

pub mod common;
pub mod helper;
pub mod read;
pub mod storage;
pub mod write;
pub mod xml;

pub use helper::storage_s3_helper;
pub use read::{S3Read, storage_read_s3_new};
pub use storage::{
    RequestAsyncParam, RequestParam, S3KeyType, S3NewParam, S3UriStyle, STORAGE_S3_TYPE, StorageS3,
    header_redact_list, storage_s3_new,
};
pub use write::{S3Write, storage_write_s3_new};

/// Convert a `&str` to the workspace's [`crate_types::String`], the type the HTTP layer uses.
#[must_use]
pub(crate) fn ts(text: &str) -> crate_types::String {
    crate_types::String::from_str(text)
}
