#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! PgBackRust port of pgBackRest `src/storage/gcs` — the Google Cloud Storage driver.
//!
//! This crate reproduces the upstream GCS driver without an SDK: it builds the GCS JSON API
//! requests itself, signs its own service-account JWT (`RS256`), speaks the crate's HTTP/1.1
//! client, and maps a failed request through `httpRequestError()` so the error text is
//! byte-identical to the reference binary.
//!
//! | module | upstream source |
//! | --- | --- |
//! | [`storage`] | `src/storage/gcs/storage.c` — driver, auth flows, request/response, list/info/remove |
//! | [`read`] | `src/storage/gcs/read.c` — `storageReadGcsNew` |
//! | [`write`] | `src/storage/gcs/write.c` — `storageWriteGcsNew` and the resumable upload |
//! | [`helper`] | `src/storage/gcs/helper.c` — `storageGcsHelper` |
//! | [`common`] | encoding/hashing/time helpers shared by the modules |
//!
//! # Dependencies
//!
//! `crate-io` (HTTP/TLS/socket), `crate-crypto` (MD5), `crate-storage` (the `Storage` trait),
//! `crate-config` (the `repo-gcs-*` options), `crate-system` (`epochFromParts`, `regExpPrefix`) and
//! `openssl` (RS256 signing, the same stack the workspace already uses for TLS). No SDK, no HTTP
//! crate, matching AGENTS.md section 3 and R8.
//!
//! # Named gaps (see `docs/FEATURE_PARITY.md`)
//!
//! - The read operation issues one ranged `GET` and materialises the body; upstream streams it
//!   through the `IoRead` interface. The `Storage` trait's whole-buffer `open_read` is the seam, as
//!   it is for the S3 driver.
//! - `repo-storage-tag` comes from a config list/key-value accessor that is still a stub, so the
//!   helper passes empty tag pairs; the driver itself takes the fully-resolved pairs.

pub mod common;
pub mod helper;
pub mod read;
pub mod storage;
pub mod write;

pub use helper::storage_gcs_helper;
pub use read::{GcsRead, storage_read_gcs_new};
pub use storage::{
    GcsKeyType, GcsNewParam, RequestAsyncParam, RequestParam, STORAGE_GCS_TYPE, StorageGcs,
    StorageGcsRequestPart, header_redact_list, query_redact_list, storage_gcs_new,
};
pub use write::{GcsWrite, storage_write_gcs_new};

/// Convert a `&str` to the workspace's [`crate_types::String`], the type the HTTP layer uses.
#[must_use]
pub(crate) fn ts(text: &str) -> crate_types::String {
    crate_types::String::from_str(text)
}
