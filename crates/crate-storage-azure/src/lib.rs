#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! PgBackRust port of pgBackRest `src/storage/azure` — the Azure Blob storage driver.
//!
//! This crate reproduces the upstream Azure driver without an SDK: it signs its own `SharedKey`
//! requests (HMAC-SHA256 over the canonicalized string to sign), speaks the crate's HTTP/1.1
//! client, and maps a failed request through `httpRequestError()` so the error text — request dump,
//! redacted headers and XML body — is byte-identical to the reference binary.
//!
//! | module | upstream source |
//! | --- | --- |
//! | [`storage`] | `src/storage/azure/storage.c` — driver, auth, request/response, list/info/remove |
//! | [`read`] | `src/storage/azure/read.c` — `storageReadAzureNew` |
//! | [`write`] | `src/storage/azure/write.c` — `storageWriteAzureNew` and block upload |
//! | [`helper`] | `src/storage/azure/helper.c` — `storageAzureHelper` |
//! | [`xml`] | the `src/common/type/xml.c` subset the driver uses |
//! | [`common`] | hashing/encoding helpers shared by the modules |
//!
//! # Dependencies
//!
//! `crate-io` (HTTP/TLS/socket), `crate-crypto` (HMAC-SHA256/MD5), `crate-storage` (the `Storage`
//! trait), `crate-config` (the `repo-azure-*` options) and `crate-system` (`regExpPrefix`). No SDK,
//! no HTTP crate and no async runtime, matching AGENTS.md section 3 and R8.
//!
//! # Named gaps (see `docs/FEATURE_PARITY.md`)
//!
//! - The read operation issues one ranged `GET` and materialises the body; upstream streams it
//!   through the `IoRead` interface. The `Storage` trait's whole-buffer `open_read` is the seam, as
//!   it is for the s3 and gcs drivers.
//! - `repo-storage-tag` comes from a config list/key-value accessor that is still a stub, so the
//!   helper passes empty tag pairs; the driver itself takes the fully-resolved pairs.
//! - The `azure.rm`/`azure.rm.batch`/`azure.rm.batch.part`/`azure.rm.batch.retry` statistics are not
//!   wired to a stats sink; the storage behaviour that increments them is reproduced.

pub mod common;
pub mod helper;
pub mod read;
pub mod storage;
pub mod write;
pub mod xml;

pub use helper::storage_azure_helper;
pub use read::{AzureRead, storage_read_azure_new};
pub use storage::{
    AzureKeyType, AzureNewParam, AzureUriStyle, RequestAsyncParam, RequestParam,
    STORAGE_AZURE_TYPE, StorageAzure, StorageAzureRequestPart, header_redact_list,
    query_redact_list, storage_azure_new,
};
pub use write::{AzureWrite, storage_write_azure_new};

/// Convert a `&str` to the workspace's [`crate_types::String`], the type the HTTP layer uses.
#[must_use]
pub(crate) fn ts(text: &str) -> crate_types::String {
    crate_types::String::from_str(text)
}
