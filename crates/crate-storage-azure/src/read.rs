//! Azure file read.
//!
//! Parity: `src/storage/azure/read.c` (`StorageReadAzure`, `storageReadAzureNew`,
//! `storageReadAzureOpen`, `storageReadAzureOpenAsync`, `storageReadAzure`, `storageReadAzureEof`,
//! `storageReadAzureClose`).
//!
//! The deferred open, the ranged `GET`, the per-version query and the EOF handling mirror upstream.
//! The one shape the `Storage` trait cannot express is upstream's `IoRead` streaming of the
//! response body: the trait's whole-buffer [`Storage::open_read`](crate_storage::storage::Storage::open_read)
//! seam reads the range in one piece, exactly as the s3 and gcs drivers do.

use crate_error::Error;
use crate_io::http::header::{http_header_new, http_header_put_range};
use crate_io::http::query::{http_query_new, http_query_put};
use crate_io::http::request::{HTTP_VERB_GET, HttpRequest};
use crate_io::http::response::{HttpResponse, http_response_content};

use crate::storage::{RequestAsyncParam, StorageAzure};

/// An open-for-read Azure object, upstream `StorageReadAzure`.
pub struct AzureRead<'a> {
    storage: &'a StorageAzure,
    name: std::string::String,
    offset: u64,
    limit: Option<u64>,
    version_id: Option<std::string::String>,
    http_request: Option<HttpRequest>,
    http_response: Option<HttpResponse>,
    eof: bool,
}

impl std::fmt::Debug for AzureRead<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureRead")
            .field("name", &self.name)
            .field("offset", &self.offset)
            .field("limit", &self.limit)
            .field("version_id", &self.version_id)
            .finish_non_exhaustive()
    }
}

impl<'a> AzureRead<'a> {
    /// Build a read object (`storageReadAzureNew`).
    #[must_use]
    pub fn new(
        storage: &'a StorageAzure,
        name: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> Self {
        AzureRead {
            storage,
            name: name.to_string(),
            offset,
            limit,
            version_id: version_id.map(str::to_string),
            http_request: None,
            http_response: None,
            eof: false,
        }
    }

    /// Send the ranged `GET` without waiting, upstream `storageReadAzureOpen()`.
    ///
    /// # Errors
    /// Any authentication or transport error.
    pub fn open(&mut self) -> Result<bool, Error> {
        let mut header = http_header_new(None);
        http_header_put_range(&mut header, self.offset, self.limit);

        let query = self.version_id.as_ref().map(|version_id| {
            let mut query = http_query_new(None, None);
            http_query_put(&mut query, &crate::ts("versionid"), &crate::ts(version_id));
            query
        });

        self.http_request = Some(self.storage.storage_azure_request_async(
            HTTP_VERB_GET,
            RequestAsyncParam {
                path: Some(&self.name),
                header: Some(&header),
                query: query.as_ref(),
                ..RequestAsyncParam::default()
            },
        )?);

        Ok(true)
    }

    /// Wait for the response, upstream `storageReadAzureOpenAsync()`.
    ///
    /// Returns `false` when the file is missing.
    ///
    /// # Errors
    /// A transport error, or a `protocol` error for a non-OK, non-404 response.
    pub fn open_async(&mut self) -> Result<bool, Error> {
        let mut request = self.http_request.take().ok_or_else(|| {
            Error::throw(
                crate_error::error_type(crate_error::name::ASSERT),
                "read request not sent",
            )
        })?;

        let response = StorageAzure::storage_azure_response(&mut request, true, true)?;
        let ok = response.http_response_code_ok();
        self.http_response = Some(response);
        Ok(ok)
    }

    /// Read the body into `out`, upstream `storageReadAzure()`.
    ///
    /// # Errors
    /// A transport error while reading the response body.
    pub fn read_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        if self.eof {
            return Ok(0);
        }

        let response = self.http_response.as_mut().ok_or_else(|| {
            Error::throw(
                crate_error::error_type(crate_error::name::ASSERT),
                "read called before open",
            )
        })?;

        let content = http_response_content(response)?;
        out.extend_from_slice(content.bytes());
        let read = content.used();
        self.eof = true;
        Ok(read)
    }

    /// Has the body been fully read, upstream `storageReadAzureEof()`.
    #[must_use]
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// Close the object, upstream `storageReadAzureClose()`.
    pub fn close(&mut self) {
        self.http_request = None;
        self.http_response = None;
    }
}

/// Create an Azure read object (`storageReadAzureNew`).
#[must_use]
pub fn storage_read_azure_new<'a>(
    storage: &'a StorageAzure,
    name: &str,
    offset: u64,
    limit: Option<u64>,
    version_id: Option<&str>,
) -> AzureRead<'a> {
    AzureRead::new(storage, name, offset, limit, version_id)
}
