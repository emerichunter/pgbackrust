//! GCS file read.
//!
//! Parity: `src/storage/gcs/read.c` (`StorageReadGcs`, `storageReadGcsNew`, `storageReadGcsOpen`,
//! `storageReadGcsOpenAsync`, `storageReadGcs`, `storageReadGcsEof`, `storageReadGcsClose`).
//!
//! The deferred open, the ranged `GET`, the per-version query and the EOF handling mirror upstream.
//! The one shape the `Storage` trait cannot express is upstream's `IoRead` streaming of the
//! response body: the trait's whole-buffer
//! [`Storage::open_read`](crate_storage::storage::Storage::open_read) seam reads the range in one
//! piece, exactly as the S3 driver does.

use crate_error::Error;
use crate_io::http::header::{http_header_new, http_header_put_range};
use crate_io::http::query::{http_query_add, http_query_new};
use crate_io::http::request::{HTTP_VERB_GET, HttpRequest};
use crate_io::http::response::{HttpResponse, http_response_content};

use crate::storage::{RequestAsyncParam, StorageGcs};

/// An open-for-read GCS object, upstream `StorageReadGcs`.
pub struct GcsRead<'a> {
    storage: &'a StorageGcs,
    name: std::string::String,
    offset: u64,
    limit: Option<u64>,
    version_id: Option<std::string::String>,
    http_request: Option<HttpRequest>,
    http_response: Option<HttpResponse>,
    eof: bool,
}

impl std::fmt::Debug for GcsRead<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsRead")
            .field("name", &self.name)
            .field("offset", &self.offset)
            .field("limit", &self.limit)
            .field("version_id", &self.version_id)
            .finish_non_exhaustive()
    }
}

impl<'a> GcsRead<'a> {
    /// Build a read object (`storageReadGcsNew`).
    #[must_use]
    pub fn new(
        storage: &'a StorageGcs,
        name: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> Self {
        GcsRead {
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

    /// Send the ranged `GET` without waiting, upstream `storageReadGcsOpen()`.
    ///
    /// # Errors
    /// Any credential, encoding or transport error.
    pub fn open(&mut self) -> Result<bool, Error> {
        let mut query = http_query_new(None, None);
        http_query_add(&mut query, &crate::ts("alt"), &crate::ts("media"))?;

        if let Some(version_id) = &self.version_id {
            http_query_add(&mut query, &crate::ts("generation"), &crate::ts(version_id))?;
        }

        let mut header = http_header_new(None);
        http_header_put_range(&mut header, self.offset, self.limit);

        self.http_request = Some(self.storage.storage_gcs_request_async(
            HTTP_VERB_GET,
            RequestAsyncParam {
                object: Some(&self.name),
                header: Some(&header),
                query: Some(&query),
                ..RequestAsyncParam::default()
            },
        )?);

        Ok(true)
    }

    /// Wait for the response, upstream `storageReadGcsOpenAsync()`.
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

        let response = StorageGcs::storage_gcs_response(&mut request, true, false, true)?;
        let ok = response.http_response_code_ok();
        self.http_response = Some(response);
        Ok(ok)
    }

    /// Read the body into `out`, upstream `storageReadGcs()`.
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

    /// Has the body been fully read, upstream `storageReadGcsEof()`.
    #[must_use]
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// Close the object, upstream `storageReadGcsClose()`.
    pub fn close(&mut self) {
        self.http_request = None;
        self.http_response = None;
    }
}

/// Create a GCS read object (`storageReadGcsNew`).
#[must_use]
pub fn storage_read_gcs_new<'a>(
    storage: &'a StorageGcs,
    name: &str,
    offset: u64,
    limit: Option<u64>,
    version_id: Option<&str>,
) -> GcsRead<'a> {
    GcsRead::new(storage, name, offset, limit, version_id)
}
