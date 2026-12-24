//! S3 file read.
//!
//! Parity: `src/storage/s3/read.c` (`StorageReadS3`, `storageReadS3New`, `storageReadS3Open`,
//! `storageReadS3OpenAsync`, `storageReadS3`, `storageReadS3Eof`, `storageReadS3Close`).
//!
//! The deferred open, the ranged `GET`, the per-version query and the EOF handling mirror upstream.
//! The one shape the `Storage` trait cannot express is upstream's `IoRead` streaming of the
//! response body: the trait's whole-buffer [`Storage::open_read`](crate_storage::storage::Storage::open_read)
//! seam reads the range in one piece, exactly as the remote driver does.

use crate_error::Error;
use crate_io::http::header::{http_header_new, http_header_put_range};
use crate_io::http::query::{http_query_new, http_query_put};
use crate_io::http::request::{HTTP_VERB_GET, HttpRequest};
use crate_io::http::response::{HttpResponse, http_response_content};

use crate::storage::{RequestAsyncParam, StorageS3};

/// An open-for-read S3 object, upstream `StorageReadS3`.
pub struct S3Read<'a> {
    storage: &'a StorageS3,
    name: String,
    offset: u64,
    limit: Option<u64>,
    version_id: Option<String>,
    http_request: Option<HttpRequest>,
    http_response: Option<HttpResponse>,
    eof: bool,
}

impl std::fmt::Debug for S3Read<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Read")
            .field("name", &self.name)
            .field("offset", &self.offset)
            .field("limit", &self.limit)
            .field("version_id", &self.version_id)
            .finish_non_exhaustive()
    }
}

impl<'a> S3Read<'a> {
    /// Build a read object (`storageReadS3New`).
    #[must_use]
    pub fn new(
        storage: &'a StorageS3,
        name: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> Self {
        S3Read {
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

    /// Send the ranged `GET` without waiting, upstream `storageReadS3Open()`.
    ///
    /// # Errors
    /// Any credential, signing or transport error.
    pub fn open(&mut self) -> Result<bool, Error> {
        let mut header = http_header_new(None);
        http_header_put_range(&mut header, self.offset, self.limit);

        let query = self.version_id.as_ref().map(|version_id| {
            let mut query = http_query_new(None, None);
            http_query_put(&mut query, &crate::ts("versionId"), &crate::ts(version_id));
            query
        });

        self.http_request = Some(self.storage.storage_s3_request_async(
            HTTP_VERB_GET,
            &self.name,
            RequestAsyncParam {
                header: Some(&header),
                query: query.as_ref(),
                sse_c: true,
                ..RequestAsyncParam::default()
            },
        )?);

        Ok(true)
    }

    /// Wait for the response, upstream `storageReadS3OpenAsync()`.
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

        let response = StorageS3::storage_s3_response(&mut request, true, true)?;
        let ok = response.http_response_code_ok();
        self.http_response = Some(response);
        Ok(ok)
    }

    /// Read the body into `out`, upstream `storageReadS3()`.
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

    /// Has the body been fully read, upstream `storageReadS3Eof()`.
    #[must_use]
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// Close the object, upstream `storageReadS3Close()`.
    pub fn close(&mut self) {
        self.http_request = None;
        self.http_response = None;
    }
}

/// Create an S3 read object (`storageReadS3New`).
#[must_use]
pub fn storage_read_s3_new<'a>(
    storage: &'a StorageS3,
    name: &str,
    offset: u64,
    limit: Option<u64>,
    version_id: Option<&str>,
) -> S3Read<'a> {
    S3Read::new(storage, name, offset, limit, version_id)
}
