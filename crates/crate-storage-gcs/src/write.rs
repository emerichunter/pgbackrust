//! GCS file write.
//!
//! Parity: `src/storage/gcs/write.c` (`StorageWriteGcs`, `storageWriteGcsNew`, the internal
//! `storageWriteGcsBlock`/`storageWriteGcsBlockAsync`, `storageWriteGcsVerify`, `storageWriteGcs`
//! and `storageWriteGcsClose`).
//!
//! A small object is uploaded in a single `POST` with `uploadType=media`. An object that reaches the
//! chunk size switches to a resumable upload: initiate, ordered ranged chunks, and a final chunk
//! whose `Content-Range` total marks completion. The final response's `md5Hash` and `size` are
//! verified against the bytes sent.

use crate_crypto::{CryptoHash, HASH_TYPE_MD5};
use crate_error::name::FORMAT;
use crate_error::{Error, error_type};
use crate_io::http::header::{http_header_add, http_header_get, http_header_new};
use crate_io::http::query::{http_query_add, http_query_new};
use crate_io::http::request::{HTTP_VERB_POST, HttpRequest};
use crate_io::http::response::{HttpResponse, http_response_content, http_response_header};
use crate_storage::write::storage_write_chunk_size;
use crate_types::variant::var_kv;

use crate::common::{base64_decode, hex_encode, json_to_variant_checked};
use crate::storage::{RequestAsyncParam, RequestParam, StorageGcs};

/// Default split index at which the chunk size starts to grow (`STORAGE_GCS_SPLIT_DEFAULT`, 257).
pub const STORAGE_GCS_SPLIT_DEFAULT: u32 = 257;
/// Maximum split index (`STORAGE_GCS_SPLIT_MAX`, 9505).
pub const STORAGE_GCS_SPLIT_MAX: u32 = 9505;

/// A growable chunk buffer with the `bufUsed`/`bufSize`/`bufResize` semantics upstream gets from the
/// `Buffer` type. The shared `crate_storage::write::ChunkBuffer` keeps its bytes private, so the
/// write object owns this small stand-in to reproduce `storageWriteChunkBufferResize()`.
#[derive(Debug, Default)]
struct ChunkBuf {
    data: Vec<u8>,
    size: usize,
}

impl ChunkBuf {
    fn new(size: usize) -> Self {
        ChunkBuf {
            data: Vec::new(),
            size,
        }
    }

    fn used(&self) -> usize {
        self.data.len()
    }

    fn remains(&self) -> usize {
        self.size.saturating_sub(self.data.len())
    }

    fn resize(&mut self, size: usize) {
        if self.size != size {
            self.size = size;
            if self.data.len() > size {
                self.data.truncate(size);
            }
        }
    }

    /// `storageWriteChunkBufferResize(input, inputOffset, chunk, chunkSizeMax)` for an input that is
    /// always full (the trait hands the whole object over in one buffer).
    fn resize_for(&mut self, input_size: usize, input_offset: usize, chunk_size_max: usize) {
        let chunk_size_required = self.used() + (input_size - input_offset);

        if chunk_size_required > self.size && self.size < chunk_size_max {
            let mut chunk_size = if self.size == 0 {
                input_size * 2
            } else {
                self.size * 2
            };

            if chunk_size < chunk_size_required {
                chunk_size = chunk_size_required;
            }
            if chunk_size > chunk_size_max {
                chunk_size = chunk_size_max;
            }

            self.resize(chunk_size);
        }
    }
}

/// An in-progress GCS object write, upstream `StorageWriteGcs`.
pub struct GcsWrite<'a> {
    storage: &'a StorageGcs,
    name: std::string::String,
    request: Option<HttpRequest>,
    chunk_size: usize,
    chunk_total: u32,
    tag: bool,
    chunk_buffer: Option<ChunkBuf>,
    upload_id: Option<std::string::String>,
    upload_total: u64,
    md5hash: CryptoHash,
}

impl std::fmt::Debug for GcsWrite<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsWrite")
            .field("name", &self.name)
            .field("chunk_size", &self.chunk_size)
            .field("chunk_total", &self.chunk_total)
            .field("tag", &self.tag)
            .field("upload_id", &self.upload_id)
            .field("upload_total", &self.upload_total)
            .finish_non_exhaustive()
    }
}

impl<'a> GcsWrite<'a> {
    /// Build a write object (`storageWriteGcsNew`).
    #[must_use]
    pub fn new(storage: &'a StorageGcs, name: &str, chunk_size: usize, tag: bool) -> Self {
        GcsWrite {
            storage,
            name: name.to_string(),
            request: None,
            chunk_size,
            chunk_total: 0,
            tag,
            chunk_buffer: Some(ChunkBuf::new(0)),
            upload_id: None,
            upload_total: 0,
            md5hash: CryptoHash::new(HASH_TYPE_MD5).expect("md5 is a valid hash type"),
        }
    }

    /// The object name without its leading `/`.
    fn object_name(&self) -> &str {
        self.name.strip_prefix('/').unwrap_or(&self.name)
    }

    /// Verify the uploaded object's md5 and size, upstream `storageWriteGcsVerify()`.
    fn verify(&mut self, response: &mut HttpResponse) -> Result<(), Error> {
        let body = String::from_utf8_lossy(http_response_content(response)?.bytes()).into_owned();
        let content = json_to_variant_checked(&body)?
            .ok_or_else(|| Error::throw(error_type(FORMAT), "upload response must be an object"))?;
        let content = var_kv(&content);

        // Check the md5 hash.
        let md5_base64 = content
            .get(&crate::ts("md5Hash"))
            .map(crate_types::String::log_text)
            .ok_or_else(|| Error::throw(error_type(FORMAT), "MD5 missing"))?;

        let md5_actual = base64_decode(&md5_base64)?;
        let md5_expected = self.md5hash.result().bytes().to_vec();

        if md5_actual != md5_expected {
            return Err(Error::throw(
                error_type(FORMAT),
                format!(
                    "expected md5 '{}' for '{}' but actual is '{}'",
                    hex_encode(&md5_expected),
                    self.name,
                    hex_encode(&md5_actual)
                ),
            ));
        }

        // Check the size when available.
        if let Some(size_str) = content
            .get(&crate::ts("size"))
            .map(crate_types::String::log_text)
        {
            let size = crate_types::cvt_z_to_uint64(size_str.as_bytes());

            if size != self.upload_total {
                return Err(Error::throw(
                    error_type(FORMAT),
                    format!(
                        "expected size {size} for '{}' but actual is {}",
                        self.name, self.upload_total
                    ),
                ));
            }
        }

        Ok(())
    }

    /// Wait for the outstanding chunk request and verify on completion, upstream
    /// `storageWriteGcsBlock()`.
    ///
    /// # Errors
    /// The transport or protocol error of the chunk upload.
    pub fn block(&mut self, done: bool) -> Result<(), Error> {
        if let Some(mut request) = self.request.take() {
            let mut response = StorageGcs::storage_gcs_response(&mut request, false, !done, false)?;

            if done {
                self.verify(&mut response)?;
            }
        }

        Ok(())
    }

    /// Upload the next chunk asynchronously, upstream `storageWriteGcsBlockAsync()`.
    ///
    /// # Errors
    /// The transport or protocol error of the initiate or chunk request.
    pub fn block_async(&mut self, done: bool) -> Result<(), Error> {
        assert!(
            self.chunk_buffer.is_some(),
            "assertion 'chunkBuffer != NULL' failed"
        );

        // Complete the prior async request, if any.
        self.block(false)?;

        // Build the query.
        let mut query = http_query_new(None, None);
        http_query_add(
            &mut query,
            &crate::ts("name"),
            &crate::ts(self.object_name()),
        )?;
        http_query_add(
            &mut query,
            &crate::ts("uploadType"),
            &crate::ts("resumable"),
        )?;

        // Get the upload id.
        if self.upload_id.is_none() {
            let response = self.storage.storage_gcs_request(
                HTTP_VERB_POST,
                RequestParam {
                    upload: true,
                    tag: self.tag,
                    kms: true,
                    query: Some(&query),
                    ..RequestParam::default()
                },
            )?;

            let upload_id = http_header_get(
                http_response_header(&response),
                &crate::ts("x-guploader-uploadid"),
            )
            .map(|value| value.log_text());

            self.upload_id = Some(
                upload_id.ok_or_else(|| Error::throw(error_type(FORMAT), "upload id missing"))?,
            );
        }

        // Add data to the md5 hash.
        let chunk_data = self
            .chunk_buffer
            .as_ref()
            .expect("chunk buffer exists")
            .data
            .clone();
        if !chunk_data.is_empty() {
            self.md5hash.update(&chunk_data);
        }

        let used = chunk_data.len();
        let range = if used == 0 {
            "*".to_string()
        } else {
            format!(
                "{}-{}",
                self.upload_total,
                self.upload_total + used as u64 - 1
            )
        };
        let total = if done {
            format!("{}", self.upload_total + used as u64)
        } else {
            "*".to_string()
        };

        let mut header = http_header_new(None);
        http_header_add(
            &mut header,
            &crate::ts("content-range"),
            &crate::ts(&format!("bytes {range}/{total}")),
        );

        let upload_id = self.upload_id.clone().expect("upload id set above");
        http_query_add(&mut query, &crate::ts("upload_id"), &crate::ts(&upload_id))?;

        // Add the fields needed to verify the upload.
        if done {
            http_query_add(&mut query, &crate::ts("fields"), &crate::ts("md5Hash,size"))?;
        }

        self.request = Some(self.storage.storage_gcs_request_async(
            StorageGcs::VERB_PUT,
            RequestAsyncParam {
                upload: true,
                no_auth: true,
                header: Some(&header),
                query: Some(&query),
                content: Some(&chunk_data),
                ..RequestAsyncParam::default()
            },
        )?);

        self.upload_total += used as u64;

        Ok(())
    }

    /// Write a buffer, buffering into chunks, upstream `storageWriteGcs()`.
    ///
    /// # Errors
    /// The transport or protocol error of any chunk upload triggered by the write.
    pub fn write(&mut self, buffer: &[u8]) -> Result<(), Error> {
        let mut bytes_total = 0;

        loop {
            {
                let chunk = self.chunk_buffer.as_mut().expect("write after close");
                chunk.resize_for(buffer.len(), bytes_total, self.chunk_size);

                let remains = chunk.remains();
                let remaining_input = buffer.len() - bytes_total;
                let bytes_next = if remains > remaining_input {
                    remaining_input
                } else {
                    remains
                };

                chunk
                    .data
                    .extend_from_slice(&buffer[bytes_total..bytes_total + bytes_next]);
                bytes_total += bytes_next;
            }

            let used = self
                .chunk_buffer
                .as_ref()
                .expect("chunk buffer exists")
                .used();

            if used == self.chunk_size {
                self.block_async(false)?;
                self.chunk_buffer
                    .as_mut()
                    .expect("chunk buffer exists")
                    .data
                    .clear();

                self.chunk_total += 1;
                self.chunk_size = storage_write_chunk_size(
                    self.chunk_size,
                    STORAGE_GCS_SPLIT_DEFAULT,
                    STORAGE_GCS_SPLIT_MAX,
                    self.chunk_total,
                );
            }

            if bytes_total == buffer.len() {
                break;
            }
        }

        Ok(())
    }

    /// Finish the upload, upstream `storageWriteGcsClose()`.
    ///
    /// # Errors
    /// The transport or protocol error of the completion request, or a `format` error when the
    /// md5/size check fails.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.chunk_buffer.is_none() {
            return Ok(());
        }

        // If a resumable upload was started then finish that way.
        if self.upload_id.is_some() || self.tag {
            self.block_async(true)?;
            self.block(true)?;
        } else {
            // Else upload all the data in a single chunk.
            let chunk_data = self
                .chunk_buffer
                .as_ref()
                .expect("chunk buffer exists")
                .data
                .clone();
            if !chunk_data.is_empty() {
                self.md5hash.update(&chunk_data);
            }

            let mut query = http_query_new(None, None);
            http_query_add(
                &mut query,
                &crate::ts("name"),
                &crate::ts(self.object_name()),
            )?;
            http_query_add(&mut query, &crate::ts("uploadType"), &crate::ts("media"))?;
            http_query_add(&mut query, &crate::ts("fields"), &crate::ts("md5Hash,size"))?;

            self.upload_total = chunk_data.len() as u64;

            let mut response = self.storage.storage_gcs_request(
                HTTP_VERB_POST,
                RequestParam {
                    upload: true,
                    kms: true,
                    query: Some(&query),
                    content: Some(&chunk_data),
                    ..RequestParam::default()
                },
            )?;

            self.verify(&mut response)?;
        }

        self.chunk_buffer = None;
        Ok(())
    }
}

/// Create a GCS write object (`storageWriteGcsNew`).
#[must_use]
pub fn storage_write_gcs_new<'a>(
    storage: &'a StorageGcs,
    name: &str,
    chunk_size: usize,
    tag: bool,
) -> GcsWrite<'a> {
    GcsWrite::new(storage, name, chunk_size, tag)
}
