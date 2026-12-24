//! S3 file write.
//!
//! Parity: `src/storage/s3/write.c` (`StorageWriteS3`, `storageWriteS3New`, the internal
//! `storageWriteS3Part`/`storageWriteS3PartAsync`, `storageWriteS3`, `storageWriteS3Close`).
//!
//! Small objects are uploaded in a single `PUT`. An object that reaches the part size switches to a
//! multipart upload: initiate, ordered parts, and a completion whose XML body is byte-identical to
//! libxml2's compact rendering. A failure part-way through surfaces the HTTP error, which aborts
//! the upload from the caller's perspective (the parts are never completed).

use crate_error::Error;
use crate_io::http::header::http_header_get;
use crate_io::http::query::{http_query_add, http_query_new};
use crate_io::http::request::{HTTP_VERB_POST, HttpRequest, http_request_error};
use crate_io::http::response::{http_response_content, http_response_header};
use crate_storage::write::storage_write_chunk_size;

use crate::storage::{RequestAsyncParam, RequestParam, StorageS3};
use crate::ts;
use crate::xml::XmlDocument;

/// Default split index at which the part size starts to grow (`STORAGE_S3_SPLIT_DEFAULT`, 205).
pub const STORAGE_S3_SPLIT_DEFAULT: u32 = 205;
/// Maximum split index (`STORAGE_S3_SPLIT_MAX`, 9557).
pub const STORAGE_S3_SPLIT_MAX: u32 = 9557;

/// An in-progress S3 object write, upstream `StorageWriteS3`.
pub struct S3Write<'a> {
    storage: &'a StorageS3,
    name: String,
    request: Option<HttpRequest>,
    part_size: usize,
    part_buffer: Option<PartBuffer>,
    upload_id: Option<String>,
    upload_part_list: Vec<String>,
}

impl std::fmt::Debug for S3Write<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Write")
            .field("name", &self.name)
            .field("part_size", &self.part_size)
            .field("upload_id", &self.upload_id)
            .field("upload_part_list", &self.upload_part_list)
            .finish_non_exhaustive()
    }
}

/// The multipart part accumulator.
///
/// `size` is the logical capacity (`bufSize`) and `data` holds the `bufUsed` bytes. This reproduces
/// the buffer arithmetic upstream gets from `bufResize`/`bufRemains`/`bufCatSub`/`bufUsedZero`
/// without touching the shared `ChunkBuffer` type.
struct PartBuffer {
    data: Vec<u8>,
    size: usize,
}

impl PartBuffer {
    fn new() -> Self {
        PartBuffer {
            data: Vec::new(),
            size: 0,
        }
    }

    fn used(&self) -> usize {
        self.data.len()
    }

    fn remains(&self) -> usize {
        self.size.saturating_sub(self.data.len())
    }

    /// `storageWriteChunkBufferResize(input, inputOffset, partBuffer, partSize)` with the trait's
    /// always-full input slice.
    fn resize_for(&mut self, input_size: usize, input_offset: usize, part_size_max: usize) {
        let chunk_size_required = self.used() + (input_size - input_offset);

        if chunk_size_required > self.size && self.size < part_size_max {
            let mut chunk_size = if self.size == 0 {
                input_size * 2
            } else {
                self.size * 2
            };

            if chunk_size < chunk_size_required {
                chunk_size = chunk_size_required;
            }
            if chunk_size > part_size_max {
                chunk_size = part_size_max;
            }

            self.size = chunk_size;
        }
    }
}

impl<'a> S3Write<'a> {
    /// Build a write object (`storageWriteS3New`).
    #[must_use]
    pub fn new(storage: &'a StorageS3, name: &str, part_size: usize) -> Self {
        S3Write {
            storage,
            name: name.to_string(),
            request: None,
            part_size,
            part_buffer: Some(PartBuffer::new()),
            upload_id: None,
            upload_part_list: Vec::new(),
        }
    }

    /// Wait for the outstanding part request and record its `ETag`, upstream `storageWriteS3Part()`.
    ///
    /// # Errors
    /// The transport or protocol error of the part upload.
    pub fn part(&mut self) -> Result<(), Error> {
        if let Some(mut request) = self.request.take() {
            let response = StorageS3::storage_s3_response(&mut request, false, false)?;
            let etag = http_header_get(http_response_header(&response), &ts("etag"))
                .map(|value| value.log_text())
                .unwrap_or_default();
            self.upload_part_list.push(etag);
        }
        Ok(())
    }

    /// Upload the next part asynchronously, upstream `storageWriteS3PartAsync()`.
    ///
    /// # Errors
    /// The transport or protocol error of the initiate or part request.
    pub fn part_async(&mut self) -> Result<(), Error> {
        self.part()?;

        let part_buffer = self
            .part_buffer
            .as_ref()
            .expect("part buffer exists before part upload")
            .data
            .clone();

        if self.upload_id.is_none() {
            let mut query = http_query_new(None, None);
            http_query_add(&mut query, &ts("uploads"), &ts(""))?;

            let mut response = self.storage.storage_s3_request(
                HTTP_VERB_POST,
                &self.name,
                RequestParam {
                    query: Some(&query),
                    sse_kms: true,
                    sse_c: true,
                    tag: true,
                    ..RequestParam::default()
                },
            )?;

            let body = http_response_content(&mut response)?.bytes().to_vec();
            let doc = XmlDocument::from_buffer(&body)?;
            let upload_id = doc
                .root()
                .child("UploadId", true)?
                .map(|node| node.content().log_text())
                .ok_or_else(|| {
                    Error::throw(
                        crate_error::error_type(crate_error::name::FORMAT),
                        "upload id missing",
                    )
                })?;

            self.upload_id = Some(upload_id);
            self.upload_part_list = Vec::new();
        }

        let mut query = http_query_new(None, None);
        let upload_id = self.upload_id.clone().expect("upload id set above");
        http_query_add(&mut query, &ts("uploadId"), &ts(&upload_id))?;
        http_query_add(
            &mut query,
            &ts("partNumber"),
            &ts(&format!("{}", self.upload_part_list.len() + 1)),
        )?;

        self.request = Some(self.storage.storage_s3_request_async(
            StorageS3::VERB_PUT,
            &self.name,
            RequestAsyncParam {
                query: Some(&query),
                content: Some(&part_buffer),
                sse_c: true,
                ..RequestAsyncParam::default()
            },
        )?);

        Ok(())
    }

    /// Write a buffer, buffering into parts, upstream `storageWriteS3()`.
    ///
    /// # Errors
    /// The transport or protocol error of any part upload triggered by the write.
    pub fn write(&mut self, buffer: &[u8]) -> Result<(), Error> {
        let mut bytes_total = 0;

        loop {
            {
                let part_buffer = self.part_buffer.as_mut().expect("write after close");
                part_buffer.resize_for(buffer.len(), bytes_total, self.part_size);

                let bytes_next = part_buffer.remains().min(buffer.len() - bytes_total);
                part_buffer
                    .data
                    .extend_from_slice(&buffer[bytes_total..bytes_total + bytes_next]);
                bytes_total += bytes_next;
            }

            let used = self
                .part_buffer
                .as_ref()
                .expect("part buffer exists")
                .used();
            if used == self.part_size {
                self.part_async()?;
                self.part_buffer
                    .as_mut()
                    .expect("part buffer exists")
                    .data
                    .clear();

                self.part_size = storage_write_chunk_size(
                    self.part_size,
                    STORAGE_S3_SPLIT_DEFAULT,
                    STORAGE_S3_SPLIT_MAX,
                    self.upload_part_list.len() as u32,
                );
            }

            if bytes_total == buffer.len() {
                break;
            }
        }

        Ok(())
    }

    /// Finish the upload, upstream `storageWriteS3Close()`.
    ///
    /// # Errors
    /// The transport or protocol error of the completion request, or a `protocol` error when a
    /// success response carries no `ETag`.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.part_buffer.is_none() {
            return Ok(());
        }

        if self.upload_id.is_some() {
            let buffer_used = self
                .part_buffer
                .as_ref()
                .expect("part buffer exists")
                .used();
            if buffer_used > 0 {
                self.part_async()?;
            }
            self.part()?;

            let mut part_list = XmlDocument::new("CompleteMultipartUpload");
            for (part_idx, etag) in self.upload_part_list.iter().enumerate() {
                let part = part_list.root_mut().add("Part");
                part.add("PartNumber")
                    .set_content(&format!("{}", part_idx + 1));
                part.add("ETag").set_content(etag);
            }

            let mut query = http_query_new(None, None);
            let upload_id = self.upload_id.clone().expect("upload id set");
            http_query_add(&mut query, &ts("uploadId"), &ts(&upload_id))?;

            let content = part_list.to_buffer();
            let mut request = self.storage.storage_s3_request_async(
                HTTP_VERB_POST,
                &self.name,
                RequestAsyncParam {
                    query: Some(&query),
                    content: Some(&content),
                    ..RequestAsyncParam::default()
                },
            )?;
            let mut response = StorageS3::storage_s3_response(&mut request, false, false)?;

            let body = http_response_content(&mut response)?.bytes().to_vec();
            let doc = XmlDocument::from_buffer(&body)?;
            if doc.root().child("ETag", false)?.is_none() {
                return Err(http_request_error(&request, &mut response));
            }
        } else {
            let part_buffer = self
                .part_buffer
                .as_ref()
                .expect("part buffer exists")
                .data
                .clone();
            self.storage.storage_s3_request(
                StorageS3::VERB_PUT,
                &self.name,
                RequestParam {
                    content: Some(&part_buffer),
                    sse_kms: true,
                    sse_c: true,
                    tag: true,
                    ..RequestParam::default()
                },
            )?;
        }

        self.part_buffer = None;
        Ok(())
    }
}

/// Create an S3 write object (`storageWriteS3New`).
#[must_use]
pub fn storage_write_s3_new<'a>(
    storage: &'a StorageS3,
    name: &str,
    part_size: usize,
) -> S3Write<'a> {
    S3Write::new(storage, name, part_size)
}
