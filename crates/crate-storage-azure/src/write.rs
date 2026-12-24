//! Azure file write.
//!
//! Parity: `src/storage/azure/write.c` (`StorageWriteAzure`, `storageWriteAzureNew`, the internal
//! `storageWriteAzureBlock`/`storageWriteAzureBlockAsync`, `storageWriteAzure` and
//! `storageWriteAzureClose`).
//!
//! A small object is uploaded in a single `PUT` with `x-ms-blob-type: BlockBlob`. An object that
//! reaches the block size switches to a chunked block upload: each block is a `PUT` with
//! `comp=block&blockid=...`, and completion is a `PUT` with `comp=blocklist` whose XML body lists
//! the uncommitted block ids in order.

use crate_error::Error;
use crate_io::http::header::{http_header_add, http_header_new};
use crate_io::http::query::{http_query_add, http_query_new};
use crate_io::http::request::HttpRequest;
use crate_storage::write::storage_write_chunk_size;

use crate::storage::{RequestAsyncParam, RequestParam, StorageAzure};
use crate::xml::XmlDocument;

/// Default split index at which the block size starts to grow (`STORAGE_AZURE_SPLIT_DEFAULT`, 257).
pub const STORAGE_AZURE_SPLIT_DEFAULT: u32 = 257;
/// Maximum split index (`STORAGE_AZURE_SPLIT_MAX`, 9505).
pub const STORAGE_AZURE_SPLIT_MAX: u32 = 9505;

// ─── Azure HTTP headers ──────────────────────────────────────────────────

const HEADER_BLOB_TYPE: &str = "x-ms-blob-type";
const HEADER_VALUE_BLOCK_BLOB: &str = "BlockBlob";

// ─── Azure query tokens ──────────────────────────────────────────────────

const QUERY_BLOCK_ID: &str = "blockid";
const QUERY_COMP: &str = "comp";
const QUERY_VALUE_BLOCK: &str = "block";
const QUERY_VALUE_BLOCK_LIST: &str = "blocklist";

// ─── XML tags ────────────────────────────────────────────────────────────

const XML_TAG_BLOCK_LIST: &str = "BlockList";
const XML_TAG_UNCOMMITTED: &str = "Uncommitted";

/// An in-progress Azure object write, upstream `StorageWriteAzure`.
pub struct AzureWrite<'a> {
    storage: &'a StorageAzure,
    name: std::string::String,
    request: Option<HttpRequest>,
    file_id: u64,
    block_size: usize,
    block_buffer: Option<BlockBuffer>,
    block_id_list: Option<Vec<std::string::String>>,
}

impl std::fmt::Debug for AzureWrite<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureWrite")
            .field("name", &self.name)
            .field("file_id", &self.file_id)
            .field("block_size", &self.block_size)
            .field("block_id_list", &self.block_id_list)
            .finish_non_exhaustive()
    }
}

/// The block accumulator.
///
/// `size` is the logical capacity (`bufSize`) and `data` holds the `bufUsed` bytes. This reproduces
/// the buffer arithmetic upstream gets from `bufResize`/`bufRemains`/`bufCatSub`/`bufUsedZero`
/// without touching the shared `ChunkBuffer` type.
struct BlockBuffer {
    data: Vec<u8>,
    size: usize,
}

impl BlockBuffer {
    fn new() -> Self {
        BlockBuffer {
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

    /// `storageWriteChunkBufferResize(input, inputOffset, blockBuffer, blockSize)` with the trait's
    /// always-full input slice.
    fn resize_for(&mut self, input_size: usize, input_offset: usize, block_size_max: usize) {
        let chunk_size_required = self.used() + (input_size - input_offset);

        if chunk_size_required > self.size && self.size < block_size_max {
            let mut chunk_size = if self.size == 0 {
                input_size * 2
            } else {
                self.size * 2
            };

            if chunk_size < chunk_size_required {
                chunk_size = chunk_size_required;
            }
            if chunk_size > block_size_max {
                chunk_size = block_size_max;
            }

            self.size = chunk_size;
        }
    }
}

impl<'a> AzureWrite<'a> {
    /// Build a write object (`storageWriteAzureNew`).
    #[must_use]
    pub fn new(storage: &'a StorageAzure, name: &str, file_id: u64, block_size: usize) -> Self {
        AzureWrite {
            storage,
            name: name.to_string(),
            request: None,
            file_id,
            block_size,
            block_buffer: Some(BlockBuffer::new()),
            block_id_list: None,
        }
    }

    /// Wait for the outstanding block request, upstream `storageWriteAzureBlock()`.
    ///
    /// # Errors
    /// The transport or protocol error of the block upload.
    pub fn block(&mut self) -> Result<(), Error> {
        if let Some(mut request) = self.request.take() {
            let _ = StorageAzure::storage_azure_response(&mut request, false, false)?;
        }
        Ok(())
    }

    /// Upload the next block asynchronously, upstream `storageWriteAzureBlockAsync()`.
    ///
    /// # Errors
    /// The transport or protocol error of the block request.
    pub fn block_async(&mut self) -> Result<(), Error> {
        assert!(
            self.block_buffer
                .as_ref()
                .is_some_and(|buffer| !buffer.data.is_empty()),
            "assertion 'bufSize(this->blockBuffer) > 0' failed"
        );

        // Complete prior async request, if any.
        self.block()?;

        // Create the block id list.
        if self.block_id_list.is_none() {
            self.block_id_list = Some(Vec::new());
        }

        // Generate the block id. Combine the block number with the provided file id to create a
        // (hopefully) unique block id that won't overlap with any other process.
        let block_id = format!(
            "{:016X}x{:07}",
            self.file_id,
            self.block_id_list
                .as_ref()
                .expect("block list set above")
                .len()
        );

        // Upload the block.
        let mut query = http_query_new(None, None);
        http_query_add(
            &mut query,
            &crate::ts(QUERY_COMP),
            &crate::ts(QUERY_VALUE_BLOCK),
        )?;
        http_query_add(
            &mut query,
            &crate::ts(QUERY_BLOCK_ID),
            &crate::ts(&block_id),
        )?;

        let buffer = self
            .block_buffer
            .as_ref()
            .expect("block buffer exists")
            .data
            .clone();

        self.request = Some(self.storage.storage_azure_request_async(
            StorageAzure::VERB_PUT,
            RequestAsyncParam {
                path: Some(&self.name),
                query: Some(&query),
                content: Some(&buffer),
                ..RequestAsyncParam::default()
            },
        )?);

        self.block_id_list
            .as_mut()
            .expect("block list set above")
            .push(block_id);

        Ok(())
    }

    /// Write a buffer, buffering into blocks, upstream `storageWriteAzure()`.
    ///
    /// # Errors
    /// The transport or protocol error of any block upload triggered by the write.
    pub fn write(&mut self, buffer: &[u8]) -> Result<(), Error> {
        let mut bytes_total = 0;

        loop {
            {
                let block_buffer = self.block_buffer.as_mut().expect("write after close");
                block_buffer.resize_for(buffer.len(), bytes_total, self.block_size);

                let bytes_next = block_buffer.remains().min(buffer.len() - bytes_total);
                block_buffer
                    .data
                    .extend_from_slice(&buffer[bytes_total..bytes_total + bytes_next]);
                bytes_total += bytes_next;
            }

            let used = self
                .block_buffer
                .as_ref()
                .expect("block buffer exists")
                .used();
            if used == self.block_size {
                self.block_async()?;
                self.block_buffer
                    .as_mut()
                    .expect("block buffer exists")
                    .data
                    .clear();

                self.block_size = storage_write_chunk_size(
                    self.block_size,
                    STORAGE_AZURE_SPLIT_DEFAULT,
                    STORAGE_AZURE_SPLIT_MAX,
                    self.block_id_list
                        .as_ref()
                        .map_or(0, |list| list.len() as u32),
                );
            }

            if bytes_total == buffer.len() {
                break;
            }
        }

        Ok(())
    }

    /// Finish the upload, upstream `storageWriteAzureClose()`.
    ///
    /// # Errors
    /// The transport or protocol error of the completion request.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.block_buffer.is_none() {
            return Ok(());
        }

        // If a multi-block upload was started we need to finish that way.
        if self.block_id_list.is_some() {
            // If there is anything left in the block buffer then write it.
            if !self
                .block_buffer
                .as_ref()
                .expect("block buffer exists")
                .data
                .is_empty()
            {
                self.block_async()?;
            }

            // Complete prior async request, if any.
            self.block()?;

            // Generate the xml block list.
            let block_id_list = self.block_id_list.clone().expect("block list set above");
            let mut block_xml = XmlDocument::new(XML_TAG_BLOCK_LIST);
            for block_id in &block_id_list {
                block_xml
                    .root_mut()
                    .add(XML_TAG_UNCOMMITTED)
                    .set_content(block_id);
            }

            // Finalize the multi-block upload.
            let mut query = http_query_new(None, None);
            http_query_add(
                &mut query,
                &crate::ts(QUERY_COMP),
                &crate::ts(QUERY_VALUE_BLOCK_LIST),
            )?;
            let content = block_xml.to_buffer();
            self.storage.storage_azure_request(
                StorageAzure::VERB_PUT,
                RequestParam {
                    path: Some(&self.name),
                    query: Some(&query),
                    content: Some(&content),
                    tag: true,
                    ..RequestParam::default()
                },
            )?;
        } else {
            // Else upload all the data in a single block.
            let buffer = self
                .block_buffer
                .as_ref()
                .expect("block buffer exists")
                .data
                .clone();
            let mut header = http_header_new(None);
            http_header_add(
                &mut header,
                &crate::ts(HEADER_BLOB_TYPE),
                &crate::ts(HEADER_VALUE_BLOCK_BLOB),
            );
            self.storage.storage_azure_request(
                StorageAzure::VERB_PUT,
                RequestParam {
                    path: Some(&self.name),
                    header: Some(&header),
                    content: Some(&buffer),
                    tag: true,
                    ..RequestParam::default()
                },
            )?;
        }

        self.block_buffer = None;
        Ok(())
    }
}

/// Create an Azure write object (`storageWriteAzureNew`).
#[must_use]
pub fn storage_write_azure_new<'a>(
    storage: &'a StorageAzure,
    name: &str,
    file_id: u64,
    block_size: usize,
) -> AzureWrite<'a> {
    AzureWrite::new(storage, name, file_id, block_size)
}
