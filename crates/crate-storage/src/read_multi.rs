//! Storage multi-file read — port of the default driver in `src/storage/readMulti.c`.
//!
//! A multi-read treats a list of file ranges as a single byte stream: [`StorageReadMulti::add`]
//! accumulates requests, combining adjacent ranges of the same file when they are within the
//! storage's `readOver` window (`storageReadMultiDefaultAdd`, `readMulti.c:308`), and
//! [`StorageReadMulti::read`] returns the concatenated content, skipping the unused bytes between
//! sub-ranges (`storageReadMultiDefault`, `readMulti.c:157`). Each combined request is one *batch*;
//! the parallel read paths queue one batch per prefetch slot, which is why the batch boundary is
//! observable ([`StorageReadMulti::batches`]).
//!
//! The port's whole-buffer `Storage::open_read` replaces upstream's streaming `IoRead`; the
//! driver-level `newReadMulti` hook is absent from the POSIX driver, so this is upstream's
//! default driver, and the `readOver` window comes from the storage interface.

use crate_error::{Error, error_type};

use crate::storage::Storage;

/// One accumulated request in a multi-read (`StorageReadMultiRequest`, `readMulti.c:54-65`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageReadMultiRequest {
    /// File the request reads from.
    pub file: String,
    /// Absolute offset within `file`.
    pub offset: u64,
    /// Bytes to read from `offset`, or `None` for "to EOF".
    pub limit: Option<u64>,
    /// Sub-ranges when the request spans a gap (read over) between ranges.
    pub ranges: Vec<(u64, u64)>,
}

/// A multi-file read (`StorageReadMulti`).
pub struct StorageReadMulti<'a> {
    storage: &'a dyn Storage,
    read_over: u64,
    requests: Vec<StorageReadMultiRequest>,
}

impl std::fmt::Debug for StorageReadMulti<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageReadMulti")
            .field("read_over", &self.read_over)
            .field("requests", &self.requests)
            .finish_non_exhaustive()
    }
}

/// Create a multi-file read (`storageNewReadMulti`, `storage.c:544`).
///
/// The `readOver` value is read from the storage interface; the POSIX driver leaves it 0, matching
/// `storagePosixNewInternal`'s interface, so a contiguous same-file range still combines (a
/// 0-length gap) while any real gap starts a new batch.
#[must_use]
pub fn storage_new_read_multi(storage: &dyn Storage) -> StorageReadMulti<'_> {
    storage_new_read_multi_with(storage, storage.read_over())
}

/// Create a multi-file read with an explicit read-over window (`storageReadMultiNew(storage,
/// prefetch, readOver)`'s `readOver`).
///
/// The object stores set `readOver` from `repo-storage-read-over`, which is why a gap up to that
/// many bytes between two ranges of the same file is still combined (read over) rather than opening
/// the file twice.
#[must_use]
pub fn storage_new_read_multi_with(storage: &dyn Storage, read_over: u64) -> StorageReadMulti<'_> {
    StorageReadMulti {
        storage,
        read_over,
        requests: Vec::new(),
    }
}

impl StorageReadMulti<'_> {
    /// Add a file range to the read (`storageReadMultiAdd`, `readMulti.c:466`).
    ///
    /// A request that is the same file as the prior one and starts no more than `readOver` bytes
    /// past the prior request's end extends the prior request instead of adding a new one; a gap
    /// inside the extended span is recorded in [`StorageReadMultiRequest::ranges`] so it can be
    /// skipped on read.
    ///
    /// # Errors
    /// `assert` when the prior request has no limit, when this request has no limit but is not
    /// first, or when the new offset overlaps the prior request.
    pub fn add(&mut self, file: &str, offset: u64, limit: Option<u64>) -> Result<(), Error> {
        if let Some(prior) = self.requests.last_mut() {
            if prior.file == file {
                let Some(prior_limit) = prior.limit else {
                    return Err(Error::throw(
                        error_type("assert"),
                        "cannot add request after request with no limit",
                    ));
                };
                let Some(new_limit) = limit else {
                    return Err(Error::throw(
                        error_type("assert"),
                        "request with no limit must be first",
                    ));
                };
                let prior_end = prior.offset + prior_limit;
                if offset < prior_end {
                    return Err(Error::throw(
                        error_type("assert"),
                        format!(
                            "new request offset {offset} must be after prior request (offset {}, limit {prior_limit})",
                            prior.offset
                        ),
                    ));
                }

                // Within the read-over window: extend the prior request.
                if offset - prior_end <= self.read_over {
                    if offset != prior_end {
                        if prior.ranges.is_empty() {
                            prior.ranges.push((prior.offset, prior_limit));
                        }
                        prior.ranges.push((offset, new_limit));
                    } else if let Some(last) = prior.ranges.last_mut() {
                        last.1 = offset - last.0 + new_limit;
                    }

                    prior.limit = Some(offset - prior.offset + new_limit);
                    return Ok(());
                }
            }
        }

        self.requests.push(StorageReadMultiRequest {
            file: file.to_string(),
            offset,
            limit,
            ranges: Vec::new(),
        });
        Ok(())
    }

    /// The accumulated request batches.
    #[must_use]
    pub fn batches(&self) -> &[StorageReadMultiRequest] {
        &self.requests
    }

    /// Read all requests as one stream (`storageReadMultiDefault`, `readMulti.c:157`).
    ///
    /// Sub-ranges are read individually and concatenated, so the unused bytes between two ranges of
    /// the same request are skipped, exactly as upstream reads over them.
    ///
    /// # Errors
    /// Any read error from the underlying storage.
    pub fn read(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();

        for request in &self.requests {
            if request.ranges.is_empty() {
                append_range(
                    self.storage,
                    request,
                    request.offset,
                    request.limit,
                    &mut out,
                )?;
            } else {
                for &(offset, limit) in &request.ranges {
                    append_range(self.storage, request, offset, Some(limit), &mut out)?;
                }
            }
        }

        Ok(out)
    }
}

/// Read one range and append it to `out`, honouring the limit even though the trait's whole-buffer
/// `open_read` may return past it.
fn append_range(
    storage: &dyn Storage,
    request: &StorageReadMultiRequest,
    offset: u64,
    limit: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut bytes = storage.open_read(&request.file, offset, limit)?;
    if let Some(limit) = limit {
        bytes.truncate(limit as usize);
    }
    out.extend_from_slice(&bytes);
    Ok(())
}
