//! Page checksum filter — port of `src/command/backup/pageChecksum.c` / `pageChecksum.h`.
//!
//! During a backup with `checksum-page=y` this filter sits in the read chain of every relation and
//! validates the PostgreSQL page checksums. It does not change the bytes: it is an *In* filter
//! whose only product is a result pack describing the pages that failed validation. The backup
//! layer turns that pack into the per-file `checksum-page-error` list and the warning (or, with
//! `checksum-page-error=y`, the `ChecksumError`) that aborts the backup.
//!
//! # Wire format (a compatibility surface)
//!
//! Both the parameter list and the result cross the protocol, so both are fixed:
//!
//! - parameter list: `u32 segmentNo`, `u32 segmentPageTotal`, `u32 pageSize`, `bool headerCheck`,
//!   `str fileName`
//! - result: field 1 is an array of objects, one per failing page, keyed by `blockNo + 1`; field 2
//!   is `valid` and field 3 is `align`, both written even when false. A clean file writes a null
//!   field 1 instead of an array.
//!
//! The result array is the raw form; `backupJobResultPageChecksum()` compresses consecutive pages
//! into ranges when it builds the user-visible list, which is the manifest layer's job, not the
//! filter's.
//!
//! # Page validation
//!
//! A page is accepted when its stored `pd_checksum` matches `pg_page_checksum()` over a copy of the
//! page, when the page is entirely zero, or when the file changed under us between the read and the
//! retry (the page will be replayed from WAL). The retry re-reads the page from the relation at its
//! offset so a hot page being updated by PostgreSQL is not reported as an error.

use crate_error::{Error, Result, error_type};
use crate_io::filter::Filter;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_postgres::page::{PgPageSize, pg_page_checksum};
use crate_types::Buffer;

/// `PAGE_CHECKSUM_FILTER_TYPE` — `STRID5("pg-chksum", 0xdacd681ecf00)`.
pub const PAGE_CHECKSUM_FILTER_TYPE: u64 = 0xdacd681ecf00;

/// Page header field offsets (`PageHeaderData`, `static.vendor.h`): `pd_checksum` at byte 8 and
/// `pd_upper` at byte 14, both native-endian.
const PD_CHECKSUM_OFFSET: usize = 8;
/// Offset of `pd_upper`.
const PD_UPPER_OFFSET: usize = 14;

/// Streaming page checksum filter, `PageChecksum`.
pub struct PageChecksum {
    /// Total pages in a segment.
    segment_page_total: u32,
    /// Page size.
    page_size: PgPageSize,
    /// Page number offset for subsequent segments.
    page_no_offset: u32,
    /// Perform additional header checks?
    header_check: bool,
    /// Used to load the file to retry pages.
    file_name: Vec<u8>,
    /// Buffer to hold a page while verifying the checksum.
    page_buffer: Vec<u8>,
    /// Is the relation structure valid?
    valid: bool,
    /// Is the relation alignment valid?
    align: bool,
    /// List of checksum errors; `Some` once the first error was recorded (the array is open).
    error: Option<PackWrite<'static>>,
    /// Pack-encoded parameters, the wire representation.
    param_list: Vec<u8>,
}

impl std::fmt::Debug for PageChecksum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageChecksum")
            .field("valid", &self.valid)
            .field("align", &self.align)
            .finish()
    }
}

/// Build the parameter pack, the exact field sequence `pageChecksumNew()` writes.
fn page_checksum_param_list(
    segment_no: u32,
    segment_page_total: u32,
    page_size: PgPageSize,
    header_check: bool,
    file_name: &[u8],
) -> Vec<u8> {
    let mut writer = PackWrite::new(64);
    writer
        .write_u32(segment_no, WriteParam::Default)
        .expect("segment no");
    writer
        .write_u32(segment_page_total, WriteParam::Default)
        .expect("segment page total");
    writer
        .write_u32(page_size.as_u32(), WriteParam::Default)
        .expect("page size");
    writer
        .write_bool(header_check, WriteParam::Default)
        .expect("header check");
    writer
        .write_str(Some(file_name), WriteParam::Default)
        .expect("file name");
    writer.write_end().expect("param pack end");
    writer.result().to_vec()
}

/// Create a page checksum filter, `pageChecksumNew()`.
///
/// # Panics
/// When the page size is not a supported PostgreSQL page size or `segment_page_total` is zero,
/// matching the upstream asserts.
#[must_use]
pub fn page_checksum_new(
    segment_no: u32,
    segment_page_total: u32,
    page_size: PgPageSize,
    header_check: bool,
    file_name: &[u8],
) -> Box<dyn Filter> {
    assert!(segment_page_total > 0, "segment page total must be > 0");

    let param_list = page_checksum_param_list(
        segment_no,
        segment_page_total,
        page_size,
        header_check,
        file_name,
    );

    Box::new(PageChecksum {
        segment_page_total,
        page_size,
        page_no_offset: segment_no * segment_page_total,
        header_check,
        file_name: file_name.to_vec(),
        page_buffer: vec![0u8; page_size.as_u32() as usize],
        valid: true,
        align: true,
        error: None,
        param_list,
    })
}

/// Reconstruct a page checksum filter from its parameter pack, `pageChecksumNewPack()`.
///
/// This is what a remote process runs when a storage request carries the filter.
///
/// # Errors
/// FormatError when the parameter pack is malformed or the page size is invalid.
pub fn page_checksum_new_pack(param_list: &[u8]) -> Result<Box<dyn Filter>> {
    let mut reader = PackRead::new(param_list);
    let segment_no = reader.read_u32(ReadParam::Default)?;
    let segment_page_total = reader.read_u32(ReadParam::Default)?;
    let page_size_raw = reader.read_u32(ReadParam::Default)?;
    let header_check = reader.read_bool(ReadParam::Default)?;
    let file_name = reader.read_str(IdParam::Default)?.unwrap_or_default();

    let page_size = PgPageSize::from_u32(page_size_raw).ok_or_else(|| {
        Error::throw(
            error_type("format"),
            format!("page size {page_size_raw} is not supported"),
        )
    })?;

    Ok(page_checksum_new(
        segment_no,
        segment_page_total,
        page_size,
        header_check,
        &file_name,
    ))
}

impl PageChecksum {
    /// Read a `u16` native-endian field from a page slice.
    fn u16_at(page: &[u8], offset: usize) -> u16 {
        u16::from_ne_bytes([page[offset], page[offset + 1]])
    }

    /// True when every `size_t`-sized word of the page is zero, `pageChecksumProcess()`'s all-zero
    /// page test.
    fn page_is_zero(page: &[u8]) -> bool {
        page.chunks_exact(std::mem::size_of::<u64>())
            .all(|word| word.iter().all(|byte| *byte == 0))
    }

    /// Reload a page from the relation to detect a page PostgreSQL changed under us.
    ///
    /// Mirrors the `storageGetP(storageNewReadP(...))` retry in `pageChecksumProcess()`. The read
    /// is best-effort: a short read or an unreadable file counts as "changed" so a page is never
    /// reported as corrupt because of a transient file state.
    fn page_changed(&self, block_no: u32, page_header: &[u8]) -> bool {
        use std::io::{Read as _, Seek as _, SeekFrom};
        use std::os::unix::ffi::OsStrExt;

        let offset = u64::from(block_no % self.segment_page_total) * self.page_size.as_u32() as u64;
        let page_size = self.page_size.as_u32() as usize;

        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&self.file_name));
        let Ok(mut file) = std::fs::File::open(path) else {
            return true;
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return true;
        }

        let mut retry = vec![0u8; page_size];
        let mut total = 0;
        while total < page_size {
            match file.read(&mut retry[total..]) {
                Ok(0) | Err(_) => return true,
                Ok(read) => total += read,
            }
        }

        retry[..] != page_header[..page_size]
    }
}

impl Filter for PageChecksum {
    fn filter_type(&self) -> u64 {
        PAGE_CHECKSUM_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param_list)
    }

    fn produces_output(&self) -> bool {
        false
    }

    fn process_in(&mut self, input: &Buffer) {
        let page_size = self.page_size.as_u32() as usize;
        let mut page_total = input.used() / page_size;

        // If there is a partial page make sure there is enough of it to validate the checksum.
        let page_remainder = input.used() % page_size;

        if page_remainder != 0 {
            // Misaligned blocks, if any, should only be at the end of the file.
            if !self.align {
                panic!("should not be possible to see two misaligned pages in a row");
            }

            // Mark this buffer as misaligned in case we see another one.
            self.align = false;

            // At least 512 bytes is treated as a partial write (modern file systems have at least
            // 4096); anything less looks like corruption and stops page checksums.
            if page_remainder >= 512 {
                page_total += 1;
            } else {
                self.valid = false;
            }
        }

        if self.valid {
            for page_idx in 0..page_total {
                let block_no = self.page_no_offset + page_idx as u32;

                // Only validate the checksum of a complete page.
                if self.align || page_idx < page_total - 1 {
                    let page_header =
                        &input.bytes()[page_idx * page_size..(page_idx + 1) * page_size];
                    let mut page_valid = true;

                    // Skip new all-zero pages. Check pd_upper when header checks are enabled or
                    // pd_checksum when they are disabled (the latter is required for an encrypted
                    // page).
                    let shortcut_zero = if self.header_check {
                        Self::u16_at(page_header, PD_UPPER_OFFSET) == 0
                    } else {
                        Self::u16_at(page_header, PD_CHECKSUM_OFFSET) == 0
                    };

                    if shortcut_zero {
                        if Self::page_is_zero(page_header) {
                            continue;
                        }
                        page_valid = false;
                    }

                    // Only validate the checksum if the page is valid.
                    if page_valid {
                        self.page_buffer.copy_from_slice(page_header);
                        if Self::u16_at(page_header, PD_CHECKSUM_OFFSET)
                            == pg_page_checksum(&mut self.page_buffer, block_no, self.page_size)
                        {
                            continue;
                        }
                    }

                    // On error retry the page. If the page changed since it was read then
                    // PostgreSQL is updating it, so it is not invalid.
                    if self.page_changed(block_no, page_header) {
                        continue;
                    }
                }

                // Create the error list if it does not exist yet.
                if self.error.is_none() {
                    let mut writer = PackWrite::new(0);
                    writer
                        .write_array_begin(IdParam::Default)
                        .expect("error array begin");
                    self.error = Some(writer);
                }

                // Add the page number to the error list, keyed by block number + 1.
                let writer = self.error.as_mut().expect("error writer");
                writer
                    .write_obj_begin(IdParam::Id(block_no + 1))
                    .expect("error object begin");
                writer.write_obj_end().expect("error object end");
            }

            self.page_no_offset += page_total as u32;
        }
    }

    fn result(&mut self) -> Option<Vec<u8>> {
        let mut writer = match self.error.take() {
            // End the error array and mark the file invalid.
            Some(mut writer) => {
                writer.write_array_end().ok()?;
                self.valid = false;
                writer
            }
            // Else create a pack to hold the flags.
            None => {
                let mut writer = PackWrite::new(0);
                writer.write_null().ok()?;
                writer
            }
        };

        writer
            .write_bool(self.valid, WriteParam::DefaultWrite)
            .ok()?;
        writer
            .write_bool(self.align, WriteParam::DefaultWrite)
            .ok()?;
        writer.write_end().ok()?;

        Some(writer.result().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `backupTest.c` "PageChecksum" vectors: four 8 KiB pages, checksums valid on pages 1 and
    /// 3, then broken to force the retry path. The filter must re-read the file, see the pages are
    /// unchanged, and report the relation as valid and aligned.
    ///
    /// This also pins the parameter-list round trip
    /// (`pageChecksumNewPack(ioFilterParamList(pageChecksumNew(...)))`).
    #[test]
    fn retry_a_page_with_an_invalid_checksum() {
        const PAGE_SIZE: usize = 8192;
        let dir = std::env::temp_dir().join(format!("pgbr-page-checksum-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let relation = dir.join("relation");

        let mut page = vec![0u8; PAGE_SIZE * 4];

        // Page 1: valid checksum. Page 3: valid checksum. Pages 0 and 2 stay zero.
        page[PAGE_SIZE..PAGE_SIZE + 2].copy_from_slice(&0xFFFFu16.to_ne_bytes());
        let checksum_1 =
            pg_page_checksum(&mut page[PAGE_SIZE..PAGE_SIZE * 2], 1, PgPageSize::Size8KiB);
        page[PAGE_SIZE + PD_CHECKSUM_OFFSET..PAGE_SIZE + PD_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&checksum_1.to_ne_bytes());

        page[PAGE_SIZE * 3..PAGE_SIZE * 3 + 2].copy_from_slice(&0xFFFEu16.to_ne_bytes());
        let checksum_3 = pg_page_checksum(
            &mut page[PAGE_SIZE * 3..PAGE_SIZE * 4],
            3,
            PgPageSize::Size8KiB,
        );
        page[PAGE_SIZE * 3 + PD_CHECKSUM_OFFSET..PAGE_SIZE * 3 + PD_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&checksum_3.to_ne_bytes());

        std::fs::write(&relation, &page).expect("write relation");

        // Now break the checksums to force a retry against the (still valid) file on disk.
        page[PAGE_SIZE + PD_CHECKSUM_OFFSET..PAGE_SIZE + PD_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&0u16.to_ne_bytes());
        page[PAGE_SIZE * 3 + PD_CHECKSUM_OFFSET..PAGE_SIZE * 3 + PD_CHECKSUM_OFFSET + 2]
            .copy_from_slice(&0u16.to_ne_bytes());

        let param_list = page_checksum_param_list(
            0,
            131_072,
            PgPageSize::Size8KiB,
            true,
            relation.to_string_lossy().as_bytes(),
        );
        let mut filter = page_checksum_new_pack(&param_list).expect("pack round-trip");
        filter.process_in(&Buffer::from_bytes(&page));
        let result = filter.result().expect("result");

        // Field 1 is the null error list, fields 2 and 3 the valid/align flags.
        let mut reader = PackRead::new(&result);
        assert!(reader.read_null(IdParam::Default).expect("null error list"));
        assert!(reader.read_bool(ReadParam::Default).expect("valid"));
        assert!(reader.read_bool(ReadParam::Default).expect("align"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two misaligned buffers in a row is a programming error and must assert, exactly as the
    /// upstream `AssertError`.
    #[test]
    #[should_panic(expected = "should not be possible to see two misaligned pages in a row")]
    fn two_misaligned_buffers_assert() {
        let mut filter = page_checksum_new(0, 131_072, PgPageSize::Size8KiB, true, b"bogus");
        let mut buffer = vec![0u8; 513];
        filter.process_in(&Buffer::from_bytes(&buffer));
        buffer[0] = 1;
        filter.process_in(&Buffer::from_bytes(&buffer));
    }

    /// The parameter pack is exactly `u32 segmentNo, u32 segmentPageTotal, u32 pageSize,
    /// bool headerCheck, str fileName`; a header check of `false` writes a null field.
    #[test]
    fn param_list_shape() {
        let param_list = page_checksum_param_list(1, 131_072, PgPageSize::Size8KiB, false, b"x");
        let mut reader = PackRead::new(&param_list);
        assert_eq!(reader.read_u32(ReadParam::Default).unwrap(), 1);
        assert_eq!(reader.read_u32(ReadParam::Default).unwrap(), 131_072);
        assert_eq!(reader.read_u32(ReadParam::Default).unwrap(), 8192);
        assert!(!reader.read_bool(ReadParam::Default).unwrap());
        assert_eq!(
            reader.read_str(IdParam::Default).unwrap().as_deref(),
            Some(&b"x"[..])
        );
    }
}
