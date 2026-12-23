//! Filter negotiation for the remote storage protocol.
//!
//! Parity: `storageRemoteFilterGroup()` and `storageRemoteFilterHandlerSet()` in
//! `src/storage/remote/protocol.c`, plus `compressFilterPack()` in `src/common/compress/helper.c`.
//!
//! The client packs the filter chain it wants the remote to run as the `filter` field of a read or
//! write request. The remote decodes that pack here, builds a [`FilterGroup`], and runs it while it
//! streams. Compression filters are resolved by the shared helper; every other filter type is
//! resolved from the handler list the remote command registers via [`storage_remote_filter_handler_set`].

use std::sync::Mutex;

use crate_error::{Error, Result, error_type};
use crate_io::compress::CompressType;
use crate_io::filter::Filter;
use crate_io::filter_group::FilterGroup;
use crate_pack::{IdParam, PackRead, ReadParam};
use crate_types::string_id::str_id_to_bytes;

/// Compress filter type ids (`src/common/compress/*/compress.h`).
const GZ_COMPRESS_FILTER_TYPE: u64 = 0x20d1ef470;
/// gz decompress filter (`gz/decompress.h`).
const GZ_DECOMPRESS_FILTER_TYPE: u64 = 0x41a326f470;
/// bz2 compress filter (`bz2/compress.h`).
const BZ2_COMPRESS_FILTER_TYPE: u64 = 0x41a3df3420;
/// bz2 decompress filter (`bz2/decompress.h`).
const BZ2_DECOMPRESS_FILTER_TYPE: u64 = 0x83464df3420;
/// lz4 compress filter (`lz4/compress.h`).
const LZ4_COMPRESS_FILTER_TYPE: u64 = 0x103436e068c1;
/// lz4 decompress filter (`lz4/decompress.h`).
const LZ4_DECOMPRESS_FILTER_TYPE: u64 = 0x40d0c46e068c1;
/// zst compress filter (`zst/compress.h`).
const ZST_COMPRESS_FILTER_TYPE: u64 = 0x41a3dd27a0;
/// zst decompress filter (`zst/decompress.h`).
const ZST_DECOMPRESS_FILTER_TYPE: u64 = 0x83464dd27a0;

/// Filter constructor taking a parameter pack (`StorageRemoteFilterHandlerParam`).
pub type FilterHandlerParam = Box<dyn Fn(&[u8]) -> Result<Box<dyn Filter>> + Send + Sync>;

/// Filter constructor taking no parameters (`StorageRemoteFilterHandlerNoParam`).
pub type FilterHandlerNoParam = Box<dyn Fn() -> Box<dyn Filter> + Send + Sync>;

/// One filter constructor the remote can run (`StorageRemoteFilterHandler`).
///
/// A filter either takes a parameter pack ([`Self::handler_param`]) or takes none
/// ([`Self::handler_no_param`]); the two are exclusive, exactly as upstream.
pub struct StorageRemoteFilterHandler {
    /// Filter type (`StringId`).
    pub filter_type: u64,
    /// Handler for a filter with parameters.
    pub handler_param: Option<FilterHandlerParam>,
    /// Handler for a filter without parameters.
    pub handler_no_param: Option<FilterHandlerNoParam>,
}

impl std::fmt::Debug for StorageRemoteFilterHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageRemoteFilterHandler")
            .field("filter_type", &format_args!("{:#x}", self.filter_type))
            .field("handler_param", &self.handler_param.is_some())
            .field("handler_no_param", &self.handler_no_param.is_some())
            .finish()
    }
}

/// The process-wide filter handler list (`storageRemoteProtocolLocal.filterHandler`).
static FILTER_HANDLERS: Mutex<Vec<StorageRemoteFilterHandler>> = Mutex::new(Vec::new());

/// Set the filter handler list (`storageRemoteFilterHandlerSet()`).
///
/// # Panics
/// When `filter_handler` is empty, matching the upstream assertion.
pub fn storage_remote_filter_handler_set(filter_handler: Vec<StorageRemoteFilterHandler>) {
    assert!(
        !filter_handler.is_empty(),
        "assertion '!lstEmpty(filterHandler)' failed"
    );

    *FILTER_HANDLERS.lock().expect("filter handler lock") = filter_handler;
}

/// Render a `StringId` as text for an error message (`zNewStrId`).
fn str_id_name(id: u64) -> String {
    String::from_utf8_lossy(&str_id_to_bytes(id)).into_owned()
}

/// Resolve a compression filter from its filter type and parameter pack (`compressFilterPack()`).
///
/// Returns `Ok(None)` when the filter type is not a compression filter, so the caller can look in
/// the handler list.
///
/// # Errors
/// Any pack read error, or a compression error from the codec.
pub fn compress_filter_pack(type_id: u64, param: Option<&[u8]>) -> Result<Option<Box<dyn Filter>>> {
    let compress = match type_id {
        GZ_COMPRESS_FILTER_TYPE => CompressType::Gz,
        BZ2_COMPRESS_FILTER_TYPE => CompressType::Bz2,
        LZ4_COMPRESS_FILTER_TYPE => CompressType::Lz4,
        ZST_COMPRESS_FILTER_TYPE => CompressType::Zst,
        GZ_DECOMPRESS_FILTER_TYPE
        | BZ2_DECOMPRESS_FILTER_TYPE
        | LZ4_DECOMPRESS_FILTER_TYPE
        | ZST_DECOMPRESS_FILTER_TYPE => {
            let compress = match type_id {
                GZ_DECOMPRESS_FILTER_TYPE => CompressType::Gz,
                BZ2_DECOMPRESS_FILTER_TYPE => CompressType::Bz2,
                LZ4_DECOMPRESS_FILTER_TYPE => CompressType::Lz4,
                _ => CompressType::Zst,
            };

            let bytes = param.ok_or_else(|| {
                Error::throw(
                    error_type("assert"),
                    "assertion 'filterParam != NULL' failed",
                )
            })?;
            let mut reader = PackRead::new(bytes);
            let raw = reader.read_bool(ReadParam::Default)?;
            return Ok(Some(compress.decompress_filter(raw)?));
        }
        _ => return Ok(None),
    };

    let bytes = param.ok_or_else(|| {
        Error::throw(
            error_type("assert"),
            "assertion 'filterParam != NULL' failed",
        )
    })?;
    let mut reader = PackRead::new(bytes);
    let level = reader.read_i32(ReadParam::Default)?;
    let raw = reader.read_bool(ReadParam::Default)?;

    Ok(Some(compress.compress_filter(level, raw)?))
}

/// Find a filter in the registered handler list, or fail like upstream.
fn filter_handler(type_id: u64, param: Option<&[u8]>) -> Result<Box<dyn Filter>> {
    let handlers = FILTER_HANDLERS.lock().expect("filter handler lock");

    for handler in handlers.iter() {
        if handler.filter_type == type_id {
            if let Some(create) = &handler.handler_param {
                let bytes = param.ok_or_else(|| {
                    Error::throw(
                        error_type("assert"),
                        "assertion 'filterParam != NULL' failed",
                    )
                })?;
                return create(bytes);
            }

            if let Some(create) = &handler.handler_no_param {
                assert!(param.is_none(), "assertion 'filterParam == NULL' failed");
                return Ok(create());
            }
        }
    }

    Err(Error::throw(
        error_type("assert"),
        format!("unable to add filter '{}'", str_id_name(type_id)),
    ))
}

/// Build a filter group from a filter parameter pack (`storageRemoteFilterGroup()`).
///
/// # Errors
/// Any pack read error, and the `AssertError` upstream raises for an unknown filter type.
pub fn filter_group_from_pack(pack: Option<&[u8]>) -> Result<FilterGroup> {
    let mut group = FilterGroup::new();

    if let Some(bytes) = pack {
        let mut reader = PackRead::new(bytes);

        while !reader.read_null(IdParam::Default)? {
            let type_id = reader.read_str_id(ReadParam::Default)?;
            let param = reader.read_pack(IdParam::Default)?;

            match compress_filter_pack(type_id, param.as_deref())? {
                Some(filter) => group.add(filter),
                None => group.add(filter_handler(type_id, param.as_deref())?),
            }
        }
    }

    Ok(group)
}

/// Run `input` through every filter in `group`, flush, close, and return the output
/// (`ioFilterGroupProcess()` + `ioFilterGroupClose()` over a whole buffer).
///
/// # Errors
/// Any filter error.
pub fn filter_apply(group: &mut FilterGroup, input: &[u8]) -> Result<Vec<u8>> {
    group.open();

    let mut out = crate_types::Buffer::new(input.len().saturating_mul(2).saturating_add(64));
    group.process(Some(&crate_types::Buffer::from_bytes(input)), &mut out)?;

    let mut result = out.bytes().to_vec();
    result.extend(drain_pending(group)?);

    // Flush the chain. `process(None)` drains pending first, then flushes, so a filter with a
    // trailer (every compression codec) emits it here.
    loop {
        let mut more = crate_types::Buffer::new(64 * 1024);
        group.process(None, &mut more)?;
        result.extend_from_slice(more.bytes());

        if !group.input_same() {
            break;
        }
    }

    group.close();

    Ok(result)
}

/// Drain pending output after a `process` call until the group has nothing held back.
fn drain_pending(group: &mut FilterGroup) -> Result<Vec<u8>> {
    let mut result = Vec::new();

    while group.input_same() {
        let mut out = crate_types::Buffer::new(64 * 1024);
        if group.drain_pending(&mut out) {
            result.extend_from_slice(out.bytes());
            break;
        }
        result.extend_from_slice(out.bytes());
    }

    Ok(result)
}

/// The filter result pack for `group` (`ioFilterGroupResultAll()`).
///
/// # Errors
/// Any pack write error.
pub fn filter_result_all(group: &FilterGroup) -> Result<Vec<u8>> {
    group.result_all()
}

/// The parameter pack for one compression filter (`ioFilterGroupParamAll()` over a single filter).
///
/// # Errors
/// Any pack write error, or a compression error from the codec.
pub fn compress_filter_param(compress_type: CompressType, level: i32) -> Result<Vec<u8>> {
    let mut group = FilterGroup::new();
    group.add(compress_type.compress_filter(level, true)?);
    group.param_all()
}

/// The parameter pack for one decompression filter.
///
/// # Errors
/// Any pack write error, or a compression error from the codec.
pub fn decompress_filter_param(compress_type: CompressType) -> Result<Vec<u8>> {
    let mut group = FilterGroup::new();
    group.add(compress_type.decompress_filter(true)?);
    group.param_all()
}
