//! Remote storage protocol handlers — the requests a remote process serves.
//!
//! Parity: `src/storage/remote/protocol.c`. Each function decodes one request from a [`PackRead`],
//! performs it against the remote's real storage, and answers in the framing the protocol client
//! parses (see `info.rs` for the shared storage-info encoding and `filter.rs` for filter
//! negotiation). The read and write commands are sessions: the open handler sets session data, the
//! process handler streams, and the write close handler publishes the file.
//!
//! The remote process registers these through [`storage_remote_handler_list`] in the same handler
//! array as its other commands.

use std::any::Any;
use std::cell::RefCell;

use crate_config::ConfigOption;
use crate_config::config::{cfg_option_idx_str, cfg_option_str_id};
use crate_error::{Error, Result, error_type};
use crate_io::io::io_buffer_size;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_protocol::protocol::ProtocolStorageType;
use crate_protocol::server::{ProtocolServerHandler, ProtocolServerResult};
use crate_types::Buffer;

use crate::posix::PosixStorage;
use crate::remote::filter::{filter_apply, filter_group_from_pack, filter_result_all};
use crate::remote::info::info_put_single;
use crate::remote::{
    STORAGE_FEATURE, STORAGE_INFO, STORAGE_LINK_CREATE, STORAGE_LIST, STORAGE_PATH_CREATE,
    STORAGE_PATH_REMOVE, STORAGE_PATH_SYNC, STORAGE_READ, STORAGE_READ_MULTI, STORAGE_REMOVE,
    STORAGE_WRITE,
};
use crate::storage::{InfoLevel, Storage, WriteOptions};

/// The feature bitmask of a Posix repository storage (`storageInterfacePosix.feature` plus the
/// link, path-sync and info-detail bits `storagePosixNewInternal()` adds for `STORAGE_POSIX_TYPE`).
///
/// Bit order is the upstream `StorageFeature` enum: path(0), pathSync(1), hardLink(2), symLink(3),
/// infoDetail(4), versioning(5), readRetry(6), fileRemoveMissing(7).
const STORAGE_POSIX_FEATURE: u64 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 7);

/// Remote protocol state cached by the feature handler (`storageRemoteProtocolLocal.driver`).
struct RemoteProtocolState {
    /// The real storage all requests run against.
    storage: PosixStorage,
}

thread_local! {
    /// Per-thread remote protocol state (`storageRemoteProtocolLocal.driver`).
    static REMOTE_STATE: RefCell<Option<RemoteProtocolState>> = const { RefCell::new(None) };
}

/// Require a parameter pack (`ASSERT(param != NULL)`).
fn param_required(param: Option<PackRead<'_>>) -> Result<PackRead<'_>> {
    param.ok_or_else(|| Error::throw(error_type("assert"), "assertion 'param != NULL' failed"))
}

/// Read a string field as an owned `String`.
fn read_str(read: &mut PackRead<'_>) -> Result<String> {
    Ok(read
        .read_str(IdParam::Default)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default())
}

/// Read an optional string field.
fn read_str_opt(read: &mut PackRead<'_>) -> Result<Option<String>> {
    Ok(read
        .read_str(IdParam::Default)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
}

/// The real storage the remote serves (`storageRemoteProtocolLocal.storage`).
fn remote_storage() -> Result<PosixStorage> {
    REMOTE_STATE.with(|state| {
        state
            .borrow()
            .as_ref()
            .map(|state| state.storage.clone())
            .ok_or_else(|| Error::throw(error_type("assert"), "storage is not initialized"))
    })
}

/// Build the remote storage from the config (`storageRepoWrite()` / `storagePgWrite()`).
fn feature_storage() -> Result<PosixStorage> {
    let remote_type = cfg_option_str_id(ConfigOption::RemoteType);

    if remote_type == ProtocolStorageType::Pg.str_id() {
        let path = cfg_option_idx_str(ConfigOption::PgPath, 0);
        Ok(PosixStorage::new(
            &path,
            crate::storage::MODE_FILE_DEFAULT,
            crate::storage::MODE_PATH_DEFAULT,
            true,
        ))
    } else {
        let path = cfg_option_idx_str(ConfigOption::RepoPath, 0);
        Ok(PosixStorage::new(
            &path,
            crate::storage::MODE_FILE_DEFAULT,
            crate::storage::MODE_PATH_DEFAULT,
            true,
        ))
    }
}

/// A read session the remote streams back (`StorageReadRemote` on the server side).
struct ReadSession {
    /// Bytes to stream (already run through the request's filter group).
    data: Vec<u8>,
    /// Read position in `data`.
    pos: usize,
    /// The filter result pack, sent at end-of-stream.
    results: Vec<u8>,
}

/// Write the next read chunk, returning true when more data remains (`storageRemoteReadInternal`).
///
/// # Errors
/// Any pack write error.
fn read_internal(session: &mut ReadSession, write: &mut PackWrite<'_>) -> Result<bool> {
    let take = (session.data.len() - session.pos).min(io_buffer_size());

    write.write_bool(take == 0, WriteParam::Default)?;

    if take > 0 {
        let chunk = Buffer::from_bytes(&session.data[session.pos..session.pos + take]);
        write.write_bin(Some(&chunk), IdParam::Default)?;
        session.pos += take;
    }

    let eof = session.pos >= session.data.len();

    if eof {
        write.write_pack(Some(&session.results), IdParam::Default)?;
    }

    Ok(!eof)
}

/// A write session accumulated until close (`StorageWriteRemote` on the server side).
struct WriteSession {
    /// File name.
    file: String,
    /// File mode.
    mode_file: u32,
    /// Path mode.
    mode_path: u32,
    /// User name.
    user: Option<String>,
    /// Group name.
    group: Option<String>,
    /// Modification time.
    time_modified: i64,
    /// Create the parent path?
    create_path: bool,
    /// Sync the file?
    sync_file: bool,
    /// Sync the path?
    sync_path: bool,
    /// Atomic write?
    atomic: bool,
    /// The filter parameter pack the remote must run over the received stream.
    filter_param: Option<Vec<u8>>,
    /// Bytes received so far.
    data: Vec<u8>,
}

impl WriteSession {
    /// The write options for the deferred write object.
    fn options(&self) -> WriteOptions {
        WriteOptions {
            mode_file: self.mode_file,
            mode_path: self.mode_path,
            create_path: self.create_path,
            sync_file: self.sync_file,
            sync_path: self.sync_path,
            atomic: self.atomic,
            truncate: true,
            user: self.user.clone(),
            group: self.group.clone(),
            time_modified: self.time_modified,
        }
    }
}

// ---------------------------------------------------------------------------
// Feature / info
// ---------------------------------------------------------------------------

/// Process the storage feature request (`storageRemoteFeatureProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_feature_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    assert!(param.is_none(), "assertion 'param == NULL' failed");

    let storage = feature_storage()?;
    let path = storage.base_path().to_string();
    let feature = STORAGE_POSIX_FEATURE;

    REMOTE_STATE.with(|state| {
        *state.borrow_mut() = Some(RemoteProtocolState {
            storage: storage.clone(),
        });
    });

    let mut result = ProtocolServerResult::new(0);
    {
        let data = result.data();
        data.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        data.write_u64(feature, WriteParam::Default)?;
    }

    Ok(Some(result))
}

/// Process the storage info request (`storageRemoteInfoProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_info_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;
    let file = read_str(&mut param)?;
    let level = info_level(param.read_u32(ReadParam::Default)?);
    let follow_link = param.read_bool(ReadParam::Default)?;

    let storage = remote_storage()?;
    let info = storage.info(&file, level, follow_link)?;

    let mut result = ProtocolServerResult::new(0);
    {
        let data = result.data();
        data.write_bool(info.exists, WriteParam::DefaultWrite)?;

        if info.exists {
            info_put_single(data, &info)?;
        }
    }

    Ok(Some(result))
}

/// Map an upstream `StorageInfoLevel` value to the Rust enum.
fn info_level(value: u32) -> InfoLevel {
    match value {
        1 => InfoLevel::Exists,
        2 => InfoLevel::Type,
        3 => InfoLevel::Basic,
        4 => InfoLevel::Detail,
        _ => InfoLevel::Default,
    }
}

// ---------------------------------------------------------------------------
// Link create / list / path operations / remove
// ---------------------------------------------------------------------------

/// Process a link-create request (`storageRemoteLinkCreateProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_link_create_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;
    let target = read_str(&mut param)?;
    let link_path = read_str(&mut param)?;
    let link_type = param.read_u32(ReadParam::Default)?;

    let storage = remote_storage()?;

    if link_type == 1 {
        storage.hardlink(&target, &link_path)?;
    } else {
        storage.symlink(&target, &link_path)?;
    }

    Ok(None)
}

/// Process a list request (`storageRemoteListProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_list_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;
    let path = read_str(&mut param)?;
    let level = info_level(param.read_u32(ReadParam::Default)?);
    let _target_time = param.read_time(ReadParam::Default)?;

    let storage = remote_storage()?;

    let mut result = ProtocolServerResult::new(io_buffer_size());
    {
        let data = result.data();

        if !storage.info(&path, InfoLevel::Exists, false)?.exists {
            data.write_bool(false, WriteParam::DefaultWrite)?;
            return Ok(Some(result));
        }

        data.write_bool(true, WriteParam::DefaultWrite)?;

        let list = storage.info_list(&path, level)?;
        for entry in &list {
            data.write_obj_begin(IdParam::Default)?;
            data.write_str(
                entry.name.as_deref().map(str::as_bytes),
                WriteParam::Default,
            )?;
            info_put_single(data, entry)?;
            data.write_obj_end()?;
        }
    }

    Ok(Some(result))
}

/// Process a path-create request (`storageRemotePathCreateProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_path_create_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;
    let path = read_str(&mut param)?;
    let error_on_exists = param.read_bool(ReadParam::Default)?;
    let no_parent_create = param.read_bool(ReadParam::Default)?;
    let mode = param.read_mode(ReadParam::Default)?;

    let storage = remote_storage()?;
    storage.create_dir(&path, mode, error_on_exists, no_parent_create)?;

    Ok(None)
}

/// Process a path-remove request (`storageRemotePathRemoveProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_path_remove_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;
    let path = read_str(&mut param)?;
    let recurse = param.read_bool(ReadParam::Default)?;

    let storage = remote_storage()?;
    let removed = storage.remove_dir(&path, recurse)?;

    let mut result = ProtocolServerResult::new(0);
    result
        .data()
        .write_bool(removed, WriteParam::DefaultWrite)?;

    Ok(Some(result))
}

/// Process a path-sync request (`storageRemotePathSyncProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_path_sync_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;
    let path = read_str(&mut param)?;

    let storage = remote_storage()?;
    storage.sync_dir(&path)?;

    Ok(None)
}

/// Process a remove request (`storageRemoteRemoveProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_remove_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;
    let file = read_str(&mut param)?;
    let error_on_missing = param.read_bool(ReadParam::Default)?;

    let storage = remote_storage()?;
    storage.remove_file(&file, error_on_missing)?;

    Ok(None)
}

// ---------------------------------------------------------------------------
// Read / read-multi
// ---------------------------------------------------------------------------

/// Process a read-open request (`storageRemoteReadOpenProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_read_open_protocol(
    param: Option<PackRead<'_>>,
) -> Result<ProtocolServerResult> {
    let mut param = param_required(param)?;
    let file = read_str(&mut param)?;
    let offset = param.read_u64(ReadParam::Default)?;
    let limit = if param.read_null(IdParam::Default)? {
        None
    } else {
        Some(param.read_u64(ReadParam::Default)?)
    };
    let _version_id = read_str_opt(&mut param)?;
    let filter_pack = param.read_pack(IdParam::Default)?;

    let storage = remote_storage()?;
    let exists = storage.info(&file, InfoLevel::Exists, true)?.exists;

    let mut result = ProtocolServerResult::new(io_buffer_size());
    let mut session: Option<ReadSession> = None;

    {
        let data = result.data();
        data.write_bool(exists, WriteParam::DefaultWrite)?;

        if exists {
            let raw = storage.open_read(&file, offset, limit)?;

            let mut group = filter_group_from_pack(filter_pack.as_deref())?;
            let output = filter_apply(&mut group, &raw)?;
            let results = filter_result_all(&group)?;

            let mut read = ReadSession {
                data: output,
                pos: 0,
                results,
            };

            if read_internal(&mut read, data)? {
                session = Some(read);
            }
        }
    }

    if let Some(session) = session {
        result.session_data_set(Box::new(session));
    }

    Ok(result)
}

/// Process the next read request (`storageRemoteReadProtocol()`).
///
/// # Errors
/// Any pack error, or a protocol error when the session data is missing.
pub fn storage_remote_read_protocol(
    param: Option<PackRead<'_>>,
    file_read: &mut (dyn Any + Send + 'static),
) -> Result<Option<ProtocolServerResult>> {
    assert!(param.is_none(), "assertion 'param == NULL' failed");

    let session = file_read
        .downcast_mut::<ReadSession>()
        .ok_or_else(|| Error::throw(error_type("protocol"), "session is not a read session"))?;

    let mut result = ProtocolServerResult::new(io_buffer_size());

    let more = {
        let data = result.data();
        read_internal(session, data)?
    };

    if !more {
        result.close_set();
    }

    Ok(Some(result))
}

/// Process a multi-read-open request (`storageRemoteReadMultiOpenProtocol()`).
///
/// # Errors
/// Any storage/pack error.
pub fn storage_remote_read_multi_open_protocol(
    param: Option<PackRead<'_>>,
) -> Result<ProtocolServerResult> {
    let mut param = param_required(param)?;
    let filter_pack = param.read_pack(IdParam::Default)?;

    let storage = remote_storage()?;
    let mut raw = Vec::new();

    while !param.read_null(IdParam::Default)? {
        let file = read_str(&mut param)?;
        let _compressible = param.read_bool(ReadParam::Default)?;
        let offset = param.read_u64(ReadParam::Default)?;
        let limit = if param.read_null(IdParam::Default)? {
            None
        } else {
            Some(param.read_u64(ReadParam::Default)?)
        };
        let _version_id = read_str_opt(&mut param)?;

        raw.extend_from_slice(&storage.open_read(&file, offset, limit)?);
    }

    let mut group = filter_group_from_pack(filter_pack.as_deref())?;
    let output = filter_apply(&mut group, &raw)?;
    let results = filter_result_all(&group)?;

    let mut result = ProtocolServerResult::new(io_buffer_size());
    let mut session: Option<ReadSession> = None;

    {
        let data = result.data();
        let mut read = ReadSession {
            data: output,
            pos: 0,
            results,
        };

        if read_internal(&mut read, data)? {
            session = Some(read);
        }
    }

    if let Some(session) = session {
        result.session_data_set(Box::new(session));
    }

    Ok(result)
}

/// Process the next multi-read request (`storageRemoteReadMultiProtocol()`).
///
/// # Errors
/// Any pack error, or a protocol error when the session data is missing.
pub fn storage_remote_read_multi_protocol(
    param: Option<PackRead<'_>>,
    file_read: &mut (dyn Any + Send + 'static),
) -> Result<Option<ProtocolServerResult>> {
    storage_remote_read_protocol(param, file_read)
}

// ---------------------------------------------------------------------------
// Write
// ---------------------------------------------------------------------------

/// Process a write-open request (`storageRemoteWriteOpenProtocol()`).
///
/// # Errors
/// Any pack error.
pub fn storage_remote_write_open_protocol(
    param: Option<PackRead<'_>>,
) -> Result<ProtocolServerResult> {
    let mut param = param_required(param)?;
    let file = read_str(&mut param)?;
    let mode_file = param.read_mode(ReadParam::Default)?;
    let mode_path = param.read_mode(ReadParam::Default)?;
    let user = read_str_opt(&mut param)?;
    let group = read_str_opt(&mut param)?;
    let time_modified = param.read_time(ReadParam::Default)?;
    let create_path = param.read_bool(ReadParam::Default)?;
    let sync_file = param.read_bool(ReadParam::Default)?;
    let sync_path = param.read_bool(ReadParam::Default)?;
    let atomic = param.read_bool(ReadParam::Default)?;
    let filter_param = param.read_pack(IdParam::Default)?;

    let session = WriteSession {
        file,
        mode_file,
        mode_path,
        user,
        group,
        time_modified,
        create_path,
        sync_file,
        sync_path,
        atomic,
        filter_param,
        data: Vec::new(),
    };

    let mut result = ProtocolServerResult::new(0);
    result.session_data_set(Box::new(session));

    Ok(result)
}

/// Process a write request (`storageRemoteWriteProtocol()`).
///
/// # Errors
/// Any pack error, or a protocol error when the session data is missing.
pub fn storage_remote_write_protocol(
    param: Option<PackRead<'_>>,
    file_write: &mut (dyn Any + Send + 'static),
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param_required(param)?;

    let session = file_write
        .downcast_mut::<WriteSession>()
        .ok_or_else(|| Error::throw(error_type("protocol"), "session is not a write session"))?;

    let bytes = param.read_bin(IdParam::Default)?.unwrap_or_default();
    session.data.extend_from_slice(&bytes);

    Ok(None)
}

/// Process a write-close request (`storageRemoteWriteCloseProtocol()`).
///
/// # Errors
/// Any storage/pack error, or a protocol error when the session data is missing.
pub fn storage_remote_write_close_protocol(
    param: Option<PackRead<'_>>,
    file_write: &mut (dyn Any + Send + 'static),
) -> Result<ProtocolServerResult> {
    assert!(param.is_none(), "assertion 'param == NULL' failed");

    let session = file_write
        .downcast_mut::<WriteSession>()
        .ok_or_else(|| Error::throw(error_type("protocol"), "session is not a write session"))?;

    let storage = remote_storage()?;

    let mut group = filter_group_from_pack(session.filter_param.as_deref())?;
    let raw = filter_apply(&mut group, &session.data)?;
    let results = filter_result_all(&group)?;

    // Write the received bytes verbatim: the transport filter group already decoded them, so the
    // file's own extension must not trigger a second compression pass.
    let mut writer = storage.new_write(&session.file, &session.options());
    writer.set_compression(None);
    writer.open()?;
    writer.write(&raw)?;
    writer.close()?;

    let mut result = ProtocolServerResult::new(0);
    result.data().write_pack(Some(&results), IdParam::Default)?;

    Ok(result)
}

// ---------------------------------------------------------------------------
// Handler list
// ---------------------------------------------------------------------------

/// The storage remote handler list (`PROTOCOL_SERVER_HANDLER_STORAGE_REMOTE_LIST`).
///
/// The remote command appends these to its handler array so a repository behind the remote role
/// serves every storage request.
#[must_use]
pub fn storage_remote_handler_list() -> Vec<ProtocolServerHandler> {
    vec![
        ProtocolServerHandler {
            command: STORAGE_FEATURE,
            open: None,
            process: Some(Box::new(storage_remote_feature_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_INFO,
            open: None,
            process: Some(Box::new(storage_remote_info_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_LINK_CREATE,
            open: None,
            process: Some(Box::new(storage_remote_link_create_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_LIST,
            open: None,
            process: Some(Box::new(storage_remote_list_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_PATH_CREATE,
            open: None,
            process: Some(Box::new(storage_remote_path_create_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_PATH_REMOVE,
            open: None,
            process: Some(Box::new(storage_remote_path_remove_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_PATH_SYNC,
            open: None,
            process: Some(Box::new(storage_remote_path_sync_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_READ,
            open: Some(Box::new(storage_remote_read_open_protocol)),
            process: None,
            process_session: Some(Box::new(storage_remote_read_protocol)),
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_READ_MULTI,
            open: Some(Box::new(storage_remote_read_multi_open_protocol)),
            process: None,
            process_session: Some(Box::new(storage_remote_read_multi_protocol)),
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_REMOVE,
            open: None,
            process: Some(Box::new(storage_remote_remove_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: STORAGE_WRITE,
            open: Some(Box::new(storage_remote_write_open_protocol)),
            process: None,
            process_session: Some(Box::new(storage_remote_write_protocol)),
            close: Some(Box::new(storage_remote_write_close_protocol)),
        },
    ]
}
