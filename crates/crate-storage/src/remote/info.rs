//! Shared storage-info wire encoding for the remote storage protocol.
//!
//! Parity: the `storageRemoteInfoProtocolPut()` half of `src/storage/remote/protocol.c` and the
//! `storageRemoteInfoGet()` half of `src/storage/remote/storage.c`. The two halves are written once
//! here so the client and the server cannot drift.
//!
//! Fields that do not change from one entry to the next are written as defaults (a skipped field id)
//! to save bandwidth; the reader supplies the same `defaultValue`, so the value is recovered without
//! a wire byte. This is why the writer and the reader must share the state structs.

use crate_error::Result;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};

use crate::storage::{FileType, InfoLevel, StorageInfo, level_ge};

/// Per-call defaults the server remembers between list entries (`StorageRemoteInfoProtocolWriteData`).
#[derive(Debug, Default)]
pub struct InfoWriteData {
    /// `timeModified` from the last call.
    pub time_modified_last: i64,
    /// `mode` from the last call.
    pub mode_last: u32,
    /// `userId` from the last call.
    pub user_id_last: u32,
    /// `groupId` from the last call.
    pub group_id_last: u32,
    /// `user` from the last call.
    pub user: Option<Vec<u8>>,
    /// `group` from the last call.
    pub group: Option<Vec<u8>>,
}

/// Per-call defaults the client remembers between list entries (`StorageRemoteInfoData`).
#[derive(Debug, Default)]
pub struct InfoReadData {
    /// `timeModified` from the last call.
    pub time_modified_last: i64,
    /// `mode` from the last call.
    pub mode_last: u32,
    /// `userId` from the last call.
    pub user_id_last: u32,
    /// `groupId` from the last call.
    pub group_id_last: u32,
    /// `user` from the last call.
    pub user: Option<Vec<u8>>,
    /// `group` from the last call.
    pub group: Option<Vec<u8>>,
}

fn to_bytes(value: &str) -> Vec<u8> {
    value.as_bytes().to_vec()
}

/// Write one storage info entry (`storageRemoteInfoProtocolPut()`).
///
/// The caller only reaches this when the entry exists, so `exists` is not written here.
///
/// # Errors
/// Any pack write error.
pub fn info_put(
    data: &mut InfoWriteData,
    write: &mut PackWrite<'_>,
    info: &StorageInfo,
) -> Result<()> {
    write.write_u32(info.file_type as u32, WriteParam::Default)?;
    write.write_time(
        info.time_modified - data.time_modified_last,
        WriteParam::Default,
    )?;

    if info.file_type == FileType::File {
        write.write_u64(info.size, WriteParam::Default)?;
    }

    write.write_str(
        info.version_id.as_deref().map(str::as_bytes),
        WriteParam::Default,
    )?;

    if level_ge(info.level, InfoLevel::Detail) {
        write.write_mode(info.mode, WriteParam::DefaultValue(data.mode_last))?;
        write.write_u32(info.user_id, WriteParam::DefaultValue(data.user_id_last))?;

        match &info.user {
            None => {
                write.write_bool(true, WriteParam::Default)?;
            }
            Some(user) => {
                write.write_bool(false, WriteParam::Default)?;
                write.write_str(
                    Some(user.as_bytes()),
                    WriteParam::DefaultValue(data.user.as_deref()),
                )?;
            }
        }

        write.write_u32(info.group_id, WriteParam::DefaultValue(data.group_id_last))?;

        match &info.group {
            None => {
                write.write_bool(true, WriteParam::Default)?;
            }
            Some(group) => {
                write.write_bool(false, WriteParam::Default)?;
                write.write_str(
                    Some(group.as_bytes()),
                    WriteParam::DefaultValue(data.group.as_deref()),
                )?;
            }
        }

        if info.file_type == FileType::Link {
            write.write_str(
                info.link_destination.as_deref().map(str::as_bytes),
                WriteParam::Default,
            )?;
        }
    }

    data.time_modified_last = info.time_modified;
    data.mode_last = info.mode;
    data.user_id_last = info.user_id;
    data.group_id_last = info.group_id;

    if let Some(user) = &info.user
        && data.user.as_deref() != Some(user.as_bytes())
    {
        data.user = Some(to_bytes(user));
    }

    if let Some(group) = &info.group
        && data.group.as_deref() != Some(group.as_bytes())
    {
        data.group = Some(to_bytes(group));
    }

    Ok(())
}

/// Read one storage info entry (`storageRemoteInfoGet()`).
///
/// # Errors
/// Any pack read error.
pub fn info_get(
    data: &mut InfoReadData,
    read: &mut PackRead<'_>,
    level: InfoLevel,
) -> Result<StorageInfo> {
    let mut info = StorageInfo {
        name: None,
        level,
        exists: true,
        file_type: FileType::File,
        size: 0,
        time_modified: 0,
        version_id: None,
        mode: 0,
        user_id: 0,
        group_id: 0,
        user: None,
        group: None,
        link_destination: None,
    };

    info.file_type = match read.read_u32(ReadParam::Default)? {
        1 => FileType::Path,
        2 => FileType::Link,
        3 => FileType::Special,
        _ => FileType::File,
    };
    info.time_modified = read.read_time(ReadParam::Default)? + data.time_modified_last;

    if info.file_type == FileType::File {
        info.size = read.read_u64(ReadParam::Default)?;
    }

    info.version_id = read
        .read_str(IdParam::Default)?
        .map(|value| String::from_utf8_lossy(&value).into_owned());

    if level_ge(level, InfoLevel::Detail) {
        info.mode = read.read_mode(ReadParam::DefaultValue(data.mode_last))?;
        info.user_id = read.read_u32(ReadParam::DefaultValue(data.user_id_last))?;

        if read.read_bool(ReadParam::Default)? {
            info.user = None;
        } else {
            info.user = read
                .read_str(IdParam::Default)?
                .map(|value| String::from_utf8_lossy(&value).into_owned());
        }

        info.group_id = read.read_u32(ReadParam::DefaultValue(data.group_id_last))?;

        if read.read_bool(ReadParam::Default)? {
            info.group = None;
        } else {
            info.group = read
                .read_str(IdParam::Default)?
                .map(|value| String::from_utf8_lossy(&value).into_owned());
        }

        if info.file_type == FileType::Link {
            info.link_destination = read
                .read_str(IdParam::Default)?
                .map(|value| String::from_utf8_lossy(&value).into_owned());
        }
    }

    data.time_modified_last = info.time_modified;
    data.mode_last = info.mode;
    data.user_id_last = info.user_id;
    data.group_id_last = info.group_id;

    if let Some(user) = &info.user
        && data.user.as_deref() != Some(user.as_bytes())
    {
        data.user = Some(to_bytes(user));
    }

    if let Some(group) = &info.group
        && data.group.as_deref() != Some(group.as_bytes())
    {
        data.group = Some(to_bytes(group));
    }

    Ok(info)
}

/// A convenience wrapper used by the single-entry info handler.
///
/// # Errors
/// Any pack write error.
pub fn info_put_single(write: &mut PackWrite<'_>, info: &StorageInfo) -> Result<()> {
    info_put(&mut InfoWriteData::default(), write, info)
}
