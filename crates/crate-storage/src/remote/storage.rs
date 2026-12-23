//! Remote storage driver — the proxy a local process uses in place of a local storage.
//!
//! Parity: `src/storage/remote/storage.c`, with the streaming halves in `src/storage/remote/read.c`
//! and `src/storage/remote/write.c`. Every operation is serialized into a pack and sent to the
//! remote process over a [`ProtocolClient`]; the remote handler performs it against the real
//! storage and answers in the same framing. An error from the remote arrives as the caller's own
//! [`crate_error::Error`] with the remote message intact, because that is exactly what the protocol
//! client returns.

use crate_error::{Error, error_type};
use crate_io::compress::CompressType;
use crate_io::filter_group::FilterGroup;
use crate_io::io::io_buffer_size;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_protocol::client::{ProtocolClient, ProtocolClientSession};
use crate_types::Buffer;

use crate::remote::filter::{
    compress_filter_param, decompress_filter_param, filter_apply, filter_group_from_pack,
};
use crate::remote::info::{InfoReadData, info_get};
use crate::remote::{
    STORAGE_FEATURE, STORAGE_INFO, STORAGE_LINK_CREATE, STORAGE_LIST, STORAGE_PATH_CREATE,
    STORAGE_PATH_REMOVE, STORAGE_PATH_SYNC, STORAGE_READ, STORAGE_REMOVE, STORAGE_WRITE,
};
use crate::storage::{FileType, InfoLevel, Storage, StorageInfo, WriteOptions};

/// Link type (`StorageLinkType`): symbolic link.
const STORAGE_LINK_SYM: u32 = 0;
/// Link type (`StorageLinkType`): hard link.
const STORAGE_LINK_HARD: u32 = 1;

/// Path expression callback (`StoragePathExpressionCallback`).
///
/// The remote driver resolves paths on the remote process, so the callback is accepted to match the
/// upstream constructor and is not consulted for path resolution here.
pub type PathExpressionCallback = fn(&str, &str) -> String;

/// The remote storage type id (`STORAGE_REMOTE_TYPE` = `STRID5("remote", 0xb47b4b20)`).
pub const STORAGE_REMOTE_TYPE: u64 = 0xb47b4b20;

/// A storage whose operations run on a remote process (`StorageRemote`).
#[derive(Debug)]
pub struct RemoteStorage {
    /// Base path reported by the remote (`storagePathP`).
    base_path: String,
    /// Default file mode.
    mode_file: u32,
    /// Default path mode.
    mode_path: u32,
    /// Is this storage writable?
    write: bool,
    /// Target time for versioned reads.
    target_time: i64,
    /// Protocol client to the remote process.
    client: ProtocolClient,
    /// Level to use for temporary transport compression (0 disables it).
    compress_level: u32,
    /// Features reported by the remote (`StorageInterface.feature`).
    feature: u64,
}

impl RemoteStorage {
    /// The remote's feature bitmask (`storageInterface(storage).feature`).
    #[must_use]
    pub fn feature(&self) -> u64 {
        self.feature
    }

    /// Is `feature` supported by the remote, mirroring `storageFeature()`?
    #[must_use]
    pub fn has_feature(&self, feature: u32) -> bool {
        self.feature >> feature & 1 != 0
    }

    /// The target time for versioned reads (`storageTargetTime()`).
    #[must_use]
    pub fn target_time(&self) -> i64 {
        self.target_time
    }

    /// Build a parameter writer (`protocolPackNew()`).
    fn pack() -> PackWrite<'static> {
        crate_protocol::pack_new()
    }

    /// Send a request with a parameter pack (`protocolClientRequestP`).
    fn request(&self, command: u64, param: PackWrite<'static>) -> Result<Vec<u8>, Error> {
        Ok(self
            .client
            .request(command, Some(param))?
            .unwrap_or_default())
    }

    /// Whether transport compression is enabled for this storage.
    fn compressible(&self) -> bool {
        self.compress_level > 0
    }

    /// The filter parameter pack the remote must run for a read (`compressFilterP`).
    fn read_filter_param(&self) -> Result<Option<Vec<u8>>, Error> {
        if self.compressible() {
            Ok(Some(compress_filter_param(
                CompressType::Lz4,
                self.compress_level as i32,
            )?))
        } else {
            Ok(None)
        }
    }

    /// The filter parameter pack the remote must run for a write (`decompressFilterP`).
    fn write_filter_param(&self) -> Result<Option<Vec<u8>>, Error> {
        if self.compressible() {
            Ok(Some(decompress_filter_param(CompressType::Lz4)?))
        } else {
            Ok(None)
        }
    }

    /// Collect every chunk the remote streams for an open read session.
    ///
    /// The open response begins with the exists flag (already checked by the caller); the rest of the
    /// framing is: a bool that is true at end-of-stream, a binary chunk when the bool is false, and
    /// the filter result pack when the session closes. This mirrors
    /// `storageReadRemoteStreamInternal()` / `storageReadRemoteStreamRead()`.
    fn read_stream(
        &self,
        session: &ProtocolClientSession,
        first: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        let mut compressed = Vec::new();
        let mut data = Some(first);
        let mut skip_exists = true;

        loop {
            let bytes = data.take().ok_or_else(|| {
                Error::throw(
                    error_type("format"),
                    "remote read response is missing its data pack",
                )
            })?;
            let mut reader = PackRead::new(&bytes);

            if skip_exists {
                let _ = reader.read_bool(ReadParam::Default)?;
                skip_exists = false;
            }

            let empty = reader.read_bool(ReadParam::Default)?;
            if !empty {
                let chunk = reader.read_bin(IdParam::Default)?.unwrap_or_default();
                compressed.extend_from_slice(&chunk);
            }

            if session.closed() {
                // The result pack is present at end-of-stream; the proxy has no local filter group
                // to receive it, so it is consumed to keep the framing aligned.
                let _ = reader.read_pack(IdParam::Default)?;
                break;
            }

            data = session.session_request(None)?;
        }

        if self.compressible() {
            // The remote compressed the stream for transport; decode it locally.
            let mut group =
                filter_group_from_pack(Some(&decompress_filter_param(CompressType::Lz4)?))?;
            filter_apply(&mut group, &compressed)
        } else {
            Ok(compressed)
        }
    }

    /// Open a remote write session and return it with the parameter pack already sent.
    ///
    /// # Errors
    /// Any protocol error from the open request.
    fn write_session_open(
        &self,
        path: &str,
        opts: &WriteOptions,
    ) -> Result<ProtocolClientSession, Error> {
        let session = self.client.session_new(STORAGE_WRITE, false);
        let wire_filter = self.write_filter_param()?;

        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        param.write_mode(opts.mode_file, WriteParam::Default)?;
        param.write_mode(opts.mode_path, WriteParam::Default)?;
        param.write_str(opts.user.as_deref().map(str::as_bytes), WriteParam::Default)?;
        param.write_str(
            opts.group.as_deref().map(str::as_bytes),
            WriteParam::Default,
        )?;
        param.write_time(opts.time_modified, WriteParam::Default)?;
        param.write_bool(opts.create_path, WriteParam::Default)?;
        param.write_bool(opts.sync_file, WriteParam::Default)?;
        param.write_bool(opts.sync_path, WriteParam::Default)?;
        param.write_bool(opts.atomic, WriteParam::Default)?;
        param.write_pack(wire_filter.as_deref(), IdParam::Default)?;

        session.session_open(Some(param))?;

        Ok(session)
    }

    /// Send `content` over an open write session and close it (`storageWriteRemote` + close).
    ///
    /// # Errors
    /// Any protocol error, or a compression error from the transport codec.
    fn write_session_send(
        &self,
        session: &ProtocolClientSession,
        content: &[u8],
    ) -> Result<(), Error> {
        let send = if self.compressible() {
            let mut group = FilterGroup::new();
            group.add(CompressType::Lz4.compress_filter(self.compress_level as i32, true)?);
            filter_apply(&mut group, content)?
        } else {
            content.to_vec()
        };

        for chunk in send.chunks(io_buffer_size().max(1)) {
            let mut param = Self::pack();
            param.write_bin(Some(&Buffer::from_bytes(chunk)), IdParam::Default)?;
            session.session_request(Some(param))?;
        }

        session.session_close()?;

        Ok(())
    }
}

/// Create a remote storage (`storageRemoteNew()`).
///
/// Sends the storage feature request to the remote, caches the returned base path and feature
/// bitmask, and returns the proxy driver.
///
/// # Errors
/// Any error from the feature request; a remote error surfaces with the remote's message.
pub fn storage_remote_new(
    mode_file: u32,
    mode_path: u32,
    write: bool,
    target_time: i64,
    path_expression_function: Option<PathExpressionCallback>,
    client: ProtocolClient,
    compress_level: u32,
) -> Result<RemoteStorage, Error> {
    assert!(mode_file != 0, "assertion 'modeFile != 0' failed");
    assert!(mode_path != 0, "assertion 'modePath != 0' failed");
    let _ = path_expression_function;

    let response = client.request(STORAGE_FEATURE, None)?.unwrap_or_default();
    let mut reader = PackRead::new(&response);

    let path = reader
        .read_str(IdParam::Default)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let feature = reader.read_u64(ReadParam::Default)?;

    Ok(RemoteStorage {
        base_path: path,
        mode_file,
        mode_path,
        write,
        target_time,
        client,
        compress_level,
        feature,
    })
}

impl Storage for RemoteStorage {
    fn mode_file(&self) -> u32 {
        self.mode_file
    }

    fn mode_path(&self) -> u32 {
        self.mode_path
    }

    fn is_write(&self) -> bool {
        self.write
    }

    fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Read a file (`storageRemoteOpen` + `storageReadRemote`).
    fn open_read(&self, path: &str, offset: u64, limit: Option<u64>) -> Result<Vec<u8>, Error> {
        let session = self.client.session_new(STORAGE_READ, false);
        let wire_filter = self.read_filter_param()?;

        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        param.write_u64(offset, WriteParam::Default)?;
        match limit {
            Some(limit) => param.write_u64(limit, WriteParam::Default)?,
            None => param.write_null()?,
        };
        param.write_str(None, WriteParam::Default)?;
        param.write_pack(wire_filter.as_deref(), IdParam::Default)?;

        let response = session.session_open(Some(param))?;
        let bytes = response.ok_or_else(|| {
            Error::throw(
                error_type("format"),
                "remote read open response is missing its data pack",
            )
        })?;
        let mut reader = PackRead::new(&bytes);
        let exists = reader.read_bool(ReadParam::Default)?;

        if !exists {
            return Err(Error::throw(
                error_type("file-missing"),
                format!("unable to open missing file '{path}' for read"),
            ));
        }

        self.read_stream(&session, bytes)
    }

    /// Create an empty file, opened and closed (`storageRemoteWriteOpen` + close).
    fn open_write(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        let session = self.write_session_open(path, opts)?;
        session.session_close()?;
        Ok(())
    }

    /// Append to a file. The remote write command truncates, so append is the same write.
    fn open_append(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        self.open_write(path, opts)
    }

    /// Write `content` to `path` (`storagePut` over the remote write session).
    fn write_file(&self, path: &str, content: &[u8], opts: &WriteOptions) -> Result<(), Error> {
        let session = self.write_session_open(path, opts)?;
        self.write_session_send(&session, content)
    }

    /// Remove a file (`storageRemoteRemove`).
    fn remove_file(&self, path: &str, error_on_missing: bool) -> Result<(), Error> {
        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        param.write_bool(error_on_missing, WriteParam::Default)?;
        self.request(STORAGE_REMOVE, param)?;
        Ok(())
    }

    /// Does a file exist (`storageRemoteInfo`)?
    fn exists(&self, path: &str) -> Result<bool, Error> {
        let info = self.info(path, InfoLevel::Basic, true)?;
        Ok(info.exists && info.file_type == FileType::File)
    }

    /// Get file info (`storageRemoteInfo`).
    fn info(&self, path: &str, level: InfoLevel, follow_link: bool) -> Result<StorageInfo, Error> {
        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        param.write_u32(level as u32, WriteParam::Default)?;
        param.write_bool(follow_link, WriteParam::Default)?;

        let response = self.request(STORAGE_INFO, param)?;
        let mut reader = PackRead::new(&response);
        let exists = reader.read_bool(ReadParam::Default)?;

        let mut info = StorageInfo {
            name: None,
            level,
            exists,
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

        if exists {
            info = info_get(&mut InfoReadData::default(), &mut reader, level)?;
        }

        Ok(info)
    }

    /// List a directory (`storageRemoteList`).
    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        param.write_u32(level as u32, WriteParam::Default)?;
        param.write_time(self.target_time, WriteParam::Default)?;

        let response = self.request(STORAGE_LIST, param)?;
        let mut reader = PackRead::new(&response);

        if !reader.read_bool(ReadParam::Default)? {
            return Err(Error::throw(
                error_type("path-open"),
                format!("unable to list file info for missing path '{path}'"),
            ));
        }

        let mut data = InfoReadData::default();
        let mut result = Vec::new();

        while reader.read_next()? {
            reader.read_obj_begin(IdParam::Default)?;

            let name = reader
                .read_str(IdParam::Default)?
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
            let mut info = info_get(&mut data, &mut reader, level)?;
            info.name = name;
            result.push(info);

            reader.read_obj_end()?;
        }

        Ok(result)
    }

    /// Rename a file: copy the bytes over the protocol, then remove the source.
    fn rename_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let contents = self.open_read(source, 0, None)?;
        self.write_file(
            destination,
            &contents,
            &crate::storage::write_options_default(),
        )?;
        self.remove_file(source, true)?;
        Ok(true)
    }

    /// Copy a file over the protocol.
    fn copy_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let contents = self.open_read(source, 0, None)?;
        self.write_file(
            destination,
            &contents,
            &crate::storage::write_options_default(),
        )?;
        Ok(true)
    }

    /// Create a directory (`storageRemotePathCreate`).
    fn create_dir(
        &self,
        path: &str,
        mode: u32,
        error_on_exists: bool,
        no_parent_create: bool,
    ) -> Result<(), Error> {
        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        param.write_bool(error_on_exists, WriteParam::Default)?;
        param.write_bool(no_parent_create, WriteParam::Default)?;
        param.write_mode(mode, WriteParam::Default)?;
        self.request(STORAGE_PATH_CREATE, param)?;
        Ok(())
    }

    /// Remove a directory (`storageRemotePathRemove`).
    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error> {
        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        param.write_bool(recursive, WriteParam::Default)?;

        let response = self.request(STORAGE_PATH_REMOVE, param)?;
        let mut reader = PackRead::new(&response);
        reader.read_bool(ReadParam::Default)
    }

    /// Sync a directory (`storageRemotePathSync`).
    fn sync_dir(&self, path: &str) -> Result<(), Error> {
        let mut param = Self::pack();
        param.write_str(Some(path.as_bytes()), WriteParam::Default)?;
        self.request(STORAGE_PATH_SYNC, param)?;
        Ok(())
    }

    /// Create a symbolic link (`storageRemoteLinkCreate`).
    fn symlink(&self, target: &str, link: &str) -> Result<(), Error> {
        self.link_create(target, link, STORAGE_LINK_SYM)
    }

    /// Create a hard link (`storageRemoteLinkCreate`).
    fn hardlink(&self, target: &str, link_path: &str) -> Result<(), Error> {
        self.link_create(target, link_path, STORAGE_LINK_HARD)
    }

    /// Change file permissions. The remote storage interface has no chmod request, so this reports
    /// the feature as unsupported exactly as a non-Posix driver would.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), Error> {
        let _ = (path, mode);
        Err(Error::throw(
            error_type("feature-not-supported"),
            "remote storage does not support chmod",
        ))
    }
}

impl RemoteStorage {
    /// Send a link-create request (`storageRemoteLinkCreate`).
    fn link_create(&self, target: &str, link_path: &str, link_type: u32) -> Result<(), Error> {
        let mut param = Self::pack();
        param.write_str(Some(target.as_bytes()), WriteParam::Default)?;
        param.write_str(Some(link_path.as_bytes()), WriteParam::Default)?;
        param.write_u32(link_type, WriteParam::Default)?;
        self.request(STORAGE_LINK_CREATE, param)?;
        Ok(())
    }
}
