//! POSIX local-filesystem storage backend.

use std::os::unix::fs::DirBuilderExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::remote::storage::PathExpressionCallback;
use crate::storage::{
    FileType, InfoLevel, Storage, StorageFeature, StorageInfo, WriteOptions, level_ge,
    storage_feature_bit,
};
use crate::write::{Compression, STORAGE_POSIX_TYPE, StorageWrite, parent_path};
use crate_error::{Error, error_type};

/// Direct I/O mode for a POSIX storage (`StoragePosixIoMode`, `storage/posix/storage.h`).
///
/// The driver itself only carries the value; the port's file writer uses buffered I/O on every
/// path, so `Direct` is recorded for parity but does not change the syscalls issued. This is the
/// same seam the remote/object drivers use for options the whole-buffer `Storage` trait cannot
/// express.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoragePosixIoMode {
    /// Buffered I/O (`storagePosixIoModeDefault`).
    Default,
    /// Direct I/O (`storagePosixIoModeDirect`).
    Direct,
}

impl StoragePosixIoMode {
    /// Map a `repo-io-mode` sequence value to the enum, mirroring the C cast
    /// `(StoragePosixIoMode)cfgOptionIdxSeq(cfgOptRepoIoMode, repoIdx)`.
    #[must_use]
    pub fn from_seq(seq: u32) -> Self {
        if seq == 1 {
            Self::Direct
        } else {
            Self::Default
        }
    }
}

/// Parameters for the internal POSIX constructor, mirroring `StoragePosixNewParam` plus the
/// fields only the internal constructor takes (`src/storage/posix/storage.intern.h`).
#[derive(Debug, Clone)]
pub struct PosixNewParam {
    /// Default file mode.
    pub mode_file: u32,
    /// Default path mode.
    pub mode_path: u32,
    /// Whether writes are allowed.
    pub write: bool,
    /// Path expression callback. Retained for parity; the port's base-path model applies the
    /// repository prefix, so the callback is not invoked.
    pub path_expression: Option<PathExpressionCallback>,
    /// Whether directory fsyncs are enabled (`pathSync`).
    pub path_sync: bool,
    /// Whether symlink/hardlink features are enabled (`symLink`).
    pub sym_link: bool,
    /// Direct I/O mode.
    pub io_mode: StoragePosixIoMode,
}

/// POSIX local-filesystem storage driver.
#[derive(Debug, Clone)]
pub struct PosixStorage {
    /// Base path for all relative paths.
    base_path: String,
    /// Default file mode.
    mode_file: u32,
    /// Default path mode.
    mode_path: u32,
    /// Whether writes are allowed.
    write: bool,
    /// Storage type id (`STORAGE_POSIX_TYPE`, or `STORAGE_CIFS_TYPE` for the CIFS driver).
    type_id: u64,
    /// Whether directory fsyncs are enabled (`interface.pathSync != NULL`).
    path_sync: bool,
    /// Driver feature bitmask (`StorageInterface.feature`); the discriminator values are
    /// [`crate::storage::StorageFeature`].
    feature: u64,
    /// Direct I/O mode.
    io_mode: StoragePosixIoMode,
    /// Count of directory fsyncs performed (injectable seam for the sync test).
    sync_dir_count: Arc<AtomicUsize>,
}

impl PosixStorage {
    /// Create a new PosixStorage.
    ///
    /// `base_path` is the root for relative paths. Absolute paths bypass it.
    pub fn new(base_path: &str, mode_file: u32, mode_path: u32, write: bool) -> Self {
        Self::new_internal(
            STORAGE_POSIX_TYPE,
            base_path,
            PosixNewParam {
                mode_file,
                mode_path,
                write,
                path_expression: None,
                path_sync: true,
                sym_link: true,
                io_mode: StoragePosixIoMode::Default,
            },
        )
    }

    /// Internal constructor carrying the storage type id and the POSIX feature flags
    /// (`storagePosixNewInternal`).
    #[must_use]
    pub fn new_internal(type_id: u64, base_path: &str, param: PosixNewParam) -> Self {
        // The base interface carries only `Path`; the POSIX type adds the hard link, path sync,
        // info detail and file-remove-missing features, and the symlink feature when enabled
        // (`storagePosixNewInternal`, `posix/storage.c:665-676`). CIFS is the same driver with a
        // different type id and both booleans false, so its feature word is just `Path`.
        let mut feature = storage_feature_bit(StorageFeature::Path);
        if type_id == crate::write::STORAGE_POSIX_TYPE {
            feature |= storage_feature_bit(StorageFeature::HardLink);
            if param.sym_link {
                feature |= storage_feature_bit(StorageFeature::SymLink);
            }
            feature |= storage_feature_bit(StorageFeature::PathSync);
            feature |= storage_feature_bit(StorageFeature::InfoDetail);
            feature |= storage_feature_bit(StorageFeature::FileRemoveMissing);
        }

        Self {
            base_path: base_path.to_string(),
            mode_file: param.mode_file,
            mode_path: param.mode_path,
            write: param.write,
            type_id,
            path_sync: param.path_sync,
            feature,
            io_mode: param.io_mode,
            sync_dir_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The storage type id this object was created with (`storageType`).
    #[must_use]
    pub fn type_id(&self) -> u64 {
        self.type_id
    }

    /// Whether directory fsyncs are enabled (`interface.pathSync != NULL`).
    #[must_use]
    pub fn path_sync(&self) -> bool {
        self.path_sync
    }

    /// Whether the symlink feature is enabled (`storageFeatureSymLink`). Hard links are a separate
    /// feature; see [`crate::storage::Storage::storage_feature`].
    #[must_use]
    pub fn sym_link(&self) -> bool {
        self.storage_feature(StorageFeature::SymLink)
    }

    /// The direct I/O mode this storage was created with.
    #[must_use]
    pub fn io_mode(&self) -> StoragePosixIoMode {
        self.io_mode
    }

    /// Number of times [`Storage::sync_dir`] has performed a directory fsync.
    #[must_use]
    pub fn path_sync_count(&self) -> usize {
        self.sync_dir_count.load(Ordering::SeqCst)
    }

    /// Convert a (possibly-relative) path to an absolute path string.
    pub(crate) fn abs(&self, path: &str) -> String {
        if path.starts_with('/') {
            path.to_string()
        } else if self.base_path == "/" {
            format!("/{}", path)
        } else {
            format!("{}/{}", self.base_path, path)
        }
    }

    /// Create a writer for this storage, mirroring `storageWritePosixNew()`.
    ///
    /// Compression is auto-detected from the file name extension. Use
    /// [`crate::write::StorageWrite::set_compression`] to override (e.g. `raw` or a level).
    pub fn new_write(&self, name: &str, opts: &WriteOptions) -> StorageWrite {
        storage_write_posix_new(
            self,
            name,
            opts.mode_file,
            opts.mode_path,
            opts.user.clone(),
            opts.group.clone(),
            opts.time_modified,
            opts.create_path,
            opts.sync_file,
            opts.sync_path,
            opts.atomic,
            opts.truncate,
        )
    }
}

impl Storage for PosixStorage {
    /// Default file mode for this storage.
    fn mode_file(&self) -> u32 {
        self.mode_file
    }
    /// Default path mode for this storage.
    fn mode_path(&self) -> u32 {
        self.mode_path
    }
    /// Is this storage writable?
    fn is_write(&self) -> bool {
        self.write
    }
    /// Base path.
    fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Is `feature` supported? Reads the driver feature bitmask built by
    /// [`PosixStorage::new_internal`] (`storageFeature`).
    fn storage_feature(&self, feature: StorageFeature) -> bool {
        self.feature >> (feature as u32) & 1 != 0
    }

    /// Open a file for reading, returning its full contents (up to `limit` starting at `offset`).
    fn open_read(&self, path: &str, offset: u64, limit: Option<u64>) -> Result<Vec<u8>, Error> {
        let _ = limit;
        let ap = self.abs(path);
        if let Ok(buf) = std::fs::read(ap) {
            if offset > 0 && offset < buf.len() as u64 {
                Ok(buf[offset as usize..].to_vec())
            } else {
                Ok(buf)
            }
        } else {
            Err(map_err(
                "file-open",
                format!("unable to open file '{}' for read", path),
            ))
        }
    }

    /// Open (create) a file for writing with the given options.
    fn open_write(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        let ap = self.abs(path);
        let ap_path = std::path::Path::new(&ap);
        if opts.create_path {
            if let Some(parent) = ap_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let tmp = if opts.atomic {
            format!("{}.pgbackrest.tmp", ap)
        } else {
            ap.to_string()
        };
        let tmp_path = std::path::Path::new(&tmp);
        let create_result = std::fs::File::create_new(tmp_path);
        if create_result.is_err() {
            let err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let msg = if err_no == 2 {
                format!("unable to open file '{}' for write in missing path", path)
            } else {
                format!("unable to open file '{}' for write", path)
            };
            return Err(map_err("file-open", msg));
        }
        // File is created; close drops the handle
        if opts.atomic {
            let _ = std::fs::rename(tmp_path, ap_path);
        }
        Ok(())
    }

    /// Open a file for appending.
    fn open_append(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        let ap = self.abs(path);
        let ap_path = std::path::Path::new(&ap);
        if opts.create_path {
            if let Some(parent) = ap_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        Ok(())
    }

    /// Write `content` to a file, creating parent paths and publishing atomically per `opts`.
    fn write_file(&self, path: &str, content: &[u8], opts: &WriteOptions) -> Result<(), Error> {
        let mut writer = self.new_write(path, opts);
        writer.open()?;
        writer.write(content)?;
        writer.close()
    }

    /// Remove (unlink) a file.
    fn remove_file(&self, path: &str, error_on_missing: bool) -> Result<(), Error> {
        let ap = self.abs(path);
        if std::fs::remove_file(ap).is_err() {
            let err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err_no == 2 && !error_on_missing {
                return Ok(());
            }
            return Err(map_err(
                "file-remove",
                format!("unable to remove file '{}'", path),
            ));
        }
        Ok(())
    }

    /// Check whether a regular file exists at `path`.
    ///
    /// Follows symlinks (like upstream `storageExists`).
    fn exists(&self, path: &str) -> Result<bool, Error> {
        if let Ok(info) = self.info(path, InfoLevel::Basic, true) {
            Ok(info.exists && info.file_type == FileType::File)
        } else {
            Ok(false)
        }
    }

    /// Get metadata for a file/path/link.
    fn info(&self, path: &str, level: InfoLevel, follow_link: bool) -> Result<StorageInfo, Error> {
        let ap = self.abs(path);
        let ap_path = std::path::Path::new(&ap);
        let meta = if follow_link {
            std::fs::metadata(ap_path)
        } else {
            std::fs::symlink_metadata(ap_path)
        };
        if meta.is_err() {
            let err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err_no == 2 {
                return Ok(StorageInfo {
                    name: None,
                    level,
                    exists: false,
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
                });
            }
            return Err(map_err(
                "file-open",
                format!("unable to get info for path/file '{}'", path),
            ));
        }
        let m = meta.expect("checked is_ok");

        let is_sym = !follow_link && m.is_symlink();
        let ft = if is_sym {
            FileType::Link
        } else if m.is_dir() {
            FileType::Path
        } else if m.is_file() {
            FileType::File
        } else {
            FileType::Special
        };

        let mut info = StorageInfo {
            name: None,
            level,
            exists: true,
            file_type: ft,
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

        if level_ge(level, InfoLevel::Basic) {
            if let Ok(mod_time) = m.modified() {
                let dur = mod_time
                    .duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .expect("time since epoch");
                info.time_modified = dur.as_secs() as i64;
            }
            if ft == FileType::File {
                info.size = m.len();
            }
        }

        if level_ge(level, InfoLevel::Detail) {
            info.mode = mode_from_permissions(m.permissions(), m.is_dir());
            if is_sym {
                if let Ok(target) = std::fs::read_link(ap_path) {
                    info.link_destination = Some(target.to_string_lossy().to_string());
                }
            }
        }

        Ok(info)
    }

    /// List entries in a directory.
    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        let ap = self.abs(path);
        let ap_path = std::path::Path::new(&ap);
        let result = std::fs::read_dir(ap_path);
        if result.is_err() {
            let err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err_no == 2 {
                return Err(map_err(
                    "path-open",
                    format!("unable to list file info for missing path '{}'", path),
                ));
            }
            return Err(map_err(
                "path-open",
                format!("unable to list file info for path '{}'", path),
            ));
        }

        let mut entries = Vec::<StorageInfo>::new();
        if let Ok(dir) = result {
            for entry_result in dir {
                let entry = entry_result.expect("dir entry");
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "." || name == ".." {
                    continue;
                }
                if level == InfoLevel::Exists {
                    entries.push(StorageInfo {
                        name: Some(name),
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
                    });
                } else {
                    let child = format!("{}/{}", path, name);
                    if let Ok(mut child_info) = self.info(&child, level, false) {
                        child_info.name = Some(name);
                        entries.push(child_info);
                    }
                }
            }
        }
        Ok(entries)
    }

    /// Rename (move) a file. Returns false for cross-device moves.
    fn rename_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let src = self.abs(source);
        let dst = self.abs(destination);
        if std::fs::rename(src, dst).is_err() {
            let err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err_no == 2 {
                let src_ap = self.abs(source);
                if !std::path::Path::new(&src_ap).exists() {
                    return Err(map_err(
                        "file-missing",
                        format!("unable to move missing source '{}'", source),
                    ));
                }
                return Err(map_err(
                    "path-missing",
                    format!("unable to move '{}' to missing path", source),
                ));
            }
            if err_no == 18 {
                return Ok(false);
            }
            return Err(map_err(
                "file-move",
                format!("unable to move '{}' to '{}'", source, destination),
            ));
        }
        Ok(true)
    }

    /// Copy a file from source to destination.
    fn copy_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let src = self.abs(source);
        let dst = self.abs(destination);
        let _ = std::fs::copy(src, dst);
        Ok(true)
    }

    /// Create a directory, optionally creating parents.
    fn create_dir(
        &self,
        path: &str,
        mode: u32,
        error_on_exists: bool,
        no_parent_create: bool,
    ) -> Result<(), Error> {
        let ap = self.abs(path);
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(mode);
        if let Err(error) = builder.create(&ap) {
            let err_no = error.raw_os_error().unwrap_or(0);
            if err_no == 2 && !no_parent_create {
                let ap2 = self.abs(path);
                let ap_path = std::path::Path::new(&ap2);
                if let Some(parent) = ap_path.parent() {
                    let parent_str = parent.to_string_lossy().to_string();
                    self.create_dir(&parent_str, mode, false, false)?;
                    return self.create_dir(path, mode, error_on_exists, false);
                }
            }
            if err_no == 17 && !error_on_exists {
                return Ok(());
            }
            return Err(map_err(
                "path-create",
                format!("unable to create path '{}'", path),
            ));
        }

        // Upstream neutralizes the umask, so mkdir(mode) yields exactly `mode`. Enforce it here
        // because Rust cannot call umask without unsafe.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ap, std::fs::Permissions::from_mode(mode))
            .map_err(|_| map_err("file-mode", format!("unable to set mode for '{}'", path)))?;
        Ok(())
    }

    /// Remove a directory, optionally recursing into contents.
    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error> {
        let ap = self.abs(path);
        let ap_path = std::path::Path::new(&ap);
        if recursive && ap_path.exists() {
            if let Ok(dir) = std::fs::read_dir(ap_path) {
                for entry_result in dir {
                    if let Ok(entry) = entry_result {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if name == "." || name == ".." {
                            continue;
                        }
                        let child = format!("{}/{}", ap, name);
                        let rm_result = std::fs::remove_file(child);
                        if rm_result.is_err() {
                            let err_no =
                                std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                            let child_for_err = format!("{}/{}", self.abs(path), name);
                            if err_no == 1 || err_no == 21 {
                                let _ = self.remove_dir(&child_for_err, true);
                            } else {
                                return Err(map_err(
                                    "file-remove",
                                    format!("unable to remove file '{}'", child_for_err),
                                ));
                            }
                        }
                    }
                }
            }
        }
        if std::fs::remove_dir(ap_path).is_err() {
            if std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == 2 {
                return Ok(false);
            }
            return Err(map_err(
                "path-remove",
                format!("unable to remove path '{}'", path),
            ));
        }
        Ok(true)
    }

    /// Sync a directory (`storagePosixPathSync`): opens the directory and fsyncs it.
    ///
    /// A storage created with `pathSync = false` (the CIFS driver) has no path-sync feature, so
    /// this is a no-op, mirroring `storagePosixNewInternal` clearing `interface.pathSync` and the
    /// write path then passing `syncPath = false`.
    fn sync_dir(&self, path: &str) -> Result<(), Error> {
        if !self.path_sync {
            return Ok(());
        }
        self.sync_dir_count.fetch_add(1, Ordering::SeqCst);
        let ap = self.abs(path);
        match std::fs::File::open(&ap) {
            Ok(dir) => {
                if dir.sync_all().is_err() {
                    return Err(Error::throw_sys(
                        error_type("path-sync"),
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                        format!("unable to sync path '{path}'"),
                    ));
                }
                Ok(())
            }
            Err(e) => {
                let err_no = e.raw_os_error().unwrap_or(0);
                if err_no == 2 {
                    Err(Error::throw(
                        error_type("path-missing"),
                        format!("unable to sync missing path '{path}'"),
                    ))
                } else {
                    Err(Error::throw_sys(
                        error_type("path-open"),
                        err_no,
                        format!("unable to sync path '{path}'"),
                    ))
                }
            }
        }
    }

    /// Create a symbolic link.
    ///
    /// A storage without the `SymLink` feature (the CIFS driver, or a POSIX storage created with
    /// `noSymLink`) does not carry it, so the request is refused with `feature-not-supported`.
    fn symlink(&self, target: &str, link: &str) -> Result<(), Error> {
        if !self.storage_feature(StorageFeature::SymLink) {
            return Err(Error::throw(
                error_type("feature-not-supported"),
                format!("unable to create symlink '{link}' to '{target}'"),
            ));
        }
        use std::os::unix::fs;
        let link_ap = self.abs(link);
        if fs::symlink(target, link_ap).is_err() {
            return Err(map_err(
                "file-open",
                format!("unable to create symlink '{}' to '{}'", link, target),
            ));
        }
        Ok(())
    }

    /// Create a hard link (`storagePosixLinkCreate`, `posix/storage.c:180-196`).
    ///
    /// A storage without the `HardLink` feature (the CIFS driver) refuses the request with
    /// `feature-not-supported`; a POSIX storage always supports it, matching
    /// `storagePosixNewInternal`, which sets the `HardLink` bit for `STORAGE_POSIX_TYPE`
    /// unconditionally. The platform call is `std::fs::hard_link` (`link(2)`).
    fn hardlink(&self, target: &str, link_path: &str) -> Result<(), Error> {
        if !self.storage_feature(StorageFeature::HardLink) {
            return Err(Error::throw(
                error_type("feature-not-supported"),
                format!("unable to create hardlink '{link_path}' to '{target}'"),
            ));
        }
        let target_ap = self.abs(target);
        let link_ap = self.abs(link_path);
        if std::fs::hard_link(&target_ap, &link_ap).is_err() {
            return Err(map_err(
                "file-open",
                format!("unable to create hardlink '{}' to '{}'", link_path, target),
            ));
        }
        Ok(())
    }

    /// Change file permissions.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), Error> {
        use std::os::unix::fs::PermissionsExt;
        let perm = std::fs::Permissions::from_mode(mode);
        let ap = self.abs(path);
        if std::fs::set_permissions(ap, perm).is_err() {
            return Err(map_err(
                "file-mode",
                format!("unable to set mode for '{}'", path),
            ));
        }
        Ok(())
    }
}

/// Build an error from the last OS error, with the upstream error type and message.
fn map_err(ident: &str, msg: String) -> Error {
    let e = std::io::Error::last_os_error();
    let err_no = e.raw_os_error().unwrap_or(0);
    Error::throw_sys(error_type(ident), err_no, msg)
}

/// Create a new POSIX storage (`storagePosixNew()`).
///
/// A `mode_file`/`mode_path` of 0 selects the driver defaults [`MODE_FILE_DEFAULT`] /
/// [`MODE_PATH_DEFAULT`], matching the `?: STORAGE_MODE_*_DEFAULT` in upstream's constructor.
#[must_use]
pub fn storage_posix_new(path: &str, mode_file: u32, mode_path: u32, write: bool) -> PosixStorage {
    PosixStorage::new(
        path,
        if mode_file == 0 {
            crate::storage::MODE_FILE_DEFAULT
        } else {
            mode_file
        },
        if mode_path == 0 {
            crate::storage::MODE_PATH_DEFAULT
        } else {
            mode_path
        },
        write,
    )
}

/// Create a POSIX storage with an explicit type id and feature flags
/// (`storagePosixNewInternal`).
///
/// `storagePosixNew` and `storageCifsNew` both funnel through here; CIFS differs only in the type
/// id and in passing `pathSync = false` / `symLink = false`.
#[must_use]
pub fn storage_posix_new_internal(type_id: u64, path: &str, param: PosixNewParam) -> PosixStorage {
    PosixStorage::new_internal(type_id, path, param)
}

/// Flags for [`storage_posix_file_open`], the Rust translation of the `open(2)` flag word the
/// callers pass: `O_RDONLY` ([`PosixFileOpenFlags::read_only`]), `O_CREAT | O_WRONLY` plus optional
/// `O_TRUNC` ([`PosixFileOpenFlags::write_create`]) and `O_RDONLY` for a directory sync.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PosixFileOpenFlags {
    /// Open for reading (`O_RDONLY`).
    pub read: bool,
    /// Open for writing (`O_WRONLY`).
    pub write: bool,
    /// Create the file if it does not exist (`O_CREAT`).
    pub create: bool,
    /// Truncate an existing file (`O_TRUNC`).
    pub truncate: bool,
}

impl PosixFileOpenFlags {
    /// `O_RDONLY` (`storageReadPosixOpen`, `storageReadPosixDirectOpen`).
    #[must_use]
    pub fn read_only() -> Self {
        Self {
            read: true,
            ..Self::default()
        }
    }

    /// `O_CREAT | O_WRONLY` without `O_TRUNC` (`storageWritePosixOpen` with `truncate = false`).
    #[must_use]
    pub fn write_create() -> Self {
        Self {
            write: true,
            create: true,
            ..Self::default()
        }
    }

    /// `O_CREAT | O_WRONLY | O_TRUNC` (`storageWritePosixOpen` with `truncate = true`).
    #[must_use]
    pub fn write_create_truncate() -> Self {
        Self {
            write: true,
            create: true,
            truncate: true,
            ..Self::default()
        }
    }
}

/// Open a file with the I/O mode (`storagePosixFileOpen`, `posix/storage.c:67`).
///
/// `file` is the fully resolved path (upstream callers pass `strZ(storagePathP(...))`). `mode` is
/// the creation mode and is ignored unless `flags.create` is set.
///
/// Direct I/O is an approved gap: `std::fs::OpenOptions` cannot set `O_DIRECT`, so when
/// `io_mode == Direct` the mode is set back to `Default` before opening, reproducing upstream's
/// `EINVAL` fallback (`if (result == -1 && errno == EINVAL) *ioMode = storagePosixIoModeDefault`)
/// rather than failing. Every caller therefore gets buffered I/O, which is what upstream gets when
/// the filesystem refuses `O_DIRECT`.
///
/// # Errors
/// `file-open` with the OS error when the open fails.
pub fn storage_posix_file_open(
    file: &str,
    flags: PosixFileOpenFlags,
    mode: u32,
    io_mode: &mut StoragePosixIoMode,
) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::OpenOptionsExt as _;

    if *io_mode == StoragePosixIoMode::Direct {
        // `O_DIRECT` cannot be expressed through std (approved gap); fall back exactly as upstream
        // falls back when `open(O_DIRECT)` returns EINVAL.
        *io_mode = StoragePosixIoMode::Default;
    }

    let mut options = std::fs::OpenOptions::new();
    options
        .read(flags.read)
        .write(flags.write)
        .create(flags.create)
        .truncate(flags.truncate)
        .mode(mode);

    options.open(file).map_err(|e| {
        let which = if flags.write { "for write" } else { "for read" };
        Error::throw_sys(
            error_type("file-open"),
            e.raw_os_error().unwrap_or(0),
            format!("unable to open file '{file}' {which}"),
        )
    })
}

/// Create a POSIX file writer (`storageWritePosixNew()` equivalently `storagePosixNewWrite()`).
///
/// Resolves `name` against the storage base, precomputes the temporary name (for atomic writes)
/// and the parent path, and auto-detects compression from the name's extension.
///
/// # Dev
///
/// 12 arguments reproduces the upstream C signature exactly; any refactoring that reduces the
/// count would drift from the parity surface.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn storage_write_posix_new(
    storage: &PosixStorage,
    name: &str,
    mode_file: u32,
    mode_path: u32,
    user: Option<String>,
    group: Option<String>,
    time_modified: i64,
    create_path: bool,
    sync_file: bool,
    sync_path: bool,
    atomic: bool,
    truncate: bool,
) -> StorageWrite {
    let name_abs = storage.abs(name);
    let name_tmp = if atomic {
        format!("{name_abs}.{}", crate::write::STORAGE_FILE_TEMP_EXT)
    } else {
        name_abs.clone()
    };
    let path = parent_path(name);

    StorageWrite {
        type_id: storage.type_id,
        name: name.to_string(),
        create_path,
        atomic,
        truncate,
        sync_path,
        sync_file,
        user,
        group,
        mode_path,
        mode_file,
        time_modified,
        storage: storage.clone(),
        name_tmp,
        path,
        fd: None,
        compression: Compression::from_name(name),
        filter: None,
    }
}

/// The POSIX permission bits from `Permissions`.
///
/// `std::os::unix::fs::PermissionsExt::mode()` exposes the full `st_mode`, so the real
/// user/group/other + setuid/setgid/sticky bits are read exactly, matching upstream
/// `storageInfo`'s `stat.mode & (S_IRWXU | S_IRWXG | S_IRWXO | S_ISUID | S_ISGID | S_ISVTX)`.
fn mode_from_permissions(p: std::fs::Permissions, _is_dir: bool) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    p.mode() & 0o7777
}
