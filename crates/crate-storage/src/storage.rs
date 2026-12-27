//! Storage interface: types and the [`Storage`] trait.
//!
//! Parity: `src/storage/storage.intern.h`, `src/storage/storage.h`, `src/storage/info.h`.

use crate_error::name::ASSERT;
use crate_error::{Error, error_type};

/// Storage capability bits (`StorageFeature`, `src/storage/storage.h`).
///
/// The discriminator values are the upstream enum positions, because
/// [`Storage::storage_feature`] indexes the driver's feature bitmask with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFeature {
    /// Does the storage support paths/directories?
    Path = 0,
    /// Do paths need to be synced for durability? (`Path` must also be enabled.)
    PathSync = 1,
    /// Does the storage support hard links?
    HardLink = 2,
    /// Does the storage support symbolic links?
    SymLink = 3,
    /// Does the storage support detailed info (user, group, mode, link destination)?
    InfoDetail = 4,
    /// Does the storage support versioning?
    Versioning = 5,
    /// Can reads be retried?
    ReadRetry = 6,
    /// Can missing files be detected on remove?
    FileRemoveMissing = 7,
}

/// The single bit for `feature` in a driver's feature bitmask (`1 << storageFeature`).
#[must_use]
pub const fn storage_feature_bit(feature: StorageFeature) -> u64 {
    1u64 << (feature as u32)
}

/// Link type for [`storage_link_create`] (`StorageLinkType`, `src/storage/storage.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageLinkType {
    /// Symbolic (or soft) link.
    Sym = 0,
    /// Hard link.
    Hard = 1,
}

/// Level of information requested from storage info/list calls.
///
/// Parity: `src/storage/info.h` `StorageInfoLevel`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum InfoLevel {
    /// Determined by driver capabilities.
    Default = 0,
    /// Only test for existence.
    Exists = 1,
    /// Include file type.
    Type = 2,
    /// Basic info (size, time).
    Basic = 3,
    /// Full detail (mode, user, group, link).
    Detail = 4,
}

/// Type of a filesystem entry.
///
/// Parity: `src/storage/info.h` `StorageType`. Values fixed (cross the wire).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FileType {
    /// Regular file.
    File = 0,
    /// Directory/path.
    Path = 1,
    /// Symbolic or hard link.
    Link = 2,
    /// Pipe, device, socket, etc.
    Special = 3,
}

/// File/path/link metadata.
///
/// Parity: `src/storage/info.h` `StorageInfo`.
#[derive(Clone, Debug)]
pub struct StorageInfo {
    /// Name of the entry (set by list, `None` for direct info calls).
    pub name: Option<String>,
    /// Level of information provided.
    pub level: InfoLevel,
    /// Does the entry exist?
    pub exists: bool,
    /// Type of entry.
    pub file_type: FileType,
    /// Size in bytes (files only; paths and links are 0).
    pub size: u64,
    /// Modification time (seconds since epoch).
    pub time_modified: i64,
    /// Version id when versioning is enabled.
    pub version_id: Option<String>,
    /// POSIX mode bits (real `stat` permission bits via `PermissionsExt::mode()`).
    pub mode: u32,
    /// Numeric user id. **Gap**: always `0` (std does not expose uid).
    pub user_id: u32,
    /// Numeric group id. **Gap**: always `0` (std does not expose gid).
    pub group_id: u32,
    /// User name. **Gap**: always `None`.
    pub user: Option<String>,
    /// Group name. **Gap**: always `None`.
    pub group: Option<String>,
    /// Symlink destination path (valid at Detail level for links).
    pub link_destination: Option<String>,
}

/// Parameters for opening a file for writing.
///
/// Parity: `StorageInterfaceNewWriteParam` in `src/storage/storage.intern.h`.
#[derive(Clone, Debug)]
pub struct WriteOptions {
    /// File mode (default 0640).
    pub mode_file: u32,
    /// Path mode for auto-created parent dirs (default 0750).
    pub mode_path: u32,
    /// Create parent paths automatically?
    pub create_path: bool,
    /// Sync file after write?
    pub sync_file: bool,
    /// Sync path after write?
    pub sync_path: bool,
    /// Write atomically (temp file + rename)?
    pub atomic: bool,
    /// Truncate existing file?
    pub truncate: bool,
    /// File owner user name (ignored, std gap).
    pub user: Option<String>,
    /// File owner group name (ignored, std gap).
    pub group: Option<String>,
    /// Modification time to set after write (ignored, std gap).
    pub time_modified: i64,
}

/// Create a `WriteOptions` with defaults matching upstream `STORAGE_MODE_FILE_DEFAULT` /
/// `STORAGE_MODE_PATH_DEFAULT`.
#[must_use]
pub fn write_options_default() -> WriteOptions {
    WriteOptions {
        mode_file: MODE_FILE_DEFAULT,
        mode_path: MODE_PATH_DEFAULT,
        create_path: true,
        sync_file: true,
        sync_path: true,
        atomic: true,
        truncate: true,
        user: None,
        group: None,
        time_modified: 0,
    }
}

/// Default file mode matching `STORAGE_MODE_FILE_DEFAULT` (0640).
pub const MODE_FILE_DEFAULT: u32 = 0o640;

/// Default path mode matching `STORAGE_MODE_PATH_DEFAULT` (0750).
pub const MODE_PATH_DEFAULT: u32 = 0o750;

/// Check whether `level` is at least `min`.
#[must_use]
pub fn level_ge(level: InfoLevel, min: InfoLevel) -> bool {
    level as u8 >= min as u8
}

/// A storage backend trait.
///
/// Parity: `src/storage/storage.c` `Storage` struct. Every method here maps to a function in
/// the upstream `StorageInterface` or one of its callers.
pub trait Storage {
    /// Default file mode for this storage.
    fn mode_file(&self) -> u32;
    /// Default path mode for this storage.
    fn mode_path(&self) -> u32;
    /// Is this storage writable?
    fn is_write(&self) -> bool;
    /// Base path of this storage.
    fn base_path(&self) -> &str;

    /// Is `feature` supported by this storage driver (`storageFeature()`)?
    ///
    /// The default is "unsupported"; drivers that carry a feature bitmask override this (the
    /// POSIX backend reports `Path`, `PathSync`, `HardLink`, `SymLink`, `InfoDetail` and
    /// `FileRemoveMissing`). The default matches the object-store drivers, whose upstream feature
    /// words are only `Versioning` and `ReadRetry`, so `InfoDetail` and the path/link features are
    /// genuinely absent.
    fn storage_feature(&self, _feature: StorageFeature) -> bool {
        false
    }

    /// Bytes to read over rather than re-open a file with a new offset (`StorageInterface.readOver`).
    ///
    /// Used by [`crate::read_multi::storage_new_read_multi`] to combine adjacent same-file ranges.
    /// 0 (no read over) when the driver does not set it, as the POSIX driver does not.
    fn read_over(&self) -> u64 {
        0
    }

    /// Target time for versioned reads (`Storage.targetTime`), or 0 for the current version.
    ///
    /// Set at construction from `storageRepoTargetTime()` for the versioned object stores; the
    /// resolver in [`crate::versioned`] reads it through `storageTargetTime()`. The default 0 is
    /// the non-versioned drivers, whose storage never carries a target time (`storagePosixNew`'s
    /// parameter struct has no target time at all, so a POSIX repository ignores
    /// `--repo-target-time`).
    fn target_time(&self) -> i64 {
        0
    }

    /// List `path` with the object versions current at `target_time`
    /// (`storageInterfaceListP(..., .targetTime = ...)`).
    ///
    /// The default driver does not support versioning, so a nonzero time is the `storageNew`
    /// invariant (`versioning required for time limit`); the versioned object stores override this
    /// to send a versioned listing. `target_time == 0` is the ordinary listing.
    ///
    /// # Errors
    /// The driver list error, or the `storageNew` assertion on a nonzero time for a driver without
    /// the [`StorageFeature::Versioning`] feature.
    fn info_list_at(
        &self,
        path: &str,
        level: InfoLevel,
        target_time: i64,
    ) -> Result<Vec<StorageInfo>, Error> {
        if target_time == 0 {
            self.info_list(path, level)
        } else {
            Err(Error::throw(
                error_type(ASSERT),
                "versioning required for time limit",
            ))
        }
    }

    /// Open a read for a specific object version (`storageNewRead(..., versionId)`).
    ///
    /// The default driver does not support versioning, so `version_id == None` is an ordinary read
    /// and a concrete version is the `storageNew` invariant. The versioned object stores override
    /// this to send the `versionId` of the read.
    ///
    /// # Errors
    /// The driver read error, or the `storageNew` assertion on a concrete version for a driver
    /// without the [`StorageFeature::Versioning`] feature.
    fn open_read_versioned(
        &self,
        path: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        match version_id {
            None => self.open_read(path, offset, limit),
            Some(_) => Err(Error::throw(
                error_type(ASSERT),
                "versioning required for time limit",
            )),
        }
    }

    /// Open a file for reading, returning its contents.
    fn open_read(&self, path: &str, offset: u64, limit: Option<u64>) -> Result<Vec<u8>, Error>;
    /// Open a file for writing.
    fn open_write(&self, path: &str, opts: &WriteOptions) -> Result<(), Error>;
    /// Open a file for appending.
    fn open_append(&self, path: &str, opts: &WriteOptions) -> Result<(), Error>;
    /// Write `content` to a file (`storagePut`), creating the parent path when `opts.create_path`
    /// is set. This is the content side of the write path that [`Storage::open_write`] opens.
    fn write_file(&self, path: &str, content: &[u8], opts: &WriteOptions) -> Result<(), Error>;
    /// Remove (unlink) a file.
    fn remove_file(&self, path: &str, error_on_missing: bool) -> Result<(), Error>;
    /// Check whether a regular file exists.
    fn exists(&self, path: &str) -> Result<bool, Error>;
    /// Get metadata for a file/path/link.
    fn info(&self, path: &str, level: InfoLevel, follow_link: bool) -> Result<StorageInfo, Error>;
    /// List entries in a directory.
    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error>;
    /// Rename (move) a file. Returns `false` for cross-device.
    fn rename_file(&self, source: &str, destination: &str) -> Result<bool, Error>;
    /// Copy a file.
    fn copy_file(&self, source: &str, destination: &str) -> Result<bool, Error>;
    /// Create a directory.
    fn create_dir(
        &self,
        path: &str,
        mode: u32,
        error_on_exists: bool,
        no_parent_create: bool,
    ) -> Result<(), Error>;
    /// Remove a directory (optionally recursive).
    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error>;
    /// Sync a directory (no-op in std-only backend).
    fn sync_dir(&self, path: &str) -> Result<(), Error>;
    /// Create a symbolic link.
    fn symlink(&self, target: &str, link: &str) -> Result<(), Error>;
    /// Create a hard link (`std::fs::hard_link`, `link(2)`). A driver without the `HardLink`
    /// feature refuses the request with `feature-not-supported`.
    fn hardlink(&self, target: &str, link_path: &str) -> Result<(), Error>;
    /// Change file permissions.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), Error>;
}

/// Errno ENOENT (no libc dependency).
pub const ENOENT: i32 = 2;
/// Errno EEXIST (no libc dependency).
pub const EEXIST: i32 = 17;

// ── Abstract storage API (src/storage/storage.c) ─────────────────────────────────────────────────
//
// Upstream's `storageCopy`/`storageMove`/`storageLinkCreate` operate on `StorageRead`/`StorageWrite`
// handles and its `storageNewItr`/`storageNewReadMulti` return the streaming iterator/multi-read
// objects. The port keeps the whole-buffer `Storage` trait as the driver seam, so these functions
// take the storage and the write handle (which carries the destination mode/timestamps/sync flags)
// rather than a driver-level read object. The receiver mapping is noted on each function.

/// Resolve `path` against a storage's base, mirroring `strZ(storagePathP(this, path))` for the
/// driver file names `storageMove` compares (`storagePosixMove`'s `strPath(strZ(file))`).
fn absolute_path(storage: &dyn Storage, path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else if storage.base_path() == "/" {
        format!("/{path}")
    } else {
        format!("{}/{}", storage.base_path(), path)
    }
}

/// Copy a file (`storageCopy`, `storage.c:154`).
///
/// Reads every byte of `source_path` from `source` and writes them through `destination`. The
/// destination's mode and timestamps are whatever the [`StorageWrite`](crate::write::StorageWrite)
/// was built with: the file is created with its `mode_file` and its `time_modified` (0 = leave the
/// current time), exactly as upstream, because `storageCopy` opens the destination writer the
/// caller already created rather than inventing new metadata for the copy.
///
/// Returns `false` when the source is missing and `ignore_missing` is set (upstream's
/// `storageReadIgnoreMissing()`); otherwise a missing source throws `FileMissingError` with
/// `STORAGE_ERROR_READ_MISSING` and `true` is returned on success.
///
/// # Errors
/// `file-missing` when the source is missing and not ignored, plus any destination open/write/close
/// error.
pub fn storage_copy(
    source: &dyn Storage,
    source_path: &str,
    ignore_missing: bool,
    destination: &mut crate::write::StorageWrite,
) -> Result<bool, Error> {
    if !source.exists(source_path)? {
        if ignore_missing {
            return Ok(false);
        }
        return Err(Error::throw(
            error_type("file-missing"),
            format!("unable to open missing file '{source_path}' for read"),
        ));
    }

    let bytes = source.open_read(source_path, 0, None)?;
    destination.open()?;
    destination.write(&bytes)?;
    destination.close()?;
    Ok(true)
}

/// Move a file (`storageMove`, `storage.c:498`).
///
/// First tries the atomic driver move (`rename(2)`, via [`Storage::rename_file`]). A cross-device
/// move (`EXDEV`) falls back to [`storage_copy`] followed by removing the source. A missing
/// destination path is created and the rename retried when the destination writer allows path
/// creation, mirroring `storagePosixMove()`; a missing source throws `file-missing` and a
/// non-creatable missing destination path throws `path-missing`. When the destination exists it is
/// atomically replaced by the rename, as POSIX `rename(2)` does.
///
/// When the destination writer syncs paths, the source path is synced after a successful rename
/// (only when the paths differ) and after a copy fallback, exactly as upstream.
///
/// # Errors
/// Any error from [`Storage::rename_file`], [`storage_copy`], [`Storage::create_dir`] or
/// [`Storage::sync_dir`].
pub fn storage_move(
    storage: &dyn Storage,
    source_path: &str,
    destination: &mut crate::write::StorageWrite,
) -> Result<(), Error> {
    let destination_path = destination.abs_name();

    let moved = match storage.rename_file(source_path, &destination_path) {
        Ok(result) => result,
        // Missing destination path: create it and retry when allowed (`storagePosixMove`).
        Err(error) if error.name() == "path-missing" && destination.get_create_path() => {
            let destination_dir = crate::write::parent_path(&destination_path);
            storage.create_dir(&destination_dir, destination.get_mode_path(), false, false)?;
            storage.rename_file(source_path, &destination_path)?
        }
        Err(error) => return Err(error),
    };

    if moved {
        if destination.get_sync_path() {
            let source_dir = crate::write::parent_path(&absolute_path(storage, source_path));
            if source_dir != crate::write::parent_path(&destination_path) {
                storage.sync_dir(&source_dir)?;
            }
        }
        return Ok(());
    }

    // Cross-device: copy, remove the source, then sync the source path (`storageMove`).
    storage_copy(storage, source_path, false, destination)?;
    storage.remove_file(source_path, true)?;
    if destination.get_sync_path() {
        storage.sync_dir(&crate::write::parent_path(&absolute_path(
            storage,
            source_path,
        )))?;
    }
    Ok(())
}

/// Create a path (`storagePathCreate`, `storage.c:706`).
///
/// `mode == 0` selects the storage's default path mode (`storagePathCreateParam.mode` handling).
/// The recursive behaviour, the exact-mode guarantee and `error_on_exists` are the driver's
/// [`Storage::create_dir`] semantics (`storagePosixPathCreate`).
///
/// # Errors
/// `path-create` when the directory cannot be created (including `no_parent_create` on a missing
/// parent, or `error_on_exists` on an existing path).
pub fn storage_path_create(
    storage: &dyn Storage,
    path: &str,
    error_on_exists: bool,
    no_parent_create: bool,
    mode: u32,
) -> Result<(), Error> {
    let mode = if mode != 0 { mode } else { storage.mode_path() };
    storage.create_dir(path, mode, error_on_exists, no_parent_create)
}

/// Does a path exist (`storagePathExists`, `storage.c:731`)?
///
/// A path is only a path: a regular file at the same name is `false`. Symlinks are followed, so a
/// symlink whose target is a directory reports `true` (`storageInfoP(..., .followLink = true)`).
///
/// # Errors
/// Any driver info error (e.g. permission denied).
pub fn storage_path_exists(storage: &dyn Storage, path: &str) -> Result<bool, Error> {
    let info = storage.info(path, InfoLevel::Basic, true)?;
    Ok(info.exists && info.file_type == FileType::Path)
}

/// The message of the link-type assertion in [`storage_link_create`], reproduced byte for byte
/// (`storage.c:459-461`).
pub const STORAGE_ERROR_LINK_TYPE: &str = "assertion '(param.linkType == storageLinkSym && storageFeature(this, storageFeatureSymLink)) || (param.linkType == storageLinkHard && storageFeature(this, storageFeatureHardLink))' failed";

/// Create a hard or symbolic link (`storageLinkCreate`, `storage.c:441`).
///
/// Asserts that the storage supports the requested link type before reaching the driver, exactly
/// as upstream does: `Sym` requires `storageFeatureSymLink` and `Hard` requires
/// `storageFeatureHardLink`. The driver call is [`Storage::symlink`] or [`Storage::hardlink`].
///
/// # Errors
/// `assert` with [`STORAGE_ERROR_LINK_TYPE`] when the backend does not support the link type, or
/// the driver's `file-open` error when the platform call fails.
pub fn storage_link_create(
    storage: &dyn Storage,
    target: &str,
    link_path: &str,
    link_type: StorageLinkType,
) -> Result<(), Error> {
    let supported = match link_type {
        StorageLinkType::Sym => storage.storage_feature(StorageFeature::SymLink),
        StorageLinkType::Hard => storage.storage_feature(StorageFeature::HardLink),
    };
    if !supported {
        return Err(Error::throw(
            error_type(crate_error::name::ASSERT),
            STORAGE_ERROR_LINK_TYPE,
        ));
    }
    match link_type {
        StorageLinkType::Sym => storage.symlink(target, link_path),
        StorageLinkType::Hard => storage.hardlink(target, link_path),
    }
}
