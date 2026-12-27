//! Repository reads at a target time — the generic target-time layer of `src/storage/storage.c`.
//!
//! Parity: `--repo-target-time` ("Allow repositories on versioned storage to be read at a target
//! time", release 2.54.0). Upstream constructs a versioned repository storage with a
//! `targetTime` (`storageNew`, `storage.c:76-97`); every read then resolves the object version
//! current at that time instead of the current object:
//!
//! * [`VersionedStorage::info`] reproduces `storageInfo()`'s target-time branch
//!   (`storage.c:289-334`): the file's *parent* is listed at [`InfoLevel::Basic`] with the target
//!   time and the entry for the file's base name carries the resolved `versionId`. The listing is
//!   cached per parent path exactly as `Storage.cacheList` caches it (`storage.c:290-313`).
//! * [`VersionedStorage::read`] reproduces `storageNewRead()`'s target-time branch
//!   (`storage.c:505-535`): the version id is resolved through `info` (missing version →
//!   `FileMissingError "unable to open missing file '%s' for read"`), then the driver opens the
//!   read at that version.
//! * [`VersionedStorage::version_id`] is the version resolution `storageReadMultiAdd()` performs
//!   for each file (`readMulti.c:496-520`) so a multi-read reads every member at the target time.
//!
//! The two construction invariants upstream enforces in `storageNew` (`versioning required for
//! time limit` and `time limit requires read-only storage`, `storage.c:93-97`) are checked by
//! [`VersionedStorage::new`].
//!
//! The object stores implement the two driver hooks this relies on — [`Storage::info_list_at`]
//! and [`Storage::open_read_versioned`]. A repository whose driver does not support versioning is
//! never wrapped: upstream passes the target time only to the object-store helpers
//! (`src/storage/s3/helper.c:115`, `gcs/helper.c:26`, `azure/helper.c:82`) and to the remote proxy
//! (`src/storage/helper.c:367`), so a POSIX repository ignores `--repo-target-time`
//! (`storagePosixNew` has no target-time parameter at all).

use std::cell::RefCell;
use std::collections::HashMap;

use crate_error::{Error, error_type};

use crate::storage::{FileType, InfoLevel, Storage, StorageFeature, StorageInfo};
use crate::write::parent_path;

/// A repository storage read at a point in time (`Storage` with a nonzero `targetTime`).
pub struct VersionedStorage<'a> {
    /// The underlying versioned driver.
    storage: &'a dyn Storage,
    /// Target time (`Storage.targetTime`); 0 means the current version and makes every method
    /// delegate directly to the driver.
    target_time: i64,
    /// Per-parent listing cache (`Storage.cacheList`), keyed by the parent path.
    cache: RefCell<HashMap<String, Vec<StorageInfo>>>,
}

impl std::fmt::Debug for VersionedStorage<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VersionedStorage")
            .field("target_time", &self.target_time)
            .field("cached_paths", &self.cache.borrow().len())
            .finish_non_exhaustive()
    }
}

impl<'a> VersionedStorage<'a> {
    /// Create a versioned view of `storage` at `target_time` (`storageNew`, `storage.c:76-97`).
    ///
    /// A nonzero target time requires the driver to support versioning and to be read-only, the two
    /// `CHECK`s `storageNew` applies.
    ///
    /// # Errors
    /// The `storageNew` assertions `versioning required for time limit` and
    /// `time limit requires read-only storage`.
    pub fn new(storage: &'a dyn Storage, target_time: i64) -> Result<Self, Error> {
        if target_time != 0 {
            if !storage.storage_feature(StorageFeature::Versioning) {
                return Err(Error::throw(
                    error_type("assert"),
                    "versioning required for time limit",
                ));
            }
            if storage.is_write() {
                return Err(Error::throw(
                    error_type("assert"),
                    "time limit requires read-only storage",
                ));
            }
        }

        Ok(Self {
            storage,
            target_time,
            cache: RefCell::new(HashMap::new()),
        })
    }

    /// The target time (`storageTargetTime()`, `storage.c:844`).
    #[must_use]
    pub fn target_time(&self) -> i64 {
        self.target_time
    }

    /// Info for `path` as of the target time (`storageInfo`, `storage.c:289-334`).
    ///
    /// At a target time the parent directory is listed at [`InfoLevel::Basic`] and the entry for
    /// the file's base name is returned; the requested `level` is ignored in that branch, exactly
    /// as upstream (only the fields a versioned listing provides are available). With a zero
    /// target time this is an ordinary [`Storage::info`] call.
    ///
    /// # Errors
    /// `file-open` (`STORAGE_ERROR_INFO_MISSING`) when the file is missing and `ignore_missing` is
    /// false, or any driver list/info error.
    pub fn info(
        &self,
        path: &str,
        level: InfoLevel,
        ignore_missing: bool,
    ) -> Result<StorageInfo, Error> {
        if self.target_time == 0 {
            let info = self.storage.info(path, level, false)?;
            if !info.exists && !ignore_missing {
                return Err(info_missing(path));
            }
            return Ok(info);
        }

        let base = base_name(path);
        let list = self.list_at(&parent_path(path))?;
        let result = list
            .into_iter()
            .find(|entry| entry.name.as_deref() == Some(base.as_str()))
            .unwrap_or_else(|| missing_info(&base));

        if !result.exists && !ignore_missing {
            return Err(info_missing(path));
        }

        Ok(result)
    }

    /// Read `path` as of the target time (`storageNewRead`, `storage.c:505-535`).
    ///
    /// With a zero target time this is an ordinary [`Storage::open_read`]. Otherwise the version id
    /// is resolved through [`VersionedStorage::info`]; a missing version is
    /// `FileMissingError "unable to open missing file '%s' for read"` unless `ignore_missing`, and
    /// the driver read is opened at the resolved version.
    ///
    /// # Errors
    /// The `file-missing` error above, or any driver read error.
    pub fn read(
        &self,
        path: &str,
        offset: u64,
        limit: Option<u64>,
        ignore_missing: bool,
    ) -> Result<Vec<u8>, Error> {
        if self.target_time == 0 {
            return self.storage.open_read(path, offset, limit);
        }

        let version_id = self.info(path, InfoLevel::Basic, true)?.version_id;
        if version_id.is_none() && !ignore_missing {
            return Err(read_missing(path));
        }

        self.storage
            .open_read_versioned(path, offset, limit, version_id.as_deref())
    }

    /// The version id to read for `path` as of the target time (`storageReadMultiAdd`,
    /// `readMulti.c:496-520`).
    ///
    /// Returns `Ok(None)` when the storage has no target time (the current version). At a target
    /// time a missing version is the same `FileMissingError` as [`VersionedStorage::read`]; the
    /// multi-read throws it at `readMulti.c:507`.
    ///
    /// # Errors
    /// The `file-missing` error when the file has no version at the target time.
    pub fn version_id(&self, path: &str) -> Result<Option<String>, Error> {
        if self.target_time == 0 {
            return Ok(None);
        }

        let version_id = self.info(path, InfoLevel::Basic, true)?.version_id;
        if version_id.is_none() {
            return Err(read_missing(path));
        }

        Ok(version_id)
    }

    /// List the parent of a file at the target time, caching the result (`Storage.cacheList`,
    /// `storage.c:296-313`).
    fn list_at(&self, parent: &str) -> Result<Vec<StorageInfo>, Error> {
        if let Some(cached) = self.cache.borrow().get(parent) {
            return Ok(cached.clone());
        }

        let list = self
            .storage
            .info_list_at(parent, InfoLevel::Basic, self.target_time)?;
        self.cache
            .borrow_mut()
            .insert(parent.to_string(), list.clone());
        Ok(list)
    }
}

/// The base name of a storage path (`strBase()`).
fn base_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A non-existent [`StorageInfo`] for a path (the `{0}` initializer `storageInfo` uses before it
/// finds the version).
fn missing_info(name: &str) -> StorageInfo {
    StorageInfo {
        name: Some(name.to_string()),
        level: InfoLevel::Basic,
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
    }
}

/// `FileOpenError STORAGE_ERROR_INFO_MISSING` (`storage.c:334`).
fn info_missing(path: &str) -> Error {
    Error::throw(
        error_type("file-open"),
        format!("unable to get info for missing path/file '{path}'"),
    )
}

/// `FileMissingError STORAGE_ERROR_READ_MISSING` (`storage.c:526`, `readMulti.c:507`).
fn read_missing(path: &str) -> Error {
    Error::throw(
        error_type("file-missing"),
        format!("unable to open missing file '{path}' for read"),
    )
}
