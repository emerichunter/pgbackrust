//! Tests for [`VersionedStorage`] — point-in-time repository reads (`--repo-target-time`).
//!
//! Upstream exercises this through a versioned POSIX shim (`.pgbfs`, `posixTest.c` "HrnStorageTest")
//! and against the object stores. The port exercises the generic resolver against an in-memory
//! versioned storage that behaves like the `.pgbfs` overlay: every path has a list of versions,
//! each with its own modification time and bytes, and a versioned list returns the version current
//! at the target time.

use std::cell::Cell;
use std::collections::BTreeMap;

use crate_error::Error;
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{
    FileType, InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, StorageFeature,
    StorageInfo, WriteOptions,
};
use crate_storage::versioned::VersionedStorage;

// ─── In-memory versioned storage ────────────────────────────────────────────────────────────────

/// One stored version of a path.
struct VersionEntry {
    version_id: String,
    time_modified: i64,
    bytes: Vec<u8>,
}

/// An in-memory versioned storage that behaves like the `.pgbfs` overlay.
struct MemVersioned {
    /// path → versions, ascending by `time_modified`.
    versions: BTreeMap<String, Vec<VersionEntry>>,
    write: bool,
    /// Count of versioned list calls, to prove the parent listing is cached.
    list_calls: Cell<usize>,
}

impl MemVersioned {
    fn new() -> Self {
        Self {
            versions: BTreeMap::new(),
            write: false,
            list_calls: Cell::new(0),
        }
    }

    /// Add a version for `path`.
    fn put(&mut self, path: &str, version_id: &str, time_modified: i64, bytes: &str) {
        self.versions
            .entry(path.to_string())
            .or_default()
            .push(VersionEntry {
                version_id: version_id.to_string(),
                time_modified,
                bytes: bytes.as_bytes().to_vec(),
            });
    }

    /// The version of `path` current at `target` (`None` for the current version).
    fn latest(&self, path: &str, target: Option<i64>) -> Option<&VersionEntry> {
        self.versions
            .get(path)?
            .iter()
            .rev()
            .find(|entry| match target {
                None => true,
                Some(target) => entry.time_modified <= target,
            })
    }

    /// The direct children of `dir` (`""` is the root).
    fn children(&self, dir: &str) -> Vec<String> {
        let mut result = Vec::new();
        for key in self.versions.keys() {
            let remainder = if dir.is_empty() {
                key.as_str()
            } else if let Some(rest) = key.strip_prefix(&format!("{dir}/")) {
                rest
            } else {
                continue;
            };
            if let Some((name, _)) = remainder.split_once('/') {
                if !result.iter().any(|existing| existing == name) {
                    result.push(name.to_string());
                }
            } else if !result.iter().any(|existing| existing == remainder) {
                result.push(remainder.to_string());
            }
        }
        result
    }

    /// Info for every child of `path`, at `target` (`None` for the current version).
    fn list_children(&self, path: &str, target: Option<i64>) -> Vec<StorageInfo> {
        let mut result = Vec::new();
        for name in self.children(path) {
            let child = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}/{name}")
            };
            if let Some(entry) = self.latest(&child, target) {
                result.push(StorageInfo {
                    name: Some(name),
                    level: InfoLevel::Basic,
                    exists: true,
                    file_type: FileType::File,
                    size: entry.bytes.len() as u64,
                    time_modified: entry.time_modified,
                    version_id: Some(entry.version_id.clone()),
                    mode: 0,
                    user_id: 0,
                    group_id: 0,
                    user: None,
                    group: None,
                    link_destination: None,
                });
            }
        }
        result
    }
}

impl Storage for MemVersioned {
    fn mode_file(&self) -> u32 {
        MODE_FILE_DEFAULT
    }

    fn mode_path(&self) -> u32 {
        MODE_PATH_DEFAULT
    }

    fn is_write(&self) -> bool {
        self.write
    }

    fn base_path(&self) -> &str {
        "/"
    }

    fn storage_feature(&self, feature: StorageFeature) -> bool {
        feature == StorageFeature::Versioning
    }

    fn open_read(&self, path: &str, offset: u64, limit: Option<u64>) -> Result<Vec<u8>, Error> {
        self.open_read_versioned(path, offset, limit, None)
    }

    fn open_read_versioned(
        &self,
        path: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        let entry = match version_id {
            Some(version_id) => self
                .versions
                .get(path)
                .and_then(|versions| versions.iter().find(|entry| entry.version_id == version_id)),
            None => self.latest(path, None),
        }
        .ok_or_else(|| {
            Error::throw(crate_error::error_type("file-missing"), "mock missing file")
        })?;

        let start = offset as usize;
        let end = match limit {
            Some(limit) => start + limit as usize,
            None => entry.bytes.len(),
        };
        Ok(entry.bytes[start.min(entry.bytes.len())..end.min(entry.bytes.len())].to_vec())
    }

    fn open_write(&self, _path: &str, _opts: &WriteOptions) -> Result<(), Error> {
        Ok(())
    }

    fn open_append(&self, _path: &str, _opts: &WriteOptions) -> Result<(), Error> {
        Ok(())
    }

    fn write_file(&self, _path: &str, _content: &[u8], _opts: &WriteOptions) -> Result<(), Error> {
        Ok(())
    }

    fn remove_file(&self, _path: &str, _error_on_missing: bool) -> Result<(), Error> {
        Ok(())
    }

    fn exists(&self, path: &str) -> Result<bool, Error> {
        Ok(self.latest(path, None).is_some())
    }

    fn info(&self, path: &str, level: InfoLevel, _follow_link: bool) -> Result<StorageInfo, Error> {
        match self.latest(path, None) {
            Some(entry) => Ok(StorageInfo {
                name: Some(path.to_string()),
                level,
                exists: true,
                file_type: FileType::File,
                size: entry.bytes.len() as u64,
                time_modified: entry.time_modified,
                version_id: Some(entry.version_id.clone()),
                mode: 0,
                user_id: 0,
                group_id: 0,
                user: None,
                group: None,
                link_destination: None,
            }),
            None => Ok(StorageInfo {
                name: Some(path.to_string()),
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
            }),
        }
    }

    fn info_list(&self, path: &str, _level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        Ok(self.list_children(path, None))
    }

    fn info_list_at(
        &self,
        path: &str,
        _level: InfoLevel,
        target_time: i64,
    ) -> Result<Vec<StorageInfo>, Error> {
        self.list_calls.set(self.list_calls.get() + 1);
        Ok(self.list_children(path, Some(target_time)))
    }

    fn rename_file(&self, _source: &str, _destination: &str) -> Result<bool, Error> {
        Ok(true)
    }

    fn copy_file(&self, _source: &str, _destination: &str) -> Result<bool, Error> {
        Ok(true)
    }

    fn create_dir(
        &self,
        _path: &str,
        _mode: u32,
        _error_on_exists: bool,
        _no_parent_create: bool,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn remove_dir(&self, _path: &str, _recursive: bool) -> Result<bool, Error> {
        Ok(true)
    }

    fn sync_dir(&self, _path: &str) -> Result<(), Error> {
        Ok(())
    }

    fn symlink(&self, _target: &str, _link: &str) -> Result<(), Error> {
        Ok(())
    }

    fn hardlink(&self, _target: &str, _link_path: &str) -> Result<(), Error> {
        Ok(())
    }

    fn chmod(&self, _path: &str, _mode: u32) -> Result<(), Error> {
        Ok(())
    }
}

/// A versioned mock with the `.pgbfs` `test1` history: v0001@100, v0002@150, v0003@200.
fn mock() -> MemVersioned {
    let mut mock = MemVersioned::new();
    mock.put("test1", "v0001", 100, "one!!");
    mock.put("test1", "v0002", 150, "two!!");
    mock.put("test1", "v0003", 200, "three!");
    mock.put("sub1/test4", "v0001", 150, "test4");
    mock
}

fn info_version(versioned: &VersionedStorage<'_>, path: &str) -> (Option<String>, u64) {
    let info = versioned.info(path, InfoLevel::Basic, false).expect("info");
    (info.version_id, info.size)
}

// ─── Tests ───────────────────────────────────────────────────────────────────────────────────────

#[test]
fn versioned_info_resolves_the_version_at_the_target_time() {
    let storage = mock();
    let versioned = VersionedStorage::new(&storage, 120).expect("versioned storage");

    // The version at/before the target time is selected (upstream compares `<=`).
    assert_eq!(
        info_version(&versioned, "test1"),
        (Some("v0001".to_string()), 5)
    );
    assert_eq!(
        info_version(&VersionedStorage::new(&storage, 150).unwrap(), "test1"),
        (Some("v0002".to_string()), 5)
    );
    assert_eq!(
        info_version(&VersionedStorage::new(&storage, 199).unwrap(), "test1"),
        (Some("v0002".to_string()), 5)
    );
    assert_eq!(
        info_version(&VersionedStorage::new(&storage, 200).unwrap(), "test1"),
        (Some("v0003".to_string()), 6)
    );

    // A file in a sub-path resolves through its parent listing.
    assert_eq!(
        info_version(&VersionedStorage::new(&storage, 160).unwrap(), "sub1/test4"),
        (Some("v0001".to_string()), 5)
    );
}

#[test]
fn versioned_read_returns_the_target_version_bytes() {
    let storage = mock();

    let before = VersionedStorage::new(&storage, 120).expect("versioned");
    assert_eq!(before.read("test1", 0, None, false).unwrap(), b"one!!");

    let after = VersionedStorage::new(&storage, 175).expect("versioned");
    assert_eq!(after.read("test1", 0, None, false).unwrap(), b"two!!");

    let current = VersionedStorage::new(&storage, 250).expect("versioned");
    assert_eq!(current.read("test1", 0, None, false).unwrap(), b"three!");

    // Offset/limit are applied to the selected version.
    assert_eq!(before.read("test1", 1, Some(2), false).unwrap(), b"ne");
}

#[test]
fn versioned_read_missing_is_file_missing_error() {
    let storage = mock();
    let versioned = VersionedStorage::new(&storage, 120).expect("versioned");

    let error = versioned.read("nope", 0, None, false).unwrap_err();
    assert_eq!(error.name(), "file-missing");
    assert_eq!(
        error.message(),
        "unable to open missing file 'nope' for read"
    );
}

#[test]
fn versioned_info_missing_is_file_open_error() {
    let storage = mock();
    let versioned = VersionedStorage::new(&storage, 120).expect("versioned");

    let error = versioned.info("nope", InfoLevel::Basic, false).unwrap_err();
    assert_eq!(error.name(), "file-open");
    assert_eq!(
        error.message(),
        "unable to get info for missing path/file 'nope'"
    );

    // ignore_missing suppresses the error and returns an absent info.
    let info = versioned.info("nope", InfoLevel::Basic, true).unwrap();
    assert!(!info.exists);
}

#[test]
fn version_id_resolves_for_multi_read() {
    let storage = mock();

    assert_eq!(
        VersionedStorage::new(&storage, 120)
            .unwrap()
            .version_id("test1")
            .unwrap(),
        Some("v0001".to_string())
    );
    assert_eq!(
        VersionedStorage::new(&storage, 175)
            .unwrap()
            .version_id("test1")
            .unwrap(),
        Some("v0002".to_string())
    );

    let error = VersionedStorage::new(&storage, 120)
        .unwrap()
        .version_id("nope")
        .unwrap_err();
    assert_eq!(error.name(), "file-missing");
    assert_eq!(
        error.message(),
        "unable to open missing file 'nope' for read"
    );
}

#[test]
fn versioned_list_is_cached_per_parent() {
    let storage = mock();
    let versioned = VersionedStorage::new(&storage, 120).expect("versioned");

    versioned.info("test1", InfoLevel::Basic, false).unwrap();
    versioned.info("test1", InfoLevel::Basic, false).unwrap();
    versioned.read("test1", 0, None, false).unwrap();

    // One listing for the root parent, no matter how many reads resolve a version from it.
    assert_eq!(storage.list_calls.get(), 1);
}

#[test]
fn versioned_new_rejects_a_non_versioned_storage() {
    let posix = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
    let error = VersionedStorage::new(&posix, 120).unwrap_err();
    assert_eq!(error.name(), "assert");
    assert_eq!(error.message(), "versioning required for time limit");

    // A zero target time never requires versioning.
    assert!(VersionedStorage::new(&posix, 0).is_ok());
}

#[test]
fn versioned_new_rejects_a_writable_storage() {
    let mut storage = mock();
    storage.write = true;
    let error = VersionedStorage::new(&storage, 120).unwrap_err();
    assert_eq!(error.name(), "assert");
    assert_eq!(error.message(), "time limit requires read-only storage");
}

#[test]
fn default_versioning_hooks_assert_on_a_plain_driver() {
    let dir = format!("/tmp/pgbr-versioned-{}", std::process::id());
    let _ = std::fs::create_dir_all(&dir);
    let posix = PosixStorage::new(&dir, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);

    // A nonzero target time on a driver without versioning is the `storageNew` assertion.
    let error = posix.info_list_at(".", InfoLevel::Basic, 120).unwrap_err();
    assert_eq!(error.message(), "versioning required for time limit");

    // A concrete version on a driver without versioning is the same assertion.
    let error = posix
        .open_read_versioned("file", 0, None, Some("v1"))
        .unwrap_err();
    assert_eq!(error.message(), "versioning required for time limit");

    // With no version the default is an ordinary read, so the hook is transparent on a plain
    // driver (`storageNewRead` with `versionId == NULL`).
    std::fs::write(format!("{dir}/file"), b"plain").unwrap();
    assert_eq!(
        posix.open_read_versioned("file", 0, None, None).unwrap(),
        b"plain"
    );

    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn target_time_zero_delegates_to_the_current_version() {
    let storage = mock();
    let versioned = VersionedStorage::new(&storage, 0).expect("current storage");

    assert_eq!(versioned.target_time(), 0);
    assert_eq!(versioned.read("test1", 0, None, false).unwrap(), b"three!");
    assert_eq!(
        versioned
            .info("test1", InfoLevel::Basic, false)
            .unwrap()
            .version_id,
        Some("v0003".to_string())
    );
    // No versioned listing happens for a current read.
    assert_eq!(storage.list_calls.get(), 0);
}
