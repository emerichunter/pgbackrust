//! Storage interface: types and the [`Storage`] trait.
//!
//! Parity: `src/storage/storage.intern.h`, `src/storage/storage.h`, `src/storage/info.h`.

use crate_error::Error;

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
    /// Create a hard link. **Gap**: returns feature-not-supported.
    fn hardlink(&self, target: &str, link_path: &str) -> Result<(), Error>;
    /// Change file permissions.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), Error>;
}

/// Errno ENOENT (no libc dependency).
pub const ENOENT: i32 = 2;
/// Errno EEXIST (no libc dependency).
pub const EEXIST: i32 = 17;
