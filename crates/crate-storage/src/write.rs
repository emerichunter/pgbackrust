//! Storage write interface — port of `src/storage/write.c` and `src/storage/posix/write.c`.
//!
//! A [`StorageWrite`] is a handle that opens a file, streams bytes through (optionally) a
//! compression filter, and on [`StorageWrite::close`] publishes the result atomically: the data
//! is written to a temporary name in the same directory, the file descriptor is fsynced, the file
//! is renamed into place, and finally the directory is fsynced. A reader can therefore never
//! observe a partial file under its final name.
//!
//! Also ported here are the two object-store multipart-upload sizing helpers
//! ([`storage_write_chunk_size`], [`storage_write_chunk_buffer_resize`]) and the object logging
//! helper [`storage_write_to_log`]. The multipart *upload* itself is out of scope (no remote
//! storage this round); only the pure sizing math is reproduced so the surface is complete.

use std::io::{Seek, SeekFrom, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::PathBuf;

use crate::posix::PosixStorage;
use crate::storage::Storage;
use crate_error::{Error, error_type};
use crate_io::compress::CompressType;
use crate_io::filter::Filter;
use crate_types::Buffer;

/// Temporary file extension for atomic writes (`STORAGE_FILE_TEMP_EXT` = `pgbackrest.tmp`).
pub const STORAGE_FILE_TEMP_EXT: &str = "pgbackrest.tmp";

/// Maximum chunk size for an object-store multipart upload (`STORAGE_CHUNK_SIZE_MAX`, 1 GiB).
pub const STORAGE_CHUNK_SIZE_MAX: usize = 1024 * 1024 * 1024;
/// Chunk increment used when rounding ascending chunk sizes (`STORAGE_CHUNK_INCR`, 8 MiB).
pub const STORAGE_CHUNK_INCR: usize = 8 * 1024 * 1024;

/// The `posix` storage type id (`STORAGE_POSIX_TYPE` = `STRID5("posix", 0x184cdf00)`).
pub const STORAGE_POSIX_TYPE: u64 = 0x184cdf00;

/// Compression filter parameters for a write (`src/common/compress/helper.h` `CompressFilterParam`
/// plus the type and level arguments it is created from).
#[derive(Debug, Clone, Copy)]
pub struct Compression {
    /// The compression codec.
    pub compress_type: CompressType,
    /// Compression level (validated against the codec's range when the filter is created).
    pub level: i32,
    /// Raw mode: skip the stream wrapper where the codec has one (gz raw deflate).
    pub raw: bool,
}

impl Compression {
    /// Loop up the compression type a file name implies, mirroring `compressTypeFromName()`.
    ///
    /// Returns `None` (no compression) for a name without a known compression extension.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Compression> {
        let compress_type = if name.ends_with(".gz") {
            CompressType::Gz
        } else if name.ends_with(".bz2") {
            CompressType::Bz2
        } else if name.ends_with(".lz4") {
            CompressType::Lz4
        } else if name.ends_with(".zst") {
            CompressType::Zst
        } else {
            return None;
        };

        Some(Compression {
            compress_type,
            level: compress_type.level_default(),
            raw: false,
        })
    }
}

/// A file opened for writing, mirroring `struct StorageWrite` / `struct StorageWritePosix`.
#[derive(Debug)]
pub struct StorageWrite {
    /// Storage type id of the driver that created this writer (`storageWriteType()`).
    pub type_id: u64,
    /// File name within the storage (`storageWriteName()`).
    pub name: String,
    /// Will the path be created if required? (`storageWriteCreatePath()`).
    pub create_path: bool,
    /// Are writes atomic, i.e. temp file + rename? (`storageWriteAtomic()`).
    pub atomic: bool,
    /// Truncate an existing file? (`storageWriteTruncate()`).
    pub truncate: bool,
    /// Will the path be synced after close? (`storageWriteSyncPath()`).
    pub sync_path: bool,
    /// Will the file be synced before close? (`storageWriteSyncFile()`).
    pub sync_file: bool,
    /// Set user ownership (accepted, ignored — std does not expose `chown`).
    pub user: Option<String>,
    /// Set group ownership (accepted, ignored — std does not expose `chown`).
    pub group: Option<String>,
    /// Path mode for auto-created parent directories (`storageWriteModePath()`).
    pub mode_path: u32,
    /// File mode (`storageWriteModeFile()`).
    pub mode_file: u32,
    /// Modification time to set after write (0 = leave unchanged).
    pub time_modified: i64,

    // Driver state
    pub(crate) storage: PosixStorage,
    pub(crate) name_tmp: String,
    pub(crate) path: String,
    pub(crate) fd: Option<std::fs::File>,
    pub(crate) compression: Option<Compression>,
    pub(crate) filter: Option<Box<dyn Filter>>,
}

impl StorageWrite {
    /// File name (getter, `storageWriteName()`).
    #[must_use]
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// The absolute path within the destination storage (`storageWriteName()` after
    /// `storagePathP` resolution).
    ///
    /// Upstream writers carry the already-resolved absolute path; the port's writers keep the
    /// caller's name and resolve it against the storage they were created on, so a move can pass
    /// the correct absolute destination to `rename(2)` even when the source and destination live
    /// on different storages (the cross-device case in `posixTest.c`).
    #[must_use]
    pub fn abs_name(&self) -> String {
        self.storage.abs(&self.name)
    }

    /// Whether writes are atomic (`storageWriteAtomic()`).
    #[must_use]
    pub fn get_atomic(&self) -> bool {
        self.atomic
    }

    /// Whether the path is created if required (`storageWriteCreatePath()`).
    #[must_use]
    pub fn get_create_path(&self) -> bool {
        self.create_path
    }

    /// File mode (`storageWriteModeFile()`).
    #[must_use]
    pub fn get_mode_file(&self) -> u32 {
        self.mode_file
    }

    /// Path mode (`storageWriteModePath()`).
    #[must_use]
    pub fn get_mode_path(&self) -> u32 {
        self.mode_path
    }

    /// Whether the file is synced before close (`storageWriteSyncFile()`).
    #[must_use]
    pub fn get_sync_file(&self) -> bool {
        self.sync_file
    }

    /// Whether the path is synced after close (`storageWriteSyncPath()`).
    #[must_use]
    pub fn get_sync_path(&self) -> bool {
        self.sync_path
    }

    /// Whether an existing file is truncated (`storageWriteTruncate()`).
    #[must_use]
    pub fn get_truncate(&self) -> bool {
        self.truncate
    }

    /// The raw file descriptor, once opened (`storageWriteFd()`).
    #[must_use]
    pub fn fd(&self) -> Option<RawFd> {
        self.fd.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Set the compression filter parameters, overriding the extension auto-detection.
    ///
    /// Pass [`Compression::from_name`]'s result with `level` or `raw` adjusted to exercise the
    /// codec's `raw` mode or a non-default level.
    pub fn set_compression(&mut self, compression: Option<Compression>) {
        self.compression = compression;
    }

    /// Open the file (`ioWriteOpen` → `storageWritePosixOpen`).
    ///
    /// Creates the parent path with `mode_path` first when it is missing and `create_path` is
    /// set, then opens the (temporary) name with `mode_file`. When `compression` is set, the
    /// matching compress filter is instantiated here.
    ///
    /// # Errors
    /// `FileMissingError` when the path is missing and not creatable, `FileOpenError` on any
    /// other open failure, or a compression `AssertError` for an invalid level.
    pub fn open(&mut self) -> Result<(), Error> {
        // Create the compress filter (mirrors ioFilterGroupAdd() done by the caller of
        // storageNewWrite(); the posix driver itself has no filter group).
        if let Some(compression) = self.compression {
            self.filter = Some(
                compression
                    .compress_type
                    .compress_filter(compression.level, compression.raw)?,
            );
        }

        match open_file(&self.name_tmp, self.mode_file, self.truncate) {
            Ok(file) => {
                self.fd = Some(file);
                Ok(())
            }
            Err(err) if err_no(&err) == 2 => {
                // Path is missing; create it if allowed and retry the open.
                if self.create_path {
                    create_path(&self.storage, &self.path, self.mode_path)?;
                    match open_file(&self.name_tmp, self.mode_file, self.truncate) {
                        Ok(file) => {
                            self.fd = Some(file);
                            Ok(())
                        }
                        Err(err) if err_no(&err) == 2 => Err(Error::throw(
                            error_type("file-missing"),
                            format!(
                                "unable to open file '{}' for write in missing path",
                                self.name
                            ),
                        )),
                        Err(err) => Err(Error::throw_sys(
                            error_type("file-open"),
                            err_no(&err),
                            format!("unable to open file '{}' for write", self.name),
                        )),
                    }
                } else {
                    Err(Error::throw(
                        error_type("file-missing"),
                        format!(
                            "unable to open file '{}' for write in missing path",
                            self.name
                        ),
                    ))
                }
            }
            Err(err) => Err(Error::throw_sys(
                error_type("file-open"),
                err_no(&err),
                format!("unable to open file '{}' for write", self.name),
            )),
        }
    }

    /// Write bytes (`storageWrite`.
    ///
    /// Passes the bytes through the compression filter when one is configured, then writes the
    /// result to the file.
    ///
    /// # Errors
    /// `FileWriteError` on a partial/short write.
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.write_internal(bytes)
    }

    /// Write bytes, routing through the filter if present.
    fn write_internal(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let fd = self
            .fd
            .as_mut()
            .ok_or_else(|| Error::throw(error_type("file-write"), "unable to write before open"))?;

        if let Some(filter) = self.filter.as_mut() {
            let input = Buffer::from_bytes(bytes);
            // Compressed output of gz/bz2/lz4/zst never exceeds input plus a small overhead, so
            // double plus headroom fully drains the filter's output pump in one call.
            let mut out = Buffer::new(bytes.len().saturating_mul(2).saturating_add(64));
            filter.process_in_out(Some(&input), &mut out);
            fd.write_all(out.bytes()).map_err(|e| {
                Error::throw_sys(
                    error_type("file-write"),
                    err_no(&e),
                    format!("unable to write '{}'", self.name_tmp),
                )
            })
        } else {
            fd.write_all(bytes).map_err(|e| {
                Error::throw_sys(
                    error_type("file-write"),
                    err_no(&e),
                    format!("unable to write '{}'", self.name_tmp),
                )
            })
        }
    }

    /// Flush the compression filter and write its trailer (`ioWriteClose` filter half).
    fn flush_filter(&mut self) -> Result<(), Error> {
        let Some(filter) = self.filter.as_mut() else {
            return Ok(());
        };

        let fd = self
            .fd
            .as_mut()
            .ok_or_else(|| Error::throw(error_type("file-write"), "unable to flush before open"))?;

        while !filter.done() {
            let mut out = Buffer::new(64 * 1024);
            filter.process_in_out(None, &mut out);
            if out.used() == 0 {
                break;
            }
            fd.write_all(out.bytes()).map_err(|e| {
                Error::throw_sys(
                    error_type("file-write"),
                    err_no(&e),
                    format!("unable to write '{}'", self.name_tmp),
                )
            })?;
        }

        Ok(())
    }

    /// Seek to an absolute position (`storageWriteSeek`).
    ///
    /// # Errors
    /// `FileWriteError` on seek failure.
    pub fn seek(&mut self, position: u64) -> Result<(), Error> {
        let fd = self
            .fd
            .as_mut()
            .ok_or_else(|| Error::throw(error_type("file-write"), "unable to seek before open"))?;

        fd.seek(SeekFrom::Start(position)).map_err(|e| {
            Error::throw_sys(
                error_type("file-write"),
                err_no(&e),
                format!("unable to seek to {position} in file '{}'", self.name_tmp),
            )
        })?;
        Ok(())
    }

    /// Close the file, publish it, and sync (`storageWritePosixClose`).
    ///
    /// 1. Flush the compression filter.
    /// 2. fsync the file descriptor when `sync_file`.
    /// 3. Set `time_modified` when non-zero.
    /// 4. Close the descriptor.
    /// 5. Rename the temporary name into `name` when `atomic`.
    /// 6. fsync the directory when `sync_path`.
    ///
    /// # Errors
    /// `FileSyncError`, `FileCloseError`, `FileInfoError`, `FileMoveError` or `PathSyncError`.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.fd.is_none() {
            return Ok(());
        }

        self.flush_filter()?;

        let fd = self.fd.take().expect("checked above");

        if self.sync_file {
            fd.sync_all().map_err(|e| {
                Error::throw_sys(
                    error_type("file-sync"),
                    err_no(&e),
                    format!("unable to sync file '{}' after write", self.name_tmp),
                )
            })?;
        }

        // Update modified time (upstream utime()).
        if self.time_modified != 0 {
            let ts = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(self.time_modified.max(0) as u64);
            let times = std::fs::FileTimes::new().set_accessed(ts).set_modified(ts);
            fd.set_times(times).map_err(|e| {
                Error::throw_sys(
                    error_type("file-info"),
                    err_no(&e),
                    format!("unable to set time for '{}'", self.name_tmp),
                )
            })?;
        }

        drop(fd);

        // Upstream neutralizes the umask in cfgLoad() so open(mode) gives the configured mode
        // exactly. Rust cannot call umask here without unsafe, so enforce the mode explicitly on
        // the file that is about to be published. This keeps repository file modes stable no
        // matter what umask the caller inherited.
        std::fs::set_permissions(
            &self.name_tmp,
            std::fs::Permissions::from_mode(self.mode_file),
        )
        .map_err(|e| {
            Error::throw_sys(
                error_type("file-mode"),
                err_no(&e),
                format!("unable to set mode for '{}'", self.name),
            )
        })?;

        if self.atomic {
            std::fs::rename(&self.name_tmp, self.storage.abs(&self.name)).map_err(|e| {
                Error::throw_sys(
                    error_type("file-move"),
                    err_no(&e),
                    format!("unable to move '{}' to '{}'", self.name_tmp, self.name),
                )
            })?;
        }

        if self.sync_path {
            self.storage.sync_dir(&self.path)?;
        }

        Ok(())
    }
}

/// Open `path` for writing with `mode` (`open()` with `O_CREAT | O_WRONLY`).
fn open_file(path: &str, mode: u32, truncate: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).mode(mode);
    if truncate {
        options.truncate(true);
    }
    options.open(path)
}

/// Create the directory `path` (and ancestors) with `mode`, mirroring
/// `storageInterfacePathCreateP` via `create_dir`.
///
/// Every missing ancestor is created with `mode`, not just the leaf: upstream recurses from the
/// full path up to the first existing parent and calls `mkdir(mode)` at each level. `create_dir_all`
/// cannot express that because it uses `0777 & umask` for every component, so build the missing
/// chain explicitly and set the exact mode on each new directory.
fn create_path(storage: &PosixStorage, path: &str, mode: u32) -> Result<(), Error> {
    let abs = storage.abs(path);
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut current = PathBuf::from(&abs);

    while !current.exists() {
        missing.push(current.clone());
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent.to_path_buf(),
            _ => break,
        }
    }

    for dir in missing.iter().rev() {
        match std::fs::create_dir(dir) {
            Ok(()) => {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).map_err(
                    |e| {
                        Error::throw_sys(
                            error_type("file-mode"),
                            err_no(&e),
                            format!("unable to set mode for '{}'", path),
                        )
                    },
                )?;
            }
            Err(e) if err_no(&e) == 17 => {}
            Err(e) => {
                return Err(Error::throw_sys(
                    error_type("path-create"),
                    err_no(&e),
                    format!("unable to create path '{}'", path),
                ));
            }
        }
    }

    Ok(())
}

/// The raw OS error number of an `io::Error`, or 0 when unavailable.
fn err_no(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// Calculate the chunk size for a multipart upload (`storageWriteChunkSize()`).
///
/// # Panics
/// On invalid arguments, matching upstream asserts: `chunk_size_default == 0`,
/// `chunk_size_default > STORAGE_CHUNK_SIZE_MAX`, or `split_max <= split_default`.
pub fn storage_write_chunk_size(
    chunk_size_default: usize,
    split_default: u32,
    split_max: u32,
    chunk_idx: u32,
) -> usize {
    assert!(
        chunk_size_default > 0,
        "assertion 'chunkSizeDefault > 0' failed"
    );
    assert!(
        STORAGE_CHUNK_SIZE_MAX >= chunk_size_default,
        "assertion 'STORAGE_CHUNK_SIZE_MAX >= chunkSizeDefault' failed"
    );
    // STORAGE_CHUNK_INCR > 0 is a compile-time constant in Rust; upstream asserts it too.
    assert!(
        split_max > split_default,
        "assertion 'splitMax > splitDefault' failed"
    );

    // Below the default split → default chunk size.
    if chunk_idx < split_default {
        return chunk_size_default;
    }
    // Above the max split → max chunk size.
    if chunk_idx > split_max {
        return STORAGE_CHUNK_SIZE_MAX;
    }

    // Ascending chunk size.
    let mut result = (STORAGE_CHUNK_SIZE_MAX - STORAGE_CHUNK_INCR) as u64
        * (chunk_idx - split_default + 1) as u64
        / (split_max - split_default) as u64;

    if result <= chunk_size_default as u64 {
        result = chunk_size_default as u64;
    } else if result % STORAGE_CHUNK_INCR as u64 != 0 {
        result += STORAGE_CHUNK_INCR as u64 - (result % STORAGE_CHUNK_INCR as u64);
    }

    result as usize
}

/// A minimal buffer with `used`/`size` semantics, used only by the multipart chunk helper.
///
/// Rust's `Vec` capacity cannot be resized down cheaply, and the crate-types `Buffer` has no
/// grow-to-size operation, so the chunk helper owns this small stand-in. It exists to reproduce
/// `bufUsed()`, `bufSize()`, `bufFull()`, `bufEmpty()` and `bufResize()` exactly.
#[derive(Debug, Clone, Default)]
pub struct ChunkBuffer {
    data: Vec<u8>,
    size: usize,
    used: usize,
}

impl ChunkBuffer {
    /// A fresh buffer with `size` bytes of reported capacity and zero bytes used (`bufNew`).
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            data: vec![0; size],
            size,
            used: 0,
        }
    }

    /// Reported size of the buffer (`bufSize()`).
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Bytes currently in use (`bufUsed()`).
    #[must_use]
    pub const fn used(&self) -> usize {
        self.used
    }

    /// Whether the buffer is full, i.e. `used == size` (`bufFull()`).
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.used == self.size
    }

    /// Whether the buffer is empty, i.e. `used == 0` (`bufEmpty()`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// Set the used count (`bufUsedSet`).
    ///
    /// # Panics
    /// When `used` exceeds `size`, matching the upstream assertion.
    pub fn set_used(&mut self, used: usize) {
        assert!(used <= self.size, "assertion 'used <= bufSize()' failed");
        self.used = used;
    }

    /// Resize the allocation to `size` (`bufResize`), clamping `used` when it would overflow.
    pub fn resize(&mut self, size: usize) {
        if self.size != size {
            self.data.resize(size, 0);
            self.size = size;
            if self.used > self.size {
                self.used = self.size;
            }
        }
    }
}

/// Resize the chunk buffer for a multipart upload (`storageWriteChunkBufferResize()`).
///
/// Grows `chunk` so it can hold the un-copied tail of `input` (`input_offset..`), unless it has
/// already reached `chunk_size_max`.
///
/// # Panics
/// When `input_offset > input.used()` or `chunk_size_max == 0`, matching upstream asserts.
pub fn storage_write_chunk_buffer_resize(
    input: &ChunkBuffer,
    input_offset: usize,
    chunk: &mut ChunkBuffer,
    chunk_size_max: usize,
) {
    assert!(
        input_offset <= input.used(),
        "assertion 'inputOffset <= bufUsed(input)' failed"
    );
    assert!(chunk_size_max > 0, "assertion 'chunkSizeMax > 0' failed");

    let chunk_size_required = chunk.used() + (input.used() - input_offset);

    if chunk_size_required > chunk.size() && chunk.size() < chunk_size_max {
        let mut chunk_size;

        if input.is_full() || !chunk.is_empty() {
            if chunk.size() == 0 {
                chunk_size = input.size() * 2;
            } else {
                chunk_size = chunk.size() * 2;
            }

            if chunk_size < chunk_size_required {
                chunk_size = chunk_size_required;
            }
        } else {
            chunk_size = chunk_size_required;
        }

        if chunk_size > chunk_size_max {
            chunk_size = chunk_size_max;
        }

        chunk.resize(chunk_size);
    }
}

/// Render a [`StorageWrite`] for logging (`storageWriteToLog()`).
///
/// The format and field order match upstream byte for byte:
/// `{type: posix, name: <name>, modeFile: 0640, modePath: 0750, createPath: true, ...}`.
#[must_use]
pub fn storage_write_to_log(write: &StorageWrite) -> String {
    format!(
        "{{type: {}, name: {}, modeFile: {:04o}, modePath: {:04o}, createPath: {}, syncFile: {}, syncPath: {}, atomic: {}}}",
        storage_type_name(write.type_id),
        write.name,
        write.mode_file,
        write.mode_path,
        write.create_path,
        write.sync_file,
        write.sync_path,
        write.atomic,
    )
}

/// Map a storage type id to its name (`storageTypeName()`).
fn storage_type_name(type_id: u64) -> &'static str {
    match type_id {
        STORAGE_POSIX_TYPE => "posix",
        crate::cifs::STORAGE_CIFS_TYPE => "cifs",
        _ => "unknown",
    }
}

/// The parent directory of a storage-relative path, mirroring `strPath()`.
///
/// Returns `""` for a name with no directory component.
#[must_use]
pub fn parent_path(name: &str) -> String {
    std::path::Path::new(name)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}
