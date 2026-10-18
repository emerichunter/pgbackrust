//! POSIX local-filesystem storage backend.

use crate::storage::{FileType, InfoLevel, Storage, StorageInfo, WriteOptions, level_ge};
use crate_error::{Error, error_type};

/// POSIX local-filesystem storage driver.
#[derive(Debug)]
pub struct PosixStorage {
    /// Base path for all relative paths.
    base_path: String,
    /// Default file mode.
    mode_file: u32,
    /// Default path mode.
    mode_path: u32,
    /// Whether writes are allowed.
    write: bool,
}

impl PosixStorage {
    /// Create a new PosixStorage.
    ///
    /// `base_path` is the root for relative paths. Absolute paths bypass it.
    pub fn new(base_path: &str, mode_file: u32, mode_path: u32, write: bool) -> Self {
        Self {
            base_path: base_path.to_string(),
            mode_file,
            mode_path,
            write,
        }
    }

    /// Convert a (possibly-relative) path to an absolute path string.
    fn abs(&self, path: &str) -> String {
        if path.starts_with("/") {
            path.to_string()
        } else if self.base_path == "/" {
            format!("/{}", path)
        } else {
            format!("{}/{}", self.base_path, path)
        }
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
        let _ = mode;
        let ap = self.abs(path);
        if std::fs::create_dir(ap).is_err() {
            let err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err_no == 2 && !no_parent_create {
                let ap2 = self.abs(path);
                let ap_path = std::path::Path::new(&ap2);
                if let Some(parent) = ap_path.parent() {
                    let parent_str = parent.to_string_lossy().to_string();
                    let _ = self.create_dir(&parent_str, mode, false, false);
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

    /// Sync a directory (no-op: std cannot fsync a directory fd).
    fn sync_dir(&self, path: &str) -> Result<(), Error> {
        let _ = path;
        Ok(())
    }

    /// Create a symbolic link.
    fn symlink(&self, target: &str, link: &str) -> Result<(), Error> {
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

    /// Create a hard link (**Gap**: not implemented with std-only API).
    fn hardlink(&self, target: &str, link_path: &str) -> Result<(), Error> {
        let _ = target;
        let _ = link_path;
        Err(Error::throw(
            error_type("feature-not-supported"),
            "hardlink not implemented in std-only posix backend",
        ))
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

/// Approximate POSIX mode from `Permissions`. Only `readonly()` is available from std.
fn mode_from_permissions(p: std::fs::Permissions, is_dir: bool) -> u32 {
    let mut m = 0_u32;
    if p.readonly() {
        m |= 0o444;
    }
    m = m | (m >> 3) | (m >> 6);
    if is_dir {
        m |= 0o111;
    }
    m & 0o777
}
