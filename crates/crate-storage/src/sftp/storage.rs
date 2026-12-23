//! SFTP storage driver.
//!
//! Parity: `src/storage/sftp/storage.c` (`StorageSftp`, `storageSftpNew`) and the read/write
//! objects in `read.c` / `write.c`.
//!
//! The driver is the crate's [`Storage`] implementation over an [`SftpSession`]. Upstream implements
//! only the required interface functions (`info`, `list`, `newRead`, `newWrite`, `pathCreate`,
//! `pathRemove`, `remove`) plus the `storageFeaturePath` / `storageFeatureInfoDetail` feature bits;
//! the optional operations (link create, rename, path sync) fall back to the generic storage layer.
//! Those fallbacks are reproduced here: `sync_dir` is a no-op, and `symlink`/`hardlink`/`chmod`
//! raise the same "not supported" class of error as upstream's generic layer.

use std::sync::{Arc, Mutex};

use crate::storage::{
    FileType, InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, StorageInfo, WriteOptions,
    level_ge,
};
use crate_error::{Error, error_type};

use super::protocol;
use super::read::storage_read_sftp_new;
use super::session::{HostKeyCheckType, HostKeyHashType, SftpParam, SftpSession};
use super::write::{SftpWrite, SftpWriteParam, parent_path, storage_write_sftp_new};

/// Parameters for [`storage_sftp_new`], grouping upstream's positional arguments and the
/// `StorageSftpNewParam` struct into one context value.
#[derive(Clone, Debug)]
pub struct SftpNewParam {
    /// Repository path on the remote (upstream `path`).
    pub path: String,
    /// SFTP host.
    pub host: String,
    /// SFTP port.
    pub port: u32,
    /// SFTP user.
    pub user: String,
    /// Connection timeout in milliseconds (upstream `timeout`).
    pub timeout_ms: u64,
    /// Private key file (upstream `keyPriv`).
    pub key_priv: String,
    /// Host key hash type (upstream `hostKeyHashType`).
    pub host_key_hash_type: HostKeyHashType,
    /// `ssh` client command (upstream `cmd-ssh`).
    pub cmd_ssh: String,
    /// Is this storage writable?
    pub write: bool,
    /// Default file mode (0 selects [`MODE_FILE_DEFAULT`]).
    pub mode_file: u32,
    /// Default path mode (0 selects [`MODE_PATH_DEFAULT`]).
    pub mode_path: u32,
    /// Public key file (upstream `keyPub`; not forwarded to `ssh`).
    pub key_pub: Option<String>,
    /// Private key passphrase (upstream `keyPassphrase`; not forwarded to `ssh`).
    pub key_passphrase: Option<String>,
    /// Host key check type.
    pub host_key_check_type: HostKeyCheckType,
    /// Configured host fingerprint.
    pub host_fingerprint: Option<String>,
    /// Known hosts files.
    pub known_hosts: Vec<String>,
}

/// The SFTP storage driver.
#[derive(Clone)]
pub struct SftpStorage {
    session: Arc<Mutex<SftpSession>>,
    base_path: String,
    mode_file: u32,
    mode_path: u32,
    write: bool,
}

impl std::fmt::Debug for SftpStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpStorage")
            .field("base_path", &self.base_path)
            .field("mode_file", &self.mode_file)
            .field("mode_path", &self.mode_path)
            .field("write", &self.write)
            .finish_non_exhaustive()
    }
}

impl SftpStorage {
    /// Build a storage over an existing session, for tests that inject a scripted transport.
    #[cfg(test)]
    pub(crate) fn from_session(session: SftpSession, base_path: &str, write: bool) -> Self {
        SftpStorage {
            session: Arc::new(Mutex::new(session)),
            base_path: base_path.to_string(),
            mode_file: MODE_FILE_DEFAULT,
            mode_path: MODE_PATH_DEFAULT,
            write,
        }
    }

    /// Convert a (possibly-relative) path to the absolute remote path.
    pub(crate) fn abs(&self, path: &str) -> String {
        if path.starts_with('/') || self.base_path.is_empty() {
            path.to_string()
        } else if self.base_path == "/" {
            format!("/{path}")
        } else {
            format!("{}/{}", self.base_path, path)
        }
    }

    /// Build a writer (`storageWriteSftpNew`).
    pub fn new_write(&self, name: &str, opts: &WriteOptions) -> SftpWrite {
        storage_write_sftp_new(
            Arc::clone(&self.session),
            &self.abs(name),
            &SftpWriteParam {
                mode_file: opts.mode_file,
                mode_path: opts.mode_path,
                create_path: opts.create_path,
                sync_file: opts.sync_file,
                atomic: opts.atomic,
            },
        )
    }

    fn info_locked(
        session: &mut SftpSession,
        abs: &str,
        level: InfoLevel,
        follow: bool,
    ) -> Result<StorageInfo, Error> {
        let mut info = StorageInfo {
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
        };

        let Some(attrs) = session.stat(abs, follow)? else {
            return Ok(info);
        };

        info.exists = true;

        if level_ge(level, InfoLevel::Type) {
            let fmt = attrs.permissions & protocol::S_IFMT;
            if fmt != protocol::S_IFREG {
                info.file_type = if fmt == protocol::S_IFDIR {
                    FileType::Path
                } else if fmt == protocol::S_IFLNK {
                    FileType::Link
                } else {
                    FileType::Special
                };
            }
        }

        if level_ge(level, InfoLevel::Basic) {
            if attrs.flags & protocol::ATTR_ACMODTIME != 0 {
                info.time_modified = i64::from(attrs.mtime);
            }
            if info.file_type == FileType::File && attrs.flags & protocol::ATTR_SIZE != 0 {
                info.size = attrs.size;
            }
        }

        if level_ge(level, InfoLevel::Detail) {
            if attrs.flags & protocol::ATTR_UIDGID != 0 {
                info.user_id = attrs.uid;
                info.group_id = attrs.gid;
            }
            if attrs.flags & protocol::ATTR_PERMISSIONS != 0 {
                info.mode = attrs.permissions & protocol::S_IRWX_MASK;
            }
            if info.file_type == FileType::Link {
                info.link_destination = session.readlink(abs)?;
            }
        }

        Ok(info)
    }
}

/// Create an SFTP storage (`storageSftpNew`).
///
/// # Errors
/// If `ssh` cannot be spawned or the SFTP handshake fails. The child is reaped on every path,
/// including a failed handshake.
pub fn storage_sftp_new(param: SftpNewParam) -> Result<SftpStorage, Error> {
    assert!(!param.host.is_empty(), "assertion 'host != NULL' failed");
    assert!(param.port != 0, "assertion 'port != 0' failed");
    assert!(!param.user.is_empty(), "assertion 'user != NULL' failed");
    assert!(
        !param.key_priv.is_empty(),
        "assertion 'keyPriv != NULL' failed"
    );

    let session_param = SftpParam {
        host: param.host.clone(),
        port: param.port,
        user: param.user.clone(),
        timeout_ms: param.timeout_ms,
        cmd_ssh: param.cmd_ssh.clone(),
        key_priv: param.key_priv.clone(),
        key_pub: param.key_pub.clone(),
        key_passphrase: param.key_passphrase.clone(),
        host_key_hash_type: param.host_key_hash_type,
        host_key_check_type: param.host_key_check_type,
        host_fingerprint: param.host_fingerprint.clone(),
        known_hosts: param.known_hosts.clone(),
    };

    let session = SftpSession::connect(&session_param)?;

    Ok(SftpStorage {
        session: Arc::new(Mutex::new(session)),
        base_path: param.path,
        mode_file: if param.mode_file == 0 {
            MODE_FILE_DEFAULT
        } else {
            param.mode_file
        },
        mode_path: if param.mode_path == 0 {
            MODE_PATH_DEFAULT
        } else {
            param.mode_path
        },
        write: param.write,
    })
}

/// Create a remote path, recursing into the parent when the parent is missing
/// (`storageSftpPathCreate`).
pub(crate) fn sftp_path_create(
    session: &mut SftpSession,
    path: &str,
    error_on_exists: bool,
    no_parent_create: bool,
    mode: u32,
) -> Result<(), Error> {
    let code = session.mkdir(path, mode)?;

    if code == protocol::FX_OK {
        return Ok(());
    }

    if code == protocol::FX_FAILURE || code == protocol::FX_FILE_ALREADY_EXISTS {
        // The directory may already exist.
        if session.stat(path, true)?.is_some() && error_on_exists {
            return Err(Error::throw(
                error_type("path-create"),
                format!("sftp error unable to create path '{path}': path already exists"),
            ));
        }
        return Ok(());
    }

    if code == protocol::FX_NO_SUCH_FILE && !no_parent_create {
        let parent = parent_path(path);
        sftp_path_create(session, &parent, error_on_exists, no_parent_create, mode)?;
        return sftp_path_create(session, path, error_on_exists, no_parent_create, mode);
    }

    Err(Error::throw(
        error_type("path-create"),
        format!(
            "sftp error unable to create path '{path}': sftp error [{code}] {}",
            protocol::status_text(code)
        ),
    ))
}

impl Storage for SftpStorage {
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

    fn open_read(&self, path: &str, offset: u64, limit: Option<u64>) -> Result<Vec<u8>, Error> {
        let mut reader =
            storage_read_sftp_new(Arc::clone(&self.session), &self.abs(path), offset, limit);

        if !reader.open()? {
            return Err(Error::throw(
                error_type("file-missing"),
                format!("unable to open missing file '{path}' for read"),
            ));
        }

        let mut out = Vec::new();
        loop {
            reader.read_into(&mut out)?;
            if reader.eof() {
                break;
            }
        }

        reader.close()?;
        Ok(out)
    }

    fn open_write(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        let mut writer = self.new_write(path, opts);
        writer.open()?;
        writer.close()
    }

    fn open_append(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        self.open_write(path, opts)
    }

    fn write_file(&self, path: &str, content: &[u8], opts: &WriteOptions) -> Result<(), Error> {
        let mut writer = self.new_write(path, opts);
        writer.open()?;
        writer.write(content)?;
        writer.close()
    }

    fn remove_file(&self, path: &str, error_on_missing: bool) -> Result<(), Error> {
        let abs = self.abs(path);
        let mut session = self.session.lock().expect("sftp session poisoned");
        let code = session.remove(&abs)?;
        if code == protocol::FX_OK {
            return Ok(());
        }
        if code == protocol::FX_NO_SUCH_FILE {
            if error_on_missing {
                return Err(Error::throw(
                    error_type("file-missing"),
                    format!("unable to remove missing file '{path}'"),
                ));
            }
            return Ok(());
        }
        Err(Error::throw(
            error_type("file-remove"),
            format!(
                "unable to remove file '{path}': sftp error [{code}] {}",
                protocol::status_text(code)
            ),
        ))
    }

    fn exists(&self, path: &str) -> Result<bool, Error> {
        let info = self.info(path, InfoLevel::Basic, true)?;
        Ok(info.exists && info.file_type == FileType::File)
    }

    fn info(&self, path: &str, level: InfoLevel, follow_link: bool) -> Result<StorageInfo, Error> {
        let abs = self.abs(path);
        let mut session = self.session.lock().expect("sftp session poisoned");
        Self::info_locked(&mut session, &abs, level, follow_link)
    }

    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        let abs = self.abs(path);
        let mut session = self.session.lock().expect("sftp session poisoned");

        let Some(handle) = session.opendir(&abs)? else {
            return Err(Error::throw(
                error_type("path-open"),
                format!("unable to list file info for missing path '{path}'"),
            ));
        };

        let mut result = Vec::new();
        let entries = session.readdir(&handle)?;
        for (name, _attrs) in entries {
            if name == "." || name == ".." {
                continue;
            }
            if level == InfoLevel::Exists {
                result.push(StorageInfo {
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
                let child_abs = format!("{abs}/{name}");
                let mut child = Self::info_locked(&mut session, &child_abs, level, false)?;
                child.name = Some(name);
                if child.exists {
                    result.push(child);
                }
            }
        }

        let close_code = session.close(&handle)?;
        if close_code != protocol::FX_OK {
            return Err(Error::throw(
                error_type("path-close"),
                format!(
                    "unable to close path '{path}' after listing: sftp error [{close_code}] {}",
                    protocol::status_text(close_code)
                ),
            ));
        }

        Ok(result)
    }

    fn rename_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let src = self.abs(source);
        let dst = self.abs(destination);
        let mut session = self.session.lock().expect("sftp session poisoned");
        let code = session.rename(&src, &dst, 0)?;
        if code == protocol::FX_OK {
            return Ok(true);
        }
        Err(Error::throw(
            error_type("file-move"),
            format!(
                "unable to move '{source}' to '{destination}': sftp error [{code}] {}",
                protocol::status_text(code)
            ),
        ))
    }

    fn copy_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let bytes = self.open_read(source, 0, None)?;
        let opts = crate::storage::write_options_default();
        self.write_file(destination, &bytes, &opts)?;
        Ok(true)
    }

    fn create_dir(
        &self,
        path: &str,
        mode: u32,
        error_on_exists: bool,
        no_parent_create: bool,
    ) -> Result<(), Error> {
        let abs = self.abs(path);
        let mut session = self.session.lock().expect("sftp session poisoned");
        sftp_path_create(&mut session, &abs, error_on_exists, no_parent_create, mode)
    }

    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error> {
        let abs = self.abs(path);
        let mut session = self.session.lock().expect("sftp session poisoned");
        remove_dir_locked(&mut session, &abs, recursive)
    }

    fn sync_dir(&self, _path: &str) -> Result<(), Error> {
        // Upstream's SFTP interface does not implement pathSync, and the generic layer is a no-op in
        // that case (`src/storage/storage.c:788`).
        Ok(())
    }

    fn symlink(&self, _target: &str, _link: &str) -> Result<(), Error> {
        Err(Error::throw(
            error_type("feature-not-supported"),
            "link creation is not supported by the sftp storage driver",
        ))
    }

    fn hardlink(&self, _target: &str, _link_path: &str) -> Result<(), Error> {
        Err(Error::throw(
            error_type("feature-not-supported"),
            "link creation is not supported by the sftp storage driver",
        ))
    }

    fn chmod(&self, _path: &str, _mode: u32) -> Result<(), Error> {
        Err(Error::throw(
            error_type("feature-not-supported"),
            "chmod is not supported by the sftp storage driver",
        ))
    }
}

/// Shared recursive directory removal over a locked session.
fn remove_dir_locked(
    session: &mut SftpSession,
    path: &str,
    recursive: bool,
) -> Result<bool, Error> {
    if recursive {
        if let Some(handle) = session.opendir(path)? {
            let entries = session.readdir(&handle)?;
            let _ = session.close(&handle)?;
            for (name, _attrs) in entries {
                if name == "." || name == ".." {
                    continue;
                }
                let child = format!("{path}/{name}");
                let code = session.remove(&child)?;
                if code != protocol::FX_OK {
                    if code == protocol::FX_FAILURE || code == protocol::FX_PERMISSION_DENIED {
                        remove_dir_locked(session, &child, true)?;
                    } else {
                        return Err(Error::throw(
                            error_type("path-remove"),
                            format!(
                                "unable to remove file '{child}': sftp error [{code}] {}",
                                protocol::status_text(code)
                            ),
                        ));
                    }
                }
            }
        }
    }

    let code = session.rmdir(path)?;
    if code == protocol::FX_OK {
        return Ok(true);
    }
    if code == protocol::FX_NO_SUCH_FILE {
        return Ok(false);
    }
    Err(Error::throw(
        error_type("path-remove"),
        format!(
            "unable to remove path '{path}': sftp error [{code}] {}",
            protocol::status_text(code)
        ),
    ))
}

/// The SFTP storage type id (`STORAGE_SFTP_TYPE` = `STRID5("sftp", 0x850d30)`).
pub const STORAGE_SFTP_TYPE: u64 = 0x85_0d30;
