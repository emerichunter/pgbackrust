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

use std::sync::Arc;

use crate::storage::{
    FileType, InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, StorageInfo, WriteOptions,
    level_ge,
};
use crate_error::{Error, error_type};

use super::read::storage_read_sftp_new;
use super::session::{
    self, FX_FAILURE, FX_FILE_ALREADY_EXISTS, FX_NO_SUCH_FILE, FX_PERMISSION_DENIED,
    HostKeyCheckType, HostKeyHashType, LIBSSH2_ERROR_EAGAIN, LIBSSH2_ERROR_TIMEOUT, S_IFDIR,
    S_IFLNK, S_IFMT, S_IFREG, S_IRWX_MASK, SftpParam, SftpSession,
};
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
    /// Is this storage writable?
    pub write: bool,
    /// Default file mode (0 selects [`MODE_FILE_DEFAULT`]).
    pub mode_file: u32,
    /// Default path mode (0 selects [`MODE_PATH_DEFAULT`]).
    pub mode_path: u32,
    /// Public key file (upstream `keyPub`).
    pub key_pub: Option<String>,
    /// Private key passphrase (upstream `keyPassphrase`).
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
    session: Arc<SftpSession>,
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
        session: &SftpSession,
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

        let stat = match session.stat(abs, follow) {
            Ok(stat) => stat,
            Err(e) if session::is_sftp_code(&e, FX_NO_SUCH_FILE) => return Ok(info),
            Err(e) => {
                return Err(session::eval_ssh2(
                    "file-open",
                    &format!("unable to get info for path/file '{abs}'"),
                    &e,
                    None,
                ));
            }
        };

        info.exists = true;
        let permissions = stat.perm.unwrap_or(0);

        if level_ge(level, InfoLevel::Type) {
            let fmt = permissions & S_IFMT;
            if fmt != S_IFREG {
                info.file_type = if fmt == S_IFDIR {
                    FileType::Path
                } else if fmt == S_IFLNK {
                    FileType::Link
                } else {
                    FileType::Special
                };
            }
        }

        if level_ge(level, InfoLevel::Basic) {
            if let Some(mtime) = stat.mtime {
                info.time_modified = mtime as i64;
            }
            if info.file_type == FileType::File
                && let Some(size) = stat.size
            {
                info.size = size;
            }
        }

        if level_ge(level, InfoLevel::Detail) {
            if let Some(uid) = stat.uid {
                info.user_id = uid;
            }
            if let Some(gid) = stat.gid {
                info.group_id = gid;
            }
            if stat.perm.is_some() {
                info.mode = permissions & S_IRWX_MASK;
            }
            if info.file_type == FileType::Link {
                info.link_destination = Some(
                    session
                        .readlink(abs)
                        .map(|target| target.to_string_lossy().into_owned())
                        .map_err(|e| {
                            session::eval_ssh2(
                                "file-read",
                                &format!("unable to get destination for link '{abs}'"),
                                &e,
                                None,
                            )
                        })?,
                );
            }
        }

        Ok(info)
    }
}

/// Create an SFTP storage (`storageSftpNew`).
///
/// # Errors
/// If the connection, handshake, host-key check or authentication fails.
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
        session: Arc::new(session),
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
/// (`storageSftpPathCreate`, `storage.c:961`).
pub(crate) fn sftp_path_create(
    session: &SftpSession,
    path: &str,
    error_on_exists: bool,
    no_parent_create: bool,
    mode: u32,
) -> Result<(), Error> {
    let Err(err) = session.mkdir(path, mode) else {
        return Ok(());
    };

    let sftp_errno = session::sftp_code(&err);

    if sftp_errno == Some(FX_FAILURE) || sftp_errno == Some(FX_FILE_ALREADY_EXISTS) {
        // libssh2 may return LIBSSH2_FX_FAILURE if the directory already exists.
        let exists = session.stat(path, true).is_ok();
        if exists && error_on_exists {
            return Err(Error::throw(
                error_type("path-create"),
                format!("sftp error unable to create path '{path}': path already exists"),
            ));
        }
        return Ok(());
    }

    if sftp_errno == Some(FX_NO_SUCH_FILE) && !no_parent_create {
        let parent = parent_path(path);
        sftp_path_create(session, &parent, error_on_exists, no_parent_create, mode)?;
        return sftp_path_create(session, path, error_on_exists, no_parent_create, mode);
    }

    Err(session::eval_ssh2(
        "path-create",
        &format!("sftp error unable to create path '{path}'"),
        &err,
        None,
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
        match self.session.unlink(&abs) {
            Ok(()) => Ok(()),
            Err(e) if session::is_sftp_code(&e, FX_NO_SUCH_FILE) => {
                if error_on_missing {
                    return Err(Error::throw(
                        error_type("file-missing"),
                        format!("unable to remove missing file '{path}'"),
                    ));
                }
                Ok(())
            }
            Err(e) => {
                let rc = session::session_code(&e);
                if rc == LIBSSH2_ERROR_EAGAIN || rc == LIBSSH2_ERROR_TIMEOUT {
                    return Err(Error::throw(
                        error_type("file-remove"),
                        format!("timeout removing '{path}'"),
                    ));
                }
                Err(session::eval_ssh2(
                    "file-remove",
                    &format!("unable to remove file '{path}'"),
                    &e,
                    None,
                ))
            }
        }
    }

    fn exists(&self, path: &str) -> Result<bool, Error> {
        let info = self.info(path, InfoLevel::Basic, true)?;
        Ok(info.exists && info.file_type == FileType::File)
    }

    fn info(&self, path: &str, level: InfoLevel, follow_link: bool) -> Result<StorageInfo, Error> {
        let abs = self.abs(path);
        Self::info_locked(&self.session, &abs, level, follow_link)
    }

    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        let abs = self.abs(path);

        // Open the directory for read, retrying the open once if the connection was lost and
        // reopened successfully (`storageSftpList`, `storage.c:757-769`).
        let mut retry = 0;
        let mut dir = loop {
            match self.session.opendir(&abs) {
                Ok(dir) => break dir,
                Err(e) => {
                    if retry == 0 && session::conn_lost(&e) {
                        self.session.reconnect()?;
                        retry += 1;
                        continue;
                    }
                    if session::is_sftp_code(&e, FX_NO_SUCH_FILE) {
                        return Err(Error::throw(
                            error_type("path-open"),
                            format!("unable to list file info for missing path '{path}'"),
                        ));
                    }
                    return Err(session::eval_ssh2(
                        "path-open",
                        &format!("unable to list file info for path '{path}'"),
                        &e,
                        None,
                    ));
                }
            }
        };

        let mut result = Vec::new();
        let entries = session::readdir(&mut *dir, &abs)?;
        for (name, _stat) in entries {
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
                let mut child = Self::info_locked(&self.session, &child_abs, level, false)?;
                child.name = Some(name);
                if child.exists {
                    result.push(child);
                }
            }
        }

        dir.close().map_err(|e| {
            session::eval_ssh2(
                "path-close",
                &format!("unable to close path '{path}' after listing"),
                &e,
                None,
            )
        })?;

        Ok(result)
    }

    fn rename_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let src = self.abs(source);
        let dst = self.abs(destination);
        self.session.rename(&src, &dst).map_err(|e| {
            session::eval_ssh2(
                "file-move",
                &format!("unable to move '{source}' to '{destination}'"),
                &e,
                None,
            )
        })?;
        Ok(true)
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
        sftp_path_create(&self.session, &abs, error_on_exists, no_parent_create, mode)
    }

    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error> {
        let abs = self.abs(path);
        remove_dir_locked(&self.session, &abs, recursive)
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

/// Recursive directory removal (`storageSftpPathRemove`, `storage.c:1051`).
fn remove_dir_locked(session: &SftpSession, path: &str, recursive: bool) -> Result<bool, Error> {
    if recursive {
        // Open the directory for read, retrying the open once if the connection was lost
        // (`storageSftpList` through `storageInterfaceListP`).
        let mut retry = 0;
        let dir = loop {
            match session.opendir(path) {
                Ok(dir) => break Some(dir),
                Err(e) => {
                    if retry == 0 && super::session::conn_lost(&e) {
                        session.reconnect()?;
                        retry += 1;
                        continue;
                    }
                    break None;
                }
            }
        };

        if let Some(mut dir) = dir {
            let entries = super::session::readdir(&mut *dir, path)?;
            let _ = dir.close();
            for (name, _stat) in entries {
                if name == "." || name == ".." {
                    continue;
                }
                let child = format!("{path}/{name}");
                match session.unlink(&child) {
                    Ok(()) => {}
                    Err(e) => {
                        let sftp_errno = session::sftp_code(&e);
                        if sftp_errno == Some(FX_FAILURE)
                            || sftp_errno == Some(FX_PERMISSION_DENIED)
                        {
                            // The entry is a directory; recurse (storage.c:1103).
                            remove_dir_locked(session, &child, true)?;
                        } else {
                            return Err(session::eval_ssh2(
                                "path-remove",
                                &format!("unable to remove file '{child}'"),
                                &e,
                                None,
                            ));
                        }
                    }
                }
            }
        }
    }

    match session.rmdir(path) {
        Ok(()) => Ok(true),
        Err(e) if session::is_sftp_code(&e, FX_NO_SUCH_FILE) => Ok(false),
        Err(e) => Err(session::eval_ssh2(
            "path-remove",
            &format!("unable to remove path '{path}'"),
            &e,
            None,
        )),
    }
}

/// The SFTP storage type id (`STORAGE_SFTP_TYPE` = `STRID5("sftp", 0x850d30)`).
pub const STORAGE_SFTP_TYPE: u64 = 0x85_0d30;
