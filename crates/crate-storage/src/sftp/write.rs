//! SFTP file write.
//!
//! Parity: `src/storage/sftp/write.c` (`StorageWriteSftp`, `storageWriteSftpNew`).
//!
//! Open flags, the missing-path creation retry, the atomic temp-file rename and the refusal to
//! rename over an existing file all mirror upstream. As in [`super::read`], the `ssh2` crate's
//! `Write` implementation drops the libssh2 code on error, so a write failure reports libssh2's
//! message rather than the `sftp errno [N]` segment (`write.c:155`).

use std::io::Write;
use std::sync::Arc;

use crate_error::{Error, error_type};

use super::session::{self, SftpSession};
use super::storage::sftp_path_create;

/// Parameters for [`storage_write_sftp_new`], grouping upstream's argument list.
#[derive(Clone, Debug)]
pub struct SftpWriteParam {
    /// File mode (`STORAGE_MODE_FILE_DEFAULT` when 0 at the call site).
    pub mode_file: u32,
    /// Path mode for created parents.
    pub mode_path: u32,
    /// Create parent paths automatically?
    pub create_path: bool,
    /// Sync the file before closing?
    pub sync_file: bool,
    /// Write atomically (temp file + rename)?
    pub atomic: bool,
}

/// An open-for-write file over an SFTP session.
///
/// Mirrors upstream `StorageWriteSftp`. `name_tmp` is the temporary name used for atomic writes.
pub struct SftpWrite {
    session: Arc<SftpSession>,
    name: String,
    name_tmp: String,
    path: String,
    mode_file: u32,
    mode_path: u32,
    create_path: bool,
    sync_file: bool,
    atomic: bool,
    handle: Option<ssh2::File>,
}

impl std::fmt::Debug for SftpWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpWrite")
            .field("name", &self.name)
            .field("name_tmp", &self.name_tmp)
            .field("atomic", &self.atomic)
            .finish_non_exhaustive()
    }
}

impl SftpWrite {
    /// Open the file (`storageWriteSftpOpen`).
    ///
    /// Creates the parent path when the server reports the file's directory is missing, then
    /// retries the open, matching upstream.
    pub fn open(&mut self) -> Result<(), Error> {
        let mut result = self.session.open_write(&self.name_tmp, self.mode_file);

        if let Err(e) = &result {
            if session::is_sftp_code(e, session::FX_NO_SUCH_FILE) && self.create_path {
                sftp_path_create(&self.session, &self.path, false, false, self.mode_path)?;
                result = self.session.open_write(&self.name_tmp, self.mode_file);
            }
        }

        let file = result.map_err(|e| {
            let rc = session::session_code(&e);
            if rc == session::LIBSSH2_ERROR_EAGAIN || rc == session::LIBSSH2_ERROR_TIMEOUT {
                Error::throw(
                    error_type("file-open"),
                    format!("timeout while opening file '{}'", self.name),
                )
            } else if session::is_sftp_code(&e, session::FX_NO_SUCH_FILE) {
                Error::throw(
                    error_type("file-missing"),
                    format!(
                        "unable to open file '{}' for write in missing path",
                        self.name
                    ),
                )
            } else {
                session::eval_ssh2(
                    "file-open",
                    &format!("unable to open file '{}' for write", self.name),
                    &e,
                    None,
                )
            }
        })?;

        self.handle = Some(file);
        Ok(())
    }

    /// Write `data` (`storageWriteSftp`).
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let file = self.handle.as_mut().ok_or_else(|| {
            Error::throw(error_type("assert"), "write called on unopened sftp file")
        })?;

        let mut offset = 0;
        while offset < data.len() {
            match file.write(&data[offset..]) {
                Ok(0) => {
                    return Err(Error::throw(
                        error_type("file-write"),
                        format!("unable to write '{}': short write", self.name_tmp),
                    ));
                }
                Ok(n) => offset += n,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                    {
                        return Err(Error::throw(
                            error_type("file-write"),
                            format!("timeout writing '{}'", self.name_tmp),
                        ));
                    }
                    return Err(Error::throw(
                        error_type("file-write"),
                        format!("unable to write '{}': {e}", self.name_tmp),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Unlink an existing file (`storageWriteSftpUnlinkExisting`).
    fn unlink_existing(&self) -> Result<(), Error> {
        self.session.unlink(&self.name).map_err(|e| {
            let rc = session::session_code(&e);
            if rc == session::LIBSSH2_ERROR_EAGAIN || rc == session::LIBSSH2_ERROR_TIMEOUT {
                Error::throw(
                    error_type("file-write"),
                    format!("timeout unlinking '{}'", self.name),
                )
            } else {
                session::eval_ssh2(
                    "file-remove",
                    &format!("unable to remove existing '{}'", self.name),
                    &e,
                    None,
                )
            }
        })
    }

    /// Rename the temp file into place (`storageWriteSftpRename`).
    fn rename_into_place(&self) -> Result<(), Error> {
        self.session
            .rename(&self.name_tmp, &self.name)
            .map_err(|e| {
                let rc = session::session_code(&e);
                if rc == session::LIBSSH2_ERROR_EAGAIN || rc == session::LIBSSH2_ERROR_TIMEOUT {
                    Error::throw(
                        error_type("file-write"),
                        format!("timeout moving '{}' to '{}'", self.name_tmp, self.name),
                    )
                } else {
                    session::eval_ssh2(
                        "file-remove",
                        &format!("unable to move '{}' to '{}'", self.name_tmp, self.name),
                        &e,
                        None,
                    )
                }
            })
    }

    /// Close the file (`storageWriteSftpClose`): fsync when requested, close the handle, and for an
    /// atomic write rename the temp file into place.
    pub fn close(&mut self) -> Result<(), Error> {
        let Some(mut file) = self.handle.take() else {
            return Ok(());
        };

        if self.sync_file {
            file.fsync().map_err(|e| {
                let rc = session::session_code(&e);
                if rc == session::LIBSSH2_ERROR_EAGAIN || rc == session::LIBSSH2_ERROR_TIMEOUT {
                    Error::throw(
                        error_type("file-sync"),
                        format!("timeout syncing file '{}'", self.name_tmp),
                    )
                } else {
                    session::eval_ssh2(
                        "file-sync",
                        &format!("unable to sync file '{}' after write", self.name_tmp),
                        &e,
                        None,
                    )
                }
            })?;
        }

        file.close().map_err(|e| {
            let rc = session::session_code(&e);
            if rc == session::LIBSSH2_ERROR_EAGAIN || rc == session::LIBSSH2_ERROR_TIMEOUT {
                Error::throw(
                    error_type("file-close"),
                    format!("timeout closing file '{}'", self.name_tmp),
                )
            } else {
                session::eval_ssh2(
                    "file-close",
                    &format!("unable to close file '{}' after write", self.name_tmp),
                    &e,
                    None,
                )
            }
        })?;

        if self.atomic {
            if let Err(e) = self.session.rename(&self.name_tmp, &self.name) {
                let rc = session::session_code(&e);
                if rc == session::LIBSSH2_ERROR_EAGAIN || rc == session::LIBSSH2_ERROR_TIMEOUT {
                    return Err(Error::throw(
                        error_type("file-close"),
                        format!("timeout renaming file '{}'", self.name_tmp),
                    ));
                }

                let sftp_err = session::sftp_code(&e);
                // Some servers refuse to rename over an existing file (write.c:313).
                if sftp_err == Some(session::FX_FAILURE)
                    || sftp_err == Some(session::FX_FILE_ALREADY_EXISTS)
                {
                    self.unlink_existing()?;
                    self.rename_into_place()?;
                } else {
                    return Err(session::eval_ssh2(
                        "file-close",
                        &format!("unable to move '{}' to '{}'", self.name_tmp, self.name),
                        &e,
                        None,
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Create an SFTP write object (`storageWriteSftpNew`).
///
/// # Panics
/// If `mode_file` or `mode_path` is zero, matching upstream's `ASSERT`.
#[must_use]
pub fn storage_write_sftp_new(
    session: Arc<SftpSession>,
    name: &str,
    param: &SftpWriteParam,
) -> SftpWrite {
    assert!(param.mode_file != 0, "assertion 'modeFile != 0' failed");
    assert!(param.mode_path != 0, "assertion 'modePath != 0' failed");

    SftpWrite {
        session,
        name: name.to_string(),
        name_tmp: if param.atomic {
            format!("{}.{}", name, super::STORAGE_FILE_TEMP_EXT)
        } else {
            name.to_string()
        },
        path: parent_path(name),
        mode_file: param.mode_file,
        mode_path: param.mode_path,
        create_path: param.create_path,
        sync_file: param.sync_file,
        atomic: param.atomic,
        handle: None,
    }
}

/// The parent directory of a storage path (`strPath()`), or `/` for a single component.
#[must_use]
pub(crate) fn parent_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(idx) => path[..idx].to_string(),
        None => ".".to_string(),
    }
}
