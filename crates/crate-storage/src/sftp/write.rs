//! SFTP file write.
//!
//! Parity: `src/storage/sftp/write.c` (`StorageWriteSftp`, `storageWriteSftpNew`).

use std::sync::{Arc, Mutex};

use crate_error::{Error, error_type};

use super::protocol;
use super::session::{self, OpenResult, SftpSession};
use super::storage::sftp_path_create;

/// Maximum bytes sent per `SSH_FXP_WRITE`.
const WRITE_CHUNK: usize = 32 * 1024;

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
    session: Arc<Mutex<SftpSession>>,
    name: String,
    name_tmp: String,
    path: String,
    mode_file: u32,
    mode_path: u32,
    create_path: bool,
    sync_file: bool,
    atomic: bool,
    handle: Option<Vec<u8>>,
    current: u64,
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
        let flags = protocol::FXF_CREAT | protocol::FXF_WRITE | protocol::FXF_TRUNC;
        let mut session = self.session.lock().expect("sftp session poisoned");

        let mut result = session.open(&self.name_tmp, flags, Some(self.mode_file))?;

        if let OpenResult::Status { code, .. } = &result {
            if *code == protocol::FX_NO_SUCH_FILE {
                if self.create_path {
                    sftp_path_create(&mut session, &self.path, false, false, self.mode_path)?;
                }
                result = session.open(&self.name_tmp, flags, Some(self.mode_file))?;
            }
        }

        match result {
            OpenResult::Handle(handle) => {
                self.handle = Some(handle);
                self.current = 0;
                Ok(())
            }
            OpenResult::Status { code, .. } if code == protocol::FX_NO_SUCH_FILE => {
                Err(Error::throw(
                    error_type("file-missing"),
                    format!(
                        "unable to open file '{}' for write in missing path",
                        self.name
                    ),
                ))
            }
            OpenResult::Status { code, message } => Err(session::status_error(
                "file-open",
                &format!("unable to open file '{}' for write", self.name),
                code,
                &message,
            )),
        }
    }

    /// Write `data` (`storageWriteSftp`), chunking to the protocol's maximum.
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let handle = self.handle.clone().ok_or_else(|| {
            Error::throw(error_type("assert"), "write called on unopened sftp file")
        })?;

        let mut session = self.session.lock().expect("sftp session poisoned");
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + WRITE_CHUNK).min(data.len());
            let chunk = &data[offset..end];
            let code = session.write(&handle, self.current, chunk)?;
            if code != protocol::FX_OK {
                return Err(session::status_error(
                    "file-write",
                    &format!("unable to write '{}'", self.name_tmp),
                    code,
                    "",
                ));
            }
            self.current += chunk.len() as u64;
            offset = end;
        }
        Ok(())
    }

    /// Unlink an existing file (`storageWriteSftpUnlinkExisting`).
    fn unlink_existing(&self, session: &mut SftpSession) -> Result<(), Error> {
        let code = session.remove(&self.name)?;
        if code != protocol::FX_OK {
            return Err(session::status_error(
                "file-remove",
                &format!("unable to remove existing '{}'", self.name),
                code,
                "",
            ));
        }
        Ok(())
    }

    /// Rename the temp file into place (`storageWriteSftpRename`).
    fn rename_into_place(&self, session: &mut SftpSession) -> Result<(), Error> {
        let code = session.rename(
            &self.name_tmp,
            &self.name,
            protocol::RENAME_OVERWRITE | protocol::RENAME_ATOMIC | protocol::RENAME_NATIVE,
        )?;
        if code != protocol::FX_OK {
            return Err(session::status_error(
                "file-remove",
                &format!("unable to move '{}' to '{}'", self.name_tmp, self.name),
                code,
                "",
            ));
        }
        Ok(())
    }

    /// Close the file (`storageWriteSftpClose`): fsync when requested, close the handle, and for an
    /// atomic write rename the temp file into place.
    pub fn close(&mut self) -> Result<(), Error> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };

        let mut session = self.session.lock().expect("sftp session poisoned");

        if self.sync_file {
            let code = session.fsync(&handle)?;
            if code != protocol::FX_OK {
                return Err(session::status_error(
                    "file-sync",
                    &format!("unable to sync file '{}' after write", self.name_tmp),
                    code,
                    "",
                ));
            }
        }

        let close_code = session.close(&handle)?;
        if close_code != protocol::FX_OK {
            return Err(session::status_error(
                "file-close",
                &format!("unable to close file '{}' after write", self.name_tmp),
                close_code,
                "",
            ));
        }

        if self.atomic {
            let code = session.rename(
                &self.name_tmp,
                &self.name,
                protocol::RENAME_OVERWRITE | protocol::RENAME_ATOMIC | protocol::RENAME_NATIVE,
            )?;
            if code != protocol::FX_OK {
                // Some servers refuse to rename over an existing file. Remove it and retry, as
                // upstream does.
                if code == protocol::FX_FAILURE || code == protocol::FX_FILE_ALREADY_EXISTS {
                    self.unlink_existing(&mut session)?;
                    self.rename_into_place(&mut session)?;
                } else {
                    return Err(session::status_error(
                        "file-close",
                        &format!("unable to move '{}' to '{}'", self.name_tmp, self.name),
                        code,
                        "",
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
    session: Arc<Mutex<SftpSession>>,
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
        current: 0,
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
