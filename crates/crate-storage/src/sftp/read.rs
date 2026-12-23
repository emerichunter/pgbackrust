//! SFTP file read.
//!
//! Parity: `src/storage/sftp/read.c` (`StorageReadSftp`, `storageReadSftpNew`).

use std::sync::{Arc, Mutex};

use crate_error::{Error, error_type};

use super::protocol;
use super::session::{self, OpenResult, ReadResult, SftpSession};

/// Maximum bytes requested per `SSH_FXP_READ` (the read loop fills the caller's buffer).
const READ_CHUNK: usize = 32 * 1024;

/// An open-for-read file over an SFTP session.
///
/// Mirrors upstream `StorageReadSftp`. The file is not opened until [`SftpRead::open`], matching
/// upstream's deferred open.
pub struct SftpRead {
    session: Arc<Mutex<SftpSession>>,
    name: String,
    offset: u64,
    limit: Option<u64>,
    handle: Option<Vec<u8>>,
    current: u64,
    eof: bool,
}

impl std::fmt::Debug for SftpRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpRead")
            .field("name", &self.name)
            .field("offset", &self.offset)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl SftpRead {
    /// Build a read object (`storageReadSftpNew`).
    #[must_use]
    pub fn new(
        session: Arc<Mutex<SftpSession>>,
        name: &str,
        offset: u64,
        limit: Option<u64>,
    ) -> Self {
        SftpRead {
            session,
            name: name.to_string(),
            offset,
            limit,
            handle: None,
            current: 0,
            eof: false,
        }
    }

    /// Open the file. Returns `false` when the file is missing, matching upstream
    /// `storageReadSftpOpen()` (which reports missing to the caller rather than throwing).
    pub fn open(&mut self) -> Result<bool, Error> {
        let mut session = self.session.lock().expect("sftp session poisoned");

        match session.open(&self.name, protocol::FXF_READ, None)? {
            OpenResult::Handle(handle) => {
                self.handle = Some(handle);
                self.current = 0;
                Ok(true)
            }
            OpenResult::Status { code, .. } if code == protocol::FX_NO_SUCH_FILE => Ok(false),
            OpenResult::Status { code, message } => Err(session::status_error(
                "file-open",
                &format!("unable to open file '{}' for read", self.name),
                code,
                &message,
            )),
        }
    }

    /// Has EOF been reached?
    #[must_use]
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// Read the next chunk, appending to `out`. Returns the number of bytes appended.
    pub fn read_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        if self.eof {
            return Ok(0);
        }

        let handle = match &self.handle {
            Some(handle) => handle.clone(),
            None => {
                return Err(Error::throw(
                    error_type("assert"),
                    "read called on unopened sftp file",
                ));
            }
        };

        // Limit checking: no limit means "as large as possible".
        let limit = self.limit.unwrap_or(u64::MAX);
        let mut expected = READ_CHUNK as u64;
        if self.current + expected > limit {
            expected = limit - self.current;
        }
        if expected == 0 {
            self.eof = true;
            return Ok(0);
        }

        let mut session = self.session.lock().expect("sftp session poisoned");
        let bytes = match session.read(&handle, self.current, expected as u32)? {
            ReadResult::Data(data) => data,
            ReadResult::Eof => {
                self.eof = true;
                return Ok(0);
            }
            ReadResult::Status { code, message } => {
                if code == protocol::FX_BAD_MESSAGE && self.offset > 0 {
                    return Err(Error::throw(
                        error_type("file-open"),
                        format!("unable to seek to {} in file '{}'", self.offset, self.name),
                    ));
                }
                return Err(session::status_error(
                    "file-read",
                    &format!("unable to read '{}'", self.name),
                    code,
                    &message,
                ));
            }
        };

        let actual = bytes.len();
        out.extend_from_slice(&bytes);
        self.current += actual as u64;

        // Fewer bytes than requested, or the limit was reached, means EOF for our purposes.
        if actual as u64 != expected || self.current == limit {
            self.eof = true;
        }

        Ok(actual)
    }

    /// Close the file (`storageReadSftpClose`).
    pub fn close(&mut self) -> Result<(), Error> {
        if let Some(handle) = self.handle.take() {
            let mut session = self.session.lock().expect("sftp session poisoned");
            let code = session.close(&handle)?;
            if code != protocol::FX_OK {
                return Err(Error::throw(
                    error_type("file-close"),
                    format!(
                        "unable to close file '{}' after read: sftp error [{code}] {}",
                        self.name,
                        protocol::status_text(code)
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Create an SFTP read object (`storageReadSftpNew`).
#[must_use]
pub fn storage_read_sftp_new(
    session: Arc<Mutex<SftpSession>>,
    name: &str,
    offset: u64,
    limit: Option<u64>,
) -> SftpRead {
    SftpRead::new(session, name, offset, limit)
}
