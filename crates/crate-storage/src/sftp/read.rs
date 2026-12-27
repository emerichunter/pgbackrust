//! SFTP file read.
//!
//! Parity: `src/storage/sftp/read.c` (`StorageReadSftp`, `storageReadSftpNew`).
//!
//! The deferred open, the offset seek, the read-to-EOF loop and the close all mirror upstream. The
//! one shape that cannot be reproduced exactly is the `sftp errno [N]` segment on a read failure,
//! because the `ssh2` crate's `Read` implementation drops the libssh2 code when it converts the
//! error to `std::io::Error`; see [`super::session`].

use std::io::SeekFrom;
use std::sync::Arc;

use crate_error::{Error, error_type};

use super::session::{SftpFile, SftpSession, conn_lost};

/// Maximum bytes requested per read; the storage layer's buffer size.
const READ_CHUNK: usize = 32 * 1024;

/// An open-for-read file over an SFTP session.
///
/// Mirrors upstream `StorageReadSftp`. The file is not opened until [`SftpRead::open`], matching
/// upstream's deferred open.
pub struct SftpRead {
    session: Arc<SftpSession>,
    name: String,
    offset: u64,
    limit: Option<u64>,
    handle: Option<Box<dyn SftpFile>>,
    /// Id of the connection the handle was opened on (`StorageReadSftp.connId`, `82c0182fb56f`).
    conn_id: u32,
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
    pub fn new(session: Arc<SftpSession>, name: &str, offset: u64, limit: Option<u64>) -> Self {
        SftpRead {
            session,
            name: name.to_string(),
            offset,
            limit,
            handle: None,
            conn_id: 0,
            current: 0,
            eof: false,
        }
    }

    /// Open the file. Returns `false` when the file is missing, matching upstream
    /// `storageReadSftpOpen()` (which reports missing to the caller rather than throwing).
    ///
    /// The open is retried once on a fresh session when the connection was lost
    /// (`storageReadSftpOpen`, `read.c:46-75`).
    pub fn open(&mut self) -> Result<bool, Error> {
        let mut retry = 0;
        loop {
            let result = self.session.open_read(&self.name);

            let mut file = match result {
                Ok(file) => file,
                Err(e) => {
                    if retry == 0 && conn_lost(&e) {
                        self.session.reconnect()?;
                        retry += 1;
                        continue;
                    }
                    if super::session::is_sftp_code(&e, super::session::FX_NO_SUCH_FILE) {
                        return Ok(false);
                    }
                    return Err(super::session::eval_ssh2(
                        "file-open",
                        &format!("unable to open file '{}' for read", self.name),
                        &e,
                        None,
                    ));
                }
            };

            // Seek to offset; libssh2_sftp_seek64 is a local file-pointer move (read.c:79).
            if self.offset != 0 {
                file.seek(SeekFrom::Start(self.offset)).map_err(|e| {
                    Error::throw(
                        error_type("file-open"),
                        format!(
                            "unable to seek to {} in file '{}': {e}",
                            self.offset, self.name
                        ),
                    )
                })?;
            }

            self.conn_id = self.session.conn_id();
            self.handle = Some(file);
            self.current = 0;
            return Ok(true);
        }
    }

    /// Has EOF been reached?
    #[must_use]
    pub fn eof(&self) -> bool {
        self.eof
    }

    /// Read the next chunk, appending to `out`. Returns the number of bytes appended.
    ///
    /// Reproduces `storageReadSftp()`: a stale handle from a lost connection is rejected, expected
    /// bytes are capped by the limit, the read loops until the buffer is full or EOF, and a short
    /// read or a reached limit marks EOF.
    pub fn read_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        if self.eof {
            return Ok(0);
        }

        // Error when the connection the handle was opened on has been lost (read.c:110).
        if self.conn_id != self.session.conn_id() {
            return Err(Error::throw(
                error_type("file-read"),
                format!("unable to read '{}': connection was lost", self.name),
            ));
        }

        let file = self.handle.as_mut().ok_or_else(|| {
            Error::throw(error_type("assert"), "read called on unopened sftp file")
        })?;

        // No limit means "as large as possible" (read.c:110).
        let limit = self.limit.unwrap_or(u64::MAX);
        let mut expected = READ_CHUNK as u64;
        if self.current + expected > limit {
            expected = limit - self.current;
        }
        if expected == 0 {
            self.eof = true;
            return Ok(0);
        }

        let mut buf = vec![0u8; expected as usize];
        let mut total = 0usize;
        while total < buf.len() {
            match file.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) => return Err(read_error(&self.name, &e)),
            }
        }

        out.extend_from_slice(&buf[..total]);
        self.current += total as u64;

        // Fewer bytes than requested, or the limit was reached, means EOF for our purposes
        // (read.c:173).
        if total as u64 != expected || self.current == limit {
            self.eof = true;
        }

        Ok(total)
    }

    /// Close the file (`storageReadSftpClose`).
    ///
    /// The close is skipped when the connection the handle was opened on has been lost
    /// (`read.c:201`, `82c0182fb56f`): the server-side handle is already gone.
    pub fn close(&mut self) -> Result<(), Error> {
        if let Some(mut file) = self.handle.take() {
            if self.conn_id != self.session.conn_id() {
                return Ok(());
            }

            file.close().map_err(|e| {
                let (rc, sftp) = super::session::split_code(&e);
                if rc == super::session::LIBSSH2_ERROR_EAGAIN
                    || rc == super::session::LIBSSH2_ERROR_TIMEOUT
                {
                    Error::throw(
                        error_type("file-close"),
                        format!("timeout closing file '{}'", self.name),
                    )
                } else if rc == super::session::LIBSSH2_ERROR_SFTP_PROTOCOL {
                    Error::throw(
                        error_type("file-close"),
                        format!(
                            "unable to close file '{}' after read: libssh2 errno [{rc}]: sftp errno [{sftp}]",
                            self.name
                        ),
                    )
                } else {
                    Error::throw(
                        error_type("file-close"),
                        format!(
                            "unable to close file '{}' after read: libssh2 errno [{rc}]",
                            self.name
                        ),
                    )
                }
            })?;
        }
        Ok(())
    }
}

/// Map a read failure. Upstream distinguishes `EAGAIN` (timeout) from a protocol error that would
/// carry `sftp errno [N]`; the `ssh2` crate's `Read` drops the numeric code, so a non-timeout
/// failure is reported with the message libssh2 provided.
fn read_error(name: &str, err: &std::io::Error) -> Error {
    if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::TimedOut {
        return Error::throw(error_type("file-read"), format!("timeout reading '{name}'"));
    }
    Error::throw(
        error_type("file-read"),
        format!("unable to read '{name}': {err}"),
    )
}

/// Create an SFTP read object (`storageReadSftpNew`).
#[must_use]
pub fn storage_read_sftp_new(
    session: Arc<SftpSession>,
    name: &str,
    offset: u64,
    limit: Option<u64>,
) -> SftpRead {
    SftpRead::new(session, name, offset, limit)
}
