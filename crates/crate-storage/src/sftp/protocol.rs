//! SFTP version 3 wire codec (`draft-ietf-secsh-filexfer-02`).
//!
//! Parity: the packet format `src/storage/sftp/storage.c`, `read.c` and `write.c` speak through
//! libssh2. libssh2 is a C library and is not an approved dependency (AGENTS.md R8), so the port
//! reproduces the wire format itself and carries it over the `ssh` subprocess instead of linking
//! libssh2; see [`super::session`]. The constants and attribute layouts are the ones libssh2 uses
//! (`libssh2_sftp.h`), which are the protocol constants in the draft.

use crate_error::{Error, error_type};

/// `SSH_FXP_INIT`.
pub const FXP_INIT: u8 = 1;
/// `SSH_FXP_VERSION`.
pub const FXP_VERSION: u8 = 2;
/// `SSH_FXP_OPEN`.
pub const FXP_OPEN: u8 = 3;
/// `SSH_FXP_CLOSE`.
pub const FXP_CLOSE: u8 = 4;
/// `SSH_FXP_READ`.
pub const FXP_READ: u8 = 5;
/// `SSH_FXP_WRITE`.
pub const FXP_WRITE: u8 = 6;
/// `SSH_FXP_LSTAT`.
pub const FXP_LSTAT: u8 = 7;
/// `SSH_FXP_FSTAT`.
pub const FXP_FSTAT: u8 = 8;
/// `SSH_FXP_SETSTAT`.
pub const FXP_SETSTAT: u8 = 9;
/// `SSH_FXP_FSETSTAT`.
pub const FXP_FSETSTAT: u8 = 10;
/// `SSH_FXP_OPENDIR`.
pub const FXP_OPENDIR: u8 = 11;
/// `SSH_FXP_READDIR`.
pub const FXP_READDIR: u8 = 12;
/// `SSH_FXP_REMOVE`.
pub const FXP_REMOVE: u8 = 13;
/// `SSH_FXP_MKDIR`.
pub const FXP_MKDIR: u8 = 14;
/// `SSH_FXP_RMDIR`.
pub const FXP_RMDIR: u8 = 15;
/// `SSH_FXP_REALPATH`.
pub const FXP_REALPATH: u8 = 16;
/// `SSH_FXP_STAT`.
pub const FXP_STAT: u8 = 17;
/// `SSH_FXP_RENAME`.
pub const FXP_RENAME: u8 = 18;
/// `SSH_FXP_READLINK`.
pub const FXP_READLINK: u8 = 19;
/// `SSH_FXP_SYMLINK`.
pub const FXP_SYMLINK: u8 = 20;
/// `SSH_FXP_STATUS`.
pub const FXP_STATUS: u8 = 101;
/// `SSH_FXP_HANDLE`.
pub const FXP_HANDLE: u8 = 102;
/// `SSH_FXP_DATA`.
pub const FXP_DATA: u8 = 103;
/// `SSH_FXP_NAME`.
pub const FXP_NAME: u8 = 104;
/// `SSH_FXP_ATTRS`.
pub const FXP_ATTRS: u8 = 105;
/// `SSH_FXP_EXTENDED`.
pub const FXP_EXTENDED: u8 = 200;
/// `SSH_FXP_EXTENDED_REPLY`.
pub const FXP_EXTENDED_REPLY: u8 = 201;

/// `SSH_FX_OK` — no error.
pub const FX_OK: u32 = 0;
/// `SSH_FX_EOF` — end of file.
pub const FX_EOF: u32 = 1;
/// `SSH_FX_NO_SUCH_FILE` — file/path does not exist.
pub const FX_NO_SUCH_FILE: u32 = 2;
/// `SSH_FX_PERMISSION_DENIED`.
pub const FX_PERMISSION_DENIED: u32 = 3;
/// `SSH_FX_FAILURE` — generic failure.
pub const FX_FAILURE: u32 = 4;
/// `SSH_FX_BAD_MESSAGE`.
pub const FX_BAD_MESSAGE: u32 = 5;
/// `SSH_FX_NO_CONNECTION`.
pub const FX_NO_CONNECTION: u32 = 6;
/// `SSH_FX_CONNECTION_LOST`.
pub const FX_CONNECTION_LOST: u32 = 7;
/// `SSH_FX_OP_UNSUPPORTED`.
pub const FX_OP_UNSUPPORTED: u32 = 8;
/// `SSH_FX_INVALID_HANDLE`.
pub const FX_INVALID_HANDLE: u32 = 9;
/// `SSH_FX_NO_SUCH_PATH`.
pub const FX_NO_SUCH_PATH: u32 = 10;
/// `SSH_FX_FILE_ALREADY_EXISTS`.
pub const FX_FILE_ALREADY_EXISTS: u32 = 11;
/// `SSH_FX_WRITE_PROTECT`.
pub const FX_WRITE_PROTECT: u32 = 12;
/// `SSH_FX_NO_MEDIA`.
pub const FX_NO_MEDIA: u32 = 13;
/// `SSH_FX_NO_SPACE_ON_FILESYSTEM`.
pub const FX_NO_SPACE_ON_FILESYSTEM: u32 = 14;
/// `SSH_FX_QUOTA_EXCEEDED`.
pub const FX_QUOTA_EXCEEDED: u32 = 15;
/// `SSH_FX_UNKNOWN_PRINCIPAL`.
pub const FX_UNKNOWN_PRINCIPAL: u32 = 16;
/// `SSH_FX_LOCK_CONFLICT`.
pub const FX_LOCK_CONFLICT: u32 = 17;
/// `SSH_FX_DIR_NOT_EMPTY`.
pub const FX_DIR_NOT_EMPTY: u32 = 18;
/// `SSH_FX_NOT_A_DIRECTORY`.
pub const FX_NOT_A_DIRECTORY: u32 = 19;
/// `SSH_FX_INVALID_FILENAME`.
pub const FX_INVALID_FILENAME: u32 = 20;
/// `SSH_FX_LINK_LOOP`.
pub const FX_LINK_LOOP: u32 = 21;

/// `LIBSSH2_FXF_READ`.
pub const FXF_READ: u32 = 0x0000_0001;
/// `LIBSSH2_FXF_WRITE`.
pub const FXF_WRITE: u32 = 0x0000_0002;
/// `LIBSSH2_FXF_APPEND`.
pub const FXF_APPEND: u32 = 0x0000_0004;
/// `LIBSSH2_FXF_CREAT`.
pub const FXF_CREAT: u32 = 0x0000_0008;
/// `LIBSSH2_FXF_TRUNC`.
pub const FXF_TRUNC: u32 = 0x0000_0010;
/// `LIBSSH2_FXF_EXCL`.
pub const FXF_EXCL: u32 = 0x0000_0020;

/// `LIBSSH2_SFTP_ATTR_SIZE`.
pub const ATTR_SIZE: u32 = 0x0000_0001;
/// `LIBSSH2_SFTP_ATTR_UIDGID`.
pub const ATTR_UIDGID: u32 = 0x0000_0002;
/// `LIBSSH2_SFTP_ATTR_PERMISSIONS`.
pub const ATTR_PERMISSIONS: u32 = 0x0000_0004;
/// `LIBSSH2_SFTP_ATTR_ACMODTIME`.
pub const ATTR_ACMODTIME: u32 = 0x0000_0008;
/// `LIBSSH2_SFTP_ATTR_EXTENDED`.
pub const ATTR_EXTENDED: u32 = 0x8000_0000;

/// `LIBSSH2_SFTP_RENAME_OVERWRITE`.
pub const RENAME_OVERWRITE: u32 = 0x0000_0001;
/// `LIBSSH2_SFTP_RENAME_ATOMIC`.
pub const RENAME_ATOMIC: u32 = 0x0000_0002;
/// `LIBSSH2_SFTP_RENAME_NATIVE`.
pub const RENAME_NATIVE: u32 = 0x0000_0004;

/// `LIBSSH2_SFTP_S_IFMT` bits, used to classify a stat result.
pub const S_IFMT: u32 = 0o170000;
/// `LIBSSH2_SFTP_S_IFREG`.
pub const S_IFREG: u32 = 0o100000;
/// `LIBSSH2_SFTP_S_IFDIR`.
pub const S_IFDIR: u32 = 0o040000;
/// `LIBSSH2_SFTP_S_IFLNK`.
pub const S_IFLNK: u32 = 0o120000;
/// Permission bits (`LIBSSH2_SFTP_S_IRWXU|G|O`).
pub const S_IRWX_MASK: u32 = 0o777;

/// Human-readable text for an SFTP status code.
///
/// Reproduces `libssh2SftpErrorMsg()` at `src/storage/sftp/storage.c:115-255`; the same strings
/// libssh2 prints in `libssh2_sftp_last_error()` messages.
#[must_use]
pub fn status_text(error: u32) -> &'static str {
    match error {
        0 => "ok",
        FX_EOF => "eof",
        FX_NO_SUCH_FILE => "no such file",
        FX_PERMISSION_DENIED => "permission denied",
        FX_FAILURE => "failure",
        FX_BAD_MESSAGE => "bad message",
        FX_NO_CONNECTION => "no connection",
        FX_CONNECTION_LOST => "connection lost",
        FX_OP_UNSUPPORTED => "operation unsupported",
        FX_INVALID_HANDLE => "invalid handle",
        FX_NO_SUCH_PATH => "no such path",
        FX_FILE_ALREADY_EXISTS => "file already exists",
        FX_WRITE_PROTECT => "write protect",
        FX_NO_MEDIA => "no media",
        FX_NO_SPACE_ON_FILESYSTEM => "no space on filesystem",
        FX_QUOTA_EXCEEDED => "quota exceeded",
        FX_UNKNOWN_PRINCIPAL => "unknown principal",
        FX_LOCK_CONFLICT => "lock conflict",
        FX_DIR_NOT_EMPTY => "directory not empty",
        FX_NOT_A_DIRECTORY => "not a directory",
        FX_INVALID_FILENAME => "invalid filename",
        FX_LINK_LOOP => "link loop",
        _ => "unknown error",
    }
}

/// Build the message upstream `storageSftpEvalLibSsh2Error()` produces for an sftp protocol error:
/// the operation message followed by `: sftp error [<code>] <text>`.
///
/// Upstream prefixes `libssh2 error [-31]` (the libssh2 `LIBSSH2_ERROR_SFTP_PROTOCOL` code) because
/// it distinguishes transport errors from protocol errors. This port has no libssh2 errno (the
/// transport is an `ssh` subprocess rather than libssh2), so that segment is omitted; the sftp
/// segment is reproduced byte for byte. The deviation is documented in [`super`].
#[must_use]
pub fn eval_error(error_type_name: &str, message: &str, code: u32) -> Error {
    let message = if message.is_empty() {
        format!("sftp error [{code}] {}", status_text(code))
    } else {
        format!("{message}: sftp error [{code}] {}", status_text(code))
    };
    Error::throw(error_type(error_type_name), message)
}

/// Big-endian reader over a packet body.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Create a reader over `buf`.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet consumed.
    #[must_use]
    pub fn remaining(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Read a big-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Read a big-endian `u64`.
    pub fn u64(&mut self) -> Result<u64, Error> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Read a length-prefixed byte string.
    pub fn string(&mut self) -> Result<Vec<u8>, Error> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    /// Read exactly `len` bytes.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if self.pos + len > self.buf.len() {
            return Err(Self::truncated());
        }
        let bytes = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(bytes)
    }

    fn truncated() -> Error {
        Error::throw(error_type("format"), "unexpected end of sftp packet")
    }
}

/// Big-endian writer building a packet body.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Create an empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a big-endian `u32`.
    pub fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Append a big-endian `u64`.
    pub fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Append a length-prefixed byte string.
    pub fn string(&mut self, value: &[u8]) {
        self.u32(value.len() as u32);
        self.buf.extend_from_slice(value);
    }

    /// Append raw bytes.
    pub fn raw(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    /// Consume the writer, returning the body bytes.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// SFTP file attributes (`LIBSSH2_SFTP_ATTRIBUTES`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attrs {
    /// Bitmask of which fields are present.
    pub flags: u32,
    /// File size (`ATTR_SIZE`).
    pub size: u64,
    /// Owner uid (`ATTR_UIDGID`).
    pub uid: u32,
    /// Owner gid (`ATTR_UIDGID`).
    pub gid: u32,
    /// Permission bits (`ATTR_PERMISSIONS`).
    pub permissions: u32,
    /// Access time (`ATTR_ACMODTIME`).
    pub atime: u32,
    /// Modification time (`ATTR_ACMODTIME`).
    pub mtime: u32,
}

impl Attrs {
    /// Encode these attributes.
    pub fn write(&self, writer: &mut Writer) {
        writer.u32(self.flags);
        if self.flags & ATTR_SIZE != 0 {
            writer.u64(self.size);
        }
        if self.flags & ATTR_UIDGID != 0 {
            writer.u32(self.uid);
            writer.u32(self.gid);
        }
        if self.flags & ATTR_PERMISSIONS != 0 {
            writer.u32(self.permissions);
        }
        if self.flags & ATTR_ACMODTIME != 0 {
            writer.u32(self.atime);
            writer.u32(self.mtime);
        }
        if self.flags & ATTR_EXTENDED != 0 {
            writer.u32(0);
        }
    }

    /// Decode attributes from `reader`.
    pub fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut attrs = Attrs {
            flags: reader.u32()?,
            ..Attrs::default()
        };
        if attrs.flags & ATTR_SIZE != 0 {
            attrs.size = reader.u64()?;
        }
        if attrs.flags & ATTR_UIDGID != 0 {
            attrs.uid = reader.u32()?;
            attrs.gid = reader.u32()?;
        }
        if attrs.flags & ATTR_PERMISSIONS != 0 {
            attrs.permissions = reader.u32()?;
        }
        if attrs.flags & ATTR_ACMODTIME != 0 {
            attrs.atime = reader.u32()?;
            attrs.mtime = reader.u32()?;
        }
        if attrs.flags & ATTR_EXTENDED != 0 {
            let count = reader.u32()?;
            for _ in 0..count {
                let _ = reader.string()?;
                let _ = reader.string()?;
            }
        }
        Ok(attrs)
    }
}

/// One decoded server response.
#[derive(Clone, Debug)]
pub enum Response {
    /// `SSH_FXP_STATUS`.
    Status {
        /// Status code.
        code: u32,
        /// Human-readable message from the server.
        message: String,
    },
    /// `SSH_FXP_HANDLE`.
    Handle(Vec<u8>),
    /// `SSH_FXP_DATA`.
    Data(Vec<u8>),
    /// `SSH_FXP_NAME` — directory entries.
    Name(Vec<(String, Attrs)>),
    /// `SSH_FXP_ATTRS`.
    Attrs(Attrs),
    /// `SSH_FXP_EXTENDED_REPLY`.
    Extended,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attrs_round_trip() {
        let attrs = Attrs {
            flags: ATTR_SIZE | ATTR_PERMISSIONS | ATTR_ACMODTIME,
            size: 42,
            permissions: 0o644,
            mtime: 7,
            atime: 6,
            ..Attrs::default()
        };
        let mut writer = Writer::new();
        attrs.write(&mut writer);
        let bytes = writer.into_vec();
        let mut reader = Reader::new(&bytes);
        assert_eq!(Attrs::read(&mut reader).unwrap(), attrs);
    }

    #[test]
    fn string_round_trip() {
        let mut writer = Writer::new();
        writer.string(b"abc");
        let bytes = writer.into_vec();
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.string().unwrap(), b"abc".to_vec());
        assert_eq!(reader.remaining().len(), 0);
    }

    #[test]
    fn truncated_read_errors() {
        let mut reader = Reader::new(&[0, 0, 0]);
        assert!(reader.u32().is_err());
    }
}
