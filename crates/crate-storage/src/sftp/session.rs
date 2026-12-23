//! SFTP session over an `ssh` subprocess.
//!
//! # Why a subprocess
//!
//! Upstream implements the SFTP driver (`src/storage/sftp/storage.c`) on top of **libssh2**, a C
//! library. PgBackRust cannot add libssh2 (AGENTS.md R8: no unapproved dependency) and cannot
//! borrow C code (clean-room rule), so the port owns the SSH transport by driving the system `ssh`
//! client as a subprocess and speaking the SFTP v3 protocol over its stdin/stdout. This is the
//! design the round documents: `ssh` handles the SSH handshake, key exchange, host-key policy and
//! authentication exactly as libssh2 does for upstream, and this module owns the SFTP layer.
//!
//! # Option construction
//!
//! The `-o` set is upstream's `protocolRemoteParamSsh()` (`src/protocol/helper.c:610-624`, the
//! `LogLevel=error`/`Compression=no`/`PasswordAuthentication=no` trio) extended with the
//! SFTP-specific options the driver's parameters imply (`-i` identity file, `-p` port,
//! `ConnectTimeout`, `ServerAlive*` keep-alive and the host-key options). The subsystem request is
//! `-s sftp`.
//!
//! # Documented deviations
//!
//! - Upstream error text carries `libssh2 error [-31]` alongside `sftp error [N]`. This port has no
//!   libssh2 errno, so only the `sftp error [N] <text>` segment is produced (see
//!   [`super::protocol::eval_error`]).
//! - `repo-sftp-private-key-passphrase` is not forwarded: the `ssh` client reads the passphrase
//!   from its own agent/tty, so there is no CLI option to pass it through.
//! - Host-key `fingerprint` verification runs `ssh-keygen` against a temporary known-hosts file
//!   populated by the connection, rather than libssh2's in-process `libssh2_knownhost_checkp()`.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate_error::{Error, error_type};

use super::protocol::{self, Attrs, Reader, Response, Writer};

/// SFTP protocol version this client speaks (`LIBSSH2_SFTP_VERSION`).
pub const SFTP_VERSION: u32 = 3;

/// Transport-level IO for a session: raw bytes in and out.
///
/// Object-safe so a session can hold an `ssh` subprocess or an in-process test pipe without
/// generics leaking into the storage types.
pub trait SftpIo: Send {
    /// Read up to `buf.len()` bytes. `Ok(0)` is end of stream.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    /// Write all bytes.
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()>;
}

impl<T: Read + Write + Send> SftpIo for T {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        Read::read(self, buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        Write::write_all(self, buf)
    }
}

/// Host key check type (`repo-sftp-host-key-check-type`, `storage.h:31-35`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyCheckType {
    /// `accept-new`.
    AcceptNew,
    /// `fingerprint`.
    Fingerprint,
    /// `none`.
    None,
    /// `strict`.
    Strict,
}

impl HostKeyCheckType {
    /// Parse the `repo-sftp-host-key-check-type` value.
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "accept-new" => Ok(HostKeyCheckType::AcceptNew),
            "fingerprint" => Ok(HostKeyCheckType::Fingerprint),
            "none" => Ok(HostKeyCheckType::None),
            "strict" => Ok(HostKeyCheckType::Strict),
            other => Err(Error::throw(
                error_type("option-invalid-value"),
                format!("invalid repo-sftp-host-key-check-type '{other}'"),
            )),
        }
    }
}

/// Host key hash type (`repo-sftp-host-key-hash-type`, `storage.c:335-360`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyHashType {
    /// `md5`.
    Md5,
    /// `sha1`.
    Sha1,
    /// `sha256`.
    Sha256,
}

impl HostKeyHashType {
    /// Parse the `repo-sftp-host-key-hash-type` value.
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "md5" => Ok(HostKeyHashType::Md5),
            "sha1" => Ok(HostKeyHashType::Sha1),
            "sha256" => Ok(HostKeyHashType::Sha256),
            other => Err(Error::throw(
                error_type("option-invalid-value"),
                format!("invalid repo-sftp-host-key-hash-type '{other}'"),
            )),
        }
    }

    /// The `ssh-keygen -E` / `ssh -o FingerprintHash=` spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            HostKeyHashType::Md5 => "md5",
            HostKeyHashType::Sha1 => "sha1",
            HostKeyHashType::Sha256 => "sha256",
        }
    }
}

/// Connection parameters for a session.
#[derive(Clone, Debug)]
pub struct SftpParam {
    /// Host to connect to.
    pub host: String,
    /// Port to connect to.
    pub port: u32,
    /// User to authenticate as.
    pub user: String,
    /// Connection timeout in milliseconds.
    pub timeout_ms: u64,
    /// `ssh` client command (upstream `cmd-ssh`, default `ssh`).
    pub cmd_ssh: String,
    /// Private key file path.
    pub key_priv: String,
    /// Public key file path (unused by the `ssh` transport; recorded for parity).
    pub key_pub: Option<String>,
    /// Private key passphrase (not forwarded; see module docs).
    pub key_passphrase: Option<String>,
    /// Host key hash type.
    pub host_key_hash_type: HostKeyHashType,
    /// Host key check type.
    pub host_key_check_type: HostKeyCheckType,
    /// Configured host fingerprint (`repo-sftp-host-fingerprint`).
    pub host_fingerprint: Option<String>,
    /// Known hosts files (`repo-sftp-known-host`).
    pub known_hosts: Vec<String>,
}

/// An `ssh` subprocess speaking SFTP on stdin/stdout. Reaps the child when dropped.
struct SshTransport {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Read for SshTransport {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl Write for SshTransport {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stdin.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stdin.flush()
    }
}

impl Drop for SshTransport {
    fn drop(&mut self) {
        // Close the channel and reap on every path, including a failed handshake. kill() is
        // harmless if the child already exited; wait() reaps the zombie either way.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An SFTP v3 session: protocol version, request ids and the underlying transport.
pub struct SftpSession {
    io: Box<dyn SftpIo>,
    version: u32,
    next_id: u32,
}

impl std::fmt::Debug for SftpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpSession")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl SftpSession {
    /// Wrap an already-established transport and run the SFTP handshake.
    ///
    /// On any handshake error the transport is dropped, which reaps the `ssh` child.
    pub fn from_io(io: Box<dyn SftpIo>) -> Result<Self, Error> {
        let mut session = SftpSession {
            io,
            version: 0,
            next_id: 0,
        };
        session.handshake()?;
        Ok(session)
    }

    /// Connect to `param` by spawning `ssh` and run the handshake.
    ///
    /// # Errors
    /// If `ssh` cannot be spawned, or the handshake fails; in every case the child is reaped.
    pub fn connect(param: &SftpParam) -> Result<Self, Error> {
        let (mut command, fingerprint_file) = ssh_command(param);

        let mut child = command.spawn().map_err(|e| {
            Error::throw_sys(
                error_type("service"),
                e.raw_os_error().unwrap_or(0),
                format!("unable to execute ssh [{}]", param.cmd_ssh),
            )
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::throw(error_type("service"), "unable to open ssh stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::throw(error_type("service"), "unable to open ssh stdout"))?;

        let transport = SshTransport {
            child,
            stdin,
            stdout,
        };

        let session = SftpSession::from_io(Box::new(transport))?;

        // With hostKeyCheckType=fingerprint the connection has now written the server key into the
        // temporary known-hosts file; verify it against the configured fingerprint.
        if param.host_key_check_type == HostKeyCheckType::Fingerprint {
            if let Some(file) = fingerprint_file {
                let result = verify_fingerprint(&file, param);
                let _ = std::fs::remove_file(&file);
                result?;
            }
        }

        Ok(session)
    }

    /// The negotiated protocol version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Run the protocol version exchange: send `SSH_FXP_INIT` and read `SSH_FXP_VERSION`, requiring
    /// the server's version to be 3 or later.
    fn handshake(&mut self) -> Result<(), Error> {
        let mut writer = Writer::new();
        writer.u32(SFTP_VERSION);
        self.write_packet(protocol::FXP_INIT, &writer.into_vec())?;

        let (typ, body) = self.read_packet()?;
        if typ != protocol::FXP_VERSION {
            return Err(Error::throw(
                error_type("service"),
                format!("expected sftp version packet but received type [{typ}]"),
            ));
        }

        let mut reader = Reader::new(&body);
        let version = reader.u32()?;

        if version < 3 {
            return Err(Error::throw(
                error_type("service"),
                format!(
                    "sftp protocol version [{version}] is not supported (version 3 or greater required)"
                ),
            ));
        }

        self.version = version;
        Ok(())
    }

    /// Send a request and read the single response with the matching id.
    fn request(&mut self, typ: u8, body: &[u8]) -> Result<Response, Error> {
        self.next_id += 1;
        let id = self.next_id;

        let mut writer = Writer::new();
        writer.u32(id);
        writer.raw(body);
        self.write_packet(typ, &writer.into_vec())?;

        let (rtyp, rbody) = self.read_packet()?;
        let mut reader = Reader::new(&rbody);
        let response_id = reader.u32()?;
        if response_id != id {
            return Err(Error::throw(
                error_type("format"),
                format!("sftp response id [{response_id}] does not match request id [{id}]"),
            ));
        }

        decode_response(rtyp, &mut reader)
    }

    /// Write one packet: `u32 length` (type + body), `u8 type`, body.
    fn write_packet(&mut self, typ: u8, body: &[u8]) -> Result<(), Error> {
        let mut packet = Vec::with_capacity(5 + body.len());
        packet.extend_from_slice(&((1 + body.len()) as u32).to_be_bytes());
        packet.push(typ);
        packet.extend_from_slice(body);

        self.io.write_all(&packet).map_err(|e| {
            Error::throw_sys(
                error_type("service"),
                e.raw_os_error().unwrap_or(0),
                "unable to write to sftp session",
            )
        })
    }

    /// Read one packet, returning its type and body.
    fn read_packet(&mut self) -> Result<(u8, Vec<u8>), Error> {
        let mut length_buf = [0u8; 4];
        self.read_exact(&mut length_buf)?;
        let length = u32::from_be_bytes(length_buf) as usize;
        if length == 0 || length > 16 * 1024 * 1024 {
            return Err(Error::throw(
                error_type("format"),
                format!("invalid sftp packet length [{length}]"),
            ));
        }

        let mut packet = vec![0u8; length];
        self.read_exact(&mut packet)?;

        let typ = packet[0];
        Ok((typ, packet[1..].to_vec()))
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.io.read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(Error::throw(
                        error_type("service"),
                        "sftp session closed unexpectedly",
                    ));
                }
                Ok(n) => filled += n,
                Err(e) => {
                    return Err(Error::throw_sys(
                        error_type("service"),
                        e.raw_os_error().unwrap_or(0),
                        "unable to read from sftp session",
                    ));
                }
            }
        }
        Ok(())
    }

    /// `SSH_FXP_OPEN`. Returns the handle, or the server status for a non-handle reply.
    pub fn open(
        &mut self,
        path: &str,
        pflags: u32,
        mode: Option<u32>,
    ) -> Result<OpenResult, Error> {
        let mut writer = Writer::new();
        writer.string(path.as_bytes());
        writer.u32(pflags);
        let attrs = match mode {
            Some(mode) => Attrs {
                flags: protocol::ATTR_PERMISSIONS,
                permissions: mode,
                ..Attrs::default()
            },
            None => Attrs::default(),
        };
        attrs.write(&mut writer);

        match self.request(protocol::FXP_OPEN, &writer.into_vec())? {
            Response::Handle(handle) => Ok(OpenResult::Handle(handle)),
            Response::Status { code, message } => Ok(OpenResult::Status { code, message }),
            other => Err(unexpected("open", &other)),
        }
    }

    /// `SSH_FXP_READ`.
    pub fn read(&mut self, handle: &[u8], offset: u64, len: u32) -> Result<ReadResult, Error> {
        let mut writer = Writer::new();
        writer.string(handle);
        writer.u64(offset);
        writer.u32(len);

        match self.request(protocol::FXP_READ, &writer.into_vec())? {
            Response::Data(data) => Ok(ReadResult::Data(data)),
            Response::Status { code, message } if code == protocol::FX_EOF => {
                let _ = message;
                Ok(ReadResult::Eof)
            }
            Response::Status { code, message } => Ok(ReadResult::Status { code, message }),
            other => Err(unexpected("read", &other)),
        }
    }

    /// `SSH_FXP_WRITE`.
    pub fn write(&mut self, handle: &[u8], offset: u64, data: &[u8]) -> Result<u32, Error> {
        let mut writer = Writer::new();
        writer.string(handle);
        writer.u64(offset);
        writer.string(data);

        match self.request(protocol::FXP_WRITE, &writer.into_vec())? {
            Response::Status { code, .. } => Ok(code),
            other => Err(unexpected("write", &other)),
        }
    }

    /// `SSH_FXP_CLOSE`.
    pub fn close(&mut self, handle: &[u8]) -> Result<u32, Error> {
        let mut writer = Writer::new();
        writer.string(handle);
        match self.request(protocol::FXP_CLOSE, &writer.into_vec())? {
            Response::Status { code, .. } => Ok(code),
            other => Err(unexpected("close", &other)),
        }
    }

    /// `SSH_FXP_EXTENDED` `fsync@openssh.com`.
    pub fn fsync(&mut self, handle: &[u8]) -> Result<u32, Error> {
        let mut writer = Writer::new();
        writer.string(b"fsync@openssh.com");
        writer.string(handle);
        match self.request(protocol::FXP_EXTENDED, &writer.into_vec())? {
            Response::Status { code, .. } => Ok(code),
            Response::Extended => Ok(protocol::FX_OK),
            other => Err(unexpected("fsync", &other)),
        }
    }

    /// `SSH_FXP_STAT` / `SSH_FXP_LSTAT`.
    pub fn stat(&mut self, path: &str, follow: bool) -> Result<Option<Attrs>, Error> {
        let mut writer = Writer::new();
        writer.string(path.as_bytes());
        let typ = if follow {
            protocol::FXP_STAT
        } else {
            protocol::FXP_LSTAT
        };
        match self.request(typ, &writer.into_vec())? {
            Response::Attrs(attrs) => Ok(Some(attrs)),
            Response::Status { code, .. } if code == protocol::FX_NO_SUCH_FILE => Ok(None),
            Response::Status { code, message } => Err(status_error(
                "file-open",
                &format!("unable to get info for path/file '{path}'"),
                code,
                &message,
            )),
            other => Err(unexpected("stat", &other)),
        }
    }

    /// `SSH_FXP_OPENDIR`.
    pub fn opendir(&mut self, path: &str) -> Result<Option<Vec<u8>>, Error> {
        let mut writer = Writer::new();
        writer.string(path.as_bytes());
        match self.request(protocol::FXP_OPENDIR, &writer.into_vec())? {
            Response::Handle(handle) => Ok(Some(handle)),
            Response::Status { code, .. } if code == protocol::FX_NO_SUCH_FILE => Ok(None),
            Response::Status { code, message } => Err(status_error(
                "path-open",
                &format!("unable to list file info for path '{path}'"),
                code,
                &message,
            )),
            other => Err(unexpected("opendir", &other)),
        }
    }

    /// `SSH_FXP_READDIR`, read to the terminating `SSH_FX_EOF`.
    pub fn readdir(&mut self, handle: &[u8]) -> Result<Vec<(String, Attrs)>, Error> {
        let mut result = Vec::new();
        loop {
            let mut writer = Writer::new();
            writer.string(handle);
            match self.request(protocol::FXP_READDIR, &writer.into_vec())? {
                Response::Name(entries) => result.extend(entries),
                Response::Status { code, .. } if code == protocol::FX_EOF => break,
                Response::Status { code, message } => {
                    return Err(status_error(
                        "path-open",
                        "unable to list file info",
                        code,
                        &message,
                    ));
                }
                other => return Err(unexpected("readdir", &other)),
            }
        }
        Ok(result)
    }

    /// `SSH_FXP_MKDIR`.
    pub fn mkdir(&mut self, path: &str, mode: u32) -> Result<u32, Error> {
        let mut writer = Writer::new();
        writer.string(path.as_bytes());
        Attrs {
            flags: protocol::ATTR_PERMISSIONS,
            permissions: mode,
            ..Attrs::default()
        }
        .write(&mut writer);
        match self.request(protocol::FXP_MKDIR, &writer.into_vec())? {
            Response::Status { code, .. } => Ok(code),
            other => Err(unexpected("mkdir", &other)),
        }
    }

    /// `SSH_FXP_RMDIR`.
    pub fn rmdir(&mut self, path: &str) -> Result<u32, Error> {
        let mut writer = Writer::new();
        writer.string(path.as_bytes());
        match self.request(protocol::FXP_RMDIR, &writer.into_vec())? {
            Response::Status { code, .. } => Ok(code),
            other => Err(unexpected("rmdir", &other)),
        }
    }

    /// `SSH_FXP_REMOVE`.
    pub fn remove(&mut self, path: &str) -> Result<u32, Error> {
        let mut writer = Writer::new();
        writer.string(path.as_bytes());
        match self.request(protocol::FXP_REMOVE, &writer.into_vec())? {
            Response::Status { code, .. } => Ok(code),
            other => Err(unexpected("remove", &other)),
        }
    }

    /// `SSH_FXP_RENAME`.
    pub fn rename(&mut self, old: &str, new: &str, flags: u32) -> Result<u32, Error> {
        let mut writer = Writer::new();
        writer.string(old.as_bytes());
        writer.string(new.as_bytes());
        writer.u32(flags);
        match self.request(protocol::FXP_RENAME, &writer.into_vec())? {
            Response::Status { code, .. } => Ok(code),
            other => Err(unexpected("rename", &other)),
        }
    }

    /// `SSH_FXP_READLINK`. Returns the link target, or `None` when the link is missing.
    pub fn readlink(&mut self, path: &str) -> Result<Option<String>, Error> {
        let mut writer = Writer::new();
        writer.string(path.as_bytes());
        match self.request(protocol::FXP_READLINK, &writer.into_vec())? {
            Response::Name(entries) => Ok(entries.into_iter().next().map(|(name, _attrs)| name)),
            Response::Status { code, .. } if code == protocol::FX_NO_SUCH_FILE => Ok(None),
            Response::Status { code, message } => Err(status_error(
                "file-read",
                &format!("unable to get destination for link '{path}'"),
                code,
                &message,
            )),
            other => Err(unexpected("readlink", &other)),
        }
    }
}

/// Result of [`SftpSession::open`].
#[derive(Clone, Debug)]
pub enum OpenResult {
    /// The server returned a handle.
    Handle(Vec<u8>),
    /// The server returned a status other than OK.
    Status {
        /// Status code.
        code: u32,
        /// Server message.
        message: String,
    },
}

/// Result of [`SftpSession::read`].
#[derive(Clone, Debug)]
pub enum ReadResult {
    /// Data was read.
    Data(Vec<u8>),
    /// End of file.
    Eof,
    /// The server returned a non-EOF status.
    Status {
        /// Status code.
        code: u32,
        /// Server message.
        message: String,
    },
}

/// Build the error upstream produces for an sftp status (`storageSftpEvalLibSsh2Error`).
#[must_use]
pub fn status_error(
    error_type_name: &str,
    message: &str,
    code: u32,
    _server_message: &str,
) -> Error {
    protocol::eval_error(error_type_name, message, code)
}

fn unexpected(op: &str, _response: &Response) -> Error {
    Error::throw(
        error_type("format"),
        format!("unexpected sftp response for {op}"),
    )
}

fn decode_response(typ: u8, reader: &mut Reader<'_>) -> Result<Response, Error> {
    match typ {
        protocol::FXP_STATUS => {
            let code = reader.u32()?;
            let message = String::from_utf8_lossy(&reader.string()?).into_owned();
            let _lang = reader.string()?;
            Ok(Response::Status { code, message })
        }
        protocol::FXP_HANDLE => Ok(Response::Handle(reader.string()?)),
        protocol::FXP_DATA => Ok(Response::Data(reader.string()?)),
        protocol::FXP_ATTRS => Ok(Response::Attrs(Attrs::read(reader)?)),
        protocol::FXP_NAME => {
            let count = reader.u32()?;
            let mut entries = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let filename = String::from_utf8_lossy(&reader.string()?).into_owned();
                let _longname = reader.string()?;
                let attrs = Attrs::read(reader)?;
                entries.push((filename, attrs));
            }
            Ok(Response::Name(entries))
        }
        protocol::FXP_EXTENDED_REPLY => Ok(Response::Extended),
        other => Err(Error::throw(
            error_type("format"),
            format!("unsupported sftp packet type [{other}]"),
        )),
    }
}

/// Build the `ssh` command and (for fingerprint mode) the temporary known-hosts path.
fn ssh_command(param: &SftpParam) -> (Command, Option<String>) {
    let mut command = Command::new(&param.cmd_ssh);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    // Fixed parameters upstream uses for the ssh remote protocol (protocolRemoteParamSsh).
    command.arg("-o").arg("LogLevel=error");
    command.arg("-o").arg("Compression=no");
    command.arg("-o").arg("PasswordAuthentication=no");

    // Connection timeout (upstream TimeMSec, ssh expects seconds).
    let timeout_sec = (param.timeout_ms / 1000).max(1);
    command
        .arg("-o")
        .arg(format!("ConnectTimeout={timeout_sec}"));

    // Keep-alive options so a long idle session survives NAT/firewalls.
    command
        .arg("-o")
        .arg(format!("ServerAliveInterval={timeout_sec}"));
    command.arg("-o").arg("ServerAliveCountMax=3");

    // Host key policy.
    let mut fingerprint_file = None;
    match param.host_key_check_type {
        HostKeyCheckType::None => {
            command.arg("-o").arg("StrictHostKeyChecking=no");
        }
        HostKeyCheckType::AcceptNew => {
            command.arg("-o").arg("StrictHostKeyChecking=accept-new");
        }
        HostKeyCheckType::Strict => {
            command.arg("-o").arg("StrictHostKeyChecking=yes");
        }
        HostKeyCheckType::Fingerprint => {
            // Accept the key into a temporary known-hosts file and verify the fingerprint after the
            // connection is established (see `verify_fingerprint`).
            let file = temp_known_hosts_path();
            command.arg("-o").arg("StrictHostKeyChecking=no");
            command.arg("-o").arg(format!("UserKnownHostsFile={file}"));
            command.arg("-o").arg(format!(
                "FingerprintHash={}",
                param.host_key_hash_type.as_str()
            ));
            fingerprint_file = Some(file);
        }
    }

    // Explicit known-hosts files when configured (upstream storageSftpKnownHostsFilesList).
    if !param.known_hosts.is_empty() && param.host_key_check_type != HostKeyCheckType::Fingerprint {
        let files: Vec<String> = param.known_hosts.iter().map(|f| expand_tilde(f)).collect();
        command
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", files.join(" ")));
    }

    command.arg("-i").arg(&param.key_priv);
    command.arg("-p").arg(param.port.to_string());
    command.arg("-s");
    command
        .arg(format!("{}@{}", param.user, param.host))
        .arg("sftp");

    (command, fingerprint_file)
}

/// Expand a leading `~/` to the user's home directory (upstream `storageSftpKnownHostsFilesList`).
fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            let home = home.to_string_lossy();
            return format!("{}/{rest}", home.trim_end_matches('/'));
        }
    }
    path.to_string()
}

fn temp_known_hosts_path() -> String {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.join(format!("pgbackrust-sftp-kh-{pid}-{nanos}"))
        .to_string_lossy()
        .into_owned()
}

/// Compare the host key ssh recorded with the configured fingerprint.
fn verify_fingerprint(file: &str, param: &SftpParam) -> Result<(), Error> {
    let configured = param.host_fingerprint.as_deref().ok_or_else(|| {
        Error::throw(
            error_type("option-invalid-value"),
            "repo-sftp-host-fingerprint must be set when repo-sftp-host-key-check-type=fingerprint",
        )
    })?;

    let output = Command::new("ssh-keygen")
        .arg("-l")
        .arg("-E")
        .arg(param.host_key_hash_type.as_str())
        .arg("-f")
        .arg(file)
        .output()
        .map_err(|e| {
            Error::throw_sys(
                error_type("service"),
                e.raw_os_error().unwrap_or(0),
                "unable to execute ssh-keygen",
            )
        })?;

    if !output.status.success() {
        return Err(Error::throw(
            error_type("service"),
            "unable to determine server host key fingerprint",
        ));
    }

    // ssh-keygen prints: "2048 SHA256:xxxx host (RSA)". Extract the middle field.
    let text = String::from_utf8_lossy(&output.stdout);
    let actual = text
        .split_whitespace()
        .find(|field| field.contains(':') || param.host_key_hash_type == HostKeyHashType::Md5)
        .unwrap_or("");

    if !fingerprint_eq(actual, configured) {
        return Err(Error::throw(
            error_type("service"),
            format!(
                "host [{}] and configured fingerprint (repo-sftp-host-fingerprint) [{}] do not match",
                actual, configured
            ),
        ));
    }
    Ok(())
}

fn fingerprint_eq(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}
