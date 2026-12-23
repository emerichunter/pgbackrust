//! SFTP transport over libssh2.
//!
//! Parity: the session setup in `src/storage/sftp/storage.c` (`storageSftpOpen`, host-key
//! verification, authentication, the SFTP subsystem) and the error formatting in
//! `storageSftpEvalLibSsh2Error()`.
//!
//! Upstream is a libssh2 client: it opens a socket, hands the file descriptor to
//! `libssh2_session_handshake()`, verifies the host key through `libssh2_knownhost_*` (or compares
//! the `libssh2_hostkey_hash()` digest), authenticates with `libssh2_userauth_publickey_fromfile()`
//! and drives the subsystem with `libssh2_sftp_*`. It never spawns a process. This module uses the
//! `ssh2` crate, the Rust binding for that same libssh2, so the handshake, the known-hosts and the
//! SFTP subsystem are the reference implementation rather than a reimplementation.
//!
//! # Blocking mode
//!
//! Upstream sets the session non-blocking (`libssh2_session_set_blocking(session, 0)`) and waits on
//! the socket itself with `fdReady()` whenever libssh2 returns `LIBSSH2_ERROR_EAGAIN`
//! (`storageSftpWaitFd`). The `ssh2` crate does not expose the block-direction wait, so this port
//! leaves libssh2 in blocking mode and sets `libssh2_session_set_timeout()` to the configured
//! timeout; libssh2 then performs the same poll internally and returns `LIBSSH2_ERROR_TIMEOUT` (or
//! `EAGAIN`) where upstream's own wait would have timed out. The error text is unchanged.
//!
//! # Limitations of the `ssh2` binding
//!
//! - `ssh2::File`'s `Read`/`Write` implementations convert the libssh2 error into an
//!   `std::io::Error` and drop the numeric code, so a read/write failure cannot report the
//!   `sftp errno [N]` segment upstream prints (`read.c:156`, `write.c:155`). The operation message
//!   and the timeout distinction are still reproduced. Every other call returns `ssh2::Error`,
//!   whose `ErrorCode` gives back the `libssh2 error [N]` / `sftp error [N]` segments exactly.
//! - `host_key_hash()` returns `Option` without the session errno, so the
//!   `libssh2 hostkey hash failed` message cannot include the trailing `libssh2 errno [N]` segment
//!   (`storage.c:1360`). This only occurs when libssh2 cannot compute the hash at all.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use crate_error::{Error, error_type};
use ssh2::{
    CheckResult, ErrorCode, HashType, HostKeyType, KnownHostFileKind, KnownHostKeyFormat, Session,
    Sftp,
};

/// `PROJECT_NAME` (`src/version.h:10`), used in the generated known-hosts comment.
pub const PROJECT_NAME: &str = "pgBackRest";

/// `LIBSSH2_ERROR_EAGAIN` (`libssh2.h`).
pub const LIBSSH2_ERROR_EAGAIN: i32 = -37;
/// `LIBSSH2_ERROR_TIMEOUT` (`libssh2.h`).
pub const LIBSSH2_ERROR_TIMEOUT: i32 = -9;
/// `LIBSSH2_ERROR_SFTP_PROTOCOL` (`libssh2.h`).
pub const LIBSSH2_ERROR_SFTP_PROTOCOL: i32 = -31;
/// `LIBSSH2_ERROR_FILE` (`libssh2.h`), returned at the end of a directory listing.
pub const LIBSSH2_ERROR_FILE: i32 = -16;

/// `LIBSSH2_FX_NO_SUCH_FILE`.
pub const FX_NO_SUCH_FILE: i32 = 2;
/// `LIBSSH2_FX_FAILURE`.
pub const FX_FAILURE: i32 = 4;
/// `LIBSSH2_FX_BAD_MESSAGE`.
pub const FX_BAD_MESSAGE: i32 = 5;
/// `LIBSSH2_FX_PERMISSION_DENIED`.
pub const FX_PERMISSION_DENIED: i32 = 3;
/// `LIBSSH2_FX_FILE_ALREADY_EXISTS`.
pub const FX_FILE_ALREADY_EXISTS: i32 = 11;

/// `LIBSSH2_SFTP_S_IFMT`.
pub const S_IFMT: u32 = 0o170000;
/// `LIBSSH2_SFTP_S_IFREG`.
pub const S_IFREG: u32 = 0o100000;
/// `LIBSSH2_SFTP_S_IFDIR`.
pub const S_IFDIR: u32 = 0o040000;
/// `LIBSSH2_SFTP_S_IFLNK`.
pub const S_IFLNK: u32 = 0o120000;
/// `LIBSSH2_SFTP_S_IRWXU | G | O`.
pub const S_IRWX_MASK: u32 = 0o777;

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
    ///
    /// The accepted values mirror the option's allow list; the error text matches upstream's
    /// allow-list rejection (`src/config/parse.c:2773`).
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "accept-new" => Ok(HostKeyCheckType::AcceptNew),
            "fingerprint" => Ok(HostKeyCheckType::Fingerprint),
            "none" => Ok(HostKeyCheckType::None),
            "strict" => Ok(HostKeyCheckType::Strict),
            other => Err(invalid_allow_list(
                "repo-sftp-host-key-check-type",
                other,
                "'accept-new', 'fingerprint', 'none', 'strict'",
            )),
        }
    }

    /// The option's StringId spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            HostKeyCheckType::AcceptNew => "accept-new",
            HostKeyCheckType::Fingerprint => "fingerprint",
            HostKeyCheckType::None => "none",
            HostKeyCheckType::Strict => "strict",
        }
    }
}

/// Host key hash type (`repo-sftp-host-key-hash-type`, `storage.c:1324-1350`).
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
            other => Err(invalid_allow_list(
                "repo-sftp-host-key-hash-type",
                other,
                "'md5', 'sha1', 'sha256'",
            )),
        }
    }

    /// The option's StringId spelling (`repo-sftp-host-key-hash-type`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            HostKeyHashType::Md5 => "md5",
            HostKeyHashType::Sha1 => "sha1",
            HostKeyHashType::Sha256 => "sha256",
        }
    }

    /// The libssh2 digest selected by this hash type (`LIBSSH2_HOSTKEY_HASH_*`).
    #[must_use]
    pub fn ssh2_hash(self) -> HashType {
        match self {
            HostKeyHashType::Md5 => HashType::Md5,
            HostKeyHashType::Sha1 => HashType::Sha1,
            HostKeyHashType::Sha256 => HashType::Sha256,
        }
    }
}

/// Build the `"'%s' is not allowed for '%s' option\nHINT: allowed values %s"` error
/// (`src/config/parse.c:2773`).
fn invalid_allow_list(option: &str, value: &str, allowed: &str) -> Error {
    Error::throw(
        error_type("option-invalid-value"),
        format!(
            "'{value}' is not allowed for '{option}' option\nHINT: allowed values are {allowed}"
        ),
    )
}

/// Connection parameters for a session, grouping `storageSftpNew`'s arguments and the retained
/// connection parameters (`storage.c:36-52`).
#[derive(Clone, Debug)]
pub struct SftpParam {
    /// Host to connect to.
    pub host: String,
    /// Port to connect to.
    pub port: u32,
    /// User to authenticate as.
    pub user: String,
    /// Connection timeout in milliseconds (`io-timeout`).
    pub timeout_ms: u64,
    /// Private key file path.
    pub key_priv: String,
    /// Public key file path (`None` to let libssh2 derive it from the private key).
    pub key_pub: Option<String>,
    /// Private key passphrase.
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

/// An open SFTP session over libssh2.
///
/// Holds only the `ssh2::Sftp` handle: it owns the session (and the socket) through an internal
/// reference count, so the socket stays open for the lifetime of the SFTP subsystem.
pub struct SftpSession {
    sftp: Sftp,
}

impl std::fmt::Debug for SftpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpSession").finish_non_exhaustive()
    }
}

impl SftpSession {
    /// Connect to `param`: TCP connect, `libssh2_session_handshake`, host-key verification,
    /// public-key authentication, then `libssh2_sftp_init` (`storageSftpOpen`, `storage.c:1276`).
    ///
    /// # Errors
    /// On a connect/handshake/authentication/subsystem failure, with upstream's error text.
    pub fn connect(param: &SftpParam) -> Result<Self, Error> {
        let session = open_session(param)?;
        check_host_key(&session, param)?;
        authenticate(&session, param)?;
        let sftp = session.sftp().map_err(|e| {
            let rc = session_code(&e);
            if rc == LIBSSH2_ERROR_EAGAIN || rc == LIBSSH2_ERROR_TIMEOUT {
                Error::throw(
                    error_type("service"),
                    "timeout during init of libssh2_sftp session",
                )
            } else {
                eval_ssh2("service", "unable to init libssh2_sftp session", &e, None)
            }
        })?;
        Ok(SftpSession { sftp })
    }

    /// Open a file for reading (`LIBSSH2_FXF_READ`, `read.c:54`).
    pub fn open_read(&self, path: &str) -> Result<ssh2::File, ssh2::Error> {
        self.sftp.open_mode(
            Path::new(path),
            ssh2::OpenFlags::READ,
            0,
            ssh2::OpenType::File,
        )
    }

    /// Open a file for writing with upstream's flags (`LIBSSH2_FXF_CREAT | WRITE | TRUNC`,
    /// `write.c:47`) and the file mode as `ATTR_PERMISSIONS`.
    pub fn open_write(&self, path: &str, mode: u32) -> Result<ssh2::File, ssh2::Error> {
        self.sftp.open_mode(
            Path::new(path),
            ssh2::OpenFlags::WRITE | ssh2::OpenFlags::CREATE | ssh2::OpenFlags::TRUNCATE,
            mode as i32,
            ssh2::OpenType::File,
        )
    }

    /// `libssh2_sftp_mkdir_ex` (`storage.c:986`).
    pub fn mkdir(&self, path: &str, mode: u32) -> Result<(), ssh2::Error> {
        self.sftp.mkdir(Path::new(path), mode as i32)
    }

    /// `libssh2_sftp_rmdir_ex` (`storage.c:1128`).
    pub fn rmdir(&self, path: &str) -> Result<(), ssh2::Error> {
        self.sftp.rmdir(Path::new(path))
    }

    /// `libssh2_sftp_unlink_ex` (`storage.c:886`, `write.c:179`).
    pub fn unlink(&self, path: &str) -> Result<(), ssh2::Error> {
        self.sftp.unlink(Path::new(path))
    }

    /// `libssh2_sftp_rename_ex` with `OVERWRITE | ATOMIC | NATIVE` (`write.c:215`).
    pub fn rename(&self, from: &str, to: &str) -> Result<(), ssh2::Error> {
        self.sftp.rename(Path::new(from), Path::new(to), None)
    }

    /// `libssh2_sftp_stat_ex` with `STAT`/`LSTAT` (`storage.c:547`).
    pub fn stat(&self, path: &str, follow: bool) -> Result<ssh2::FileStat, ssh2::Error> {
        if follow {
            self.sftp.stat(Path::new(path))
        } else {
            self.sftp.lstat(Path::new(path))
        }
    }

    /// `libssh2_sftp_symlink_ex(..., LIBSSH2_SFTP_READLINK)` (`storage.c:611`).
    pub fn readlink(&self, path: &str) -> Result<std::path::PathBuf, ssh2::Error> {
        self.sftp.readlink(Path::new(path))
    }

    /// `libssh2_sftp_open_ex(..., LIBSSH2_SFTP_OPENDIR)` (`storage.c:764`).
    pub fn opendir(&self, path: &str) -> Result<ssh2::File, ssh2::Error> {
        self.sftp.opendir(Path::new(path))
    }

    /// `libssh2_sftp_readdir_ex` to the terminating `LIBSSH2_ERROR_FILE` (`storage.c:803`).
    pub fn readdir(&self, dir: &mut ssh2::File) -> Result<Vec<(String, ssh2::FileStat)>, Error> {
        let mut result = Vec::new();
        loop {
            match dir.readdir() {
                Ok((name, stat)) => {
                    result.push((name.to_string_lossy().into_owned(), stat));
                }
                Err(e) if session_code(&e) == LIBSSH2_ERROR_FILE => break,
                Err(e) => {
                    return Err(eval_ssh2("path-open", "unable to list file info", &e, None));
                }
            }
        }
        Ok(result)
    }
}

/// Is `err` an SFTP protocol error with code `code`?
#[must_use]
pub fn is_sftp_code(err: &ssh2::Error, code: i32) -> bool {
    matches!(err.code(), ErrorCode::SFTP(fx) if fx == code)
}

/// Is `err` a libssh2 session error with code `code`?
#[must_use]
pub fn is_session_code(err: &ssh2::Error, code: i32) -> bool {
    matches!(err.code(), ErrorCode::Session(rc) if rc == code)
}

/// Open the socket and run the libssh2 handshake (`storage.c:1290-1322`).
fn open_session(param: &SftpParam) -> Result<Session, Error> {
    let timeout = Duration::from_millis(param.timeout_ms.max(1));
    let addrs = resolve(&param.host, param.port)?;

    let mut last_err: Option<std::io::Error> = None;
    let mut tcp: Option<TcpStream> = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        let detail = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no addresses resolved".to_string());
        Error::throw(
            error_type("service"),
            format!(
                "unable to connect to sftp host '{}:{}': {detail}",
                param.host, param.port
            ),
        )
    })?;

    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();

    let mut session = Session::new().map_err(|e| {
        Error::throw(
            error_type("service"),
            format!("unable to init libssh2 session: {}", e.message()),
        )
    })?;

    session.set_tcp_stream(tcp);
    session.set_blocking(true);
    session.set_timeout(u32::try_from(param.timeout_ms).unwrap_or(u32::MAX));

    session.handshake().map_err(|e| {
        let rc = session_code(&e);
        if rc == LIBSSH2_ERROR_EAGAIN || rc == LIBSSH2_ERROR_TIMEOUT {
            Error::throw(
                error_type("service"),
                format!("timeout during libssh2 handshake [{rc}]"),
            )
        } else {
            Error::throw(
                error_type("service"),
                format!("libssh2 handshake failed [{rc}]: {}", e.message()),
            )
        }
    })?;

    Ok(session)
}

/// Resolve `host:port` to socket addresses (`getaddrinfo` in `sckClientNew`).
fn resolve(host: &str, port: u32) -> Result<Vec<SocketAddr>, Error> {
    let port = u16::try_from(port).unwrap_or(0);
    (host, port)
        .to_socket_addrs()
        .map(|iter| iter.collect())
        .map_err(|e| {
            Error::throw(
                error_type("service"),
                format!("unable to resolve sftp host '{host}': {e}"),
            )
        })
}

/// Verify the host key (`storage.c:1324-1485`).
fn check_host_key(session: &Session, param: &SftpParam) -> Result<(), Error> {
    match param.host_key_check_type {
        HostKeyCheckType::None => Ok(()),
        HostKeyCheckType::Fingerprint => check_fingerprint(session, param),
        HostKeyCheckType::Strict | HostKeyCheckType::AcceptNew => check_known_hosts(session, param),
    }
}

/// Compare `libssh2_hostkey_hash()` against `repo-sftp-host-fingerprint` (`storage.c:1352-1375`).
fn check_fingerprint(session: &Session, param: &SftpParam) -> Result<(), Error> {
    let digest = session
        .host_key_hash(param.host_key_hash_type.ssh2_hash())
        .ok_or_else(|| Error::throw(error_type("service"), "libssh2 hostkey hash failed"))?;
    let fingerprint = hex_encode(digest);

    // `repo-sftp-host-fingerprint` is required when the check type is `fingerprint`
    // (`src/config/load.c:369`); the driver never sees it unset through the normal path.
    let configured = param.host_fingerprint.as_deref().ok_or_else(|| {
        Error::throw(
            error_type("option-required"),
            "backup command requires option: repo-sftp-host-fingerprint",
        )
    })?;

    if fingerprint != configured {
        return Err(Error::throw(
            error_type("service"),
            format!(
                "host [{fingerprint}] and configured fingerprint (repo-sftp-host-fingerprint) [{configured}] do not match"
            ),
        ));
    }
    Ok(())
}

/// Check the host key against the known-hosts files (`storage.c:1376-1485`).
fn check_known_hosts(session: &Session, param: &SftpParam) -> Result<(), Error> {
    let mut known_hosts = session.known_hosts().map_err(|e| {
        Error::throw(
            error_type("service"),
            format!(
                "failure during libssh2_knownhost_init: libssh2 errno [{}] {}",
                session_code(&e),
                e.message()
            ),
        )
    })?;

    for file in known_hosts_files(&param.known_hosts) {
        // read_file returns the number of hosts loaded, 0 for an empty file, or a negative error.
        // Upstream logs the per-file result and continues; failures are not fatal here.
        let _ = known_hosts.read_file(Path::new(&file), KnownHostFileKind::OpenSSH);
    }

    let (host_key, host_key_type) = session.host_key().ok_or_else(|| {
        Error::throw(
            error_type("service"),
            "libssh2_session_hostkey failed to get hostkey",
        )
    })?;
    let host = param.host.clone();

    match known_hosts.check_port(&host, u16::try_from(param.port).unwrap_or(0), host_key) {
        CheckResult::Match => Ok(()),
        failure => {
            let rc = failure_code(failure);
            match param.host_key_check_type {
                HostKeyCheckType::Strict => Err(Error::throw(
                    error_type("service"),
                    format!(
                        "known hosts failure: '{host}' {} [{rc}]: check type [{}]",
                        failure_message(failure),
                        param.host_key_check_type.as_str()
                    ),
                )),
                HostKeyCheckType::AcceptNew => match failure {
                    CheckResult::Mismatch | CheckResult::Failure => Err(Error::throw(
                        error_type("service"),
                        format!(
                            "known hosts failure: '{host}': {} [{rc}]: check type [{}]",
                            failure_message(failure),
                            param.host_key_check_type.as_str()
                        ),
                    )),
                    _ => update_known_hosts_file(session, host_key_type, &host, host_key),
                },
                // `check_host_key` only calls this for strict/accept-new.
                HostKeyCheckType::None | HostKeyCheckType::Fingerprint => Ok(()),
            }
        }
    }
}

/// The raw `libssh2_knownhost_checkp()` return code (`storage.c:220-248`).
fn failure_code(result: CheckResult) -> i32 {
    result as i32
}

/// `storageSftpKnownHostCheckpFailureMsg()` (`storage.c:219-248`).
fn failure_message(result: CheckResult) -> &'static str {
    match result {
        CheckResult::Failure => "LIBSSH2_KNOWNHOST_CHECK_FAILURE",
        CheckResult::NotFound => "not found in known hosts files: LIBSSH2_KNOWNHOST_CHECK_NOTFOUND",
        CheckResult::Mismatch => "mismatch in known hosts files: LIBSSH2_KNOWNHOST_CHECK_MISMATCH",
        CheckResult::Match => "LIBSSH2_KNOWNHOST_CHECK_MATCH",
    }
}

/// Add a new host key to the user's known-hosts file (`storageSftpUpdateKnownHostsFile`,
/// `storage.c:275-372`).
fn update_known_hosts_file(
    session: &Session,
    host_key_type: HostKeyType,
    host: &str,
    host_key: &[u8],
) -> Result<(), Error> {
    // Unsupported key types are reported but not written (storage.c:352).
    if matches!(host_key_type, HostKeyType::Unknown) {
        return Ok(());
    }

    let home = user_home().ok_or_else(|| {
        Error::throw(
            error_type("service"),
            "unable to determine user home directory for known_hosts update",
        )
    })?;
    let path = Path::new(&home).join(".ssh").join("known_hosts");

    let mut known_hosts = session.known_hosts().map_err(|e| {
        Error::throw(
            error_type("service"),
            format!(
                "libssh2_knownhost_init failed for '{}' for update: libssh2 errno [{}] {}",
                path.display(),
                session_code(&e),
                e.message()
            ),
        )
    })?;

    if known_hosts
        .read_file(&path, KnownHostFileKind::OpenSSH)
        .is_err()
    {
        // Missing known_hosts file: create an empty one (mode 0600) under ~/.ssh (mode 0700),
        // then load it again (storage.c:314-323).
        ensure_known_hosts_file(&path)?;
        let _ = known_hosts.read_file(&path, KnownHostFileKind::OpenSSH);
    }

    let comment = format!("Generated from {PROJECT_NAME}");
    let format = KnownHostKeyFormat::from(host_key_type);
    known_hosts
        .add(host, host_key, &comment, format)
        .map_err(|e| {
            Error::throw(
                error_type("service"),
                format!(
                    "failed to add '{host}' to known_hosts internal list: {}",
                    e.message()
                ),
            )
        })?;

    known_hosts
        .write_file(&path, KnownHostFileKind::OpenSSH)
        .map_err(|e| {
            Error::throw(
                error_type("service"),
                format!(
                    "unable to write '{}' for update: {}",
                    path.display(),
                    e.message()
                ),
            )
        })
}

/// Create `~/.ssh` (0700) and an empty `known_hosts` (0600) if they are missing.
fn ensure_known_hosts_file(path: &Path) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            Error::throw_sys(
                error_type("service"),
                e.raw_os_error().unwrap_or(0),
                format!("unable to create '{}'", parent.display()),
            )
        })?;
    }
    if !path.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                Error::throw_sys(
                    error_type("service"),
                    e.raw_os_error().unwrap_or(0),
                    format!("unable to create '{}'", path.display()),
                )
            })?;
    }
    Ok(())
}

/// Build the known-hosts file list (`storageSftpKnownHostsFilesList`, `storage.c:639-680`).
#[must_use]
pub fn known_hosts_files(known_hosts: &[String]) -> Vec<String> {
    if known_hosts.is_empty() {
        let mut result = Vec::new();
        if let Some(home) = user_home() {
            result.push(format!("{home}/.ssh/known_hosts"));
            result.push(format!("{home}/.ssh/known_hosts2"));
        }
        result.push("/etc/ssh/ssh_known_hosts".to_string());
        result.push("/etc/ssh/ssh_known_hosts2".to_string());
        result
    } else {
        known_hosts
            .iter()
            .map(|entry| expand_tilde(entry.trim()))
            .collect()
    }
}

/// Expand a leading `~/` to the user's home directory (`storageSftpExpandTildePath`,
/// `storage.c:683-700`).
#[must_use]
pub fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = user_home() {
            return format!("{home}/{rest}");
        }
    }
    path.to_string()
}

/// The current user's home directory (`userHome()`, `src/common/user.c:187`).
#[must_use]
pub fn user_home() -> Option<String> {
    std::env::var("HOME").ok().filter(|home| !home.is_empty())
}

/// Authenticate with `libssh2_userauth_publickey_fromfile()` (`storage.c:1487-1515`).
fn authenticate(session: &Session, param: &SftpParam) -> Result<(), Error> {
    let key_priv = expand_tilde(&param.key_priv);
    let key_pub = param.key_pub.as_deref().map(expand_tilde);

    session
        .userauth_pubkey_file(
            &param.user,
            key_pub.as_deref().map(Path::new),
            Path::new(&key_priv),
            param.key_passphrase.as_deref(),
        )
        .map_err(|e| {
            let rc = session_code(&e);
            if rc == LIBSSH2_ERROR_EAGAIN || rc == LIBSSH2_ERROR_TIMEOUT {
                Error::throw(
                    error_type("service"),
                    "timeout during public key authentication",
                )
            } else {
                eval_ssh2(
                    "service",
                    "public key authentication failed",
                    &e,
                    Some(
                        "HINT: libssh2 compiled against non-openssl libraries requires --repo-sftp-private-key-file and\
                         --repo-sftp-public-key-file to be provided\n\
                         HINT: libssh2 versions before 1.9.0 expect a PEM format keypair, try ssh-keygen -m PEM -t rsa -P \"\" to\
                         generate the keypair\n\
                         HINT: check authorization log on the SFTP server",
                    ),
                )
            }
        })
}

/// `storageSftpEvalLibSsh2Error()` (`storage.c:449-472`): build
/// `"{message}: libssh2 error [{rc}]: sftp error [{fx}] {text}\n{hint}"` from an `ssh2::Error`.
#[must_use]
pub fn eval_ssh2(
    error_type_name: &str,
    message: &str,
    err: &ssh2::Error,
    hint: Option<&str>,
) -> Error {
    let (ssh2_errno, sftp_errno) = split_code(err);

    let mut text = String::new();
    if !message.is_empty() {
        text.push_str(message);
        if ssh2_errno != 0 {
            text.push_str(": ");
        }
    }
    if ssh2_errno != 0 {
        text.push_str(&format!("libssh2 error [{ssh2_errno}]"));
    }
    if ssh2_errno == LIBSSH2_ERROR_SFTP_PROTOCOL {
        text.push_str(&format!(
            ": sftp error [{sftp_errno}] {}",
            status_text(sftp_errno)
        ));
    }
    if let Some(hint) = hint {
        text.push('\n');
        text.push_str(hint);
    }

    Error::throw(error_type(error_type_name), text)
}

/// Split an `ssh2::Error` into `(libssh2 errno, sftp errno)`, the values upstream passes to
/// `storageSftpEvalLibSsh2Error()`.
#[must_use]
pub fn split_code(err: &ssh2::Error) -> (i32, u32) {
    match err.code() {
        // `ssh2` converts `LIBSSH2_ERROR_SFTP_PROTOCOL` into the sftp code; upstream sees the
        // protocol errno with the sftp code alongside it.
        ErrorCode::SFTP(fx) => (LIBSSH2_ERROR_SFTP_PROTOCOL, i32_to_u32(fx)),
        ErrorCode::Session(rc) => (rc, 0),
    }
}

fn i32_to_u32(value: i32) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// The libssh2 session errno for an error.
#[must_use]
pub fn session_code(err: &ssh2::Error) -> i32 {
    match err.code() {
        ErrorCode::Session(rc) => rc,
        ErrorCode::SFTP(_) => LIBSSH2_ERROR_SFTP_PROTOCOL,
    }
}

/// The sftp protocol code an error carries, if any.
#[must_use]
pub fn sftp_code(err: &ssh2::Error) -> Option<i32> {
    match err.code() {
        ErrorCode::SFTP(fx) => Some(fx),
        ErrorCode::Session(_) => None,
    }
}

/// Human-readable text for an SFTP status code (`libssh2SftpErrorMsg`, `storage.c:115-255`).
#[must_use]
pub fn status_text(error: u32) -> &'static str {
    match error {
        1 => "eof",
        2 => "no such file",
        3 => "permission denied",
        4 => "failure",
        5 => "bad message",
        6 => "no connection",
        7 => "connection lost",
        8 => "operation unsupported",
        9 => "invalid handle",
        10 => "no such path",
        11 => "file already exists",
        12 => "write protect",
        13 => "no media",
        14 => "no space on filesystem",
        15 => "quota exceeded",
        16 => "unknown principal",
        17 => "lock conflict",
        18 => "directory not empty",
        19 => "not a directory",
        20 => "invalid filename",
        21 => "link loop",
        _ => "unknown error",
    }
}

/// Lower-case hex encoding, matching upstream's `encodeToStr(encodingHex, ...)`.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
