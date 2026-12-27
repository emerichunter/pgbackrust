//! SFTP storage driver.
//!
//! Parity: `src/storage/sftp/storage.c`, `read.c`, `write.c` and `helper.c`.
//!
//! # Transport
//!
//! Upstream implements the driver on **libssh2** (`src/storage/sftp/storage.c` calls it 71 times
//! for the session handshake, host-key/known-hosts checking and the SFTP subsystem) and never
//! spawns a process. This port uses the `ssh2` crate, the Rust binding for that same libssh2, so
//! the handshake, the `libssh2_knownhost_*` API and the `libssh2_sftp_*` subsystem are the
//! reference implementation. [`session`] owns the connection, host-key checking and error
//! formatting.
//!
//! # Module map
//!
//! | module | upstream |
//! | --- | --- |
//! | [`storage`] | `src/storage/sftp/storage.c` — driver object and `storageSftpNew` |
//! | [`read`] | `src/storage/sftp/read.c` — `storageReadSftpNew` |
//! | [`write`] | `src/storage/sftp/write.c` — `storageWriteSftpNew` |
//! | [`helper`] | `src/storage/sftp/helper.c` — `storageSftpHelper` |
//! | [`session`] | libssh2 session/transport, host-key checks and error formatting |
//!
//! # Documented limitations of the `ssh2` binding
//!
//! - `ssh2::File`'s `Read`/`Write` drop the numeric libssh2 code on error, so a read/write failure
//!   reports the operation message (and the timeout distinction) without the `sftp errno [N]`
//!   segment upstream prints. Every other call returns `ssh2::Error`, so those errors carry the
//!   `libssh2 error [N]` and `sftp error [N]` segments exactly.

pub mod helper;
pub mod read;
pub mod session;
pub mod storage;
pub mod write;

pub use helper::storage_sftp_helper;
pub use read::{SftpRead, storage_read_sftp_new};
pub use session::{
    HostKeyCheckType, HostKeyHashType, SftpConnection, SftpConnector, SftpFile, SftpParam,
    SftpSession, WaitTimer, conn_lost, eval_ssh2, hex_encode, known_hosts_files, status_text,
};
pub use storage::{STORAGE_SFTP_TYPE, SftpNewParam, SftpStorage, storage_sftp_new};
pub use write::{SftpWrite, SftpWriteParam, storage_write_sftp_new};

/// Temporary file extension for atomic writes (`STORAGE_FILE_TEMP_EXT`).
pub(crate) use crate::write::STORAGE_FILE_TEMP_EXT;

#[cfg(test)]
mod tests {
    use ssh2::ErrorCode;

    use crate::storage::Storage;

    use super::session::{self, FX_NO_SUCH_FILE, LIBSSH2_ERROR_SFTP_PROTOCOL};
    use super::storage::{SftpNewParam, storage_sftp_new};
    use super::{
        HostKeyCheckType, HostKeyHashType, eval_ssh2, hex_encode, known_hosts_files, status_text,
    };

    fn sha1_params(host: &str, port: u32, check: HostKeyCheckType) -> SftpNewParam {
        SftpNewParam {
            path: "/repo".to_string(),
            host: host.to_string(),
            port,
            user: "u".to_string(),
            timeout_ms: 1000,
            key_priv: "/nonexistent/key".to_string(),
            host_key_hash_type: HostKeyHashType::Sha1,
            write: false,
            mode_file: 0,
            mode_path: 0,
            key_pub: None,
            key_passphrase: None,
            host_key_check_type: check,
            host_fingerprint: None,
            known_hosts: Vec::new(),
        }
    }

    /// `STORAGE_SFTP_TYPE` must agree with the `STRID5` encoder, like upstream's macro.
    #[test]
    fn storage_sftp_type_matches_strid5() {
        use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};
        assert_eq!(
            str_id_from_zn(b"sftp", 4, STRING_ID_SEQ_NONE),
            super::STORAGE_SFTP_TYPE
        );
    }

    #[test]
    fn host_key_hash_type_parse_accepts_allow_list() {
        assert_eq!(HostKeyHashType::parse("md5").unwrap(), HostKeyHashType::Md5);
        assert_eq!(
            HostKeyHashType::parse("sha1").unwrap(),
            HostKeyHashType::Sha1
        );
        assert_eq!(
            HostKeyHashType::parse("sha256").unwrap(),
            HostKeyHashType::Sha256
        );
        assert_eq!(HostKeyHashType::Sha1.as_str(), "sha1");

        let err = HostKeyHashType::parse("sha512").unwrap_err();
        assert_eq!(err.name(), "option-invalid-value");
        assert_eq!(
            err.message(),
            "'sha512' is not allowed for 'repo-sftp-host-key-hash-type' option\n\
             HINT: allowed values are 'md5', 'sha1', 'sha256'"
        );
    }

    #[test]
    fn host_key_check_type_parse_accepts_allow_list() {
        assert_eq!(
            HostKeyCheckType::parse("accept-new").unwrap(),
            HostKeyCheckType::AcceptNew
        );
        assert_eq!(
            HostKeyCheckType::parse("fingerprint").unwrap(),
            HostKeyCheckType::Fingerprint
        );
        assert_eq!(
            HostKeyCheckType::parse("none").unwrap(),
            HostKeyCheckType::None
        );
        assert_eq!(
            HostKeyCheckType::parse("strict").unwrap(),
            HostKeyCheckType::Strict
        );
        assert_eq!(HostKeyCheckType::Strict.as_str(), "strict");

        let err = HostKeyCheckType::parse("yes").unwrap_err();
        assert_eq!(err.name(), "option-invalid-value");
        assert_eq!(
            err.message(),
            "'yes' is not allowed for 'repo-sftp-host-key-check-type' option\n\
             HINT: allowed values are 'accept-new', 'fingerprint', 'none', 'strict'"
        );
    }

    /// `libssh2SftpErrorMsg()` (`storage.c:115-255`).
    #[test]
    fn status_text_matches_libssh2() {
        assert_eq!(status_text(1), "eof");
        assert_eq!(status_text(2), "no such file");
        assert_eq!(status_text(4), "failure");
        assert_eq!(status_text(11), "file already exists");
        assert_eq!(status_text(21), "link loop");
        assert_eq!(status_text(999), "unknown error");
    }

    /// `encodeToStr(encodingHex, ...)` (`storage.c:1367`).
    #[test]
    fn hex_encode_matches_known_digest() {
        // SHA-1 of "abc"; the encoding is lower-case, two hex digits per byte.
        let digest = [
            0xa9u8, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ];
        assert_eq!(
            hex_encode(&digest),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    /// The `storageSftpEvalLibSsh2Error()` byte layout for an sftp protocol error
    /// (`storage.c:464-469`): message, `libssh2 error [-31]`, then `sftp error [2] no such file`.
    #[test]
    fn eval_ssh2_sftp_protocol_message() {
        let err = ssh2::Error::new(ErrorCode::SFTP(FX_NO_SUCH_FILE), "no such file");
        assert_eq!(session::split_code(&err), (LIBSSH2_ERROR_SFTP_PROTOCOL, 2));

        let error = eval_ssh2("file-open", "unable to open file 'x' for read", &err, None);
        assert_eq!(error.name(), "file-open");
        assert_eq!(
            error.message(),
            "unable to open file 'x' for read: libssh2 error [-31]: sftp error [2] no such file"
        );
    }

    /// A generic libssh2 error has no sftp segment, and the optional hint is appended with a
    /// newline (`storage.c:466-469`).
    #[test]
    fn eval_ssh2_session_error_message() {
        let err = ssh2::Error::new(ErrorCode::Session(-18), "authentication failed");
        let error = eval_ssh2(
            "service",
            "public key authentication failed",
            &err,
            Some("HINT: check authorization log on the SFTP server"),
        );
        assert_eq!(error.name(), "service");
        assert_eq!(
            error.message(),
            "public key authentication failed: libssh2 error [-18]\n\
             HINT: check authorization log on the SFTP server"
        );
    }

    #[test]
    fn known_hosts_default_list_has_system_files() {
        let files = known_hosts_files(&[]);
        assert!(files.iter().any(|f| f == "/etc/ssh/ssh_known_hosts"));
        assert!(files.iter().any(|f| f == "/etc/ssh/ssh_known_hosts2"));
    }

    #[test]
    fn known_hosts_configured_list_is_trimmed() {
        let files = known_hosts_files(&["  /tmp/known_hosts  ".to_string()]);
        assert_eq!(files, vec!["/tmp/known_hosts".to_string()]);
    }

    /// Only a leading `~/` is expanded (`storageSftpExpandTildePath`, `storage.c:683`); other paths
    /// pass through unchanged.
    #[test]
    fn expand_tilde_only_affects_leading_tilde() {
        assert_eq!(session::expand_tilde("/abs/path"), "/abs/path");
        assert_eq!(session::expand_tilde("~not-home"), "~not-home");
        assert_eq!(session::expand_tilde("a~/b"), "a~/b");

        if let Some(home) = session::user_home() {
            assert_eq!(
                session::expand_tilde("~/.ssh/known_hosts"),
                format!("{home}/.ssh/known_hosts")
            );
        }
    }

    /// `split_code()` recovers the values upstream passes to `storageSftpEvalLibSsh2Error()`: a
    /// session error keeps its errno with no sftp code, an sftp error implies `LIBSSH2_ERROR_SFTP_PROTOCOL`.
    #[test]
    fn split_code_recovers_errno_and_sftp_code() {
        let session_err = ssh2::Error::new(ErrorCode::Session(-16), "no more files");
        assert_eq!(session::split_code(&session_err), (-16, 0));
        assert_eq!(session::session_code(&session_err), -16);
        assert_eq!(session::sftp_code(&session_err), None);

        let sftp_err = ssh2::Error::new(ErrorCode::SFTP(11), "file already exists");
        assert_eq!(
            session::split_code(&sftp_err),
            (LIBSSH2_ERROR_SFTP_PROTOCOL, 11)
        );
        assert_eq!(
            session::session_code(&sftp_err),
            LIBSSH2_ERROR_SFTP_PROTOCOL
        );
        assert_eq!(session::sftp_code(&sftp_err), Some(11));
        assert!(session::is_sftp_code(&sftp_err, 11));
        assert!(!session::is_sftp_code(&sftp_err, FX_NO_SUCH_FILE));
    }

    /// A refused TCP connect is reported as a service error before any SSH exchange; there is no
    /// subprocess involved.
    #[test]
    fn connect_refused_is_reported() {
        let err =
            storage_sftp_new(sha1_params("127.0.0.1", 1, HostKeyCheckType::None)).unwrap_err();
        assert_eq!(err.name(), "service");
        assert!(
            err.message().starts_with("unable to connect to sftp host"),
            "unexpected message: {}",
            err.message()
        );
    }

    /// End-to-end check against a real sshd, enabled only when `PGBR_SFTP_E2E_HOST` is set.
    ///
    /// The test reports the skip explicitly; it never returns silently, and it is not `#[ignore]`.
    /// It covers the connection-generation retry path: after a reconnect the new session is usable
    /// and the connection id has advanced.
    #[test]
    fn sftp_e2e_against_real_sshd() {
        let Ok(host) = std::env::var("PGBR_SFTP_E2E_HOST") else {
            eprintln!(
                "skipping sftp_e2e_against_real_sshd: set PGBR_SFTP_E2E_HOST (and PGBR_SFTP_E2E_USER, \
                 PGBR_SFTP_E2E_KEY) to run against a real sshd"
            );
            return;
        };
        let user = std::env::var("PGBR_SFTP_E2E_USER").unwrap_or_else(|_| "pgbackrest".to_string());
        let key = std::env::var("PGBR_SFTP_E2E_KEY").unwrap_or_default();
        let port = std::env::var("PGBR_SFTP_E2E_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(22);

        let param = SftpNewParam {
            key_priv: key.clone(),
            user: user.clone(),
            host_key_check_type: HostKeyCheckType::AcceptNew,
            ..sha1_params(&host, port, HostKeyCheckType::AcceptNew)
        };
        let storage = storage_sftp_new(param).expect("connect to real sshd");
        // The repo path need not exist; the session just has to be usable.
        let _ = storage.base_path();

        // Exercise the reconnect path directly: replace the session and confirm the new one is
        // usable. A stat of a path that does not exist reports missing, not a lost connection.
        let session_param = super::session::SftpParam {
            host: host.clone(),
            port,
            user,
            timeout_ms: 5000,
            key_priv: key,
            key_pub: None,
            key_passphrase: None,
            host_key_hash_type: HostKeyHashType::Sha1,
            host_key_check_type: HostKeyCheckType::AcceptNew,
            host_fingerprint: None,
            known_hosts: Vec::new(),
        };
        let session = super::session::SftpSession::connect(&session_param).expect("connect");
        assert_eq!(session.conn_id(), 0, "fresh session has connection id 0");
        session.reconnect().expect("reconnect to real sshd");
        assert_eq!(
            session.conn_id(),
            1,
            "reconnect increments the connection id"
        );

        let err = session
            .stat("/pgbackrust-e2e-does-not-exist", true)
            .expect_err("missing path");
        assert!(
            session::is_sftp_code(&err, session::FX_NO_SUCH_FILE),
            "reopened session is usable: {err:?}"
        );
    }
}

/// The connection-generation retry model (`82c0182fb56f`, `cf3b424a40db`, `a74da1d6b35a`,
/// `c9e228293967`) driven by a stub connection.
#[cfg(test)]
mod retry_tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex};

    use ssh2::ErrorCode;

    use crate_error::Error;

    use super::HostKeyCheckType;
    use super::read::SftpRead;
    use super::session::{
        self, FX_CONNECTION_LOST, FX_FAILURE, FX_NO_CONNECTION, FX_NO_SUCH_FILE,
        LIBSSH2_ERROR_BAD_USE, LIBSSH2_ERROR_EAGAIN, LIBSSH2_ERROR_FILE,
        LIBSSH2_ERROR_SOCKET_DISCONNECT, LIBSSH2_ERROR_SOCKET_RECV, LIBSSH2_ERROR_SOCKET_SEND,
        LIBSSH2_ERROR_SOCKET_TIMEOUT, LIBSSH2_ERROR_TIMEOUT, SftpConnection, SftpConnector,
        SftpFile, SftpParam, SftpSession, WaitTimer,
    };
    use super::write::{SftpWriteParam, storage_write_sftp_new};

    /// A scripted libssh2 error: the code and message to reconstruct on demand.
    type FakeErr = (ErrorCode, &'static str);

    fn fake_err(err: &FakeErr) -> ssh2::Error {
        ssh2::Error::new(err.0, err.1)
    }

    /// The behaviour of one connection returned by [`FakeConnector`].
    #[derive(Default, Clone)]
    struct ConnScript {
        open_read: Option<FakeErr>,
        open_write: Option<FakeErr>,
        opendir: Option<FakeErr>,
        readdir: Option<FakeErr>,
    }

    /// An in-memory file/dir handle for the stub connection.
    struct FakeFile {
        data: Vec<u8>,
        pos: usize,
        readdir: Option<FakeErr>,
    }

    impl SftpFile for FakeFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = (self.data.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }

        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
            if let io::SeekFrom::Start(p) = pos {
                self.pos = p as usize;
            }
            Ok(self.pos as u64)
        }

        fn fsync(&mut self) -> Result<(), ssh2::Error> {
            Ok(())
        }

        fn close(&mut self) -> Result<(), ssh2::Error> {
            Ok(())
        }

        fn readdir(&mut self) -> Result<(std::path::PathBuf, ssh2::FileStat), ssh2::Error> {
            if let Some(err) = &self.readdir {
                return Err(fake_err(err));
            }
            Err(ssh2::Error::new(
                ErrorCode::Session(LIBSSH2_ERROR_FILE),
                "no more files",
            ))
        }
    }

    fn empty_stat() -> ssh2::FileStat {
        ssh2::FileStat {
            size: None,
            uid: None,
            gid: None,
            perm: None,
            atime: None,
            mtime: None,
        }
    }

    struct FakeConnection {
        script: ConnScript,
        data: Vec<u8>,
    }

    impl SftpConnection for FakeConnection {
        fn open_read(&self, _path: &str) -> Result<Box<dyn SftpFile>, ssh2::Error> {
            if let Some(err) = &self.script.open_read {
                return Err(fake_err(err));
            }
            Ok(Box::new(FakeFile {
                data: self.data.clone(),
                pos: 0,
                readdir: None,
            }))
        }

        fn open_write(&self, _path: &str, _mode: u32) -> Result<Box<dyn SftpFile>, ssh2::Error> {
            if let Some(err) = &self.script.open_write {
                return Err(fake_err(err));
            }
            Ok(Box::new(FakeFile {
                data: Vec::new(),
                pos: 0,
                readdir: None,
            }))
        }

        fn opendir(&self, _path: &str) -> Result<Box<dyn SftpFile>, ssh2::Error> {
            if let Some(err) = &self.script.opendir {
                return Err(fake_err(err));
            }
            Ok(Box::new(FakeFile {
                data: Vec::new(),
                pos: 0,
                readdir: self.script.readdir,
            }))
        }

        fn stat(&self, _path: &str, _follow: bool) -> Result<ssh2::FileStat, ssh2::Error> {
            Ok(empty_stat())
        }

        fn readlink(&self, _path: &str) -> Result<std::path::PathBuf, ssh2::Error> {
            Ok(std::path::PathBuf::from("/target"))
        }

        fn mkdir(&self, _path: &str, _mode: u32) -> Result<(), ssh2::Error> {
            Ok(())
        }

        fn rmdir(&self, _path: &str) -> Result<(), ssh2::Error> {
            Ok(())
        }

        fn unlink(&self, _path: &str) -> Result<(), ssh2::Error> {
            Ok(())
        }

        fn rename(&self, _from: &str, _to: &str) -> Result<(), ssh2::Error> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct FakeConnector {
        scripts: Arc<Mutex<VecDeque<ConnScript>>>,
        connects: Arc<Mutex<usize>>,
        data: Arc<Mutex<Vec<u8>>>,
    }

    impl FakeConnector {
        fn with_scripts(scripts: Vec<ConnScript>, data: &[u8]) -> Self {
            FakeConnector {
                scripts: Arc::new(Mutex::new(scripts.into())),
                connects: Arc::new(Mutex::new(0)),
                data: Arc::new(Mutex::new(data.to_vec())),
            }
        }

        fn connect_count(&self) -> usize {
            *self.connects.lock().unwrap()
        }
    }

    impl SftpConnector for FakeConnector {
        fn connect(&self, _param: &SftpParam) -> Result<Box<dyn SftpConnection>, Error> {
            *self.connects.lock().unwrap() += 1;
            let script = self.scripts.lock().unwrap().pop_front().unwrap_or_default();
            Ok(Box::new(FakeConnection {
                script,
                data: self.data.lock().unwrap().clone(),
            }))
        }
    }

    fn param() -> SftpParam {
        SftpParam {
            host: "stub".to_string(),
            port: 22,
            user: "u".to_string(),
            timeout_ms: 1000,
            key_priv: "/key".to_string(),
            key_pub: None,
            key_passphrase: None,
            host_key_hash_type: super::HostKeyHashType::Sha1,
            host_key_check_type: HostKeyCheckType::None,
            host_fingerprint: None,
            known_hosts: Vec::new(),
        }
    }

    fn session_with(connector: &FakeConnector) -> Arc<SftpSession> {
        Arc::new(SftpSession::connect_with(&param(), Box::new(connector.clone())).unwrap())
    }

    fn write_param() -> SftpWriteParam {
        SftpWriteParam {
            mode_file: 0o640,
            mode_path: 0o750,
            create_path: false,
            sync_file: false,
            atomic: false,
        }
    }

    /// A read open that fails with a lost-connection error is retried on a **new** session, and the
    /// data is correct afterwards. An implementation that reused the dead handle would fail the
    /// open (the stub's first connection always fails) and the `connect_count` assertion.
    #[test]
    fn read_open_reconnects_after_connection_lost() {
        let connector = FakeConnector::with_scripts(
            vec![
                ConnScript {
                    open_read: Some((
                        ErrorCode::Session(LIBSSH2_ERROR_SOCKET_RECV),
                        "socket recv failure",
                    )),
                    ..Default::default()
                },
                ConnScript::default(),
            ],
            b"hello",
        );
        let session = session_with(&connector);
        let mut read = SftpRead::new(Arc::clone(&session), "/file", 0, None);

        assert!(read.open().unwrap(), "open after reconnect");
        assert_eq!(
            session.conn_id(),
            1,
            "reconnect incremented the connection id"
        );
        assert_eq!(connector.connect_count(), 2, "a new session was opened");

        let mut out = Vec::new();
        read.read_into(&mut out).unwrap();
        assert_eq!(out, b"hello", "data is correct after the retry");
        read.close().unwrap();
    }

    /// A write open that fails with a lost-connection error is retried on a new session.
    #[test]
    fn write_open_reconnects_after_connection_lost() {
        let connector = FakeConnector::with_scripts(
            vec![
                ConnScript {
                    open_write: Some((ErrorCode::Session(LIBSSH2_ERROR_BAD_USE), "bad use")),
                    ..Default::default()
                },
                ConnScript::default(),
            ],
            b"",
        );
        let session = session_with(&connector);
        let mut write = storage_write_sftp_new(Arc::clone(&session), "/file", &write_param());

        write.open().unwrap();
        assert_eq!(
            session.conn_id(),
            1,
            "reconnect incremented the connection id"
        );
        assert_eq!(connector.connect_count(), 2, "a new session was opened");
        write.write(b"data").unwrap();
        write.close().unwrap();
    }

    /// An open that times out is treated as a lost connection (`a74da1d6b35a`) and retried.
    #[test]
    fn open_timeout_reconnects() {
        let connector = FakeConnector::with_scripts(
            vec![
                ConnScript {
                    open_read: Some((ErrorCode::Session(LIBSSH2_ERROR_TIMEOUT), "timed out")),
                    ..Default::default()
                },
                ConnScript::default(),
            ],
            b"x",
        );
        let session = session_with(&connector);
        let mut read = SftpRead::new(Arc::clone(&session), "/file", 0, None);

        assert!(read.open().unwrap());
        assert_eq!(session.conn_id(), 1, "timeout on open reconnects");
    }

    /// A handle from a lost connection is rejected on read and its close is skipped
    /// (`82c0182fb56f`).
    #[test]
    fn stale_read_handle_is_rejected_after_reconnect() {
        let connector = FakeConnector::with_scripts(
            vec![ConnScript::default(), ConnScript::default()],
            b"hello",
        );
        let session = session_with(&connector);
        let mut read = SftpRead::new(Arc::clone(&session), "/file", 0, None);
        assert!(read.open().unwrap());
        assert_eq!(session.conn_id(), 0);

        session.reconnect().unwrap();
        assert_eq!(session.conn_id(), 1);

        let err = read.read_into(&mut Vec::new()).unwrap_err();
        assert_eq!(err.name(), "file-read");
        assert_eq!(err.message(), "unable to read '/file': connection was lost");

        // Closing a stale read is skipped, not an error.
        read.close().unwrap();
    }

    /// A handle from a lost connection is rejected on write, and its close throws because the
    /// written data may not have reached the server (`82c0182fb56f`).
    #[test]
    fn stale_write_handle_is_rejected_after_reconnect() {
        let connector =
            FakeConnector::with_scripts(vec![ConnScript::default(), ConnScript::default()], b"");
        let session = session_with(&connector);
        let mut write = storage_write_sftp_new(Arc::clone(&session), "/file", &write_param());
        write.open().unwrap();
        assert_eq!(session.conn_id(), 0);

        session.reconnect().unwrap();
        assert_eq!(session.conn_id(), 1);

        let err = write.write(b"data").unwrap_err();
        assert_eq!(err.name(), "file-write");
        assert_eq!(
            err.message(),
            "unable to write '/file': connection was lost"
        );

        let err = write.close().unwrap_err();
        assert_eq!(err.name(), "file-close");
        assert_eq!(
            err.message(),
            "unable to close file '/file' after write: connection was lost"
        );
    }

    /// A readdir that times out throws a timeout error and does **not** reconnect
    /// (`c9e228293967`): the timeout is reported, not silently turned into a partial list.
    #[test]
    fn readdir_timeout_throws_without_reconnect() {
        let connector = FakeConnector::with_scripts(
            vec![ConnScript {
                readdir: Some((ErrorCode::Session(LIBSSH2_ERROR_TIMEOUT), "timed out")),
                ..Default::default()
            }],
            b"",
        );
        let session = session_with(&connector);
        let mut dir = session.opendir("/dir").unwrap();

        let err = session::readdir(&mut *dir, "/dir").unwrap_err();
        assert_eq!(err.name(), "file-read");
        assert_eq!(err.message(), "timeout reading directory '/dir'");
        assert_eq!(session.conn_id(), 0, "a readdir timeout does not reconnect");
    }

    /// The `io-timeout` wait accounting bounds the total wait across consecutive `EAGAIN` results
    /// (`c9e228293967`): a keepalive does not extend the deadline, and any other result ends it.
    #[test]
    fn wait_timer_bounds_total_wait() {
        let mut timer = WaitTimer::new(100);

        // The first EAGAIN starts the deadline.
        assert!(timer.account(i64::from(LIBSSH2_ERROR_EAGAIN), 1000));
        assert_eq!(timer.wait_end(), 1100);

        // A keepalive (another EAGAIN) does not extend it.
        assert!(timer.account(i64::from(LIBSSH2_ERROR_EAGAIN), 1050));
        assert_eq!(timer.wait_end(), 1100);

        // Reaching the deadline ends the wait.
        assert!(!timer.account(i64::from(LIBSSH2_ERROR_EAGAIN), 1100));
        assert_eq!(timer.wait_end(), 0);

        // Any other result ends the wait, including a completed call.
        assert!(timer.account(i64::from(LIBSSH2_ERROR_EAGAIN), 2000));
        assert!(!timer.account(0, 2010));
        assert_eq!(timer.wait_end(), 0);
    }

    /// `storageSftpConnLost()` classification (`storage.c:1201`, with the three named commits).
    #[test]
    fn conn_lost_classification() {
        for rc in [
            LIBSSH2_ERROR_SOCKET_RECV,
            LIBSSH2_ERROR_SOCKET_SEND,
            LIBSSH2_ERROR_SOCKET_TIMEOUT,
            LIBSSH2_ERROR_SOCKET_DISCONNECT,
            LIBSSH2_ERROR_BAD_USE,
            LIBSSH2_ERROR_TIMEOUT,
            LIBSSH2_ERROR_EAGAIN,
        ] {
            assert!(
                session::conn_lost(&ssh2::Error::new(ErrorCode::Session(rc), "x")),
                "session rc {rc} is a lost connection"
            );
        }

        // An unrelated session error is not a lost connection.
        assert!(!session::conn_lost(&ssh2::Error::new(
            ErrorCode::Session(-29),
            "zlib error"
        )));

        // On an open, a generic or explicit connection-lost sftp status is a lost connection.
        for fx in [FX_FAILURE, FX_CONNECTION_LOST, FX_NO_CONNECTION] {
            assert!(
                session::conn_lost(&ssh2::Error::new(ErrorCode::SFTP(fx), "x")),
                "sftp fx {fx} is a lost connection"
            );
        }
        assert!(!session::conn_lost(&ssh2::Error::new(
            ErrorCode::SFTP(FX_NO_SUCH_FILE),
            "x"
        )));
    }
}
