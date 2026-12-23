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
    HostKeyCheckType, HostKeyHashType, SftpParam, SftpSession, eval_ssh2, hex_encode,
    known_hosts_files, status_text,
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
            key_priv: key,
            user,
            host_key_check_type: HostKeyCheckType::AcceptNew,
            ..sha1_params(&host, port, HostKeyCheckType::AcceptNew)
        };
        let storage = storage_sftp_new(param).expect("connect to real sshd");
        // The repo path need not exist; the session just has to be usable.
        let _ = storage.base_path();
    }
}
