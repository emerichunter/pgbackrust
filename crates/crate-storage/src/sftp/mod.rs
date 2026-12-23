//! SFTP storage driver.
//!
//! Parity: `src/storage/sftp/storage.c`, `read.c`, `write.c` and `helper.c`.
//!
//! # Transport
//!
//! Upstream implements the driver on libssh2, a C library that cannot be added as a dependency
//! (AGENTS.md R8). This port drives the system `ssh` client as a subprocess and speaks the SFTP v3
//! protocol itself; [`session`] owns the subprocess and the handshake, [`protocol`] the wire codec.
//! `ssh` performs the SSH handshake, key exchange, host-key policy and authentication exactly as
//! libssh2 does for upstream, so the user-visible connection options (`repo-sftp-host`,
//! `repo-sftp-host-user`, `repo-sftp-host-port`, `repo-sftp-private-key-file`, the keep-alive and
//! `-o` set) map one-for-one.
//!
//! # Module map
//!
//! | module | upstream |
//! | --- | --- |
//! | [`storage`] | `src/storage/sftp/storage.c` — driver object and `storageSftpNew` |
//! | [`read`] | `src/storage/sftp/read.c` — `storageReadSftpNew` |
//! | [`write`] | `src/storage/sftp/write.c` — `storageWriteSftpNew` |
//! | [`helper`] | `src/storage/sftp/helper.c` — `storageSftpHelper` |
//! | [`session`] | libssh2 session/transport, reproduced over the `ssh` subprocess |
//! | [`protocol`] | SFTP v3 wire format |
//!
//! # Documented deviations
//!
//! - The SSH transport is the `ssh` subprocess, not libssh2. Error text therefore omits the
//!   `libssh2 error [N]` segment and keeps the `sftp error [N] <text>` segment (see [`protocol`]).
//! - `repo-sftp-private-key-passphrase` is not forwarded (the `ssh` client reads the passphrase
//!   from its own agent/tty).
//! - `repo-sftp-public-key-file` is recorded but not forwarded (only libssh2 needs both halves).
//! - Host-key `fingerprint` checking runs `ssh-keygen` against a temporary known-hosts file rather
//!   than libssh2's in-process known-host lookup.
//! - `repo-sftp-known-host` list values are not yet resolved by crate-config (the list accessor is a
//!   stub), so an empty list falls back to the `ssh` default known-hosts files, as upstream does for
//!   an empty option.

pub mod helper;
pub mod protocol;
pub mod read;
pub mod session;
pub mod storage;
pub mod write;

pub use helper::storage_sftp_helper;
pub use read::{SftpRead, storage_read_sftp_new};
pub use session::{HostKeyCheckType, HostKeyHashType, SftpIo, SftpParam, SftpSession};
pub use storage::{STORAGE_SFTP_TYPE, SftpNewParam, SftpStorage, storage_sftp_new};
pub use write::{SftpWrite, SftpWriteParam, storage_write_sftp_new};

/// Temporary file extension for atomic writes (`STORAGE_FILE_TEMP_EXT`).
pub(crate) use crate::write::STORAGE_FILE_TEMP_EXT;

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::storage::Storage;

    use super::protocol::{
        ATTR_ACMODTIME, ATTR_PERMISSIONS, ATTR_SIZE, FX_FAILURE, FX_NO_SUCH_FILE, FX_OK, FXP_CLOSE,
        FXP_HANDLE, FXP_INIT, FXP_OPEN, FXP_READ, FXP_STATUS, FXP_VERSION, Writer,
    };
    use super::session::{SFTP_VERSION, SftpSession};
    use super::storage::{SftpNewParam, SftpStorage, storage_sftp_new};
    use super::{HostKeyCheckType, HostKeyHashType};

    /// One recorded request `(type, body)`.
    type Requests = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;

    /// A scripted SFTP server over one end of a socket pair.
    struct Stub {
        requests: Requests,
        join: Option<JoinHandle<()>>,
    }

    impl Stub {
        /// Start a server that records every request and answers with `handler`.
        fn start<F>(server: UnixStream, handler: F) -> Self
        where
            F: Fn(u8, &[u8]) -> Vec<u8> + Send + 'static,
        {
            let requests: Requests = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&requests);
            let join = thread::spawn(move || {
                let mut server = server;
                loop {
                    let mut len_buf = [0u8; 4];
                    if read_full(&mut server, &mut len_buf).is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut packet = vec![0u8; len];
                    if read_full(&mut server, &mut packet).is_err() {
                        break;
                    }
                    let typ = packet[0];
                    let body = packet[1..].to_vec();
                    recorded.lock().unwrap().push((typ, body.clone()));
                    let response = handler(typ, &body);
                    if server.write_all(&response).is_err() {
                        break;
                    }
                }
            });
            Stub {
                requests,
                join: Some(join),
            }
        }

        fn requests(&self) -> Vec<(u8, Vec<u8>)> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for Stub {
        fn drop(&mut self) {
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            filled += n;
        }
        Ok(())
    }

    /// Wrap a packet payload (type + body) with its length prefix.
    fn packet(typ: u8, body: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + body.len());
        out.extend_from_slice(&((1 + body.len()) as u32).to_be_bytes());
        out.push(typ);
        out.extend_from_slice(&body);
        out
    }

    fn version_packet(version: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(version);
        w.u32(0);
        packet(FXP_VERSION, w.into_vec())
    }

    fn status_packet(id: u32, code: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(id);
        w.u32(code);
        w.string(b"");
        w.string(b"");
        packet(FXP_STATUS, w.into_vec())
    }

    fn handle_packet(id: u32, handle: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(id);
        w.string(handle);
        packet(FXP_HANDLE, w.into_vec())
    }

    fn data_packet(id: u32, data: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(id);
        w.string(data);
        packet(super::protocol::FXP_DATA, w.into_vec())
    }

    /// Request id is the first 4 body bytes for every packet except INIT.
    fn request_id(body: &[u8]) -> u32 {
        u32::from_be_bytes([body[0], body[1], body[2], body[3]])
    }

    fn connect_client(client: UnixStream) -> SftpSession {
        SftpSession::from_io(Box::new(client)).expect("handshake")
    }

    #[test]
    fn handshake_sends_init_and_reads_version() {
        let (client, server) = UnixStream::pair().unwrap();
        let stub = Stub::start(server, |_typ, _body| version_packet(3));

        let session = connect_client(client);
        assert_eq!(session.version(), 3);

        let requests = stub.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, FXP_INIT);
        // INIT body is the version, and the packet on the wire is length=5, type=1, version=3.
        assert_eq!(requests[0].1, SFTP_VERSION.to_be_bytes().to_vec());
    }

    #[test]
    fn version_below_three_is_rejected() {
        let (client, server) = UnixStream::pair().unwrap();
        let _stub = Stub::start(server, |_typ, _body| version_packet(2));

        let err = SftpSession::from_io(Box::new(client)).unwrap_err();
        assert_eq!(err.name(), "service");
        assert_eq!(
            err.message(),
            "sftp protocol version [2] is not supported (version 3 or greater required)"
        );
    }

    #[test]
    fn open_read_round_trip_sends_init_open_read_close() {
        let (client, server) = UnixStream::pair().unwrap();
        let stub = Stub::start(server, |typ, body| match typ {
            FXP_INIT => version_packet(3),
            FXP_OPEN => handle_packet(request_id(body), b"h1"),
            FXP_READ => data_packet(request_id(body), b"hello"),
            FXP_CLOSE => status_packet(request_id(body), FX_OK),
            other => panic!("unexpected request type {other}"),
        });

        let session = connect_client(client);
        let storage = SftpStorage::from_session(session, "/repo", true);
        let bytes = storage.open_read("f", 0, None).unwrap();
        assert_eq!(bytes, b"hello");

        let requests = stub.requests();
        assert_eq!(
            requests.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            vec![FXP_INIT, FXP_OPEN, FXP_READ, FXP_CLOSE]
        );

        // OPEN body: string name, u32 flags, attrs. "f" resolved against /repo.
        let open_body = &requests[1].1;
        let mut r = super::protocol::Reader::new(&open_body[4..]);
        assert_eq!(r.string().unwrap(), b"/repo/f".to_vec());
        assert_eq!(r.u32().unwrap(), super::protocol::FXF_READ);
        let attrs = super::protocol::Attrs::read(&mut r).unwrap();
        assert_eq!(attrs.flags, 0);
    }

    #[test]
    fn missing_file_open_read_reports_missing() {
        let (client, server) = UnixStream::pair().unwrap();
        let stub = Stub::start(server, |typ, body| match typ {
            FXP_INIT => version_packet(3),
            FXP_OPEN => status_packet(request_id(body), FX_NO_SUCH_FILE),
            other => panic!("unexpected request type {other}"),
        });

        let session = connect_client(client);
        let storage = SftpStorage::from_session(session, "/repo", true);
        let err = storage.open_read("missing", 0, None).unwrap_err();
        assert_eq!(err.name(), "file-missing");
        assert_eq!(
            err.message(),
            "unable to open missing file 'missing' for read"
        );

        // Only INIT and OPEN were sent; the reader never sees data.
        assert_eq!(
            stub.requests().iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            vec![FXP_INIT, FXP_OPEN]
        );
    }

    #[test]
    fn write_attributes_and_refused_close() {
        let (client, server) = UnixStream::pair().unwrap();
        let stub = Stub::start(server, |typ, body| match typ {
            FXP_INIT => version_packet(3),
            FXP_OPEN => handle_packet(request_id(body), b"w1"),
            super::protocol::FXP_WRITE => status_packet(request_id(body), FX_OK),
            super::protocol::FXP_EXTENDED => status_packet(request_id(body), FX_OK),
            FXP_CLOSE => status_packet(request_id(body), FX_FAILURE),
            other => panic!("unexpected request type {other}"),
        });

        let session = connect_client(client);
        let storage = SftpStorage::from_session(session, "/repo", true);
        let opts = crate::storage::write_options_default();
        // Atomic write would add a rename; disable it so the script stays simple.
        let opts = crate::storage::WriteOptions {
            atomic: false,
            ..opts
        };
        let err = storage.write_file("w", b"data", &opts).unwrap_err();
        assert_eq!(err.name(), "file-close");
        assert!(err.message().contains("unable to close file"));

        // The OPEN request carries the file mode as permissions (default 0640).
        let requests = stub.requests();
        let open_body = &requests[1].1;
        let mut r = super::protocol::Reader::new(&open_body[4..]);
        assert_eq!(r.string().unwrap(), b"/repo/w".to_vec());
        assert_eq!(
            r.u32().unwrap(),
            super::protocol::FXF_CREAT | super::protocol::FXF_WRITE | super::protocol::FXF_TRUNC
        );
        let attrs = super::protocol::Attrs::read(&mut r).unwrap();
        assert_eq!(attrs.flags, ATTR_PERMISSIONS);
        assert_eq!(attrs.permissions, 0o640);
    }

    #[test]
    fn read_does_not_deliver_past_eof() {
        let (client, server) = UnixStream::pair().unwrap();
        let reads = Arc::new(Mutex::new(0u32));
        let reads_clone = Arc::clone(&reads);
        let stub = Stub::start(server, move |typ, body| match typ {
            FXP_INIT => version_packet(3),
            FXP_OPEN => handle_packet(request_id(body), b"h1"),
            FXP_READ => {
                let mut n = reads_clone.lock().unwrap();
                *n += 1;
                if *n == 1 {
                    data_packet(request_id(body), b"abc")
                } else {
                    // A real server would never be asked again after a short read; return EOF.
                    status_packet(request_id(body), super::protocol::FX_EOF)
                }
            }
            FXP_CLOSE => status_packet(request_id(body), FX_OK),
            other => panic!("unexpected request type {other}"),
        });

        let session = connect_client(client);
        let storage = SftpStorage::from_session(session, "/repo", true);
        let bytes = storage.open_read("f", 0, None).unwrap();
        assert_eq!(bytes, b"abc");

        // The short data read marks EOF, so only one READ request is sent.
        let read_count = stub
            .requests()
            .iter()
            .filter(|(t, _)| *t == FXP_READ)
            .count();
        assert_eq!(read_count, 1);
    }

    /// All the flags/attr constants are exercised so the codec tests cannot silently rot.
    #[test]
    fn attr_flags_are_stable() {
        assert_eq!(ATTR_SIZE | ATTR_PERMISSIONS | ATTR_ACMODTIME, 0x0000_000D);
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

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pgbr-sftp-test-{}-{name}", nanos))
    }

    #[test]
    fn ssh_spawn_failure_is_reported() {
        let err = storage_sftp_new(SftpNewParam {
            path: "/repo".to_string(),
            host: "localhost".to_string(),
            port: 22,
            user: "u".to_string(),
            timeout_ms: 1000,
            key_priv: "/key".to_string(),
            host_key_hash_type: HostKeyHashType::Sha1,
            cmd_ssh: "/nonexistent/pgbr-ssh-xyz".to_string(),
            write: false,
            mode_file: 0,
            mode_path: 0,
            key_pub: None,
            key_passphrase: None,
            host_key_check_type: HostKeyCheckType::Strict,
            host_fingerprint: None,
            known_hosts: Vec::new(),
        })
        .unwrap_err();
        assert_eq!(err.name(), "service");
        assert!(err.message().starts_with("unable to execute ssh"));
    }

    #[test]
    fn child_is_reaped_after_failed_handshake() {
        let pid_file = temp_path("pid");
        let script = temp_path("ssh.sh");

        let script_body = format!(
            "#!/bin/sh\necho $$ > {}\nprintf '\\000\\000\\000\\005\\002\\000\\000\\000\\002'\nsleep 30\n",
            pid_file.display()
        );
        std::fs::write(&script, script_body).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).unwrap();
        }

        let err = storage_sftp_new(SftpNewParam {
            path: "/repo".to_string(),
            host: "localhost".to_string(),
            port: 22,
            user: "u".to_string(),
            timeout_ms: 1000,
            key_priv: "/key".to_string(),
            host_key_hash_type: HostKeyHashType::Sha1,
            cmd_ssh: script.to_string_lossy().into_owned(),
            write: false,
            mode_file: 0,
            mode_path: 0,
            key_pub: None,
            key_passphrase: None,
            host_key_check_type: HostKeyCheckType::Strict,
            host_fingerprint: None,
            known_hosts: Vec::new(),
        })
        .unwrap_err();
        assert_eq!(err.name(), "service");

        let pid_text = std::fs::read_to_string(&pid_file).expect("child wrote pid");
        let pid: i32 = pid_text.trim().parse().expect("pid");
        // The child was killed and reaped, so /proc/<pid> no longer exists.
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "child {pid} survived a failed handshake"
        );

        let _ = std::fs::remove_file(&script);
        let _ = std::fs::remove_file(&pid_file);
    }
}
