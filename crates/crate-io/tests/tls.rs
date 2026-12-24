//! TLS transport integration tests.
//!
//! The tests generate their own certificate material (a CA, a server leaf and a client leaf, plus a
//! second CA for the wrong-CA case and an expired leaf) so no key material is committed. They then
//! run a real handshake over loopback in both directions, and the failure paths each assert
//! upstream's message.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};

use crate_error::error_type;
use crate_error::name::CRYPTO;
use crate_io::socket::client::{IoClient, sck_client_new};
use crate_io::socket::server::{IoServer, SocketServer, sck_server_new};
use crate_io::tls::client::{TlsClientNewParam, tls_client_new};
use crate_io::tls::common::{
    tls_asn1_to_buf, tls_asn1_to_str, tls_cert_common_name, tls_cert_key_load,
    tls_cert_name_verify, tls_context, tls_init,
};
use crate_io::tls::server::{TlsServer, tls_server_new};

/// A generated certificate and its matching private key.
struct TestCert {
    cert: X509,
    key: PKey<Private>,
}

impl TestCert {
    /// A self-signed CA certificate with `basicConstraints CA:TRUE`.
    fn ca(common_name: &str) -> Self {
        let key = PKey::from_rsa(Rsa::generate(2048).expect("rsa")).expect("pkey");

        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", common_name).expect("cn");
        let name = name.build();

        let mut builder = X509::builder().expect("x509");
        builder.set_version(2).expect("version");
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(1).expect("bignum")).expect("serial");
        builder.set_serial_number(&serial).expect("serial");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder.set_pubkey(&key).expect("pubkey");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
            .expect("not before");
        builder
            .set_not_after(&Asn1Time::days_from_now(3650).expect("not after"))
            .expect("not after");
        builder
            .append_extension(BasicConstraints::new().critical().ca().build().expect("ca"))
            .expect("append ca");
        builder.sign(&key, MessageDigest::sha256()).expect("sign");

        TestCert {
            cert: builder.build(),
            key,
        }
    }

    /// A leaf certificate signed by `ca`, with the given DNS and IP subject alternative names. A
    /// negative `validity_days` creates an already-expired certificate.
    fn leaf(
        ca: &TestCert,
        common_name: &str,
        dns: Option<&str>,
        ip: Option<&str>,
        validity_days: i64,
    ) -> Self {
        let key = PKey::from_rsa(Rsa::generate(2048).expect("rsa")).expect("pkey");

        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", common_name).expect("cn");
        let name = name.build();

        let mut builder = X509::builder().expect("x509");
        builder.set_version(2).expect("version");
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(2).expect("bignum")).expect("serial");
        builder.set_serial_number(&serial).expect("serial");
        builder.set_subject_name(&name).expect("subject");
        builder
            .set_issuer_name(ca.cert.subject_name())
            .expect("issuer");
        builder.set_pubkey(&key).expect("pubkey");

        if validity_days >= 0 {
            builder
                .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
                .expect("not before");
            builder
                .set_not_after(&Asn1Time::days_from_now(validity_days as u32).expect("not after"))
                .expect("not after");
        } else {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs() as i64;
            builder
                .set_not_before(&Asn1Time::from_unix(now - 3 * 86_400).expect("not before"))
                .expect("not before");
            builder
                .set_not_after(&Asn1Time::from_unix(now - 86_400).expect("not after"))
                .expect("not after");
        }

        builder
            .append_extension(BasicConstraints::new().build().expect("bc"))
            .expect("append bc");

        let mut san = SubjectAlternativeName::new();
        if let Some(dns) = dns {
            san.dns(dns);
        }
        if let Some(ip) = ip {
            san.ip(ip);
        }
        let san = san
            .build(&builder.x509v3_context(Some(&ca.cert), None))
            .expect("san ext");
        builder.append_extension(san).expect("append san");

        builder
            .sign(&ca.key, MessageDigest::sha256())
            .expect("sign");

        TestCert {
            cert: builder.build(),
            key,
        }
    }

    fn cert_pem(&self) -> Vec<u8> {
        self.cert.to_pem().expect("cert pem")
    }

    fn key_pem(&self) -> Vec<u8> {
        self.key.private_key_to_pem_pkcs8().expect("key pem")
    }
}

/// A fresh per-test directory under the system temp directory.
fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pgbr-tls-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    dir
}

/// Write a file with an explicit mode.
fn write_file(dir: &Path, name: &str, contents: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    path
}

/// Write a key pair (certificate public, key 0600) and return both paths.
fn write_pair(dir: &Path, cert: &TestCert) -> (PathBuf, PathBuf) {
    let cert_path = write_file(dir, &format!("{}.crt", unique()), &cert.cert_pem(), 0o600);
    let key_path = write_file(dir, &format!("{}.key", unique()), &cert.key_pem(), 0o600);
    (cert_path, key_path)
}

/// A process-unique suffix so parallel tests in one directory do not collide.
fn unique() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!("{}", COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// Bind and release an ephemeral port so the caller can bind it.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local addr").port()
}

/// The certificate fixture shared by the tests.
struct Fixture {
    dir: PathBuf,
    ca: (PathBuf, PathBuf),
    server: (PathBuf, PathBuf),
    client: (PathBuf, PathBuf),
    bogus_ca: PathBuf,
    server_bogus: (PathBuf, PathBuf),
    server_expired: (PathBuf, PathBuf),
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = test_dir(name);

        let ca = TestCert::ca("test-ca");
        let server = TestCert::leaf(&ca, "127.0.0.1", Some("localhost"), Some("127.0.0.1"), 3650);
        let client = TestCert::leaf(&ca, "pgbackrest-client", None, None, 3650);

        let bogus_ca_cert = TestCert::ca("bogus-ca");
        let server_bogus = TestCert::leaf(
            &bogus_ca_cert,
            "127.0.0.1",
            Some("localhost"),
            Some("127.0.0.1"),
            3650,
        );
        let server_expired =
            TestCert::leaf(&ca, "127.0.0.1", Some("localhost"), Some("127.0.0.1"), -1);

        // The CA files are readable; the keys are 0600.
        let ca_path = dir.join("ca.crt");
        std::fs::write(&ca_path, ca.cert_pem()).expect("write ca");
        let ca_key_path = write_file(&dir, "ca.key", &ca.key_pem(), 0o600);

        let bogus_ca_path = dir.join("bogus-ca.crt");
        std::fs::write(&bogus_ca_path, bogus_ca_cert.cert_pem()).expect("write bogus ca");

        let server_pair = write_pair(&dir, &server);
        let client_pair = write_pair(&dir, &client);
        let server_bogus_pair = write_pair(&dir, &server_bogus);
        let server_expired_pair = write_pair(&dir, &server_expired);

        Fixture {
            dir,
            ca: (ca_path, ca_key_path),
            server: server_pair,
            client: client_pair,
            bogus_ca: bogus_ca_path,
            server_bogus: server_bogus_pair,
            server_expired: server_expired_pair,
        }
    }

    fn ca_file(&self) -> String {
        self.ca.0.display().to_string()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Spawn a server that accepts one connection and completes the handshake, ignoring errors (used
/// by the negative tests where the client aborts).
fn spawn_server(server: SocketServer, tls_server: TlsServer) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut server = server;
        let mut tls_server = tls_server;

        if let Ok(socket_session) = server.accept_session() {
            let _ = tls_server.accept(Some(Box::new(socket_session)));
        }
    })
}

#[test]
fn common_helpers_match_upstream() {
    // Missing entries.
    assert_eq!(
        tls_asn1_to_str(None).unwrap_err().message(),
        "TLS certificate name entry is missing"
    );
    assert_eq!(
        tls_asn1_to_buf(None).unwrap_err().message(),
        "TLS certificate name entry is missing"
    );

    // Interior NULs survive the conversion and are rejected by the name check.
    let converted = tls_asn1_to_str(Some(b"ab\0cd")).expect("convert");
    assert_eq!(converted.as_bytes(), b"ab\0cd");

    assert!(tls_cert_name_verify("host").is_ok());
    let error = tls_cert_name_verify("ab\0cd").unwrap_err();
    assert_eq!(error.error_type(), error_type(CRYPTO));
    assert_eq!(
        error.message(),
        "TLS certificate name contains embedded null"
    );

    // The common name comes from the certificate.
    let ca = TestCert::ca("common-name-ca");
    let leaf = TestCert::leaf(&ca, "cn.example.com", None, None, 1);
    assert_eq!(
        tls_cert_common_name(&leaf.cert).expect("cn"),
        "cn.example.com"
    );
}

#[test]
fn context_minimum_version_follows_tls_init() {
    // No configured minimum and no verify leaves the OpenSSL default (none).
    let mut context = tls_context(false).expect("context");
    assert_eq!(context.min_proto_version(), None);

    // Verify with the default 1.2 minimum sets TLS 1.2.
    tls_init(None, None, "1.2");
    let mut context = tls_context(true).expect("context");
    assert_eq!(
        context.min_proto_version(),
        Some(openssl::ssl::SslVersion::TLS1_2)
    );

    // The minimum is raised to 1.3 when configured.
    tls_init(None, None, "1.3");
    let mut context = tls_context(true).expect("context");
    assert_eq!(
        context.min_proto_version(),
        Some(openssl::ssl::SslVersion::TLS1_3)
    );

    // The option is ignored when verification is disabled.
    let mut context = tls_context(false).expect("context");
    assert_eq!(context.min_proto_version(), None);

    // Restore the default so other tests are unaffected.
    tls_init(None, None, "1.2");
}

#[test]
fn cert_key_load_reports_missing_cert_and_mismatch() {
    let fixture = Fixture::new("cert-key-load");

    // A malformed certificate.
    let mut context = tls_context(true).expect("context");
    let bad_cert = write_file(&fixture.dir, "bad.crt", b"not a certificate", 0o600);
    let error = tls_cert_key_load(
        &mut context,
        Some(&bad_cert.display().to_string()),
        Some(&fixture.client.1.display().to_string()),
    )
    .unwrap_err();
    assert_eq!(error.error_type(), error_type(CRYPTO));
    assert!(
        error.message().starts_with(&format!(
            "unable to load cert file '{}': [",
            bad_cert.display()
        )),
        "unexpected message: {}",
        error.message()
    );

    // A certificate and key that do not match.
    let mut context = tls_context(true).expect("context");
    let error = tls_cert_key_load(
        &mut context,
        Some(&fixture.server.0.display().to_string()),
        Some(&fixture.client.1.display().to_string()),
    )
    .unwrap_err();
    assert_eq!(error.error_type(), error_type(CRYPTO));
    assert!(
        error.message().starts_with(&format!(
            "unable to load key file '{}': [",
            fixture.client.1.display()
        )),
        "unexpected message: {}",
        error.message()
    );
    assert!(
        error.message().ends_with("key values mismatch"),
        "unexpected message: {}",
        error.message()
    );
}

#[test]
fn cert_key_load_rejects_unsafe_key_permissions() {
    let fixture = Fixture::new("key-perms");

    let key = write_file(
        &fixture.dir,
        "bad-perm.key",
        &std::fs::read(&fixture.client.1).expect("read client key"),
        0o640,
    );

    let mut context = tls_context(true).expect("context");
    let error = tls_cert_key_load(
        &mut context,
        Some(&fixture.client.0.display().to_string()),
        Some(&key.display().to_string()),
    )
    .unwrap_err();

    assert_eq!(error.error_type(), error_type(crate_error::name::FILE_READ));
    let user = current_user_name();
    assert_eq!(
        error.message(),
        format!(
            "key file '{}' has group or other permissions\n\
             HINT: file must have permissions u=rw (0600) or less if owned by the '{user}' user\n\
             HINT: file must have permissions u=rw, g=r (0640) or less if owned by root\n",
            key.display()
        )
    );
}

/// The user name of the current process, matching the tls common implementation.
fn current_user_name() -> String {
    let uid = {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        status
            .lines()
            .find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|value| value.parse::<u32>().ok())
            })
            .unwrap_or(0)
    };

    for line in std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
    {
        let mut fields = line.split(':');
        let name = fields.next();
        let _password = fields.next();
        if let (Some(name), Some(id)) = (name, fields.next()) {
            if id.parse::<u32>().ok() == Some(uid) {
                return name.to_string();
            }
        }
    }

    std::env::var("USER").unwrap_or_default()
}

#[test]
fn handshake_with_client_certificate_authenticates() {
    let fixture = Fixture::new("handshake-auth");
    let port = free_port();

    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        Some(&fixture.ca_file()),
        &fixture.server.1.display().to_string(),
        &fixture.server.0.display().to_string(),
        5000,
    )
    .expect("tls server");

    let (tx, rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        let mut server = server;
        let mut tls_server = tls_server;

        let socket_session = server.accept_session().expect("accept socket");
        let mut session = tls_server
            .accept(Some(Box::new(socket_session)))
            .expect("tls accept")
            .expect("session");

        tx.send((
            session.authenticated(),
            session.peer_name().map(str::to_string),
        ))
        .expect("send");

        let request = session.io_read(false).read_line(true).expect("server read");
        assert_eq!(request, "hello from client");
        session
            .io_write()
            .write_str_line("hello from server")
            .expect("server write");
        session.io_write().flush().expect("server flush");
        session.close();
    });

    let mut client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "127.0.0.1",
        5000,
        5000,
        true,
        TlsClientNewParam {
            ca_file: Some(fixture.ca_file()),
            cert_file: Some(fixture.client.0.display().to_string()),
            key_file: Some(fixture.client.1.display().to_string()),
            ..Default::default()
        },
    )
    .expect("client");

    let mut session = client.open().expect("client open");
    session
        .io_write()
        .write_str_line("hello from client")
        .expect("client write");
    session.io_write().flush().expect("client flush");

    assert_eq!(
        session.io_read(false).read_line(true).expect("client read"),
        "hello from server"
    );

    let (authenticated, peer_name) = rx.recv().expect("recv");
    assert!(
        authenticated,
        "client certificate authenticates the session"
    );
    assert_eq!(peer_name.as_deref(), Some("pgbackrest-client"));

    session.close();
    handle.join().expect("server thread");
}

#[test]
fn handshake_without_client_certificate_is_unauthenticated() {
    let fixture = Fixture::new("handshake-no-auth");
    let port = free_port();

    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        Some(&fixture.ca_file()),
        &fixture.server.1.display().to_string(),
        &fixture.server.0.display().to_string(),
        5000,
    )
    .expect("tls server");

    let (tx, rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        let mut server = server;
        let mut tls_server = tls_server;

        let socket_session = server.accept_session().expect("accept socket");
        let mut session = tls_server
            .accept(Some(Box::new(socket_session)))
            .expect("tls accept")
            .expect("session");

        tx.send((
            session.authenticated(),
            session.peer_name().map(str::to_string),
        ))
        .expect("send");

        let request = session.io_read(false).read_line(true).expect("server read");
        assert_eq!(request, "ping");
        session
            .io_write()
            .write_str_line("pong")
            .expect("server write");
        session.io_write().flush().expect("server flush");
        session.close();
    });

    let mut client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "127.0.0.1",
        5000,
        5000,
        true,
        TlsClientNewParam {
            ca_file: Some(fixture.ca_file()),
            ..Default::default()
        },
    )
    .expect("client");

    let mut session = client.open().expect("client open");
    session
        .io_write()
        .write_str_line("ping")
        .expect("client write");
    session.io_write().flush().expect("client flush");
    assert_eq!(
        session.io_read(false).read_line(true).expect("client read"),
        "pong"
    );

    let (authenticated, peer_name) = rx.recv().expect("recv");
    assert!(
        !authenticated,
        "no client certificate means no authentication"
    );
    assert_eq!(peer_name, None);

    session.close();
    handle.join().expect("server thread");
}

#[test]
fn untrusted_server_never_connects_when_verify_enabled() {
    let fixture = Fixture::new("untrusted");
    let port = free_port();

    // Trust the bogus CA; the server certificate is signed by the real CA.
    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        None,
        &fixture.server.1.display().to_string(),
        &fixture.server.0.display().to_string(),
        5000,
    )
    .expect("tls server");
    let handle = spawn_server(server, tls_server);

    let mut client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "127.0.0.1",
        5000,
        5000,
        true,
        TlsClientNewParam {
            ca_file: Some(fixture.bogus_ca.display().to_string()),
            ..Default::default()
        },
    )
    .expect("client");

    let error = client
        .open()
        .err()
        .expect("untrusted server must be rejected");
    assert_eq!(error.error_type(), error_type(CRYPTO));
    assert!(
        error
            .message()
            .starts_with("unable to verify certificate presented by '127.0.0.1:"),
        "unexpected message: {}",
        error.message()
    );

    handle.join().expect("server thread");
}

#[test]
fn wrong_ca_reports_upstream_message() {
    let fixture = Fixture::new("wrong-ca");
    let port = free_port();

    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        None,
        &fixture.server_bogus.1.display().to_string(),
        &fixture.server_bogus.0.display().to_string(),
        5000,
    )
    .expect("tls server");
    let handle = spawn_server(server, tls_server);

    let mut client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "127.0.0.1",
        5000,
        5000,
        true,
        TlsClientNewParam {
            ca_file: Some(fixture.ca_file()),
            ..Default::default()
        },
    )
    .expect("client");

    let error = client.open().err().expect("wrong CA must be rejected");
    assert_eq!(
        error.message(),
        format!(
            "unable to verify certificate presented by '127.0.0.1:{port}': [20] unable to get local issuer certificate"
        )
    );

    handle.join().expect("server thread");
}

#[test]
fn expired_certificate_reports_upstream_message() {
    let fixture = Fixture::new("expired");
    let port = free_port();

    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        None,
        &fixture.server_expired.1.display().to_string(),
        &fixture.server_expired.0.display().to_string(),
        5000,
    )
    .expect("tls server");
    let handle = spawn_server(server, tls_server);

    let mut client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "127.0.0.1",
        5000,
        5000,
        true,
        TlsClientNewParam {
            ca_file: Some(fixture.ca_file()),
            ..Default::default()
        },
    )
    .expect("client");

    let error = client
        .open()
        .err()
        .expect("expired certificate must be rejected");
    assert_eq!(
        error.message(),
        format!(
            "unable to verify certificate presented by '127.0.0.1:{port}': [10] certificate has expired"
        )
    );

    handle.join().expect("server thread");
}

#[test]
fn hostname_mismatch_reports_upstream_message() {
    let fixture = Fixture::new("hostname");
    let port = free_port();

    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        None,
        &fixture.server.1.display().to_string(),
        &fixture.server.0.display().to_string(),
        5000,
    )
    .expect("tls server");
    let handle = spawn_server(server, tls_server);

    let mut client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "mismatch.example.com",
        5000,
        5000,
        true,
        TlsClientNewParam {
            ca_file: Some(fixture.ca_file()),
            ..Default::default()
        },
    )
    .expect("client");

    let error = client
        .open()
        .err()
        .expect("hostname mismatch must be rejected");
    assert_eq!(
        error.message(),
        "unable to find hostname 'mismatch.example.com' in certificate common name or subject alternative names"
    );

    handle.join().expect("server thread");
}

#[test]
fn verify_disabled_connects_to_untrusted_server() {
    let fixture = Fixture::new("no-verify");
    let port = free_port();

    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        None,
        &fixture.server.1.display().to_string(),
        &fixture.server.0.display().to_string(),
        5000,
    )
    .expect("tls server");

    let handle = thread::spawn(move || {
        let mut server = server;
        let mut tls_server = tls_server;
        let socket_session = server.accept_session().expect("accept socket");
        let mut session = tls_server
            .accept(Some(Box::new(socket_session)))
            .expect("tls accept")
            .expect("session");
        let request = session.io_read(false).read_line(true).expect("server read");
        assert_eq!(request, "hello");
        session.io_write().write_str_line("world").expect("write");
        session.io_write().flush().expect("flush");
        session.close();
    });

    let mut client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "127.0.0.1",
        5000,
        5000,
        false,
        TlsClientNewParam::default(),
    )
    .expect("client");

    let mut session = client.open().expect("verify disabled connects");
    session.io_write().write_str_line("hello").expect("write");
    session.io_write().flush().expect("flush");
    assert_eq!(
        session.io_read(false).read_line(true).expect("read"),
        "world"
    );
    session.close();

    handle.join().expect("server thread");
}

#[test]
fn http_over_tls_exercises_the_session_wiring() {
    let fixture = Fixture::new("http-tls");
    let port = free_port();

    let server = sck_server_new("127.0.0.1", u32::from(port), 5000).expect("server");
    let tls_server = tls_server_new(
        "127.0.0.1",
        None,
        &fixture.server.1.display().to_string(),
        &fixture.server.0.display().to_string(),
        5000,
    )
    .expect("tls server");

    let handle = thread::spawn(move || {
        let mut server = server;
        let mut tls_server = tls_server;
        let socket_session = server.accept_session().expect("accept socket");
        let mut session = tls_server
            .accept(Some(Box::new(socket_session)))
            .expect("tls accept")
            .expect("session");

        // Read the HTTP request line by line up to the blank line that ends the headers.
        loop {
            let line = session.io_read(false).read_line(true).expect("server read");
            // ioReadLine keeps the CR, so the blank line between headers and body is "\r".
            if line.trim().is_empty() {
                break;
            }
        }

        session
            .io_write()
            .write_str("HTTP/1.1 200 OK\r\ncontent-length:5\r\n\r\nhello")
            .expect("write");
        session.io_write().flush().expect("flush");
        session.close();
    });

    let tls_client = tls_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        "127.0.0.1",
        5000,
        5000,
        false,
        TlsClientNewParam::default(),
    )
    .expect("client");

    let client = crate_io::http::client::http_client_new(Box::new(tls_client), 5000);

    let mut request = crate_io::http::request::http_request_new(
        &client,
        &crate_types::String::from_str("GET"),
        &crate_types::String::from_str("/"),
        None,
        None,
        None,
    )
    .expect("request");

    let mut response =
        crate_io::http::request::http_request_response(&mut request, true).expect("response");

    assert_eq!(
        crate_io::http::response::http_response_content(&mut response)
            .expect("content")
            .to_string_lossy(),
        "hello"
    );

    handle.join().expect("server thread");
}
