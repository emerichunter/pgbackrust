//! TLS server, upstream `src/common/io/tls/server.c`.
//!
//! [`tls_server_new`] builds the server context from a certificate/key pair and an optional CA
//! file. [`TlsServer::accept`] wraps a session handed to it by the socket server, performs the
//! server-side handshake and, when a CA file is configured, records the client certificate's
//! common name as the peer name.

use std::fmt;
use std::path::Path;

use openssl::ssl::{Ssl, SslContext, SslOptions, SslSessionCacheMode, SslVerifyMode};
use openssl::x509::X509;

use crate::socket::server::IoServer;
use crate::socket::session::IoSession;
use crate::tls::common::{
    crypto_error, crypto_error_stack, tls_cert_common_name, tls_cert_key_load, tls_context,
};
use crate::tls::session::{TlsSession, tls_session_new};

/// The curve used to generate ephemeral Elliptic Curve DH keys, upstream `ECDH_CURVE`.
const ECDH_CURVE: &str = "prime256v1";

/// A TLS server, upstream `TlsServer`.
pub struct TlsServer {
    /// Host, upstream `host`.
    host: String,
    /// TLS context, upstream `context`.
    context: SslContext,
    /// Timeout for any i/o operation, upstream `timeout`.
    timeout: u64,
    /// Will the client certificate be verified? upstream `verifyPeer`.
    verify_peer: bool,
}

impl fmt::Debug for TlsServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsServer")
            .field("host", &self.host)
            .field("timeout", &self.timeout)
            .field("verify_peer", &self.verify_peer)
            .finish_non_exhaustive()
    }
}

impl IoServer for TlsServer {
    fn name(&self) -> &str {
        &self.host
    }

    fn accept(
        &mut self,
        session: Option<Box<dyn IoSession>>,
    ) -> crate::Result<Option<Box<dyn IoSession>>> {
        let io_session = session.expect("TLS server accept requires a socket session");

        // Open the TLS session.
        let ssl = Ssl::new(&self.context)
            .map_err(|error| crypto_error_stack("unable to create TLS session", &error))?;
        let mut tls_session = tls_session_new(ssl, io_session, self.timeout)?;

        // Authenticate the TLS session.
        tls_server_auth(self, &mut tls_session)?;

        Ok(Some(Box::new(tls_session)))
    }
}

/// Authenticate the client, upstream `tlsServerAuth()`.
///
/// When peer verification is enabled the client certificate authenticates the session; an invalid
/// certificate throws during the handshake. The peer name is the client certificate common name.
fn tls_server_auth(server: &TlsServer, session: &mut TlsSession) -> crate::Result<()> {
    if server.verify_peer {
        let client_cert = session.peer_certificate();
        session.set_authenticated(client_cert.is_some());

        if let Some(client_cert) = &client_cert {
            session.set_peer_name(tls_cert_common_name(client_cert)?);
        }
    }

    Ok(())
}

/// Build a TLS server, upstream `tlsServerNew()`.
///
/// # Errors
/// `CryptoError` when the context, certificate/key, CA file or client CA list cannot be configured.
pub fn tls_server_new(
    host: &str,
    ca_file: Option<&str>,
    key_file: &str,
    cert_file: &str,
    timeout: u64,
) -> crate::Result<TlsServer> {
    assert!(!host.is_empty(), "host must not be empty");
    assert!(!key_file.is_empty(), "key_file must not be empty");
    assert!(!cert_file.is_empty(), "cert_file must not be empty");

    let mut context = tls_context(true)?;

    // Set options: let the server pick the cipher order, disable renegotiation (TLS <= 1.2; TLS 1.3
    // has none) and disable session tickets.
    context.set_options(
        SslOptions::CIPHER_SERVER_PREFERENCE | SslOptions::NO_RENEGOTIATION | SslOptions::NO_TICKET,
    );

    // Disable session caching.
    context.set_session_cache_mode(SslSessionCacheMode::OFF);

    // Set the curve used to generate ephemeral Elliptic Curve DH keys. Upstream also calls
    // SSL_CTX_set_dh_auto(), which the crate does not expose; OpenSSL 3 selects automatic DH
    // parameters by default.
    context.set_groups_list(ECDH_CURVE).map_err(|error| {
        crypto_error_stack(&format!("unable to set ecdh curve {ECDH_CURVE}"), &error)
    })?;

    // Load the certificate and key.
    tls_cert_key_load(&mut context, Some(cert_file), Some(key_file))?;

    // If a CA store is specified then client certificates will be verified.
    let mut verify_peer = false;

    if let Some(ca_file) = ca_file {
        // Load the CA store.
        context
            .load_verify_locations(Some(Path::new(ca_file)), None)
            .map_err(|error| {
                crypto_error_stack(&format!("unable to load CA file '{ca_file}'"), &error)
            })?;

        // Send the list of root certs we trust to clients in CertificateRequests. Upstream builds
        // it with SSL_load_client_CA_file(); the port adds each CA certificate from the file.
        let ca_pem = std::fs::read(ca_file)
            .map_err(|_| crypto_error(format!("unable to generate CA list from '{ca_file}'")))?;
        let ca_certs = X509::stack_from_pem(&ca_pem).map_err(|error| {
            crypto_error_stack(
                &format!("unable to generate CA list from '{ca_file}'"),
                &error,
            )
        })?;

        for cert in &ca_certs {
            context.add_client_ca(cert).map_err(|error| {
                crypto_error_stack(
                    &format!("unable to generate CA list from '{ca_file}'"),
                    &error,
                )
            })?;
        }

        // Always ask for a client cert, but do not fail when none is presented.
        context.set_verify(SslVerifyMode::PEER | SslVerifyMode::CLIENT_ONCE);

        verify_peer = true;
    }

    Ok(TlsServer {
        host: host.to_string(),
        context: context.build(),
        timeout,
        verify_peer,
    })
}
