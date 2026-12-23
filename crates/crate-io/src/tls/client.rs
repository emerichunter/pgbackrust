//! TLS client, upstream `src/common/io/tls/client.c`.
//!
//! [`tls_client_new`] wraps an inner [`crate::socket::client::IoClient`] (normally the socket
//! client). Each [`TlsClient::open`] creates a new OpenSSL session, opens the inner connection,
//! performs the handshake and, when peer verification is enabled, checks the certificate chain and
//! the hostname.

use std::fmt;
use std::path::Path;

use openssl::ssl::{Ssl, SslContext, SslOptions};
use openssl::x509::{X509Ref, X509VerifyResult};

use crate::socket::client::IoClient;
use crate::socket::common::Wait;
use crate::socket::session::IoSession;
use crate::tls::common::{
    crypto_error, crypto_error_stack, tls_cert_common_name, tls_cert_key_load,
    tls_cert_name_verify, tls_context,
};
use crate::tls::session::{TlsSession, tls_session_new};

/// Optional client certificate parameters, upstream `TlsClientNewParam`.
#[derive(Debug, Default)]
pub struct TlsClientNewParam {
    /// CA file to verify the server certificate against, upstream `caFile`.
    pub ca_file: Option<String>,
    /// CA path to verify the server certificate against, upstream `caPath`.
    pub ca_path: Option<String>,
    /// Client certificate file, upstream `certFile`.
    pub cert_file: Option<String>,
    /// Client key file, upstream `keyFile`.
    pub key_file: Option<String>,
}

/// A TLS client over an inner IO client, upstream `TlsClient`.
pub struct TlsClient {
    /// Inner client, upstream `ioClient`.
    inner: Box<dyn IoClient>,
    /// Host to use for peer verification, upstream `host`.
    host: String,
    /// Timeout for connection retries, upstream `timeoutConnect`.
    timeout_connect: u64,
    /// Timeout passed to the session, upstream `timeoutSession`.
    timeout_session: u64,
    /// Should the peer (server) certificate be verified? upstream `verifyPeer`.
    verify_peer: bool,
    /// TLS context, upstream `context`.
    context: SslContext,
}

impl fmt::Debug for TlsClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsClient")
            .field("host", &self.host)
            .field("timeout_connect", &self.timeout_connect)
            .field("timeout_session", &self.timeout_session)
            .field("verify_peer", &self.verify_peer)
            .finish_non_exhaustive()
    }
}

impl TlsClient {
    /// Open a TLS session, upstream `tlsClientOpen()`.
    ///
    /// # Errors
    /// The inner client's connect error, the handshake's error, or a certificate/hostname
    /// verification error.
    fn open_tls(&mut self) -> crate::Result<TlsSession> {
        let mut wait = Wait::new(self.timeout_connect);

        let mut session = loop {
            let mut ssl = Ssl::new(&self.context)
                .map_err(|error| crypto_error_stack("unable to create TLS session", &error))?;
            ssl.set_hostname(&self.host)
                .map_err(|error| crypto_error_stack("unable to set TLS host name", &error))?;

            // Open the underlying session first since this is most likely to fail.
            let io_session = self.inner.open()?;

            match tls_session_new(ssl, io_session, self.timeout_session) {
                Ok(session) => break session,
                Err(error) => {
                    // Retry while the connect wait allows it.
                    if !wait.more() {
                        return Err(error);
                    }
                }
            }
        };

        // Authenticate TLS session.
        let authenticated = tls_client_auth(self, &session)?;
        session.set_authenticated(authenticated);

        Ok(session)
    }
}

impl IoClient for TlsClient {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn open(&mut self) -> crate::Result<Box<dyn IoSession>> {
        Ok(Box::new(self.open_tls()?))
    }
}

/// Build a TLS client, upstream `tlsClientNew()`.
///
/// # Errors
/// `CryptoError` when the context, trust store, or certificate/key cannot be configured.
pub fn tls_client_new(
    io_client: Box<dyn IoClient>,
    host: &str,
    timeout_connect: u64,
    timeout_session: u64,
    verify_peer: bool,
    params: TlsClientNewParam,
) -> crate::Result<TlsClient> {
    assert!(!host.is_empty(), "host must not be empty");

    let TlsClientNewParam {
        ca_file,
        ca_path,
        cert_file,
        key_file,
    } = params;

    let mut context = tls_context(verify_peer)?;

    // Enable safe compatibility options.
    context.set_options(SslOptions::ALL);

    // Set the location of CA certificates when the server certificate will be verified.
    if verify_peer {
        if ca_file.is_some() || ca_path.is_some() {
            context
                .load_verify_locations(
                    ca_file.as_deref().map(Path::new),
                    ca_path.as_deref().map(Path::new),
                )
                .map_err(|error| {
                    crypto_error_stack("unable to set user-defined CA certificate location", &error)
                })?;
        } else {
            context.set_default_verify_paths().map_err(|error| {
                crypto_error_stack("unable to set default CA certificate location", &error)
            })?;
        }
    }

    // Load certificate and key, if specified.
    tls_cert_key_load(&mut context, cert_file.as_deref(), key_file.as_deref())?;

    Ok(TlsClient {
        inner: io_client,
        host: host.to_string(),
        timeout_connect,
        timeout_session,
        verify_peer,
        context: context.build(),
    })
}

/// Authenticate the server, upstream `tlsClientAuth()`.
///
/// # Errors
/// `CryptoError` "unable to verify certificate presented by ..." when the chain is not trusted,
/// and "unable to find hostname ... in certificate common name or subject alternative names" when
/// the hostname is not in the certificate.
fn tls_client_auth(client: &TlsClient, session: &TlsSession) -> crate::Result<bool> {
    if client.verify_peer {
        // Verify that the chain of trust leads to a valid CA.
        let verify_result = session.verify_result();

        if verify_result != X509VerifyResult::OK {
            return Err(crypto_error(format!(
                "unable to verify certificate presented by '{}': [{}] {}",
                client.inner.name(),
                verify_result.as_raw(),
                verify_result.error_string()
            )));
        }

        // Verify that the hostname appears in the certificate.
        let certificate = session.peer_certificate();
        let name_result = tls_client_host_verify(&client.host, certificate.as_deref())?;

        if !name_result {
            return Err(crypto_error(format!(
                "unable to find hostname '{}' in certificate common name or subject alternative names",
                client.host
            )));
        }
    }

    Ok(true)
}

/// Verify that the server certificate matches the hostname, upstream `tlsClientHostVerify()`.
///
/// The subject alternative names are checked first; per RFC 2818/6125 the common name is used only
/// when no subject alternative name is present.
fn tls_client_host_verify(host: &str, certificate: Option<&X509Ref>) -> crate::Result<bool> {
    let certificate =
        certificate.ok_or_else(|| crypto_error("No certificate presented by the TLS server"))?;

    let mut result = false;
    let mut alt_name_found = false;

    if let Some(alt_names) = certificate.subject_alt_names() {
        for name in alt_names.iter() {
            alt_name_found = true;

            if let Some(dns_name) = name.dnsname() {
                result = tls_client_host_verify_name(host, dns_name)?;
            } else if let Some(address) = name.ipaddress() {
                result = tls_client_host_verify_ip_addr(host, address);
            }

            if result {
                break;
            }
        }
    }

    if !alt_name_found {
        result = tls_client_host_verify_name(host, &tls_cert_common_name(certificate)?)?;
    }

    Ok(result)
}

/// Check whether a certificate name matches the hostname, upstream `tlsClientHostVerifyName()`.
///
/// Matching is case-insensitive. A leading `*.` wildcard matches a single component (it does not
/// cross a `.`), and there is no more than one `*`.
fn tls_client_host_verify_name(host: &str, name: &str) -> crate::Result<bool> {
    // Check for NULs in the name.
    tls_cert_name_verify(name)?;

    let name_bytes = name.as_bytes();
    let host_bytes = host.as_bytes();
    let name_len = name_bytes.len();
    let host_len = host_bytes.len();

    // Try an exact match (always case-insensitive since DNS is).
    let exact = name.eq_ignore_ascii_case(host);

    // Else check if a wildcard certificate matches the hostname. Only a leading `*.` matches, it
    // does not cross a `.`, and there is at most one `*`.
    let wildcard = !exact
        && name_bytes.first() == Some(&b'*')
        && name_bytes.get(1) == Some(&b'.')
        && name_len > 2
        && name_len < host_len
        && host_bytes[host_len - name_len + 1..].eq_ignore_ascii_case(&name_bytes[1..])
        && host_bytes
            .iter()
            .position(|&byte| byte == b'.')
            .is_some_and(|index| index as i32 >= (host_len - name_len) as i32);

    Ok(exact || wildcard)
}

/// Check whether an IP address from the certificate matches the hostname, upstream
/// `tlsClientHostVerifyIPAddr()`.
///
/// The certificate bytes are in network order; the host string is parsed the same way. A host that
/// is not an IP address is a mismatch, not an error.
fn tls_client_host_verify_ip_addr(host: &str, address: &[u8]) -> bool {
    // IPv4
    if address.len() == 4 {
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return ip.octets().as_slice() == address;
        }
    }
    // Else IPv6
    else if address.len() == 16 {
        if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
            return ip.octets().as_slice() == address;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_error::error_type;
    use crate_error::name::CRYPTO;

    /// The vectors from upstream `tlsClientHostVerifyName()`: an exact match, the single-component
    /// wildcard rule (which must not cross a `.`), and rejection of malformed patterns.
    #[test]
    fn host_verify_name_matches_upstream_vectors() {
        assert!(
            !tls_client_host_verify_name("host", "**").unwrap(),
            "invalid pattern"
        );
        assert!(
            !tls_client_host_verify_name("host", "*.").unwrap(),
            "invalid pattern"
        );
        assert!(
            !tls_client_host_verify_name("a.bogus.host.com", "*.host.com").unwrap(),
            "wildcard must not cross a dot"
        );
        assert!(
            tls_client_host_verify_name("ab.host.com", "*.host.com").unwrap(),
            "wildcard matches a single component"
        );
        assert!(
            tls_client_host_verify_name("HOST.COM", "host.com").unwrap(),
            "exact match is case-insensitive"
        );
        assert!(
            tls_client_host_verify_name("127.0.0.1", "127.0.0.1").unwrap(),
            "exact IP match"
        );
    }

    #[test]
    fn host_verify_name_rejects_embedded_null() {
        let error = tls_client_host_verify_name("host", "ab\0cd").unwrap_err();

        assert_eq!(error.error_type(), error_type(CRYPTO));
        assert_eq!(
            error.message(),
            "TLS certificate name contains embedded null"
        );
    }

    /// The vectors from upstream `tlsClientHostVerifyIPAddr()`.
    #[test]
    fn host_verify_ip_matches_upstream_vectors() {
        assert!(
            !tls_client_host_verify_ip_addr("127.0.0.1", &[0x7f, 0, 0]),
            "invalid len"
        );
        assert!(
            !tls_client_host_verify_ip_addr("127.0.0.1", &[0x7f, 0, 0, 2]),
            "ipv4 no match"
        );
        assert!(
            tls_client_host_verify_ip_addr("127.0.0.1", &[0x7f, 0, 0, 1]),
            "ipv4 match"
        );

        let mut ipv6 = [0u8; 16];
        ipv6[15] = 2;
        assert!(
            !tls_client_host_verify_ip_addr("::1", &ipv6),
            "ipv6 no match"
        );

        let mut ipv6_loopback = [0u8; 16];
        ipv6_loopback[15] = 1;
        assert!(
            tls_client_host_verify_ip_addr("::1", &ipv6_loopback),
            "ipv6 match"
        );
    }
}
