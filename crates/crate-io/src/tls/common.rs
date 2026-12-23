//! TLS common helpers, upstream `src/common/io/tls/common.c` and `common.h`.
//!
//! Holds the process-global cipher and minimum-version selection installed by [`tls_init`], the
//! context builder [`tls_context`], the certificate/key loader [`tls_cert_key_load`], and the
//! ASN.1/name helpers that feed the user-visible messages and log lines.

use std::sync::Mutex;

use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::ssl::{SslContextBuilder, SslMethod, SslOptions, SslVersion};
use openssl::x509::X509Ref;

use crate_types::Buffer;

use crate_error::error_type;
use crate_error::name;
use crate_error::{Error, Result};

/// The system-library code in a packed OpenSSL error (`ERR_LIB_SYS`).
const ERR_LIB_SYS: i32 = 2;

/// The minimum TLS version upstream applies when the OpenSSL config has none lower.
const TLS_MIN_VERSION_DEFAULT: TlsMinVersion = TlsMinVersion::Tls12;

/// TLS protocol versions upstream can select from `tls-min-version` (`TLS1_2_VERSION`/`TLS1_3_VERSION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsMinVersion {
    /// TLS 1.2, upstream `TLS1_2_VERSION`.
    Tls12,
    /// TLS 1.3, upstream `TLS1_3_VERSION`.
    Tls13,
}

impl TlsMinVersion {
    /// The effective minimum version, from upstream's `strEqZ(tlsMinVersion, "1.3")` test.
    fn parse(min_version: &str) -> Self {
        if min_version == "1.3" {
            TlsMinVersion::Tls13
        } else {
            TlsMinVersion::Tls12
        }
    }

    /// The numeric protocol version, used to compare against the OpenSSL config default.
    ///
    /// OpenSSL numbers the TLS versions sequentially (`TLS1_2 = 0x0303`, `TLS1_3 = 0x0304`), so a
    /// larger value is a higher minimum. `SSL3` (`0x0300`) and `TLS1` (`0x0301`) rank below 1.2 and
    /// therefore are raised.
    fn rank(self) -> i32 {
        match self {
            TlsMinVersion::Tls12 => 0x0303,
            TlsMinVersion::Tls13 => 0x0304,
        }
    }

    /// The `SslVersion` the context builder accepts.
    fn ssl_version(self) -> SslVersion {
        match self {
            TlsMinVersion::Tls12 => SslVersion::TLS1_2,
            TlsMinVersion::Tls13 => SslVersion::TLS1_3,
        }
    }
}

/// The process-global TLS selection upstream keeps in `tlsCommonLocal`.
#[derive(Debug)]
struct TlsCommonLocal {
    /// Allowed ciphers for TLSv1.2, upstream `tlsCipher12`.
    tls_cipher12: Option<String>,
    /// Allowed ciphers for TLSv1.3, upstream `tlsCipher13`.
    tls_cipher13: Option<String>,
    /// Minimum TLS version, upstream `tlsMinVersion`.
    tls_min_version: TlsMinVersion,
}

/// The process-global selection. Upstream uses a static struct; the port uses a mutex so the value
/// is well-defined under the thread-based parallelism in this workspace.
static TLS_COMMON: Mutex<TlsCommonLocal> = Mutex::new(TlsCommonLocal {
    tls_cipher12: None,
    tls_cipher13: None,
    tls_min_version: TLS_MIN_VERSION_DEFAULT,
});

/// Build a `CryptoError` from a message, upstream `THROW(CryptoError, ...)`.
pub(crate) fn crypto_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::CRYPTO), message)
}

/// Build a `FormatError` from a message.
fn format_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::FORMAT), message)
}

/// Build a `ServiceError` from a message, upstream `THROW(ServiceError, ...)`.
pub(crate) fn service_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::SERVICE), message)
}

/// Build a `ProtocolError` from a message, upstream `THROW(ProtocolError, ...)`.
pub(crate) fn protocol_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::PROTOCOL), message)
}

/// Build a `FileReadError` from a message.
fn file_read_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::FILE_READ), message)
}

/// The `strerror()` text for an errno without the Rust `" (os error n)"` suffix.
fn strerror(errno: i32) -> String {
    let text = std::io::Error::from_raw_os_error(errno).to_string();
    match text.rfind(" (os error ") {
        Some(index) => text[..index].to_string(),
        None => text,
    }
}

/// Build a `CryptoError` in upstream's `cryptoError()`/`cryptoErrorCode()` format.
///
/// Upstream takes the first code from the OpenSSL error queue and renders
/// `"<description>: [<code>] <reason>"`; a system-library error uses `strerror()` for the reason
/// because OpenSSL 3 returns no reason string for it, and a missing reason becomes
/// `"no details available"`.
pub(crate) fn crypto_error_stack(description: &str, stack: &ErrorStack) -> Error {
    let (code, reason) = match stack.errors().first() {
        Some(error) => {
            let reason = if error.library_code() == ERR_LIB_SYS {
                Some(strerror(error.reason_code()))
            } else {
                error.reason().map(str::to_string)
            };
            (error.code(), reason)
        }
        None => (0, None),
    };

    crypto_error(format!(
        "{}: [{}] {}",
        description,
        code,
        reason.as_deref().unwrap_or("no details available")
    ))
}

/// Convert an ASN.1 string value to a [`Buffer`], upstream `tlsAsn1ToBuf()`.
///
/// The C takes the `ASN1_STRING_get0_data()` bytes; the port takes the same bytes directly. A
/// missing entry (`NULL` in the C) throws `CryptoError`.
///
/// # Errors
/// `CryptoError` "TLS certificate name entry is missing" when `name_asn1` is `None`.
pub fn tls_asn1_to_buf(name_asn1: Option<&[u8]>) -> Result<Buffer> {
    let name_asn1 =
        name_asn1.ok_or_else(|| crypto_error("TLS certificate name entry is missing"))?;
    Ok(Buffer::from_bytes(name_asn1))
}

/// Convert an ASN.1 string value to a [`String`], upstream `tlsAsn1ToStr()`.
///
/// The C returns a byte string of the ASN.1 value with its explicit length; the port preserves
/// interior NUL bytes (they are what [`tls_cert_name_verify`] rejects).
///
/// # Errors
/// `CryptoError` "TLS certificate name entry is missing" when `name_asn1` is `None`.
pub fn tls_asn1_to_str(name_asn1: Option<&[u8]>) -> Result<String> {
    let name_asn1 =
        name_asn1.ok_or_else(|| crypto_error("TLS certificate name entry is missing"))?;
    Ok(String::from_utf8_lossy(name_asn1).into_owned())
}

/// Reject embedded NULs in a certificate name, upstream `tlsCertNameVerify()`.
///
/// Upstream compares `strlen(strZ(name))` with `strSize(name)`; a shorter C-string means an
/// interior NUL, which is rejected to prevent attacks like CVE-2009-4034.
///
/// # Errors
/// `CryptoError` "TLS certificate name contains embedded null".
pub fn tls_cert_name_verify(name: &str) -> Result<()> {
    if name.as_bytes().contains(&0) {
        return Err(crypto_error("TLS certificate name contains embedded null"));
    }

    Ok(())
}

/// Get the common name from a certificate, upstream `tlsCertCommonName()`.
///
/// # Errors
/// `FormatError` "subject name is missing" / "common name is missing", or the
/// [`tls_cert_name_verify`] error.
pub fn tls_cert_common_name(certificate: &X509Ref) -> Result<String> {
    let subject_name = certificate.subject_name();

    let entry = subject_name
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .ok_or_else(|| format_error("common name is missing"))?;

    let result = tls_asn1_to_str(Some(entry.data().as_slice()))?;

    // Check for NULs in the name
    tls_cert_name_verify(&result)?;

    Ok(result)
}

/// Load a certificate and key pair and check that they match, upstream `tlsCertKeyLoad()`.
///
/// Both files must be given together or not at all (upstream asserts this).
///
/// # Errors
/// `CryptoError` for a certificate or key that cannot be loaded or that do not match, and
/// `FileReadError` when the key file has unsafe ownership or permissions.
pub fn tls_cert_key_load(
    context: &mut SslContextBuilder,
    cert_file: Option<&str>,
    key_file: Option<&str>,
) -> Result<()> {
    assert!(
        (cert_file.is_none() && key_file.is_none()) || (cert_file.is_some() && key_file.is_some()),
        "cert_file and key_file must both be set or both unset"
    );

    let (Some(cert_file), Some(key_file)) = (cert_file, key_file) else {
        return Ok(());
    };

    // Load certificate. Upstream sets an empty-password callback before this; the crate does not
    // expose SSL_CTX_set_default_passwd_cb, so a password-protected key is left to OpenSSL's
    // default callback (see the crate docs).
    context
        .set_certificate_chain_file(cert_file)
        .map_err(|error| {
            crypto_error_stack(&format!("unable to load cert file '{cert_file}'"), &error)
        })?;

    // Check that the key has safe ownership and permissions.
    check_key_permissions(key_file)?;

    // Load key and verify that the key and cert go together.
    context
        .set_private_key_file(key_file, openssl::ssl::SslFiletype::PEM)
        .map_err(|error| {
            crypto_error_stack(&format!("unable to load key file '{key_file}'"), &error)
        })?;

    // Verify again that the cert and key go together.
    context.check_private_key().map_err(|error| {
        crypto_error_stack(
            &format!("cert '{cert_file}' and key '{key_file}' do not match"),
            &error,
        )
    })?;

    Ok(())
}

/// Reject a key file with unsafe ownership or group/other permissions.
///
/// Upstream stats the file with `followLink` and reports either the ownership error or the
/// three-line permission HINT that names the key options. The stats come from
/// [`std::fs::metadata`] and the current user id from `/proc/self/status`, which is the std-only
/// replacement for `getuid()`/`userName()` on Linux.
fn check_key_permissions(key_file: &str) -> Result<()> {
    // S_IRWXG | S_IRWXO, S_IWGRP | S_IXGRP | S_IRWXO
    const GROUP_OTHER: u32 = 0o070 | 0o007;
    const ROOT_FORBIDDEN: u32 = 0o020 | 0o010 | 0o007;

    let Ok(info) = std::fs::metadata(key_file) else {
        // Upstream ignores a missing file here; the key load then reports the real error.
        return Ok(());
    };

    use std::os::unix::fs::MetadataExt;

    let user_id = current_user_id();
    let user_name = current_user_name(user_id);
    let file_user_id = info.uid();
    let mode = info.mode();

    if file_user_id != user_id && file_user_id != 0 {
        return Err(file_read_error(format!(
            "key file '{key_file}' must be owned by the '{user_name}' user or root"
        )));
    }

    if (file_user_id == user_id && mode & GROUP_OTHER != 0)
        || (file_user_id == 0 && mode & ROOT_FORBIDDEN != 0)
    {
        return Err(file_read_error(format!(
            "key file '{key_file}' has group or other permissions\n\
             HINT: file must have permissions u=rw (0600) or less if owned by the '{user_name}' user\n\
             HINT: file must have permissions u=rw, g=r (0640) or less if owned by root\n"
        )));
    }

    Ok(())
}

/// The real user id of the process, the std-only replacement for `getuid()`.
fn current_user_id() -> u32 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    if let Ok(uid) = first.parse() {
                        return uid;
                    }
                }
            }
        }
    }

    0
}

/// The user name for a user id, the std-only replacement for `getpwuid()->pw_name`.
fn current_user_name(user_id: u32) -> String {
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut fields = line.split(':');
            let name = fields.next();
            let _password = fields.next();
            if let (Some(name), Some(id)) = (name, fields.next()) {
                if id.parse::<u32>().ok() == Some(user_id) {
                    return name.to_string();
                }
            }
        }
    }

    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_default()
}

/// Initialize TLS with the allowed ciphers and minimum version, upstream `tlsInit()`.
///
/// Upstream stores the arguments for the next [`tls_context`] call; it is idempotent and each call
/// replaces the previous selection. The OpenSSL library initialization (`OPENSSL_init_ssl()`) is
/// idempotent here as well.
pub fn tls_init(tls_cipher12: Option<&str>, tls_cipher13: Option<&str>, tls_min_version: &str) {
    openssl::init();

    let mut common = TLS_COMMON.lock().expect("TLS common lock");
    common.tls_cipher12 = tls_cipher12.map(str::to_string);
    common.tls_cipher13 = tls_cipher13.map(str::to_string);
    common.tls_min_version = TlsMinVersion::parse(tls_min_version);
}

/// Create a TLS context, upstream `tlsContext()`.
///
/// The returned builder is not yet frozen, because the client and server add their own options,
/// trust store and certificate before building it. A non-verifying context leaves the protocol
/// minimum and ciphers exactly as OpenSSL configured them, which is upstream's behaviour when
/// `verifyPeer` is false.
///
/// # Errors
/// `CryptoError` when the context cannot be created or a configured minimum version or cipher list
/// is rejected.
pub fn tls_context(verify_peer: bool) -> Result<SslContextBuilder> {
    openssl::init();

    let mut context = SslContextBuilder::new(SslMethod::tls())
        .map_err(|error| crypto_error_stack("unable to create TLS context", &error))?;

    // Clear errors queued while applying the OpenSSL config to the context.
    let _ = ErrorStack::get();

    // Disable compression. Upstream also clears SSL_MODE_AUTO_RETRY, but that mode is off by
    // default and the crate exposes no clear_mode, so there is nothing to clear.
    context.set_options(SslOptions::NO_COMPRESSION);

    if verify_peer {
        let common = TLS_COMMON.lock().expect("TLS common lock");

        // Set the minimum TLS version when the minimum from the OpenSSL config is lower.
        if config_min_version_rank(&mut context) < common.tls_min_version.rank() {
            context
                .set_min_proto_version(Some(common.tls_min_version.ssl_version()))
                .map_err(|error| crypto_error_stack("unable to set minimum TLS version", &error))?;
        }

        // Set allowed ciphers for TLSv1.2 when configured.
        if let Some(tls_cipher12) = &common.tls_cipher12 {
            context
                .set_cipher_list(tls_cipher12)
                .map_err(|error| crypto_error_stack("unable to set TLSv1.2 ciphers", &error))?;
        }

        // Set allowed ciphers for TLSv1.3 when configured.
        if let Some(tls_cipher13) = &common.tls_cipher13 {
            context
                .set_ciphersuites(tls_cipher13)
                .map_err(|error| crypto_error_stack("unable to set TLSv1.3 ciphers", &error))?;
        }
    }

    Ok(context)
}

/// The rank of the OpenSSL config's minimum protocol version, or zero when unset.
fn config_min_version_rank(context: &mut SslContextBuilder) -> i32 {
    match context.min_proto_version() {
        Some(version) if version == SslVersion::TLS1_3 => 0x0304,
        Some(version) if version == SslVersion::TLS1_2 => 0x0303,
        Some(version) if version == SslVersion::TLS1_1 => 0x0302,
        Some(version) if version == SslVersion::TLS1 => 0x0301,
        Some(version) if version == SslVersion::SSL3 => 0x0300,
        _ => 0,
    }
}
