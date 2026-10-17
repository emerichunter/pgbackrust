//! Crypto common — port of `src/common/crypto/common.c` and `common.h`.
//!
//! Upstream's `cryptoInit()` initializes OpenSSL and `cryptoRandomBytes()` wraps `RAND_bytes`.
//! There is nothing to initialize with RustCrypto, and the OS CSPRNG is read directly, which is
//! the same entropy source OpenSSL uses on Linux (`getrandom`/`/dev/urandom`).

use std::fs::File;
use std::io::Read as _;

use crate_error::{Error, Result, error_type_by_name};

/// The salt length the block cipher needs (`PKCS5_SALT_LEN`).
const SALT_LEN: usize = 8;

/// Initialize the crypto subsystem.
///
/// Upstream calls `OPENSSL_init_crypto()`. Retained as a no-op so callers keep the same shape.
pub const fn crypto_init() {}

/// Build a `CryptoError` with upstream's message text.
///
/// Node: upstream's `cryptoError()` appends OpenSSL's error queue; there is no equivalent here,
/// so only the message is carried.
pub fn crypto_error(message: &str) -> Error {
    let error_type = error_type_by_name("crypto").expect("crypto error type is registered");
    Error::throw(error_type, message)
}

/// Fill `buffer` with cryptographically secure random bytes (`cryptoRandomBytes`).
///
/// # Errors
/// CryptoError when the OS entropy source cannot be read.
pub fn crypto_random_bytes(buffer: &mut [u8]) -> Result<()> {
    let mut source =
        File::open("/dev/urandom").map_err(|_| crypto_error("unable to open random source"))?;

    source
        .read_exact(buffer)
        .map_err(|_| crypto_error("unable to read random bytes"))
}

/// A fresh eight-byte salt, as `cipherBlock.c:134` generates.
///
/// # Errors
/// CryptoError when the OS entropy source cannot be read.
pub fn random_salt() -> Result<[u8; SALT_LEN]> {
    let mut salt = [0u8; SALT_LEN];
    crypto_random_bytes(&mut salt)?;
    Ok(salt)
}
