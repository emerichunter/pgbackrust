//! Shared helpers for the Azure driver: hashing and encoding primitives.
//!
//! Parity: the pieces of `src/storage/azure/storage.c` that are not request handling — the
//! `SharedKey` HMAC (`cryptoHmacOne(hashTypeSha256, ...)`), the base64 key decode
//! (`bufNewDecode(encodingBase64, ...)`) and the base64 `content-md5`
//! (`cryptoHashOne(hashTypeMd5, ...)`).

use crate_crypto::{HASH_TYPE_MD5, HASH_TYPE_SHA256, hash_one, hmac_one};
use crate_error::name::FORMAT;
use crate_error::{Error, error_type};
use crate_types::EncodingType;

/// Standard base64-encode bytes, upstream `strNewEncode(encodingBase64, ...)`.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> std::string::String {
    crate_types::encode_to_str(EncodingType::Base64, bytes).log_text()
}

/// Standard base64-decode a string, upstream `bufNewDecode(encodingBase64, ...)`.
///
/// # Errors
/// A `format` error for an invalid encoding.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, Error> {
    crate_types::decode_to_bin(EncodingType::Base64, text.as_bytes())
        .map_err(|_| Error::throw(error_type(FORMAT), "invalid base64 encoding"))
}

/// HMAC-SHA256, upstream `cryptoHmacOne(hashTypeSha256, ...)`.
///
/// # Errors
/// An `assert` error only for an unknown hash type, which cannot happen here.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    hmac_one(HASH_TYPE_SHA256, key, data)
}

/// MD5 of `data`, raw bytes, upstream `cryptoHashOne(hashTypeMd5, ...)`.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn md5(data: &[u8]) -> Result<Vec<u8>, Error> {
    hash_one(HASH_TYPE_MD5, data)
}

/// Base64 of the MD5 digest, the `content-md5` header value.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn md5_base64(data: &[u8]) -> Result<std::string::String, Error> {
    Ok(base64_encode(&md5(data)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_and_rejects_bad_input() {
        assert_eq!(base64_decode("QUJD").unwrap(), b"ABC");
        assert!(base64_decode("not base64!!").is_err());
        assert_eq!(base64_encode(b"ABC"), "QUJD");
    }

    #[test]
    fn md5_matches_known_vector() {
        // MD5("ABCD") base64, the value azureTest.c asserts for a 4-byte put.
        assert_eq!(md5_base64(b"ABCD").unwrap(), "ywjKSnu1+Wg8GRM6hIcspw==");
    }
}
