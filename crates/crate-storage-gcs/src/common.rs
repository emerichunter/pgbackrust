//! Shared helpers for the GCS driver: encoding, hashing, time conversion and the tag JSON render.
//!
//! Parity: the pieces of `src/storage/gcs/storage.c` that are not request handling —
//! `storageGcsCvtTime()`, the base64url/base64/hex encodings and the tag JSON built in
//! `storageGcsNew()`.

use crate_crypto::{HASH_TYPE_MD5, hash_one};
use crate_error::name::FORMAT;
use crate_error::{Error, error_type};
use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};
use crate_types::{EncodingType, JsonWrite, encode_to_str, json::json_to_var};
use crate_types::{String as CString, cvt_z_sub_n_to_int};

/// Hex-encode bytes (lower case), upstream `strNewEncode(encodingHex, ...)`.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> std::string::String {
    encode_to_str(EncodingType::Hex, bytes).log_text()
}

/// Base64url-encode bytes without padding, upstream `strCatEncode(result, encodingBase64Url, ...)`.
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> std::string::String {
    encode_to_str(EncodingType::Base64Url, bytes).log_text()
}

/// Standard base64-encode bytes, upstream `strNewEncode(encodingBase64, ...)`.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> std::string::String {
    encode_to_str(EncodingType::Base64, bytes).log_text()
}

/// Standard base64-decode a string, upstream `bufNewDecode(encodingBase64, ...)`.
///
/// # Errors
/// A `format` error for an invalid encoding.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, Error> {
    crate_types::decode_to_bin(EncodingType::Base64, text.as_bytes())
        .map_err(|_| Error::throw(error_type(FORMAT), "invalid base64 encoding"))
}

/// MD5 of `data`, raw bytes, upstream `cryptoHashOne(hashTypeMd5, ...)`.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn md5(data: &[u8]) -> Result<Vec<u8>, Error> {
    hash_one(HASH_TYPE_MD5, data)
}

/// Base64 of the MD5 digest of `data`, the form the GCS JSON API reports.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn md5_base64(data: &[u8]) -> Result<std::string::String, Error> {
    Ok(base64_encode(&md5(data)?))
}

/// Convert the GCS `YYYY-MM-DDTHH:MM:SS.MSECZ` timestamp to epoch seconds, discarding the
/// milliseconds, upstream `storageGcsCvtTime()`.
#[must_use]
pub fn cvt_time(time: &str) -> i64 {
    let bytes = time.as_bytes();

    crate_system::time::epoch_from_parts(
        cvt_z_sub_n_to_int(bytes, 0, 4),
        cvt_z_sub_n_to_int(bytes, 5, 2),
        cvt_z_sub_n_to_int(bytes, 8, 2),
        cvt_z_sub_n_to_int(bytes, 11, 2),
        cvt_z_sub_n_to_int(bytes, 14, 2),
        cvt_z_sub_n_to_int(bytes, 17, 2),
        0,
    )
}

/// Render the object tag JSON `{"metadata":{...}}` with the keys sorted ascending, upstream the
/// `jsonWrite*` block in `storageGcsNew()`.
#[must_use]
pub fn tag_json(pairs: &[(std::string::String, std::string::String)]) -> std::string::String {
    let mut sorted: Vec<&(std::string::String, std::string::String)> = pairs.iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut json = JsonWrite::new();
    json.object_begin();
    json.key_str_id(str_id_from_zn(b"metadata", 8, STRING_ID_SEQ_NONE));
    json.object_begin();
    for (key, value) in sorted {
        json.key(&CString::from_std_str(key))
            .write_str(Some(&CString::from_std_str(value)));
    }
    json.object_end();
    json.object_end();

    json.result().log_text()
}

/// Parse a JSON document into a `Variant`, upstream `jsonToVar()`.
#[must_use]
pub fn json_to_variant(text: &str) -> Option<crate_types::Variant> {
    json_to_var(&CString::from_std_str(text))
}

/// Parse a JSON response body, converting a malformed document into the `format` error upstream's
/// `jsonToVar()` raises.
///
/// The `crate-types` JSON reader reports a malformed document by panicking with the same message
/// upstream throws; catching that panic here keeps the driver's error type and text identical to
/// the reference binary instead of aborting the process.
///
/// # Errors
/// A `format` error carrying the parser's message.
pub fn json_to_variant_checked(text: &str) -> Result<Option<crate_types::Variant>, Error> {
    let owned = text.to_string();

    match std::panic::catch_unwind(move || json_to_var(&CString::from_std_str(&owned))) {
        Ok(value) => Ok(value),
        Err(payload) => {
            let message = payload
                .downcast_ref::<std::string::String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_else(|| "invalid JSON".to_string());
            Err(Error::throw(error_type(FORMAT), message))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings_match_upstream() {
        // The JWT header is the fixed base64url prefix upstream hardcodes.
        assert_eq!(
            base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
        );
        // Base64 without padding, URL-safe alphabet.
        assert_eq!(base64url_encode(&[0xfb, 0xff, 0x00]), "-_8A");
        assert_eq!(base64_encode(&[0xfb, 0xff, 0x00]), "+/8A");
        assert_eq!(hex_encode(&[0xcb, 0x08, 0xca]), "cb08ca");
    }

    #[test]
    fn cvt_time_discards_milliseconds() {
        assert_eq!(cvt_time("2015-10-21T07:28:00.000Z"), 1_445_412_480);
        assert_eq!(cvt_time("2009-10-12T17:50:30.123Z"), 1_255_369_830);
    }

    #[test]
    fn tag_json_sorts_keys() {
        let pairs = vec![
            ("Key1".to_string(), "Value1".to_string()),
            (" Key 2".to_string(), " Value 2".to_string()),
        ];
        assert_eq!(
            tag_json(&pairs),
            r#"{"metadata":{" Key 2":" Value 2","Key1":"Value1"}}"#
        );
    }

    #[test]
    fn md5_base64_matches_gcs() {
        assert_eq!(md5_base64(b"ABCD").unwrap(), "ywjKSnu1+Wg8GRM6hIcspw==");
        assert_eq!(md5_base64(b"").unwrap(), "1B2M2Y8AsgTpgAmY7PhCfg==");
    }
}
