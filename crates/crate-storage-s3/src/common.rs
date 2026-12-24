//! Shared helpers for the S3 driver: hashing, encoding, time conversion and JSON building.
//!
//! Parity: the pieces of `src/storage/s3/storage.c` that are not request handling — the
//! `AWS4-HMAC-SHA256` primitives, `storageS3CvtTime()` and the KMS-context JSON render.

use crate_crypto::{HASH_TYPE_MD5, HASH_TYPE_SHA256, hash_one, hmac_one};
use crate_error::name::FORMAT;
use crate_error::{Error, error_type};
use crate_types::{EncodingType, encode_to_str};

/// Hex-encode bytes (lower case), upstream `strNewEncode(encodingHex, ...)`.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> std::string::String {
    encode_to_str(EncodingType::Hex, bytes).log_text()
}

/// Base64-encode bytes, upstream `strNewEncode(encodingBase64, ...)`.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> std::string::String {
    encode_to_str(EncodingType::Base64, bytes).log_text()
}

/// Base64-decode a string, upstream `bufNewDecode(encodingBase64, ...)`.
///
/// # Errors
/// The `format` error `crate-types` raises for an invalid encoding.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, Error> {
    crate_types::decode_to_bin(EncodingType::Base64, text.as_bytes())
        .map_err(|_| Error::throw(error_type(FORMAT), "invalid base64 encoding"))
}

/// SHA-256 of `data`, raw bytes.
///
/// # Errors
/// An `assert` error only for an unknown hash type, which cannot happen here.
pub fn sha256(data: &[u8]) -> Result<Vec<u8>, Error> {
    hash_one(HASH_TYPE_SHA256, data)
}

/// Lower-case hex of the SHA-256 digest of `data`.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn sha256_hex(data: &[u8]) -> Result<std::string::String, Error> {
    Ok(hex_encode(&sha256(data)?))
}

/// The hex SHA-256 of the empty string, upstream `HASH_TYPE_SHA256_ZERO`.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn sha256_zero_hex() -> Result<std::string::String, Error> {
    sha256_hex(b"")
}

/// MD5 of `data`, raw bytes.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn md5(data: &[u8]) -> Result<Vec<u8>, Error> {
    hash_one(HASH_TYPE_MD5, data)
}

/// Base64 of the MD5 digest, upstream `strNewEncode(encodingBase64, cryptoHashOne(hashTypeMd5, ...))`.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn md5_base64(data: &[u8]) -> Result<std::string::String, Error> {
    Ok(base64_encode(&md5(data)?))
}

/// HMAC-SHA256, upstream `cryptoHmacOne(hashTypeSha256, ...)`.
///
/// # Errors
/// An `assert` error only for an unknown hash type.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    hmac_one(HASH_TYPE_SHA256, key, data)
}

/// Convert upstream's `YYYY-MM-DDTHH:MM:SS.MSECZ` response timestamps to epoch seconds,
/// `storageS3CvtTime()` (`storage.c:249`).
///
/// The milliseconds are discarded, matching upstream. The substring positions are fixed; a short
/// or malformed string is a `format` error rather than a panic.
///
/// # Errors
/// A `format` error when the input is too short or a numeric field does not parse.
pub fn cvt_time(time: &str) -> Result<i64, Error> {
    if time.len() < 19 {
        return Err(Error::throw(
            error_type(FORMAT),
            format!("invalid date/time '{time}'"),
        ));
    }

    let field = |start: usize, len: usize| -> Result<i64, Error> {
        time.get(start..start + len)
            .and_then(|part| part.parse::<i64>().ok())
            .ok_or_else(|| Error::throw(error_type(FORMAT), format!("invalid date/time '{time}'")))
    };

    let year = field(0, 4)?;
    let month = field(5, 2)?;
    let day = field(8, 2)?;
    let hour = field(11, 2)?;
    let minute = field(14, 2)?;
    let second = field(17, 2)?;

    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Days from 1970-01-01 to `y-m-d` (Howard Hinnant's civil algorithm), used by
/// [`cvt_time`] instead of `timegm`.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Render the KMS encryption context as the base64 of its JSON object, upstream
/// `strNewEncode(encodingBase64, BUFSTR(jsonFromVar(varNewKv(kvDup(kmsContext)))))`.
///
/// Keys are emitted in the KeyValue order the caller supplied (the config list preserves the
/// operator's order, and `varNewKv` duplicates it as-is).
#[must_use]
pub fn kms_context_base64(
    context: &[(std::string::String, std::string::String)],
) -> std::string::String {
    let mut json = std::string::String::from("{");

    for (idx, (key, value)) in context.iter().enumerate() {
        if idx != 0 {
            json.push(',');
        }
        json.push('"');
        json.push_str(&json_escape(key));
        json.push_str("\":\"");
        json.push_str(&json_escape(value));
        json.push('"');
    }

    json.push('}');
    base64_encode(json.as_bytes())
}

/// Escape a JSON string body (backslash and quote), matching the subset the KMS context needs.
fn json_escape(text: &str) -> std::string::String {
    let mut out = std::string::String::new();
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

/// Format an epoch second as `%Y%m%dT%H%M%SZ` UTC, upstream `strNewTimeP("%Y%m%dT%H%M%SZ", ...)`.
#[must_use]
pub fn format_utc(timestamp: i64) -> std::string::String {
    let (year, month, day, hour, minute, second) = civil_from_epoch(timestamp);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Convert epoch seconds to civil UTC (inverse of [`days_from_civil`]).
fn civil_from_epoch(timestamp: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = timestamp.div_euclid(86_400);
    let secs = timestamp.rem_euclid(86_400);

    let hour = secs / 3_600;
    let minute = (secs % 3_600) / 60;
    let second = secs % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    (year, m, d, hour, minute, second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_vectors() {
        // Empty-string SHA-256, upstream HASH_TYPE_SHA256_ZERO.
        assert_eq!(
            sha256_zero_hex().unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // SHA-256("abc").
        assert_eq!(
            sha256_hex(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn cvt_time_parses_iso8601() {
        // `2009-10-12T17:50:30.000Z` -> 1255369830 (upstream s3Test.c list basic level).
        assert_eq!(cvt_time("2009-10-12T17:50:30.000Z").unwrap(), 1_255_369_830);
        // `2024-08-04T02:54:09.000Z` -> 1722740049 (upstream time-limited list).
        assert_eq!(cvt_time("2024-08-04T02:54:09.000Z").unwrap(), 1_722_740_049);
        assert!(cvt_time("short").is_err());
    }

    #[test]
    fn utc_format_round_trips() {
        assert_eq!(format_utc(1_255_369_830), "20091012T175030Z");
        assert_eq!(cvt_time("2009-10-12T17:50:30.000Z").unwrap(), 1_255_369_830);
    }

    #[test]
    fn kms_context_matches_upstream_fixture() {
        // s3Test.c S3_TEST_KMS_CONTEXT for `tenant_id=tenant-01`, `cluster_id=pg-prod-01`
        // (the option list order is tenant then cluster).
        let context = vec![
            ("tenant_id".to_string(), "tenant-01".to_string()),
            ("cluster_id".to_string(), "pg-prod-01".to_string()),
        ];
        assert_eq!(
            kms_context_base64(&context),
            "eyJ0ZW5hbnRfaWQiOiJ0ZW5hbnQtMDEiLCJjbHVzdGVyX2lkIjoicGctcHJvZC0wMSJ9"
        );

        // And the fixture the tests assert against, which has the keys in the other order.
        let context = vec![
            ("cluster_id".to_string(), "pg-prod-01".to_string()),
            ("tenant_id".to_string(), "tenant-01".to_string()),
        ];
        assert_eq!(
            kms_context_base64(&context),
            "eyJjbHVzdGVyX2lkIjoicGctcHJvZC0wMSIsInRlbmFudF9pZCI6InRlbmFudC0wMSJ9"
        );
    }
}
