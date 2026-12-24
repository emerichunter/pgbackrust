//! HTTP common helpers, upstream `src/common/io/http/common.c`.
//!
//! The two HTTP-date helpers convert the RFC 7231 date format used by HTTP/1.1, and the URI
//! helpers percent-encode and percent-decode the query/path forms. The error text (an invalid
//! month, a bad escape sequence, an unconvertible number) is byte-identical to upstream.

use crate_error::Error;
use crate_error::error_type;
use crate_error::name::FORMAT;
use crate_types::String;

/// Upstream `httpCommonMonthList`.
const MONTH_LIST: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Upstream `httpCommonDayList`.
const DAY_LIST: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// Convert a substring to a `u32`, reproducing `cvtZSubNToUIntBase`'s error text as a `format`
/// error instead of a panic.
fn cvt_uint_sub(value: &[u8], offset: usize, size: usize, base: u32) -> crate::Result<u32> {
    let sub = value.get(offset..offset + size).unwrap_or(b"");
    cvt_uint(sub, base)
}

/// Parse `sub` as an unsigned integer in `base`, mirroring `cvtZToUIntBase`'s validation and
/// message.
fn cvt_uint(sub: &[u8], base: u32) -> crate::Result<u32> {
    let text = std::string::String::from_utf8_lossy(sub).into_owned();

    let fail = || {
        Error::throw(
            error_type(FORMAT),
            format!("unable to convert base {base} string '{text}' to unsigned int"),
        )
    };

    if sub.is_empty() || sub[0].is_ascii_whitespace() {
        return Err(fail());
    }

    let (digits, negative) = match sub.first() {
        Some(b'+') => (&sub[1..], false),
        Some(b'-') => (&sub[1..], true),
        _ => (sub, false),
    };

    if negative || digits.is_empty() {
        return Err(fail());
    }

    let mut result: u32 = 0;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'a'..=b'f' => u32::from(byte - b'a') + 10,
            b'A'..=b'F' => u32::from(byte - b'A') + 10,
            _ => return Err(fail()),
        };
        if digit >= base {
            return Err(fail());
        }
        result = result
            .checked_mul(base)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(fail)?;
    }

    Ok(result)
}

/// Parse `sub` as a signed integer in base 10, mirroring `cvtZSubNToInt`'s validation and message.
fn cvt_int_sub(value: &[u8], offset: usize, size: usize) -> crate::Result<i32> {
    let sub = value.get(offset..offset + size).unwrap_or(b"");
    let text = std::string::String::from_utf8_lossy(sub).into_owned();

    let fail = || {
        Error::throw(
            error_type(FORMAT),
            format!("unable to convert base 10 string '{text}' to int"),
        )
    };

    if sub.is_empty() || sub[0].is_ascii_whitespace() {
        return Err(fail());
    }

    let (digits, negative) = match sub.first() {
        Some(b'+') => (&sub[1..], false),
        Some(b'-') => (&sub[1..], true),
        _ => (sub, false),
    };

    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(fail());
    }

    let mut result: i64 = 0;
    for &byte in digits {
        result = result * 10 + i64::from(byte - b'0');
        if result > i64::from(i32::MAX) + 1 {
            return Err(fail());
        }
    }

    if negative {
        result = -result;
    }

    i32::try_from(result).map_err(|_| fail())
}

/// Convert an HTTP date to `time_t`, upstream `httpDateToTime()`.
///
/// # Errors
/// A `format` error when the month is not one of the three-letter English abbreviations or a
/// numeric field cannot be converted.
pub fn http_date_to_time(last_modified: &String) -> crate::Result<i64> {
    let bytes = last_modified.bytes();

    // Find the month, upstream reads from offset 8.
    let month = bytes.get(8..11).unwrap_or(b"");
    let month_idx = MONTH_LIST
        .iter()
        .position(|candidate| candidate.as_bytes() == month);

    let month_idx = match month_idx {
        Some(idx) => idx,
        None => {
            let month_text = std::string::String::from_utf8_lossy(month).into_owned();
            return Err(Error::throw(
                error_type(FORMAT),
                format!("invalid month '{month_text}'"),
            ));
        }
    };

    Ok(crate_system::time::epoch_from_parts(
        cvt_int_sub(bytes, 12, 4)?,
        i32::try_from(month_idx).unwrap() + 1,
        cvt_int_sub(bytes, 5, 2)?,
        cvt_int_sub(bytes, 17, 2)?,
        cvt_int_sub(bytes, 20, 2)?,
        cvt_int_sub(bytes, 23, 2)?,
        0,
    ))
}

/// Convert a `time_t` to an HTTP date, upstream `httpDateFromTime()`.
#[must_use]
pub fn http_date_from_time(time: i64) -> String {
    let (year, month, day, hour, minute, second) = crate_system::time::epoch_to_parts(time);

    // Days since the epoch, with 1970-01-01 a Thursday (index 4 in the day list).
    let weekday = ((time.div_euclid(86400)) + 4).rem_euclid(7) as usize;

    String::from_std_str(&format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAY_LIST[weekday],
        day,
        MONTH_LIST[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    ))
}

/// Percent-encode a string for a URI, upstream `httpUriEncode()`.
///
/// When `path` is true the `/` character is left verbatim. A `None` input encodes to `None`.
#[must_use]
pub fn http_uri_encode(uri: Option<&String>, path: bool) -> Option<String> {
    let uri = uri?;

    let mut result = String::new();

    for &byte in uri.bytes() {
        if byte.is_ascii_alphanumeric()
            || byte == b'_'
            || byte == b'-'
            || byte == b'~'
            || byte == b'.'
            || (path && byte == b'/')
        {
            result.cat_chr(byte);
        } else {
            result.cat_z(format!("%{byte:02X}").as_bytes());
        }
    }

    Some(result)
}

/// Percent-decode a URI string, upstream `httpUriDecode()`.
///
/// A `None` input decodes to `None`.
///
/// # Errors
/// A `format` error when a `%` is not followed by exactly two hex digits, or those digits are not
/// a valid base-16 number.
pub fn http_uri_decode(uri: Option<&String>) -> crate::Result<Option<String>> {
    let uri = match uri {
        Some(uri) => uri,
        None => return Ok(None),
    };

    let bytes = uri.bytes();
    let mut result = String::new();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let byte = bytes[idx];

        if byte == b'%' {
            if bytes.len() - idx < 3 {
                return Err(Error::throw(
                    error_type(FORMAT),
                    format!(
                        "invalid escape sequence length in '{}'",
                        std::string::String::from_utf8_lossy(bytes)
                    ),
                ));
            }

            result.cat_chr(cvt_uint_sub(bytes, idx + 1, 2, 16)? as u8);
            idx += 3;
        } else {
            result.cat_chr(byte);
            idx += 1;
        }
    }

    Ok(Some(result))
}
