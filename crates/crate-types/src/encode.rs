//! Binary-to-string codecs ported from pgBackRest `src/common/encode.c`.
//!
//! Supports hex, base64, and base64url encoding/decoding with byte-identical output and
//! validation error messages matching upstream.
//!
//! Parity points:
//!
//! - **Hex** (`encodingHex`): lowercase hex digits, `0-9a-f` and `0-9A-F` accepted on decode.
//!   Error messages: `"hex size N is not evenly divisible by 2"` and
//!   `"hex invalid character found at position N"`.
//! - **Base64** (`encodingBase64`): standard alphabet `A-Za-z0-9+/` with `=` padding.
//!   Error messages match upstream exactly.
//! - **Base64Url** (`encodingBase64Url`): URL-safe alphabet `A-Za-z0-9-_` without padding.
//!   Decode accepts unpadded input whose length mod 4 is 0, 2 or 3; error messages are
//!   `"base64url size N is not valid"` and `"base64url invalid character found at position N"`.

use crate::String;
use std::fmt;

/// Error raised by the decoder.
#[derive(Clone, Debug)]
pub struct EncodeError(std::string::String);

impl EncodeError {
    /// Upstream error code for `format` (`FormatError`, code 29).
    pub const FORMAT_CODE: i32 = 29;

    /// Create a new EncodeError from a static message.
    fn from_str(msg: &str) -> Self {
        Self(std::string::String::from(msg))
    }

    /// Create a new EncodeError from a formatted message.
    fn from_fmt(msg: std::string::String) -> Self {
        Self(msg)
    }

    /// The upstream error code this failure corresponds to.
    #[must_use]
    pub const fn code(&self) -> i32 {
        Self::FORMAT_CODE
    }

    /// Message text, byte-identical to the upstream `FormatError` message.
    #[must_use]
    pub fn message(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl std::error::Error for EncodeError {}

/// Encoding types matching upstream `EncodingType` enum.
#[derive(Debug)]
pub enum EncodingType {
    /// Standard Base64 encoding (`A-Za-z0-9+/`, `=` padding).
    Base64,
    /// URL-safe Base64 encoding (`A-Za-z0-9-_`, no padding).
    Base64Url,
    /// Lowercase hex encoding (`0-9a-f`).
    Hex,
}

// ---------------------------------------------------------------------------
// Hex codec
// ---------------------------------------------------------------------------

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn hex_value(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        Some(byte - b'0')
    } else if (b'a'..=b'f').contains(&byte) {
        Some(byte - b'a' + 10)
    } else if (b'A'..=b'F').contains(&byte) {
        Some(byte - b'A' + 10)
    } else {
        None
    }
}

fn hex_encode_size(source_size: usize) -> usize {
    source_size * 2
}

fn hex_encode(source: &[u8], destination: &mut [u8]) {
    for i in 0..source.len() {
        let byte = source[i];
        destination[i * 2] = HEX_DIGITS[(byte >> 4) as usize];
        destination[i * 2 + 1] = HEX_DIGITS[(byte & 0x0f) as usize];
    }
}

fn hex_decode_validate(source: &[u8]) -> Result<(), EncodeError> {
    if source.len() % 2 != 0 {
        return Err(EncodeError::from_fmt(format!(
            "hex size {len} is not evenly divisible by 2",
            len = source.len(),
        )));
    }

    for (pos, byte) in source.iter().enumerate() {
        if hex_value(*byte).is_none() {
            return Err(EncodeError::from_fmt(format!(
                "hex invalid character found at position {pos}",
            )));
        }
    }

    Ok(())
}

fn hex_decode_size(source: &[u8]) -> Result<usize, EncodeError> {
    hex_decode_validate(source)?;
    Ok(source.len() / 2)
}

fn hex_decode(source: &[u8], destination: &mut Vec<u8>) -> Result<(), EncodeError> {
    hex_decode_validate(source)?;
    for i in 0..source.len() / 2 {
        destination.push(
            (hex_value(source[i * 2]).unwrap_or(0) << 4)
                | hex_value(source[i * 2 + 1]).unwrap_or(0),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Base64 codec
// ---------------------------------------------------------------------------

const ENC_B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode_size(source_size: usize) -> usize {
    source_size.div_ceil(3) * 4
}

fn b64_encode_group(src: &[u8; 3], dest: &mut [u8; 4], n: u8) {
    dest[0] = ENC_B64[(src[0] >> 2) as usize];
    if n == 1 {
        dest[1] = ENC_B64[((src[0] & 0x03) << 4) as usize];
        dest[2] = 0x3d;
        dest[3] = 0x3d;
    } else {
        dest[1] = ENC_B64[(((src[0] & 0x03) << 4) | ((src[1] & 0xf0) >> 4)) as usize];
        if n == 2 {
            dest[2] = ENC_B64[((src[1] & 0x0f) << 2) as usize];
            dest[3] = 0x3d;
        } else {
            dest[2] = ENC_B64[(((src[1] & 0x0f) << 2) | ((src[2] & 0xc0) >> 6)) as usize];
            dest[3] = ENC_B64[(src[2] & 0x3f) as usize];
        }
    }
}

fn b64_encode(dest: &mut Vec<u8>, source: &[u8]) {
    let full = source.len() / 3;
    for i in 0..full {
        let mut group = [0u8; 4];
        b64_encode_group(
            &[source[i * 3], source[i * 3 + 1], source[i * 3 + 2]],
            &mut group,
            3,
        );
        dest.extend(&group);
    }
    let rem = source.len() % 3;
    if rem > 0 {
        let mut group = [0u8; 4];
        let mut tmp = [0u8; 3];
        let base = full * 3;
        tmp[0] = source[base];
        if rem > 1 {
            tmp[1] = source[base + 1];
        }
        b64_encode_group(&tmp, &mut group, rem as u8);
        dest.extend(&group);
    }
}

// Base64 decode: inline checks instead of a lookup table (avoids static init complexity).
fn b64_value(byte: u8) -> i32 {
    if byte.is_ascii_uppercase() {
        return (byte - b'A') as i32;
    }
    if byte.is_ascii_lowercase() {
        return (byte - b'a' + 26) as i32;
    }
    if byte.is_ascii_digit() {
        return (byte - b'0' + 52) as i32;
    }
    if byte == b'+' {
        return 62;
    }
    if byte == b'/' {
        return 63;
    }
    -1
}

fn b64_validate(source: &[u8]) -> Result<(), EncodeError> {
    let slen = source.len();
    if slen % 4 != 0 {
        return Err(EncodeError::from_fmt(format!(
            "base64 size {slen} is not evenly divisible by 4",
        )));
    }
    for (pos, byte) in source.iter().enumerate() {
        if *byte == 0x3d {
            if pos < slen - 2 {
                return Err(EncodeError::from_str(
                    "base64 '=' character may only appear in last two positions",
                ));
            }
            if pos == slen - 2 && source[slen - 1] != 0x3d {
                return Err(EncodeError::from_str(
                    "base64 last character must be '=' if second to last is",
                ));
            }
        } else if b64_value(*byte) == -1 {
            return Err(EncodeError::from_fmt(format!(
                "base64 invalid character found at position {pos}",
            )));
        }
    }
    Ok(())
}

fn b64_decode_size(source: &[u8]) -> Result<usize, EncodeError> {
    b64_validate(source)?;
    let mut size = source.len() / 4 * 3;
    if !source.is_empty() && source[source.len() - 1] == 0x3d {
        size -= 1;
        if source[source.len() - 2] == 0x3d {
            size -= 1;
        }
    }
    Ok(size)
}

fn b64_decode(dest: &mut Vec<u8>, source: &[u8]) -> Result<(), EncodeError> {
    b64_validate(source)?;
    let mut i = 0;
    while i + 4 <= source.len() {
        let a = b64_value(source[i]);
        let b = b64_value(source[i + 1]);
        dest.push((a << 2 | b >> 4) as u8);
        if source[i + 2] != 0x3d {
            let c = b64_value(source[i + 2]);
            dest.push(((b << 4) | (c >> 2)) as u8);
        }
        if source[i + 3] != 0x3d {
            let c = b64_value(source[i + 2]);
            let d = b64_value(source[i + 3]);
            dest.push((((c << 6) & 0xc0) | d) as u8);
        }
        i += 4;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Base64Url codec
// ---------------------------------------------------------------------------

const ENC_B64U: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode_size(source_size: usize) -> usize {
    source_size / 3 * 4
        + (if source_size % 3 == 0 {
            0
        } else {
            source_size % 3 + 1
        })
}

fn b64url_encode_group(src: &[u8; 3], dest: &mut [u8; 4], n: u8) {
    dest[0] = ENC_B64U[(src[0] >> 2) as usize];
    if n == 1 {
        dest[1] = ENC_B64U[((src[0] & 0x03) << 4) as usize];
    } else {
        dest[1] = ENC_B64U[(((src[0] & 0x03) << 4) | ((src[1] & 0xf0) >> 4)) as usize];
        if n == 2 {
            dest[2] = ENC_B64U[((src[1] & 0x0f) << 2) as usize];
        } else {
            dest[2] = ENC_B64U[(((src[1] & 0x0f) << 2) | ((src[2] & 0xc0) >> 6)) as usize];
            dest[3] = ENC_B64U[(src[2] & 0x3f) as usize];
        }
    }
}

fn b64url_encode(dest: &mut Vec<u8>, source: &[u8]) {
    let full = source.len() / 3;
    for i in 0..full {
        let mut group = [0u8; 4];
        b64url_encode_group(
            &[source[i * 3], source[i * 3 + 1], source[i * 3 + 2]],
            &mut group,
            3,
        );
        dest.extend(&group);
    }
    let rem = source.len() % 3;
    if rem > 0 {
        let mut group = [0u8; 4];
        let mut tmp = [0u8; 3];
        let base = full * 3;
        tmp[0] = source[base];
        if rem > 1 {
            tmp[1] = source[base + 1];
        }
        b64url_encode_group(&tmp, &mut group, rem as u8);
        // Only extend the bytes that were written: 2 for 1 input byte, 3 for 2 input bytes
        let nwrite = if rem == 1 { 2 } else { 3 };
        dest.extend(&group[..nwrite]);
    }
}

// Base64Url decode: same unpadded rules as upstream `decodeToBinBase64Url`, which validates the
// whole string before writing anything, so a bad character leaves the destination untouched.
fn b64url_value(byte: u8) -> i32 {
    if byte.is_ascii_uppercase() {
        return (byte - b'A') as i32;
    }
    if byte.is_ascii_lowercase() {
        return (byte - b'a' + 26) as i32;
    }
    if byte.is_ascii_digit() {
        return (byte - b'0' + 52) as i32;
    }
    if byte == b'-' {
        return 62;
    }
    if byte == b'_' {
        return 63;
    }
    -1
}

fn b64url_validate(source: &[u8]) -> Result<(), EncodeError> {
    let slen = source.len();

    // A final group without padding has two or three characters, so a remainder of 1 is invalid
    if slen % 4 == 1 {
        return Err(EncodeError::from_fmt(format!(
            "base64url size {slen} is not valid",
        )));
    }

    for (pos, byte) in source.iter().enumerate() {
        if b64url_value(*byte) == -1 {
            return Err(EncodeError::from_fmt(format!(
                "base64url invalid character found at position {pos}",
            )));
        }
    }

    Ok(())
}

fn b64url_decode_size(source: &[u8]) -> Result<usize, EncodeError> {
    b64url_validate(source)?;

    // Three bytes from each 4 character group, two from 3 characters, one from 2 characters
    let slen = source.len();
    Ok(slen / 4 * 3 + if slen % 4 == 0 { 0 } else { slen % 4 - 1 })
}

fn b64url_decode(dest: &mut Vec<u8>, source: &[u8]) -> Result<(), EncodeError> {
    b64url_validate(source)?;

    let mut i = 0;
    while i < source.len() {
        let group_size = std::cmp::min(4, source.len() - i);
        let mut value = [0u32; 4];
        for (idx, byte) in source[i..i + group_size].iter().enumerate() {
            value[idx] = b64url_value(*byte) as u32;
        }

        dest.push((value[0] << 2 | value[1] >> 4) as u8);
        if group_size > 2 {
            dest.push((value[1] << 4 | value[2] >> 2) as u8);
        }
        if group_size > 3 {
            dest.push((value[2] << 6 | value[3]) as u8);
        }

        i += 4;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Public API matching encode.h
// ---------------------------------------------------------------------------

/// Compute the encoded string size for the given _type and source size.
#[must_use]
pub fn encode_to_str_size(_type: EncodingType, source_size: usize) -> usize {
    match _type {
        EncodingType::Base64 => b64_encode_size(source_size),
        EncodingType::Base64Url => b64url_encode_size(source_size),
        EncodingType::Hex => hex_encode_size(source_size),
    }
}

/// Encode binary data and return a new `String`.
#[must_use]
pub fn encode_to_str(_type: EncodingType, source: &[u8]) -> String {
    let mut buf = Vec::new();
    match _type {
        EncodingType::Base64 => b64_encode(&mut buf, source),
        EncodingType::Base64Url => b64url_encode(&mut buf, source),
        EncodingType::Hex => {
            buf.resize(source.len() * 2, 0);
            hex_encode(source, &mut buf);
        }
    }
    String::from_bytes(&buf)
}

/// Compute the decoded binary size from an encoded string.
pub fn decode_to_bin_size(_type: EncodingType, source: &[u8]) -> Result<usize, EncodeError> {
    match _type {
        EncodingType::Base64 => b64_decode_size(source),
        EncodingType::Base64Url => b64url_decode_size(source),
        EncodingType::Hex => hex_decode_size(source),
    }
}

/// Decode a string to binary data.
pub fn decode_to_bin(_type: EncodingType, source: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let mut buf = Vec::new();
    match _type {
        EncodingType::Base64 => {
            b64_decode(&mut buf, source)?;
            Ok(buf)
        }
        EncodingType::Base64Url => {
            b64url_decode(&mut buf, source)?;
            Ok(buf)
        }
        EncodingType::Hex => {
            hex_decode(source, &mut buf)?;
            Ok(buf)
        }
    }
}

// ---------------------------------------------------------------------------
// Convenience wrappers
// ---------------------------------------------------------------------------

/// Encode bytes as lowercase hex.
#[must_use]
pub fn encode_hex(source: &[u8]) -> String {
    encode_to_str(EncodingType::Hex, source)
}

/// Decode hex (lowercase or uppercase) into bytes.
pub fn decode_hex(source: &[u8]) -> Result<Vec<u8>, EncodeError> {
    decode_to_bin(EncodingType::Hex, source)
}
