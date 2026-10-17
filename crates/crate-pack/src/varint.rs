//! Varint-128 and zigzag integer encodings used by the pack wire format.
//!
//! - `cvtUInt64ToVarInt128()`/`cvtUInt64FromVarInt128()` from `src/common/type/convert.c`
//!   (ported to `crate-types` upstream; here inlined so `crate-pack` does not depend on the
//!   not-yet-ported convert module). Values are big-endian groups of 7 bits with the high bit as
//!   the continuation flag, at most 10 bytes.
//! - `cvtInt32ToZigZag()`/`cvtInt64ToZigZag()`: signed integers are encoded as zigzag so that
//!   negative values sort correctly among positive ones and small magnitudes are small on the
//!   wire. `mode` is the exception and is stored raw (it is unsigned).

use crate_error::Error;

/// Number of bytes in a varint-128 encoded `u64` (`CVT_VARINT128_BUFFER_SIZE`).
const VARINT_BUFFER_SIZE: usize = 10;

/// Encode `value` as varint-128 into `buffer` (which may be shorter than `VARINT_BUFFER_SIZE`).
///
/// Mirrors `cvtUInt64ToVarInt128()` (convert.c:42-55): low-order 7 bits per byte, high bit set on
/// every byte except the last. The length of the encoding, always <= 10, is returned.
#[must_use]
pub(crate) fn encode_varint(mut value: u64, buffer: &mut [u8]) -> usize {
    let mut buffer_idx = 0;

    while value >= 0x80 {
        buffer[buffer_idx] = (value as u8) | 0x80;
        value >>= 7;
        buffer_idx += 1;
    }

    buffer[buffer_idx] = value as u8;
    buffer_idx + 1
}

/// Decode a varint-128 value from `data` at `pos`, advancing `pos` past the encoding.
///
/// Mirrors `cvtUInt64FromVarInt128()` (convert.c:28-41, 56-69): errors when the buffer runs out
/// before the encoding terminates (FormatError `buffer position is beyond buffer size`) or when
/// the encoding is longer than 10 bytes (FormatError `unterminated varint-128 integer`).
///
/// # Errors
/// - [`crate_error::error_type`](crate_error::error_type) `format` (29) when the buffer ends
///   mid-varint or the varint exceeds 10 bytes, exactly like the upstream function.
pub(crate) fn decode_varint(data: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let mut result = 0_u64;
    let mut byte = 0_u8;

    for buffer_idx in 0..VARINT_BUFFER_SIZE {
        if *pos >= data.len() {
            return Err(throw_format("buffer position is beyond buffer size"));
        }

        byte = data[*pos];
        *pos += 1;

        result |= (u64::from(byte & 0x7f)) << (7 * buffer_idx);

        if byte < 0x80 {
            return Ok(result);
        }
    }

    // 10 bytes were read but the last one still had the continuation bit set
    if byte >= 0x80 {
        return Err(throw_format("unterminated varint-128 integer"));
    }

    Ok(result)
}

/// Zigzag-encode an `i32`, mirroring `cvtInt32ToZigZag()` (convert.c:72-75).
#[must_use]
pub(crate) fn zigzag_i32(value: i32) -> u32 {
    ((value as u32) << 1) ^ (value >> 31) as u32
}

/// Zigzag-decode an `i32`, mirroring `cvtInt32FromZigZag()` (convert.c:78-81).
#[must_use]
pub(crate) fn unzigzag_i32(value: u32) -> i32 {
    ((value >> 1) as i32) ^ -((value & 1) as i32)
}

/// Zigzag-encode an `i64`, mirroring `cvtInt64ToZigZag()` (convert.c:85-88).
#[must_use]
pub(crate) fn zigzag_i64(value: i64) -> u64 {
    ((value as u64) << 1) ^ (value >> 63) as u64
}

/// Zigzag-decode an `i64`, mirroring `cvtInt64FromZigZag()` (convert.c:91-94).
#[must_use]
pub(crate) fn unzigzag_i64(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

/// Throw a FormatError like upstream `THROW(FormatError, ...)` / `CHECK(FormatError, ...)`.
pub(crate) fn throw_format(message: impl Into<String>) -> Error {
    Error::throw(crate_error::error_type("format"), message.into())
}

/// Throw an AssertError like upstream `ASSERT(...)` / `CHECK(AssertError, ...)`.
pub(crate) fn throw_assert(message: impl Into<String>) -> Error {
    Error::throw(crate_error::error_type("assert"), message.into())
}

/// Throw a FileReadError like upstream `ioReadVarIntU64()` on EOF.
#[allow(dead_code)]
pub(crate) fn throw_file_read(message: impl Into<String>) -> Error {
    Error::throw(crate_error::error_type("file-read"), message.into())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for value in [0, 1, 0x7f, 0x80, 0x3fff, u32::MAX as u64, u64::MAX] {
            let mut buffer = [0_u8; VARINT_BUFFER_SIZE];
            let len = encode_varint(value, &mut buffer);
            let mut pos = 0;
            assert_eq!(
                decode_varint(&buffer[..len], &mut pos).expect("decode"),
                value
            );
            assert_eq!(pos, len);
        }
    }

    #[test]
    fn varint_known_bytes() {
        let mut buffer = [0_u8; VARINT_BUFFER_SIZE];

        let n = encode_varint(0, &mut buffer);
        assert_eq!(&buffer[..n], &[0x00]);

        let n = encode_varint(1, &mut buffer);
        assert_eq!(&buffer[..n], &[0x01]);

        let n = encode_varint(127, &mut buffer);
        assert_eq!(&buffer[..n], &[0x7f]);

        let n = encode_varint(128, &mut buffer);
        assert_eq!(&buffer[..n], &[0x80, 0x01]);

        let n = encode_varint(0xFFFFFFFFFFFFFFFF, &mut buffer);
        assert_eq!(
            &buffer[..n],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        );
    }

    #[test]
    fn varint_truncated() {
        // A continuation bit with no further byte: "buffer position is beyond buffer size"
        let mut pos = 0;
        assert_eq!(
            decode_varint(&[0x80], &mut pos)
                .expect_err("error")
                .message(),
            "buffer position is beyond buffer size"
        );
    }

    #[test]
    fn varint_unterminated() {
        // 10 bytes, all with the continuation bit set: "unterminated varint-128 integer"
        let mut pos = 0;
        assert_eq!(
            decode_varint(&[0xff; 10], &mut pos)
                .expect_err("error")
                .message(),
            "unterminated varint-128 integer"
        );
    }

    #[test]
    fn zigzag_round_trip() {
        for value in [i64::MIN, -1, 0, 1, i64::MAX] {
            let zz = zigzag_i64(value);
            assert_eq!(unzigzag_i64(zz), value);
        }
        for value in [i32::MIN, -1, 0, 1, i32::MAX] {
            let zz = zigzag_i32(value);
            assert_eq!(unzigzag_i32(zz), value);
        }
    }

    #[test]
    fn zigzag_known_bytes() {
        assert_eq!(zigzag_i64(-1), 1);
        assert_eq!(zigzag_i64(1), 2);
        assert_eq!(zigzag_i64(i64::MAX), u64::MAX - 1);
        assert_eq!(zigzag_i32(-1), 1);
        assert_eq!(zigzag_i32(i32::MAX), u32::MAX - 1);
    }
}
