/// StringId type, ported from pgBackRest `src/common/type/stringId.c`.
///
/// A short string is packed into a `u64`. The low 4 bits are the header: bit 0 selects 5-bit
/// (`0`) vs 6-bit (`1`) encoding, bits 1-3 hold a sequence value when one is present. The string
/// characters follow, 5 or 6 bits each.
pub type StringId = u64;

/// Maximum characters in the string representation for 5-bit encoding.
pub const STRID5_MAX: usize = 12;

/// Maximum characters in the string representation for 6-bit encoding.
pub const STRID6_MAX: usize = 10;

/// Maximum for any encoding.
pub const STRID_MAX: usize = STRID5_MAX;

/// Indicator for no sequence value.
pub const STRING_ID_SEQ_NONE: u32 = 0xFFFFFFFF;

const STRING_ID_BIT: u64 = 0x1;
const STRING_ID_HEADER_SHIFT: u32 = 4;
const STRING_ID_SEQ_MAX: u32 = 37;
const STRING_ID_SEQ_HIGH_MIN: u32 = 6;
const STRING_ID_SEQ_HIGH_SHIFT: u32 = 5;
const STRING_ID_SEQ_LOW_MASK: u64 = 0xE;
const STRING_ID_SEQ_HIGH_MASK: u64 = 0x1F0;

/// 5-bit character -> code map (`stringId.c` `stringIdBit5`). Valid chars map to non-zero codes.
const MAP5: &[u8; 256] = &[
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 27, 0, 0, 0, 0, 28, 0, 0, 29, 30, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    25, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
];

/// 5-bit code -> character decode map: `!abcdefghijklmnopqrstuvwxyz-256!`.
const MAP5_DECODE: &[u8; 32] = b"!abcdefghijklmnopqrstuvwxyz-256!";

/// 6-bit character -> code map (`stringId.c` `stringIdBit6`).
const MAP6: &[u8; 256] = &[
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 27, 0, 0, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 0, 0,
    0, 0, 0, 0, 0, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
    58, 59, 60, 61, 62, 63, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// 6-bit code -> character decode map: `!abcdefghijklmnopqrstuvwxyz-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ`.
const MAP6_DECODE: &[u8; 64] = b"!abcdefghijklmnopqrstuvwxyz-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Decode a byte to its 5-bit code, or `None` if not encodable.
fn char_to_code5(byte: u8) -> Option<u8> {
    let code = MAP5[byte as usize];
    if code == 0 { None } else { Some(code) }
}

/// Decode a byte to its 6-bit code, or `None` if not encodable.
fn char_to_code6(byte: u8) -> Option<u8> {
    let code = MAP6[byte as usize];
    if code == 0 { None } else { Some(code) }
}

/// Encode `buffer[..size]` in 5-bit mode, or 0 if it cannot be encoded.
///
/// Character `i` occupies bits `4 + 5 * i`, matching the `strIdBitFromZN(stringIdBit5, ...)`
/// fallthrough switch in `stringId.c`.
fn str_id_bit5_from_zn(buffer: &[u8], size: usize) -> StringId {
    if size > STRID5_MAX {
        return 0;
    }

    let mut result: StringId = 0;
    for (i, byte) in buffer.iter().take(size).enumerate() {
        match char_to_code5(*byte) {
            Some(code) => result |= (code as StringId) << (4 + 5 * i),
            None => return 0,
        }
    }
    result
}

/// Encode `buffer[..size]` in 6-bit mode, or 0 if it cannot be encoded.
///
/// Character `i` occupies bits `4 + 6 * i`, matching `strIdBitFromZN(stringIdBit6, ...)`.
fn str_id_bit6_from_zn(buffer: &[u8], size: usize) -> StringId {
    if size > STRID6_MAX {
        return 0;
    }

    // Header bit for 6-bit encoding
    let mut result: StringId = 1;
    for (i, byte) in buffer.iter().take(size).enumerate() {
        match char_to_code6(*byte) {
            Some(code) => result |= (code as StringId) << (4 + 6 * i),
            None => return 0,
        }
    }
    result
}

/// Encode bytes as a StringId, optionally adding a sequence value.
///
/// Mirrors `strIdFromZN()`: 5-bit encoding is tried first and 6-bit when that fails; an
/// unencodable string returns 0 (`strIdBitFromZN` semantics) rather than panicking, matching the
/// upstream return of 0 for unencodable input. When a sequence is given, it is packed into the
/// header bits exactly as `stringId.c:253-275`.
///
/// # Panics
/// If `sequence > STRING_ID_SEQ_MAX`, matching the upstream `AssertError`.
pub fn str_id_from_zn(buffer: &[u8], size: usize, sequence: u32) -> StringId {
    // 5-bit first, then fall back to 6-bit (stringId.c:241-247).
    let mut result = str_id_bit5_from_zn(buffer, size);
    if result == 0 {
        result = str_id_bit6_from_zn(buffer, size);
    }

    if sequence != STRING_ID_SEQ_NONE {
        if sequence < STRING_ID_SEQ_HIGH_MIN {
            result |= (sequence as StringId + 1) << STRING_ID_BIT;
        } else {
            assert!(
                sequence <= STRING_ID_SEQ_MAX,
                "assertion 'sequence <= STRING_ID_SEQ_MAX' failed"
            );

            // Capture the encoding bit before it is moved out of the way (stringId.c:264).
            let bit = result & STRING_ID_BIT;

            // Shift to remove the bit marker and make space for high sequence, then restore the
            // low bits including the seq marker and the encoding bit.
            result >>= STRING_ID_BIT;
            result <<= STRING_ID_SEQ_HIGH_SHIFT + STRING_ID_BIT as u32;
            result |= ((sequence - STRING_ID_SEQ_HIGH_MIN) as StringId) << STRING_ID_HEADER_SHIFT
                | STRING_ID_SEQ_LOW_MASK
                | bit;
        }
    }

    result
}

/// Decode a StringId into `buffer`, returning the number of bytes written (not NUL-terminated).
///
/// Mirrors `strIdToZN()`.
///
/// # Panics
/// If `str_id` is 0 (invalid) or `buffer` is too small to hold the decoded string
/// (up to `STRID_MAX` bytes).
pub fn str_id_to_zn(str_id: StringId, buffer: &mut [u8]) -> usize {
    assert!(str_id != 0, "assertion 'strId != 0' failed");
    assert!(buffer.len() >= STRID_MAX, "buffer too small for StringId");

    let bit = str_id & STRING_ID_BIT;
    let mut working: StringId = if (str_id & STRING_ID_SEQ_LOW_MASK) == STRING_ID_SEQ_LOW_MASK {
        str_id >> (STRING_ID_SEQ_HIGH_SHIFT + STRING_ID_HEADER_SHIFT)
    } else {
        str_id >> STRING_ID_HEADER_SHIFT
    };

    if bit == 0 {
        let mut idx: usize = 0;
        loop {
            buffer[idx] = MAP5_DECODE[(working & 0x1F) as usize];
            working >>= 5;
            idx += 1;
            if working == 0 {
                return idx;
            }
        }
    } else {
        let mut idx: usize = 0;
        loop {
            buffer[idx] = MAP6_DECODE[(working & 0x3F) as usize];
            working >>= 6;
            idx += 1;
            if working == 0 {
                return idx;
            }
        }
    }
}

/// Decode a StringId into a byte string (with the decoded payload only).
#[must_use]
pub fn str_id_to_bytes(str_id: StringId) -> Vec<u8> {
    let mut buffer = [0u8; STRID_MAX];
    let size = str_id_to_zn(str_id, &mut buffer);
    buffer[..size].to_vec()
}

/// Extract the sequence value from a StringId.
///
/// Mirrors `strIdSeq()`. The valid sequence range asserted upstream is
/// `0 <= seq <= STRING_ID_SEQ_MAX`.
#[must_use]
pub fn str_id_seq(str_id: StringId) -> u32 {
    let sequence = str_id & STRING_ID_SEQ_LOW_MASK;
    if sequence != STRING_ID_SEQ_LOW_MASK {
        ((sequence >> STRING_ID_BIT) - 1) as u32
    } else {
        ((str_id & STRING_ID_SEQ_HIGH_MASK) >> STRING_ID_HEADER_SHIFT) as u32
            + STRING_ID_SEQ_HIGH_MIN
    }
}
