//! Behavior tests for the type primitives, pinned against upstream buffer.c and encode.c.

use crate_types::String;
use crate_types::{
    Buffer, EncodingType, decode_hex, decode_to_bin, decode_to_bin_size, encode_hex, encode_to_str,
    encode_to_str_size,
};

#[test]
fn buffer_new_reports_capacity_as_size() {
    let buffer = Buffer::new(4);
    assert_eq!(buffer.size(), 4);
    assert_eq!(buffer.used(), 0);
    assert!(buffer.is_empty());
    assert!(!buffer.is_full());
    assert_eq!(buffer.remains(), 4);
    assert_eq!(buffer.bytes(), b"");
}

#[test]
fn buffer_append_grows_exactly_like_buf_cat_c() {
    // bufCatC() resizes to exactly used + catSize: no amortized doubling.
    let mut buffer = Buffer::new(4);
    assert_eq!(buffer.append(b"hello"), 5, "append returns bytes appended");
    assert_eq!(buffer.used(), 5);
    assert_eq!(buffer.size(), 5, "size grows to exactly the demand");
    assert_eq!(buffer.bytes(), b"hello");
}

#[test]
fn buffer_from_str_excludes_terminator() {
    let buffer = Buffer::from_str("abc");
    assert_eq!(buffer.used(), 3);
    assert_eq!(buffer.bytes(), b"abc");
}

#[test]
fn buffer_is_not_nul_terminated() {
    let buffer = Buffer::from_bytes(b"a\0b");
    assert_eq!(buffer.used(), 3);
    assert_eq!(buffer.bytes(), b"a\0b");
}

#[test]
fn buffer_append_clamped_truncates_without_growing() {
    let mut buffer = Buffer::new(2);
    let truncated = buffer.append_clamped(b"hello");
    assert!(truncated, "overflow must be reported");
    assert_eq!(buffer.used(), 2);
    assert_eq!(buffer.size(), 2, "clamped append never changes size");
    assert_eq!(buffer.bytes(), b"he");
    assert!(buffer.is_full());
}

#[test]
fn buffer_append_clamped_fits() {
    let mut buffer = Buffer::new(4);
    assert!(!buffer.append_clamped(b"ab"));
    assert_eq!(buffer.bytes(), b"ab");
}

#[test]
fn buffer_shrink_limits_writes() {
    let mut buffer = Buffer::new(10);
    assert!(!buffer.append_clamped(b"0123"));
    buffer.shrink(6); // limit >= used (4) holds, matching bufLimitSet()'s assert
    assert_eq!(buffer.size(), 6);
    assert!(buffer.append_clamped(b"xxxxxxxxxx"));
    assert_eq!(buffer.used(), 6, "writes beyond the limit are dropped");
    assert_eq!(buffer.bytes(), b"0123xx");
}

#[test]
#[should_panic(expected = "used <= bufSize")]
fn buffer_set_used_asserts_like_c() {
    let mut buffer = Buffer::new(2);
    buffer.set_used(3);
}

#[test]
fn hex_encode_is_lowercase_and_unseparated() {
    assert_eq!(encode_hex(b"").bytes(), b"");
    assert_eq!(encode_hex(b"abc").bytes(), b"616263");
    assert_eq!(encode_hex(&[0x00, 0xff, 0x10]).bytes(), b"00ff10");
}

#[test]
fn hex_decode_round_trips() {
    assert_eq!(decode_hex(b"").expect("empty"), b"");
    assert_eq!(decode_hex(b"616263").expect("valid"), b"abc");
    assert_eq!(
        decode_hex(b"00FF10").expect("uppercase ok"),
        [0x00, 0xff, 0x10]
    );
}

#[test]
fn hex_decode_reports_odd_length_first() {
    // Upstream checks length before characters (decodeToBinValidateHex).
    let error = decode_hex(b"abc").expect_err("odd length must fail");
    assert_eq!(error.code(), 29, "upstream FormatError");
    assert_eq!(error.message(), "hex size 3 is not evenly divisible by 2");
}

#[test]
fn hex_decode_reports_first_invalid_position() {
    let error = decode_hex(b"0g").expect_err("invalid char must fail");
    assert_eq!(error.message(), "hex invalid character found at position 1");
}

#[test]
fn hex_decode_rejects_high_bit_char() {
    // Upstream indexes the hex decode table with uint8_t (01c269c922ec) so a byte at or above
    // 0x80 can never be read out of the table and must be reported as an invalid character.
    let error = decode_hex(&[0x63, 0xc3]).expect_err("0xc3 must be invalid");
    assert_eq!(error.message(), "hex invalid character found at position 1");
}

// -------------------------------------------------------------------------------
// Full encode API tests (encodeTest.c)
// -------------------------------------------------------------------------------

const TEST_ENCODE_STR: &[u8] = b"string_to_encode\r\n"; // 18 bytes
const TEST_ENCODE_STR_WITH_NULL: &[u8] = b"string_to_encode\r\n\0"; // 19 bytes

#[test]
fn base64_encode_zero_size() {
    assert_eq!(encode_to_str_size(EncodingType::Base64, 0), 0);
}

#[test]
fn base64_encode_1_char() {
    let e = encode_to_str(EncodingType::Base64, &TEST_ENCODE_STR[..1]);
    assert_eq!(e.bytes(), b"cw==");
    assert_eq!(encode_to_str_size(EncodingType::Base64, 1), e.size());
}

#[test]
fn base64_encode_2_char() {
    let e = encode_to_str(EncodingType::Base64, &TEST_ENCODE_STR[..2]);
    assert_eq!(e.bytes(), b"c3Q=");
    assert_eq!(encode_to_str_size(EncodingType::Base64, 2), e.size());
}

#[test]
fn base64_encode_3_char() {
    let e = encode_to_str(EncodingType::Base64, &TEST_ENCODE_STR[..3]);
    assert_eq!(e.bytes(), b"c3Ry");
    assert_eq!(encode_to_str_size(EncodingType::Base64, 3), e.size());
}

#[test]
fn base64_encode_full_without_crlf() {
    let e = encode_to_str(
        EncodingType::Base64,
        &TEST_ENCODE_STR[..TEST_ENCODE_STR.len() - 2],
    );
    assert_eq!(e.bytes(), b"c3RyaW5nX3RvX2VuY29kZQ==");
    assert_eq!(
        encode_to_str_size(EncodingType::Base64, TEST_ENCODE_STR.len() - 2),
        e.size(),
    );
}

#[test]
fn base64_encode_full_with_crlf() {
    let e = encode_to_str(EncodingType::Base64, TEST_ENCODE_STR);
    assert_eq!(e.bytes(), b"c3RyaW5nX3RvX2VuY29kZQ0K");
    assert_eq!(
        encode_to_str_size(EncodingType::Base64, TEST_ENCODE_STR.len()),
        e.size()
    );
}

#[test]
fn base64_encode_full_with_crlf_and_null() {
    let source = TEST_ENCODE_STR_WITH_NULL;
    let e = encode_to_str(EncodingType::Base64, source);
    assert_eq!(e.bytes(), b"c3RyaW5nX3RvX2VuY29kZQ0KAA==");
    assert_eq!(
        encode_to_str_size(EncodingType::Base64, source.len()),
        e.size()
    );
}

#[test]
fn base64_decode_full() {
    let decoded =
        decode_to_bin(EncodingType::Base64, b"c3RyaW5nX3RvX2VuY29kZQ0KAA==").expect("decode ok");
    assert_eq!(decoded, TEST_ENCODE_STR_WITH_NULL);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64, b"c3RyaW5nX3RvX2VuY29kZQ0KAA==").expect("size"),
        TEST_ENCODE_STR_WITH_NULL.len(),
    );
}

#[test]
fn base64_decode_full_no_null() {
    let decoded =
        decode_to_bin(EncodingType::Base64, b"c3RyaW5nX3RvX2VuY29kZQ0K").expect("decode ok");
    assert_eq!(decoded, TEST_ENCODE_STR);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64, b"c3RyaW5nX3RvX2VuY29kZQ0K").expect("size"),
        TEST_ENCODE_STR.len(),
    );
}

#[test]
fn base64_decode_full_short() {
    let decoded =
        decode_to_bin(EncodingType::Base64, b"c3RyaW5nX3RvX2VuY29kZQ==").expect("decode ok");
    assert_eq!(decoded.len(), TEST_ENCODE_STR.len() - 2);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64, b"c3RyaW5nX3RvX2VuY29kZQ==").expect("size"),
        TEST_ENCODE_STR.len() - 2,
    );
}

#[test]
fn base64_decode_3_char() {
    let decoded = decode_to_bin(EncodingType::Base64, b"c3Ry").expect("decode ok");
    assert_eq!(decoded[..3], TEST_ENCODE_STR[..3]);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64, b"c3Ry").expect("size"),
        3
    );
}

#[test]
fn base64_decode_2_char() {
    let decoded = decode_to_bin(EncodingType::Base64, b"c3Q=").expect("decode ok");
    assert_eq!(decoded[..2], TEST_ENCODE_STR[..2]);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64, b"c3Q=").expect("size"),
        2
    );
}

#[test]
fn base64_decode_1_char() {
    let decoded = decode_to_bin(EncodingType::Base64, b"cw==").expect("decode ok");
    assert_eq!(decoded[..1], TEST_ENCODE_STR[..1]);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64, b"cw==").expect("size"),
        1
    );
}

#[test]
fn base64_decode_empty() {
    let decoded = decode_to_bin(EncodingType::Base64, b"").expect("decode ok");
    assert!(decoded.is_empty());
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64, b"").expect("size"),
        0
    );
}

#[test]
fn base64_decode_invalid_char() {
    let err = decode_to_bin(EncodingType::Base64, b"cc$=").expect_err("invalid char");
    assert_eq!(
        err.message(),
        "base64 invalid character found at position 2"
    );
}

#[test]
fn base64_decode_rejects_high_bit_char() {
    // Upstream indexes the decode table with uint8_t (01c269c922ec) so a byte at or above 0x80
    // can never be read out of the table and must be reported as an invalid character.
    let err = decode_to_bin(EncodingType::Base64, &[0x63, 0xc3, 0xa9, 0x3d])
        .expect_err("0xc3 must be invalid");
    assert_eq!(
        err.message(),
        "base64 invalid character found at position 1"
    );
}

#[test]
fn base64_decode_wrong_size() {
    let err = decode_to_bin(EncodingType::Base64, b"c3").expect_err("wrong size");
    assert_eq!(err.message(), "base64 size 2 is not evenly divisible by 4");
}

#[test]
fn base64_decode_equals_in_wrong_position() {
    let err = decode_to_bin(EncodingType::Base64, b"c===").expect_err("= in wrong position");
    assert_eq!(
        err.message(),
        "base64 '=' character may only appear in last two positions",
    );
}

#[test]
fn base64_decode_last_char_not_equals() {
    let err = decode_to_bin(EncodingType::Base64, b"cc=c").expect_err("last char not =");
    assert_eq!(
        err.message(),
        "base64 last character must be '=' if second to last is",
    );
}

// -------------------------------------------------------------------------------
// Base64Url encode tests (encodeTest.c)
// -------------------------------------------------------------------------------

#[test]
fn base64url_encode_zero_size() {
    assert_eq!(encode_to_str_size(EncodingType::Base64Url, 0), 0);
}

#[test]
fn base64url_encode_1_char() {
    let e = encode_to_str(EncodingType::Base64Url, &TEST_ENCODE_STR[..1]);
    assert_eq!(e.bytes(), b"cw");
    assert_eq!(encode_to_str_size(EncodingType::Base64Url, 1), e.size());
}

#[test]
fn base64url_encode_2_char() {
    let e = encode_to_str(EncodingType::Base64Url, &TEST_ENCODE_STR[..2]);
    assert_eq!(e.bytes(), b"c3Q");
    assert_eq!(encode_to_str_size(EncodingType::Base64Url, 2), e.size());
}

#[test]
fn base64url_encode_3_char() {
    let e = encode_to_str(EncodingType::Base64Url, &TEST_ENCODE_STR[..3]);
    assert_eq!(e.bytes(), b"c3Ry");
    assert_eq!(encode_to_str_size(EncodingType::Base64Url, 3), e.size());
}

#[test]
fn base64url_encode_full_without_crlf() {
    let e = encode_to_str(
        EncodingType::Base64Url,
        &TEST_ENCODE_STR[..TEST_ENCODE_STR.len() - 2],
    );
    assert_eq!(e.bytes(), b"c3RyaW5nX3RvX2VuY29kZQ");
    assert_eq!(
        encode_to_str_size(EncodingType::Base64Url, TEST_ENCODE_STR.len() - 2),
        e.size(),
    );
}

#[test]
fn base64url_encode_full_with_crlf() {
    let e = encode_to_str(EncodingType::Base64Url, TEST_ENCODE_STR);
    assert_eq!(e.bytes(), b"c3RyaW5nX3RvX2VuY29kZQ0K");
    assert_eq!(
        encode_to_str_size(EncodingType::Base64Url, TEST_ENCODE_STR.len()),
        e.size()
    );
}

#[test]
fn base64url_encode_full_with_crlf_and_null() {
    let source = TEST_ENCODE_STR_WITH_NULL;
    let e = encode_to_str(EncodingType::Base64Url, source);
    assert_eq!(e.bytes(), b"c3RyaW5nX3RvX2VuY29kZQ0KAA");
    assert_eq!(
        encode_to_str_size(EncodingType::Base64Url, source.len()),
        e.size()
    );
}

#[test]
fn base64url_decode_full_with_crlf_and_null() {
    let enc = b"c3RyaW5nX3RvX2VuY29kZQ0KAA";
    let decoded = decode_to_bin(EncodingType::Base64Url, enc).expect("decode");
    assert_eq!(decoded, TEST_ENCODE_STR_WITH_NULL);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64Url, enc).expect("size"),
        TEST_ENCODE_STR_WITH_NULL.len(),
    );
}

#[test]
fn base64url_decode_full_with_crlf() {
    let enc = b"c3RyaW5nX3RvX2VuY29kZQ0K";
    let decoded = decode_to_bin(EncodingType::Base64Url, enc).expect("decode");
    assert_eq!(decoded, TEST_ENCODE_STR);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64Url, enc).expect("size"),
        TEST_ENCODE_STR.len(),
    );
}

#[test]
fn base64url_decode_two_char_group() {
    let decoded = decode_to_bin(EncodingType::Base64Url, b"c3Q").expect("decode");
    assert_eq!(decoded, &TEST_ENCODE_STR[..2]);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64Url, b"c3Q").expect("size"),
        2
    );
}

#[test]
fn base64url_decode_one_char_group() {
    let decoded = decode_to_bin(EncodingType::Base64Url, b"cw").expect("decode");
    assert_eq!(decoded, &TEST_ENCODE_STR[..1]);
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64Url, b"cw").expect("size"),
        1
    );
}

#[test]
fn base64url_decode_empty() {
    assert_eq!(
        decode_to_bin(EncodingType::Base64Url, b"").expect("decode"),
        Vec::<u8>::new()
    );
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64Url, b"").expect("size"),
        0
    );
}

#[test]
fn base64url_decode_url_alphabet() {
    assert_eq!(
        decode_to_bin(EncodingType::Base64Url, b"-_-_").expect("decode"),
        &[0xfb, 0xff, 0xbf],
    );
    assert_eq!(
        decode_to_bin_size(EncodingType::Base64Url, b"-_-_").expect("size"),
        3
    );
}

#[test]
fn base64url_decode_size_not_valid() {
    let err = decode_to_bin(EncodingType::Base64Url, b"c3Ryc").expect_err("size");
    assert_eq!(err.message(), "base64url size 5 is not valid");
    let err = decode_to_bin_size(EncodingType::Base64Url, b"c3Ryc").expect_err("size");
    assert_eq!(err.message(), "base64url size 5 is not valid");
}

#[test]
fn base64url_decode_invalid_character_padding() {
    let err = decode_to_bin(EncodingType::Base64Url, b"cw==").expect_err("padding");
    assert_eq!(
        err.message(),
        "base64url invalid character found at position 2"
    );
}

#[test]
fn base64url_decode_invalid_character_standard_alphabet() {
    let err = decode_to_bin(EncodingType::Base64Url, b"c+/").expect_err("plus slash");
    assert_eq!(
        err.message(),
        "base64url invalid character found at position 1"
    );
}

#[test]
fn base64url_decode_invalid_character_non_ascii() {
    let err = decode_to_bin(EncodingType::Base64Url, b"c\xc3\xa9").expect_err("non ascii");
    assert_eq!(
        err.message(),
        "base64url invalid character found at position 1"
    );
}

#[test]
fn base64url_round_trip() {
    for len in 0..=TEST_ENCODE_STR_WITH_NULL.len() {
        let source = &TEST_ENCODE_STR_WITH_NULL[..len];
        let enc = encode_to_str(EncodingType::Base64Url, source);
        let decoded = decode_to_bin(EncodingType::Base64Url, enc.bytes()).expect("round trip");
        assert_eq!(decoded, source, "round trip at length {len}");
        assert_eq!(
            decode_to_bin_size(EncodingType::Base64Url, enc.bytes()).expect("size"),
            len,
        );
    }
}

// -------------------------------------------------------------------------------
// Hex encode/decode tests (encodeTest.c)
// -------------------------------------------------------------------------------

#[test]
fn hex_encode_1_char() {
    let e = encode_to_str(EncodingType::Hex, &TEST_ENCODE_STR[..1]);
    assert_eq!(e.bytes(), b"73");
    assert_eq!(encode_to_str_size(EncodingType::Hex, 1), e.size());
}

#[test]
fn hex_encode_full_with_crlf() {
    let e = encode_to_str(EncodingType::Hex, TEST_ENCODE_STR);
    assert_eq!(e.bytes(), b"737472696e675f746f5f656e636f64650d0a");
    assert_eq!(
        encode_to_str_size(EncodingType::Hex, TEST_ENCODE_STR.len()),
        e.size()
    );
}

#[test]
fn hex_encode_full_with_crlf_and_null() {
    let source = TEST_ENCODE_STR_WITH_NULL;
    let e = encode_to_str(EncodingType::Hex, source);
    assert_eq!(e.bytes(), b"737472696e675f746f5f656e636f64650d0a00");
    assert_eq!(
        encode_to_str_size(EncodingType::Hex, source.len()),
        e.size()
    );
}

#[test]
fn hex_decode_full() {
    let decoded = decode_to_bin(EncodingType::Hex, b"737472696e675f746f5f656e636f64650d0a00")
        .expect("decode ok");
    assert_eq!(decoded, TEST_ENCODE_STR_WITH_NULL);
    assert_eq!(
        decode_to_bin_size(EncodingType::Hex, b"737472696e675f746f5f656e636f64650d0a00")
            .expect("size"),
        TEST_ENCODE_STR_WITH_NULL.len(),
    );
}

#[test]
fn hex_decode_mixed_case() {
    let decoded = decode_to_bin(EncodingType::Hex, b"0123456789AaBbCcDdEeFf").expect("decode");
    let encoded = encode_to_str(EncodingType::Hex, &decoded);
    assert_eq!(encoded.bytes(), b"0123456789aabbccddeeff");
}

#[test]
fn hex_decode_all_values() {
    let mut all_values = Vec::with_capacity(256);
    for i in 0..256 {
        all_values.push(i as u8);
    }
    let encoded = encode_to_str(EncodingType::Hex, &all_values);
    assert_eq!(encoded.size(), 512, "all values encoded size");
    let decoded = decode_to_bin(EncodingType::Hex, encoded.bytes()).expect("decode");
    assert_eq!(decoded, all_values, "all values decoded");
}

#[test]
fn hex_decode_odd_length() {
    let err = decode_to_bin(EncodingType::Hex, b"c").expect_err("odd length");
    assert_eq!(err.message(), "hex size 1 is not evenly divisible by 2");
}

#[test]
fn hex_decode_invalid_char() {
    let err = decode_to_bin(EncodingType::Hex, b"hh").expect_err("invalid hex char");
    assert_eq!(err.message(), "hex invalid character found at position 0");
}

// -------------------------------------------------------------------------------
// String.from_time / cat_time / from_encode / cat_encode tests
// -------------------------------------------------------------------------------

#[test]
fn string_from_time() {
    // Epoch 0 = 1970-01-01 00:00:00 UTC
    let s = String::from_time(b"%Y-%m-%d %H:%M:%S", 0, true);
    assert_eq!(s.bytes(), b"1970-01-01 00:00:00");
}

#[test]
fn string_cat_time() {
    let mut s = String::from_bytes(b"prefix-");
    s.cat_time(b"%Y%m%d-%H%M%S", 0, true);
    assert_eq!(s.bytes(), b"prefix-19700101-000000");
}

#[test]
fn string_from_encode_hex() {
    let s = String::from_encode(EncodingType::Hex, b"abc");
    assert_eq!(s.bytes(), b"616263");
}

#[test]
fn string_cat_encode_base64() {
    let mut s = String::from_bytes(b"b64:");
    s.cat_encode(EncodingType::Base64, b"abc");
    assert_eq!(s.bytes(), b"b64:YWJj");
}

#[test]
fn string_from_encode_base64url() {
    let s = String::from_encode(EncodingType::Base64Url, b"\0\x01\x02");
    assert_eq!(s.bytes(), b"AAEC");
}

#[test]
fn string_cat_time_epoch_seconds() {
    let mut s = String::new();
    s.cat_time(b"%s", 1578500295i64, true);
    assert_eq!(s.bytes(), b"1578500295");
}
