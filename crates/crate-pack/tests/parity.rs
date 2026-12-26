//! Parity tests for the pack codec against the upstream implementation.
//!
//! The oracle is upstream's own test suite. `test/src/module/common/type/packTest.c` writes a
//! ~40-field pack and asserts the exact byte sequence it produces, and `src/common/type/pack.h`
//! declares the `pckType*` StringId values. Both are reproduced here verbatim so a change to this
//! crate that alters a single wire byte fails the build.
//!
//! Reference: `/root/pgbackrest/test/src/module/common/type/packTest.c` (write sequence at
//! lines 44-122, expected hex at lines 184-228, read assertions at lines 245-269).

use crate_pack::pack_type::PackType;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::Buffer;

/// Decode a hex string into bytes.
fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0, "hex string must have even length");
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex"))
        .collect()
}

/// Encode bytes as lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// PackType tags (upstream src/common/type/pack.h:116-129)
// ---------------------------------------------------------------------------

/// The `pckType*` enum values are `STRID5`/`STRID6` hashes of the type name. Note that the
/// two-character names use `STRID6` and everything else `STRID5`; the constants are asserted
/// literally so the Rust table cannot drift from the C header.
#[test]
fn pack_type_tags_match_upstream_header() {
    let expected: [(PackType, u64, &str); 13] = [
        (PackType::Array, 0x190ca410, "array"),
        (PackType::Bin, 0x39220, "bin"),
        (PackType::Bool, 0x63de20, "bool"),
        (PackType::I32, 0x1e7c91, "i32"),
        (PackType::I64, 0x208891, "i64"),
        (PackType::Obj, 0x284f0, "obj"),
        (PackType::Mode, 0x291ed0, "mode"),
        (PackType::Pack, 0x58c300, "pack"),
        (PackType::Str, 0x4a930, "str"),
        (PackType::StrId, 0x44ca930, "strid"),
        (PackType::Time, 0x2b5340, "time"),
        (PackType::U32, 0x1e7d51, "u32"),
        (PackType::U64, 0x208951, "u64"),
    ];

    for (pack_type, tag, name) in expected {
        assert_eq!(pack_type.tag(), tag, "{name} tag");
        assert_eq!(pack_type.name(), name, "{name} name");
        assert_eq!(
            PackType::from_tag(tag),
            Some(pack_type),
            "{name} reverse lookup"
        );
    }

    // An unassigned StringId is not a pack type.
    assert_eq!(PackType::from_tag(0), None);
    assert_eq!(PackType::from_tag(0x123456), None);
}

// ---------------------------------------------------------------------------
// Golden write: upstream packTest.c expected bytes
// ---------------------------------------------------------------------------

/// Reproduce the exact write sequence of `packTest.c:44-122` and compare the output to the hex
/// asserted at `packTest.c:184-228`. This single test covers field id gaps, both value-in-tag and
/// value-out-of-tag integer encodings, zigzag, nulls, `defaultValue` skipping, `defaultWrite`,
/// nested obj/array, extended type maps (time/bin/pack/mode), sizes, strId, strLst and the pack
/// terminator.
#[test]
fn golden_write_matches_upstream_packtest_hex() {
    // Expected bytes, one string per field as upstream lists them.
    let expected = concat!(
        "98e803",                                           //  1, u64, 488 (0750 octal)
        "98fd9fad8f07",                                     //  2, u64, 1911246845
        "9c01ffffffffffffffffff01",                         //  7, u64, 0xFFFFFFFFFFFFFFFF
        "9601",                                             // 10, u64, 1
        "984d",                                             // 11, u64, 77
        "887f",                                             // 12, u32, 127
        "44",                                               // 13, i64, -1
        "34",                                               // 14, i32, -1
        "28",                                               // 15, bool, true
        "2401",                                             // 20, bool, false
        "57",                                               // 28, obj begin
        "28",                                               //      1, bool, true
        "20",                                               //      2, bool, false
        "aac0a6ad01",                                       //      5, strid, time
        "f903c703",                                         //      7, mode, 0707
        "00",                                               //     obj end
        "1801",                                             // 37, array begin
        "90",                                               //      1, u64, 0
        "94",                                               //      2, u64, 1
        "9802",                                             //      3, u64, 2
        "9803",                                             //      4, u64, 3
        "00",                                               //     array end
        "780673616d706c65",                                 // 38, str, sample
        "7816656e6f756768746f696e637265617365627566666572", // 39, str, enoughtoincreasebuffer
        "70",                                               // 40, str, zero length
        "7805736d616c6c",                                   // 41, str, small
        "70",                                               // 42, str, zero length
        "72",                                               // 45, str, zero length
        "81",                                               // 47, u32, 0
        "10",                                               // 48, array begin
        "50",                                               //      1, obj begin
        "38d608",                                           //           1, i32, 555
        "39920c",                                           //           3, i32, 777
        "4902",                                             //           5, i64, 1
        "95",                                               //           7, u64, 1
        "00",                                               //         obj end
        "790141",                                           //      3, str, A
        "f90042",                                           //      5, time, 33
        "f8008401",                                         //      6, time, 66
        "00",                                               //     array end
        "f80106050403020100",                               // 49, bin, 050403020100
        "f101",                                             // 51, bin, zero length
        "f0020998d902790373756200",                         // 52, pack, 1:u64:345, 3:str:sub
        "11780161780362636400",                             // 54, strlst, 1:str:a, 2:str:bcd
        "00",                                               // end
    );

    let mut w = PackWrite::new(1024);

    // packTest.c:44-55 — root level scalars and flags
    w.write_u64(0o750, WriteParam::Default).unwrap();
    w.write_u64(1_911_246_845, WriteParam::Default).unwrap();
    w.write_u64(0xFFFF_FFFF_FFFF_FFFF, WriteParam::Id(7))
        .unwrap();
    w.write_u64(1, WriteParam::Id(10)).unwrap();
    w.write_u64(77, WriteParam::Default).unwrap();
    w.write_u32(127, WriteParam::Id(12)).unwrap();
    w.write_i64(-1, WriteParam::Id(13)).unwrap();
    w.write_i32(-1, WriteParam::Default).unwrap();
    w.write_bool(true, WriteParam::Default).unwrap();
    w.write_bool(false, WriteParam::IdDefaultWrite(20)).unwrap();

    // packTest.c:56-63 — obj with bools, strId, mode (two fields skipped as defaults)
    w.write_obj_begin(IdParam::Id(28)).unwrap();
    w.write_bool(true, WriteParam::Default).unwrap();
    w.write_bool(false, WriteParam::DefaultWrite).unwrap();
    w.write_str_id(PackType::Time.tag(), WriteParam::Id(5))
        .unwrap();
    w.write_str_id(
        PackType::Time.tag(),
        WriteParam::DefaultValue(PackType::Time.tag()),
    )
    .unwrap();
    w.write_mode(0o707, WriteParam::Id(7)).unwrap();
    w.write_mode(0o644, WriteParam::DefaultValue(0o644))
        .unwrap();
    w.write_obj_end().unwrap();

    // packTest.c:64-69 — array of u64s
    w.write_array_begin(IdParam::Id(37)).unwrap();
    w.write_u64(0, WriteParam::DefaultWrite).unwrap();
    w.write_u64(1, WriteParam::Default).unwrap();
    w.write_u64(2, WriteParam::Default).unwrap();
    w.write_u64(3, WriteParam::Default).unwrap();
    w.write_array_end().unwrap();

    // packTest.c:70-79 — strings, including zero length and two NULLs
    w.write_str(Some(b"sample"), WriteParam::Id(38)).unwrap();
    w.write_str(Some(b"enoughtoincreasebuffer"), WriteParam::Default)
        .unwrap();
    w.write_str(Some(b""), WriteParam::Default).unwrap();
    w.write_str(Some(b"small"), WriteParam::Id(41)).unwrap();
    w.write_str(Some(b""), WriteParam::Default).unwrap();
    w.write_str(None, WriteParam::Id(43)).unwrap();
    w.write_str(None, WriteParam::Default).unwrap();
    w.write_str(Some(b""), WriteParam::Default).unwrap();
    w.write_u32(0, WriteParam::Default).unwrap();
    w.write_u32(0, WriteParam::DefaultValue(1)).unwrap();

    // packTest.c:80-97 — nested array/obj with an explicit NULL
    w.write_array_begin(IdParam::Default).unwrap();
    w.write_obj_begin(IdParam::Default).unwrap();
    w.write_i32(555, WriteParam::Default).unwrap();
    w.write_i32(777, WriteParam::Id(3)).unwrap();
    w.write_i64(0, WriteParam::Default).unwrap();
    w.write_i64(1, WriteParam::Default).unwrap();
    w.write_u64(0, WriteParam::Default).unwrap();
    w.write_u64(1, WriteParam::Default).unwrap();
    w.write_obj_end().unwrap();
    w.write_null().unwrap();
    w.write_str(Some(b"A"), WriteParam::DefaultValue(Some(b"")))
        .unwrap();
    w.write_time(0, WriteParam::Default).unwrap();
    w.write_time(33, WriteParam::Default).unwrap();
    w.write_time(66, WriteParam::Id(6)).unwrap();
    w.write_i32(1, WriteParam::DefaultValue(1)).unwrap();
    w.write_bool(false, WriteParam::Default).unwrap();
    w.write_array_end().unwrap();

    // packTest.c:99-102 — binary
    let bin = Buffer::from_bytes(&[0x05, 0x04, 0x03, 0x02, 0x01, 0x00]);
    w.write_bin(Some(&bin), IdParam::Default).unwrap();
    w.write_bin(None, IdParam::Default).unwrap();
    let empty = Buffer::from_bytes(&[]);
    w.write_bin(Some(&empty), IdParam::Default).unwrap();

    // packTest.c:104-111 — nested pack
    let mut sub = PackWrite::new(64);
    sub.write_u64(345, WriteParam::Default).unwrap();
    sub.write_str(Some(b"sub"), WriteParam::Id(3)).unwrap();
    sub.write_end().unwrap();
    w.write_pack(Some(sub.result()), IdParam::Default).unwrap();
    w.write_pack(None, IdParam::Default).unwrap();

    // packTest.c:113-119 — string list
    let list = vec![b"a".to_vec(), b"bcd".to_vec()];
    w.write_str_lst(Some(&list), IdParam::Default).unwrap();
    w.write_str_lst(None, IdParam::Default).unwrap();

    w.write_end().unwrap();

    assert_eq!(
        hex(w.result()),
        expected,
        "pack bytes must match upstream packTest.c byte for byte"
    );
}

// ---------------------------------------------------------------------------
// Golden read: the same bytes decoded back
// ---------------------------------------------------------------------------

/// Read the upstream golden bytes and reproduce the assertions of `packTest.c:245-269`.
#[test]
fn golden_read_matches_upstream_packtest() {
    let bytes = unhex(concat!(
        "98e803",
        "98fd9fad8f07",
        "9c01ffffffffffffffffff01",
        "9601",
        "984d",
        "887f",
        "44",
        "34",
        "28",
        "2401",
        "57",
        "28",
        "20",
        "aac0a6ad01",
        "f903c703",
        "00",
        "1801",
        "90",
        "94",
        "9802",
        "9803",
        "00",
        "780673616d706c65",
        "7816656e6f756768746f696e637265617365627566666572",
        "70",
        "7805736d616c6c",
        "70",
        "72",
        "81",
        "10",
        "50",
        "38d608",
        "39920c",
        "4902",
        "95",
        "00",
        "790141",
        "f90042",
        "f8008401",
        "00",
        "f80106050403020100",
        "f101",
        "f0020998d902790373756200",
        "11780161780362636400",
        "00",
    ));

    let mut r = PackRead::new(&bytes);

    // packTest.c:245-246 — implicit ids 1 and 2
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 0o750);
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 1_911_246_845);

    // packTest.c:247-248 — re-reading a consumed id and reading a u64 as u32 both error
    assert!(
        r.read_u64(ReadParam::Id(2)).is_err(),
        "field 2 was already read"
    );
    assert!(
        r.read_u32(ReadParam::Id(7)).is_err(),
        "field 7 is type 'u64' but expected 'u32'"
    );

    // packTest.c:249-257 — id gaps, nulls and typed reads
    assert_eq!(r.read_u64(ReadParam::Id(7)).unwrap(), 0xFFFF_FFFF_FFFF_FFFF);
    assert!(r.read_null(IdParam::Id(9)).unwrap(), "field 9 is null");
    assert!(
        !r.read_null(IdParam::Id(10)).unwrap(),
        "field 10 is not null"
    );
    assert_eq!(r.read_u64(ReadParam::Id(10)).unwrap(), 1);
    assert_eq!(r.read_u32(ReadParam::Id(12)).unwrap(), 127, "skip field 11");
    assert_eq!(r.read_i64(ReadParam::Default).unwrap(), -1);
    assert_eq!(r.read_i32(ReadParam::Id(14)).unwrap(), -1);
    assert!(r.read_bool(ReadParam::Id(15)).unwrap());
    assert!(!r.read_bool(ReadParam::Id(20)).unwrap());

    // packTest.c:259-268 — container walk
    assert!(r.read_obj_end().is_err(), "not in obj");
    r.read_obj_begin(IdParam::Id(28)).unwrap();
    assert!(r.read_array_end().is_err(), "not in array");
    assert!(r.read_bool(ReadParam::Default).unwrap());
    assert!(!r.read_bool(ReadParam::Default).unwrap());
    assert!(
        !r.read_bool(ReadParam::Default).unwrap(),
        "field 4 default is false"
    );
    assert!(r.read_null(IdParam::Id(4)).unwrap(), "field 4 is null");
    assert_eq!(
        r.read_str_id(ReadParam::Default).unwrap(),
        PackType::Time.tag()
    );
    assert_eq!(
        r.read_str_id(ReadParam::DefaultValue(PackType::Time.tag()))
            .unwrap(),
        PackType::Time.tag(),
        "read default strid"
    );
    assert_eq!(r.read_mode(ReadParam::Default).unwrap(), 0o707);
    assert_eq!(
        r.read_mode(ReadParam::DefaultValue(0o644)).unwrap(),
        0o644,
        "read default mode"
    );
    r.read_obj_end().unwrap();

    // packTest.c:270+ — the array of u64
    r.read_array_begin(IdParam::Id(37)).unwrap();
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 0);
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 1);
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 2);
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 3);
    r.read_array_end().unwrap();

    // strings
    assert_eq!(
        r.read_str(IdParam::Id(38)).unwrap().as_deref(),
        Some(&b"sample"[..])
    );
    assert_eq!(
        r.read_str(IdParam::Default).unwrap().as_deref(),
        Some(&b"enoughtoincreasebuffer"[..])
    );
    assert_eq!(
        r.read_str(IdParam::Default).unwrap().as_deref(),
        Some(&b""[..])
    );
    assert_eq!(
        r.read_str(IdParam::Id(41)).unwrap().as_deref(),
        Some(&b"small"[..])
    );
    assert_eq!(
        r.read_str(IdParam::Default).unwrap().as_deref(),
        Some(&b""[..])
    );
    assert_eq!(
        r.read_str(IdParam::Id(45)).unwrap().as_deref(),
        Some(&b""[..])
    );
    assert_eq!(r.read_u32(ReadParam::Id(47)).unwrap(), 0);

    // nested array/obj and binary
    r.read_array_begin(IdParam::Id(48)).unwrap();
    r.read_obj_begin(IdParam::Default).unwrap();
    assert_eq!(r.read_i32(ReadParam::Default).unwrap(), 555);
    assert_eq!(r.read_i32(ReadParam::Id(3)).unwrap(), 777);
    assert_eq!(r.read_i64(ReadParam::Id(5)).unwrap(), 1);
    assert_eq!(r.read_u64(ReadParam::Id(7)).unwrap(), 1);
    r.read_obj_end().unwrap();
    assert_eq!(
        r.read_str(IdParam::Id(3)).unwrap().as_deref(),
        Some(&b"A"[..])
    );
    assert_eq!(r.read_time(ReadParam::Id(5)).unwrap(), 33);
    assert_eq!(r.read_time(ReadParam::Id(6)).unwrap(), 66);
    r.read_array_end().unwrap();

    assert_eq!(
        r.read_bin(IdParam::Id(49)).unwrap().as_deref(),
        Some(&[0x05, 0x04, 0x03, 0x02, 0x01, 0x00][..])
    );

    // the nested pack still holds its own fields
    let nested = r.read_pack(IdParam::Id(52)).unwrap().unwrap();
    let mut nr = PackRead::new(&nested);
    assert_eq!(nr.read_u64(ReadParam::Default).unwrap(), 345);
    assert_eq!(
        nr.read_str(IdParam::Id(3)).unwrap().as_deref(),
        Some(&b"sub"[..])
    );
}

// ---------------------------------------------------------------------------
// Documented tag-byte examples (src/common/type/pack.c:25-60)
// ---------------------------------------------------------------------------

/// The header of pack.c works two tag bytes out by hand: a u64 whose value fits in the tag
/// (`b704`) and a negative i64 whose value spills into the following bytes (`5e021f`).
///
/// The id-delta and value bits of both examples reproduce exactly, but the **type nibble in the
/// comment is stale**: the comment says `b` is u64 and `5` is i64, while the current
/// `pckTypeMap` enum (pack.c:112-134) assigns `pckTypeMapU64 = 9` and `pckTypeMapI64 = 4`. The
/// golden bytes of packTest.c confirm the enum, not the comment (`98e803` for u64, `44` for
/// i64). The assertions below therefore expect the current nibble with the documented low bits.
#[test]
fn documented_tag_byte_examples() {
    // u64, value 1, previous field id 1 and this field id 11 (gap 10 -> delta 9).
    // Documented low bits 0x7 plus the follow-on byte 0x04, with u64's current nibble 9.
    let mut w = PackWrite::new(64);
    w.write_u64(0, WriteParam::IdDefaultWrite(1)).unwrap();
    w.write_u64(1, WriteParam::IdDefaultWrite(11)).unwrap();
    w.write_end().unwrap();
    assert_eq!(hex(w.result()), "90970400");

    // i64, value -16, previous field id 1 and this field id 12 (gap 11 -> delta 10).
    // Documented low bits 0xe, the delta byte 0x02 and the zigzag byte 0x1f, with i64's nibble 4.
    let mut w = PackWrite::new(64);
    w.write_u64(0, WriteParam::IdDefaultWrite(1)).unwrap();
    w.write_i64(-16, WriteParam::IdDefaultWrite(12)).unwrap();
    w.write_end().unwrap();
    assert_eq!(hex(w.result()), "904e021f00");
}

/// Simple single-field tag shapes derived from the format spec.
#[test]
fn simple_tag_shapes() {
    // bool true: type map 2 in the high nibble, value bit 3 set
    let mut w = PackWrite::new(16);
    w.write_bool(true, WriteParam::Default).unwrap();
    w.write_end().unwrap();
    assert_eq!(hex(w.result()), "2800");

    // str "hi": value/size bit set, size varint, bytes
    let mut w = PackWrite::new(16);
    w.write_str(Some(b"hi"), WriteParam::Default).unwrap();
    w.write_end().unwrap();
    assert_eq!(hex(w.result()), "78026869 00".replace(' ', ""));

    // empty obj: type map 5 in the high nibble, terminator, pack terminator
    let mut w = PackWrite::new(16);
    w.write_obj_begin(IdParam::Default).unwrap();
    w.write_obj_end().unwrap();
    w.write_end().unwrap();
    assert_eq!(hex(w.result()), "500000");

    // mode 0 spills the extended type map id (18 - 15 = 3) after the tag
    let mut w = PackWrite::new(16);
    w.write_mode(0, WriteParam::IdDefaultWrite(1)).unwrap();
    w.write_end().unwrap();
    assert_eq!(hex(w.result()), "f00300");
}

// ---------------------------------------------------------------------------
// Round-trips
// ---------------------------------------------------------------------------

/// Every field type survives a write/read cycle.
#[test]
fn round_trip_every_type() {
    let bin = Buffer::from_bytes(&[0xde, 0xad, 0xbe, 0xef]);

    let mut w = PackWrite::new(512);
    w.write_bool(true, WriteParam::Default).unwrap();
    w.write_i32(-123456, WriteParam::Default).unwrap();
    w.write_i64(-9876543210, WriteParam::Default).unwrap();
    w.write_u32(4_000_000_000, WriteParam::Default).unwrap();
    w.write_u64(u64::MAX, WriteParam::Default).unwrap();
    w.write_str(Some(b"string value"), WriteParam::Default)
        .unwrap();
    w.write_str_id(PackType::Array.tag(), WriteParam::Default)
        .unwrap();
    w.write_time(1_700_000_000, WriteParam::Default).unwrap();
    w.write_mode(0o600, WriteParam::Default).unwrap();
    w.write_bin(Some(&bin), IdParam::Default).unwrap();
    w.write_end().unwrap();

    let bytes = w.result().to_vec();
    let mut r = PackRead::new(&bytes);

    assert!(r.read_bool(ReadParam::Default).unwrap());
    assert_eq!(r.read_i32(ReadParam::Default).unwrap(), -123456);
    assert_eq!(r.read_i64(ReadParam::Default).unwrap(), -9876543210);
    assert_eq!(r.read_u32(ReadParam::Default).unwrap(), 4_000_000_000);
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), u64::MAX);
    assert_eq!(
        r.read_str(IdParam::Default).unwrap().as_deref(),
        Some(&b"string value"[..])
    );
    assert_eq!(
        r.read_str_id(ReadParam::Default).unwrap(),
        PackType::Array.tag()
    );
    assert_eq!(r.read_time(ReadParam::Default).unwrap(), 1_700_000_000);
    assert_eq!(r.read_mode(ReadParam::Default).unwrap(), 0o600);
    assert_eq!(
        r.read_bin(IdParam::Default).unwrap().as_deref(),
        Some(&[0xde, 0xad, 0xbe, 0xef][..])
    );
}

/// Arrays and objects nest to arbitrary depth.
#[test]
fn round_trip_nested_containers() {
    let mut w = PackWrite::new(256);
    w.write_obj_begin(IdParam::Default).unwrap();
    w.write_u64(7, WriteParam::Default).unwrap();
    w.write_array_begin(IdParam::Default).unwrap();
    w.write_str(Some(b"a"), WriteParam::Default).unwrap();
    w.write_str(Some(b"bc"), WriteParam::Default).unwrap();
    w.write_array_end().unwrap();
    w.write_obj_end().unwrap();
    w.write_end().unwrap();

    let bytes = w.result().to_vec();
    let mut r = PackRead::new(&bytes);

    r.read_obj_begin(IdParam::Default).unwrap();
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 7);
    r.read_array_begin(IdParam::Default).unwrap();
    assert_eq!(
        r.read_str(IdParam::Default).unwrap().as_deref(),
        Some(&b"a"[..])
    );
    assert_eq!(
        r.read_str(IdParam::Default).unwrap().as_deref(),
        Some(&b"bc"[..])
    );
    r.read_array_end().unwrap();
    r.read_obj_end().unwrap();
}

/// A field equal to its default is skipped and reads back as the default.
#[test]
fn default_value_is_skipped_and_read_back() {
    let mut w = PackWrite::new(64);
    w.write_u64(0, WriteParam::Default).unwrap();
    w.write_u64(42, WriteParam::DefaultValue(42)).unwrap();
    w.write_u64(99, WriteParam::Default).unwrap();
    w.write_end().unwrap();

    // Both defaulted fields are absent and counted as nulls, so the surviving field id is 3 and
    // the only bytes are its tag, the varint value (99 = 0x63) and the terminator.
    assert_eq!(hex(w.result()), "9a6300".to_string());

    let bytes = w.result().to_vec();
    let mut r = PackRead::new(&bytes);
    // Field 1 missing -> default 0; field 2 missing -> default 42; field 3 present.
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 0);
    assert_eq!(r.read_u64(ReadParam::DefaultValue(42)).unwrap(), 42);
    assert_eq!(r.read_u64(ReadParam::Default).unwrap(), 99);
}

/// Explicit ids must increase or the write is an error (upstream `CHECK`).
#[test]
fn non_increasing_id_is_an_error() {
    let mut w = PackWrite::new(64);
    w.write_u64(1, WriteParam::Id(5)).unwrap();
    assert!(
        w.write_u64(2, WriteParam::Id(5)).is_err(),
        "id must be greater than last id"
    );
}

/// Ending while a container is open is an error (upstream `ASSERT`).
#[test]
fn write_end_with_open_container_is_an_error() {
    let mut w = PackWrite::new(64);
    w.write_obj_begin(IdParam::Default).unwrap();
    assert!(w.write_end().is_err(), "tag stack depth must be 0");
}

// ---------------------------------------------------------------------------
// Malformed input
// ---------------------------------------------------------------------------

/// Malformed input returns an error rather than panicking. Truncation, unknown type map ids and
/// unterminated containers are the cases the upstream fuzz harness (`test/fuzz/pack.c`) targets.
#[test]
fn malformed_input_returns_error_not_panic() {
    // Empty buffer: no tag at all.
    let mut r = PackRead::new(&[]);
    assert!(r.read_u64(ReadParam::Default).is_err());

    // Unknown type map id 6 (the empty slot in the upstream table).
    let mut r = PackRead::new(&[0x60, 0x00]);
    assert!(r.read_next().is_err() || r.read_type().is_err());

    // Truncated string size.
    let mut r = PackRead::new(&[0x78]);
    assert!(r.read_str(IdParam::Default).is_err());

    // String size larger than the buffer.
    let mut r = PackRead::new(&[0x78, 0x7f, b'a']);
    assert!(r.read_str(IdParam::Default).is_err());

    // Unterminated object: obj begin then end of buffer.
    let mut r = PackRead::new(&[0x50]);
    r.read_obj_begin(IdParam::Default).unwrap();
    assert!(r.read_next().is_err());

    // Unterminated array.
    let mut r = PackRead::new(&[0x10]);
    r.read_array_begin(IdParam::Default).unwrap();
    assert!(r.read_next().is_err());

    // Truncated multi-byte varint value.
    let mut r = PackRead::new(&[0x98, 0xff]);
    assert!(r.read_u64(ReadParam::Default).is_err());

    // Garbage: every byte is 0xff, which claims an extended type map everywhere.
    let garbage = vec![0xffu8; 32];
    let mut r = PackRead::new(&garbage);
    let _ = r.read_next();
    let _ = r.read_type();
    let _ = r.read_u64(ReadParam::Default);
}

#[test]
fn oversized_and_invalid_tags_return_error_not_overflow() {
    // Regression (round 73 fuzz): the reader computed `pos + tagNextSize` and `mapId + 0xF` without
    // bounds, so a hostile size or map id panicked with "attempt to add with overflow" in a checked
    // build. Upstream checks the field size against the bytes remaining
    // (`pckReadTagNext`: "A pack read from a buffer cannot have a field larger than the bytes
    // remaining") and wraps the map-id add in a 32-bit `unsigned int`, so both must be a FormatError.

    // Bin field (extended map id 16), sized, with a size larger than any buffer (a 10-byte varint).
    let huge_size = [
        0xf8, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
    ];
    let mut r = PackRead::new(&huge_size);
    let err = r.read_next().expect_err("oversized field must be rejected");
    assert_eq!(err.message(), "unexpected EOF");

    // Extended type map whose 64-bit varint truncates to 0xFFFFFFFF: +0xF wraps to an unused id 14,
    // which is "invalid tag type" (not an overflow).
    let huge_map = [0xf0, 0xff, 0xff, 0xff, 0xff, 0x0f];
    let mut r = PackRead::new(&huge_map);
    let err = r.read_next().expect_err("huge type map must be rejected");
    assert_eq!(err.message(), "invalid tag type");

    // A pack holds at least its end tag, so a zero-size nested pack is invalid
    // (upstream pckReadPackReadConst "invalid pack size").
    let zero_size_pack = [0xf0, 0x02, 0x00];
    let mut r = PackRead::new(&zero_size_pack);
    assert!(r.read_next().unwrap());
    assert_eq!(r.read_type().unwrap(), PackType::Pack);
    let err = r
        .read_pack_read_const(IdParam::Id(1))
        .expect_err("zero-size pack must be rejected");
    assert_eq!(err.message(), "invalid pack size");
}
