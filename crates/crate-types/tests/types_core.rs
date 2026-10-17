//! Behavior tests for the round 7a core containers, ported from upstream
//! `test/src/module/common/type/{stringTest,stringIdTest,listTest,keyValueTest}.c`.

use crate_types::key_value::KeyValue;
use crate_types::list::{
    List, SortOrder, comparator_int, comparator_str, comparator_u_int, comparator_z,
};
use crate_types::string::String;
use crate_types::string_id::{
    STRID_MAX, STRID5_MAX, STRID6_MAX, STRING_ID_SEQ_NONE, str_id_from_zn, str_id_seq, str_id_to_zn,
};
use crate_types::string_list::StringList;

fn s(bytes: &[u8]) -> String {
    String::from_bytes(bytes)
}

// -------------------------------------------------------------------------------------------------------------------------------
// String: construction, size, bytes, z

#[test]
fn string_new_is_empty() {
    let string = String::new();
    assert_eq!(string.size(), 0);
    assert!(string.empty());
    assert_eq!(string.bytes(), b"");
}

#[test]
fn string_from_bytes_round_trips_raw_bytes() {
    // Raw bytes with invalid UTF-8 and interior NUL must survive exactly.
    let raw = [0xff, 0xfe, 0x00, 0x41];
    let string = s(&raw);
    assert_eq!(string.size(), 4);
    assert_eq!(string.bytes(), &raw[..]);

    let mut cat = String::new();
    cat.cat_z(&raw);
    assert_eq!(cat.size(), 4);
    assert_eq!(cat.bytes(), &raw[..]);
}

#[test]
fn string_from_z_truncates_at_first_nul() {
    assert_eq!(
        String::from_z(&[0xff, 0xfe, 0x00, 0x41]).bytes(),
        &[0xff, 0xfe]
    );
    assert_eq!(String::from_z(b"hello").bytes(), b"hello");
}

#[test]
fn string_z_appends_terminator() {
    let mut string = s(b"abc");
    assert_eq!(string.z(), b"abc\0");
    // size still excludes the terminator
    assert_eq!(string.size(), 3);
}

#[test]
fn string_cat_matches_str_cat_z() {
    let mut string = String::new();
    string.cat_z(b"XXX");
    string.cat_z(b"");
    string.cat(&s(b"YYYY"));
    string.cat_zn(b"ZZZZ", 2);
    string.cat_chr(b'!');
    assert_eq!(string.bytes(), b"XXXYYYYZZ!");
}

#[test]
fn string_dup_copies() {
    let original = s(b"duplicated string");
    let copy = original.dup();
    assert_eq!(copy.bytes(), original.bytes());
    assert!(copy.eq(&original));
}

// -------------------------------------------------------------------------------------------------------------------------------
// String: comparison

#[test]
fn string_compare_and_eq() {
    assert_eq!(s(b"a").compare(&s(b"a")), 0);
    assert!(s(b"a").compare(&s(b"b")) < 0);
    assert!(s(b"b").compare(&s(b"a")) > 0);
    assert!(s(b"a").compare(&s(b"aa")) < 0);
    assert!(s(b"aa").compare(&s(b"a")) > 0);

    assert!(s(b"equalstring").eq(&s(b"equalstring")));
    assert!(!s(b"astring").eq(&s(b"bstring")));
    assert!(s(b"x").eq_z(b"x"));
    assert!(!s(b"x").eq_z(b"y"));
}

#[test]
fn string_begins_with_and_ends_with() {
    assert!(!s(b"").begins_with(&s(b"aaa")));
    assert!(s(b"astring").begins_with(&s(b"")));
    assert!(s(b"astring").begins_with_z(b"astr"));
    assert!(s(b"astring").begins_with_z(b"astring"));
    assert!(!s(b"").ends_with(&s(b".doc")));
    assert!(s(b"astring").ends_with(&s(b"")));
    assert!(s(b"astring").ends_with_z(b"ing"));
    assert!(s(b"astring").ends_with_z(b"astring"));
}

// -------------------------------------------------------------------------------------------------------------------------------
// String: case, trim, sub, chr, replace

#[test]
fn string_case_operations() {
    let mut empty = String::new();
    empty.first_upper();
    assert_eq!(empty.bytes(), b"");

    let mut first_upper = s(b"aaa");
    first_upper.first_upper();
    assert_eq!(first_upper.bytes(), b"Aaa");

    let mut first_lower = s(b"AAA");
    first_lower.first_lower();
    assert_eq!(first_lower.bytes(), b"aAA");

    let mut lower = s(b"K123aBc");
    lower.lower();
    assert_eq!(lower.bytes(), b"k123abc");

    let mut char_lower = s(b"C");
    char_lower.lower();
    assert_eq!(char_lower.bytes(), b"c");
}

#[test]
fn string_trim_removes_ascii_whitespace() {
    let cases: [(&[u8], &[u8]); 8] = [
        (b"", b""),
        (b"X", b"X"),
        (b"no-trim", b"no-trim"),
        (b" \t\r\n", b""),
        (b" \tbegin-only", b"begin-only"),
        (b"end-only\t ", b"end-only"),
        (b"\n\rboth\r\n", b"both"),
        (b"begin \r\n\tend", b"begin \r\n\tend"),
    ];
    for (input, expected) in cases {
        let mut string = s(input);
        string.trim();
        assert_eq!(string.bytes(), expected, "trim of {:?}", input);
    }
}

#[test]
fn string_sub_and_sub_n() {
    assert_eq!(s(b"ABCD").sub(2).bytes(), b"CD");
    assert_eq!(s(b"AB").sub(2).bytes(), b"");
    assert_eq!(s(b"ABCD").sub_n(1, 2).bytes(), b"BC");
    assert_eq!(s(b"D").sub_n(1, 0).bytes(), b"");
}

#[test]
fn string_chr_finds_index_or_minus_one() {
    assert_eq!(s(b"abcd").chr(b'c'), 2);
    assert_eq!(s(b"abcd").chr(b'C'), -1);
    assert_eq!(s(b"abcd").chr(b'i'), -1);
    assert_eq!(s(b"").chr(b'x'), -1);
}

#[test]
fn string_truncate_idx() {
    let mut val = String::new();
    val.cat_z(b"abcdef");
    let idx = val.chr(b'd');
    val.truncate_idx(idx);
    assert_eq!(val.bytes(), b"abc");

    val.cat_z(b"\r\n to end");
    let idx = val.chr(b'n');
    val.truncate_idx(idx);
    assert_eq!(val.bytes(), b"abc\r\n to e");

    let idx = val.chr(b'a');
    val.truncate_idx(idx);
    assert_eq!(val.bytes(), b"");
    assert_eq!(val.size(), 0);
}

#[test]
#[should_panic(expected = "idx >= 0")]
fn string_truncate_idx_panics_out_of_range() {
    let mut val = String::new();
    val.cat_z(b"abcdef");
    val.truncate_idx(val.size() as i32 + 1);
}

#[test]
fn string_replace_chr() {
    let mut string = s(b"ABCD");
    string.replace_chr(b'B', b'R');
    assert_eq!(string.bytes(), b"ARCD");
}

// -------------------------------------------------------------------------------------------------------------------------------
// StringId: golden values from upstream headers (NOT recomputed)

#[test]
fn string_id_golden_values() {
    // STRID5("size", 0x2e9330) — src/common/io/filter/size.h
    assert_eq!(str_id_from_zn(b"size", 4, STRING_ID_SEQ_NONE), 0x2e9330);
    // STRID5("sink", 0x5b9330) — src/common/io/filter/sink.h
    assert_eq!(str_id_from_zn(b"sink", 4, STRING_ID_SEQ_NONE), 0x5b9330);
    // STRID5("none", 0x2b9ee0) — src/common/compress/helper.c
    assert_eq!(str_id_from_zn(b"none", 4, STRING_ID_SEQ_NONE), 0x2b9ee0);
    // STRID5("gz", 0x3470) — src/common/compress/helper.c
    assert_eq!(str_id_from_zn(b"gz", 2, STRING_ID_SEQ_NONE), 0x3470);
    // STRID5("bz2", 0x73420) — src/common/compress/helper.c
    assert_eq!(str_id_from_zn(b"bz2", 3, STRING_ID_SEQ_NONE), 0x73420);
    // STRID6("lz4", 0x2068c1) — src/common/compress/helper.c
    assert_eq!(str_id_from_zn(b"lz4", 3, STRING_ID_SEQ_NONE), 0x2068c1);
}

#[test]
fn string_id_five_bit_encoding() {
    // Ported from the TEST_STR5ID* cases in stringTest.c, which build each code from chars at
    // shifts 4 + 5*i (i = 0..11). 'a' = 1, 'b' = 2, 'c' = 3, '-' = 27, 'z' = 26, 'k' = 11,
    // '2' = 28, 'y' = 25, '5' = 29, '6' = 30.
    let graded: [(&[u8], u64); 12] = [
        (b"a", 0x10),
        (b"ab", 0x410),
        (b"abc", 0xc410),
        (b"abc-", 0xd8c410),
        (b"abc-z", 0x1ad8c410),
        (b"abc-zk", 0x17ad8c410),
        (b"abc-zkz", 0x697ad8c410),
        (b"abc-zkz2", 0xe697ad8c410),
        (b"abc-zkz2-", 0x1be697ad8c410),
        (b"abc-zkz2-y", 0x33be697ad8c410),
        (b"abc-zkz2-y5", 0x773be697ad8c410),
        (b"abc-zkz2-y56", 0xf773be697ad8c410),
    ];
    for (input, expected) in graded {
        assert_eq!(
            str_id_from_zn(input, input.len(), STRING_ID_SEQ_NONE),
            expected,
            "5-bit encoding of {:?}",
            input
        );
    }
    // too many chars returns 0 (unencodable)
    assert_eq!(str_id_from_zn(b"abc-zkz2-y56X", 13, STRING_ID_SEQ_NONE), 0);
    // 'A' is invalid for the 5-bit *bit* encoder, but the public API falls back to 6-bit where
    // 'A' is valid; a character invalid in both returns 0 (upstream `strIdFromZ` throws
    // FormatError; the bit-level helper returns 0).
    assert_eq!(str_id_from_zn(b"abc-zkz2-y56?", 13, STRING_ID_SEQ_NONE), 0);
    assert_eq!(
        str_id_from_zn(b"AB", 2, STRING_ID_SEQ_NONE),
        1 | 38 << 4 | 39 << 10
    );
}

#[test]
fn string_id_six_bit_encoding() {
    // Ported from the TEST_STR6ID* cases in stringTest.c, shifts 4 + 6*i (i = 0..9). The public
    // API tries 5-bit first, so the all-lowercase prefixes "a" and "ab" encode as 5-bit
    // (0x10 / 0x410); only strings containing a non-5-bit char exercise the 6-bit encoder.
    let graded: [(&[u8], u64); 10] = [
        (b"a", 0x10),
        (b"ab", 0x410),
        (b"abC", 0x280811),
        (b"abC-", 0x6e80811),
        (b"abC-4", 0x206e80811),
        (b"abC-40", 0x7206e80811),
        (b"abC-40M", 0x327206e80811),
        (b"abC-40Mz", 0x6b27206e80811),
        (b"abC-40MzZ", 0x3f6b27206e80811),
        (b"abC-40MzZ9", 0x97f6b27206e80811),
    ];
    for (input, expected) in graded {
        assert_eq!(
            str_id_from_zn(input, input.len(), STRING_ID_SEQ_NONE),
            expected,
            "6-bit encoding of {:?}",
            input
        );
    }
    // too many chars returns 0 (unencodable)
    assert_eq!(str_id_from_zn(b"abC-40MzZ9Z", 11, STRING_ID_SEQ_NONE), 0);
}

#[test]
fn string_id_sequence() {
    // strIdFromZN("abc", 3, 0) => 0xc412, seq 0
    let str_id = str_id_from_zn(b"abc", 3, 0);
    assert_eq!(str_id, 0xc412);
    assert_eq!(str_id_seq(str_id), 0);

    // 5 bits, 12 chars, sequence 5
    let str_id = str_id_from_zn(b"abcdefhijklm", 12, 5);
    assert_eq!(str_id, 0x6b16a4a0c520c41c);
    assert_eq!(str_id_seq(str_id), 5);

    // 5 bits, 3 chars, sequence 37 (high bits)
    let str_id = str_id_from_zn(b"abc", 3, 37);
    assert_eq!(str_id, 0x1883fe);
    assert_eq!(str_id_seq(str_id), 37);

    // 6 bits, 3 chars, sequence 0
    let str_id = str_id_from_zn(b"aBc", 3, 0);
    assert_eq!(str_id, 0x39c13);
    assert_eq!(str_id_seq(str_id), 0);

    // 6 bits, 9 chars, sequence 37 (high bits)
    let str_id = str_id_from_zn(b"aBcEfHijK", 9, 37);
    assert_eq!(str_id, 0x6051368d507383ff);
    assert_eq!(str_id_seq(str_id), 37);
}

#[test]
fn string_id_to_zn_round_trips_five_bit() {
    // Ported from the buffer5 cases: decode the graded encodings and check each prefix.
    let expected: [(&[u8], &[u8]); 12] = [
        (b"a", b"a"),
        (b"ab", b"ab"),
        (b"abc", b"abc"),
        (b"abc-", b"abc-"),
        (b"abc-z", b"abc-z"),
        (b"abc-zk", b"abc-zk"),
        (b"abc-zkz", b"abc-zkz"),
        (b"abc-zkz2", b"abc-zkz2"),
        (b"abc-zkz2-", b"abc-zkz2-"),
        (b"abc-zkz2-y", b"abc-zkz2-y"),
        (b"abc-zkz2-y5", b"abc-zkz2-y5"),
        (b"abc-zkz2-y56", b"abc-zkz2-y56"),
    ];
    for (input, output) in expected {
        let encoding = str_id_from_zn(input, input.len(), STRING_ID_SEQ_NONE);
        let mut decoded = [0u8; STRID_MAX];
        let size = str_id_to_zn(encoding, &mut decoded);
        assert_eq!(&decoded[..size], output, "decode of {:?}", input);
    }
}

#[test]
fn string_id_to_zn_round_trips_six_bit() {
    let expected: [(&[u8], &[u8]); 10] = [
        (b"a", b"a"),
        (b"ab", b"ab"),
        (b"abC", b"abC"),
        (b"abC-", b"abC-"),
        (b"abC-4", b"abC-4"),
        (b"abC-40", b"abC-40"),
        (b"abC-40M", b"abC-40M"),
        (b"abC-40Mz", b"abC-40Mz"),
        (b"abC-40MzZ", b"abC-40MzZ"),
        (b"abC-40MzZ9", b"abC-40MzZ9"),
    ];
    for (input, output) in expected {
        let encoding = str_id_from_zn(input, input.len(), STRING_ID_SEQ_NONE);
        let mut decoded = [0u8; STRID_MAX];
        let size = str_id_to_zn(encoding, &mut decoded);
        assert_eq!(&decoded[..size], output, "decode of {:?}", input);
    }
}

#[test]
fn string_id_limits() {
    assert_eq!(STRID5_MAX, 12);
    assert_eq!(STRID6_MAX, 10);
    assert_eq!(STRID_MAX, STRID5_MAX);
    // '?': not in either charset, so both encodings fail and we get 0 from the raw bit helper
    // (upstream throw FormatError from strIdFromZ; the bit-level helper returns 0).
    assert_eq!(str_id_from_zn(b"abc?", 4, STRING_ID_SEQ_NONE), 0);
}

// -------------------------------------------------------------------------------------------------------------------------------
// List

fn int_comparator(a: &i32, b: &i32) -> i32 {
    if *a < *b {
        -1
    } else if *a > *b {
        1
    } else {
        0
    }
}

#[test]
fn list_add_insert_size_get() {
    let mut list = List::<i32>::new();
    assert!(list.is_empty());

    for i in 1..=8 {
        list.add(&i);
    }
    assert_eq!(list.size(), 8);
    list.insert(0, &0);
    assert_eq!(list.size(), 9);
    assert!(!list.is_empty());

    for idx in 0..list.size() {
        assert_eq!(*list.get(idx), idx as i32, "item {idx}");
    }
    assert_eq!(*list.get_last(), 8);

    list.remove_idx(0);
    assert_eq!(list.size(), 8);
    for idx in 0..list.size() {
        assert_eq!(*list.get(idx), idx as i32 + 1, "after remove item {idx}");
    }

    list.remove_last();
    assert_eq!(list.size(), 7);
    assert_eq!(*list.get_last(), 7);
}

#[test]
#[should_panic(expected = "cannot get last from list with no values")]
fn list_get_last_panics_empty() {
    let list = List::<i32>::new();
    let _ = list.get_last();
}

#[test]
#[should_panic(expected = "cannot remove last from list with no values")]
fn list_remove_last_panics_empty() {
    let mut list = List::<i32>::new();
    list.remove_last();
}

#[test]
#[should_panic(expected = "cannot get index 4 from list with 4 value(s)")]
fn list_get_panics_out_of_range() {
    let mut list = List::<i32>::new();
    for i in 0..4 {
        list.add(&i);
    }
    let _ = list.get(4);
}

#[test]
fn list_clear() {
    let mut list = List::<u8>::new();
    list.add(&1);
    list.add(&2);
    list.clear();
    assert!(list.is_empty());
    list.clear();
    assert!(list.is_empty());
}

#[test]
fn list_sort_and_find() {
    let mut list = List::<i32>::new();
    list.sort(SortOrder::Asc, int_comparator);
    assert!(list.find(&0, int_comparator).is_none(), "empty list find");

    for v in [3, 5, 3, 2] {
        list.add(&v);
    }
    list.sort(SortOrder::None, int_comparator);
    assert_eq!(*list.get(0), 3);
    assert_eq!(*list.get(1), 5);

    list.sort(SortOrder::Asc, int_comparator);
    assert_eq!(*list.get(0), 2);
    assert_eq!(*list.get(1), 3);
    assert_eq!(*list.get(2), 3);
    assert_eq!(*list.get(3), 5);

    list.sort(SortOrder::Desc, int_comparator);
    assert_eq!(*list.get(0), 5);
    assert_eq!(*list.get(3), 2);

    // find after sort (ascending) — underlying data is 2,3,3,5
    list.sort(SortOrder::Asc, int_comparator);
    for v in [2, 3, 5] {
        assert!(list.exists(&v, int_comparator), "value {v} exists");
        assert!(list.find(&v, int_comparator).is_some(), "find {v}");
    }
    assert!(!list.exists(&1, int_comparator));
    assert!(!list.exists(&4, int_comparator));
    assert_eq!(list.find_idx(&5, int_comparator), 3);
}

#[test]
fn list_remove() {
    let mut list = List::<i32>::new();
    for v in [1, 2, 3] {
        list.add(&v);
    }
    assert!(list.remove(&2, int_comparator));
    assert!(!list.remove(&2, int_comparator));
    assert_eq!(list.size(), 2);
    assert!(list.find(&2, int_comparator).is_none());
}

#[test]
fn list_comparators() {
    assert_eq!(comparator_int(&1, &1), 0);
    assert!(comparator_int(&1, &2) < 0);
    assert!(comparator_int(&2, &1) > 0);

    assert_eq!(comparator_u_int(&1, &1), 0);
    assert!(comparator_u_int(&1, &2) < 0);

    assert_eq!(comparator_z(b"abc", b"abc"), 0);
    assert!(comparator_z(b"abc", b"def") < 0);
    assert!(comparator_z(b"def", b"abc") > 0);

    let a = s(b"abc");
    let b = s(b"def");
    assert_eq!(comparator_str(&a, &b), -1);
    assert_eq!(comparator_str(&b, &a), 1);
    assert_eq!(comparator_str(&a, &a), 0);
}

// -------------------------------------------------------------------------------------------------------------------------------
// StringList

#[test]
fn string_list_split_and_join() {
    let empty = StringList::from_split(&s(b""), b", ");
    assert_eq!(empty.join(b", ").bytes(), b"");

    let one = StringList::from_split(&s(b"item1"), b", ");
    assert_eq!(one.join(b", ").bytes(), b"item1");

    let two = StringList::from_split(&s(b"item1, item2"), b", ");
    assert_eq!(two.join(b", ").bytes(), b"item1, item2");
}

#[test]
fn string_list_add_get_join() {
    let mut list = StringList::new();
    assert_eq!(list.join(b", ").bytes(), b"");

    list.add(&s(b"item1"));
    list.add_z(b"item2");
    assert_eq!(list.size(), 2);
    assert_eq!(list.get(0).bytes(), b"item1");
    assert_eq!(list.get(1).bytes(), b"item2");
    assert_eq!(list.join(b", ").bytes(), b"item1, item2");
}

#[test]
fn string_list_exists_find_and_remove() {
    let mut list = StringList::new();
    list.add(&s(b"B"));
    list.add(&s(b"C"));

    assert!(!list.exists(&s(b"A")));
    assert!(list.exists(&s(b"B")));
    assert_eq!(list.find_idx(&s(b"C")), 1);

    assert!(list.remove(&s(b"C")));
    assert!(!list.remove(&s(b"C")));
    assert_eq!(list.size(), 1);
}

#[test]
fn string_list_add_if_missing() {
    let mut list = StringList::new();
    list.add_if_missing(&s(b"item1"));
    assert_eq!(list.size(), 1);
    list.add_if_missing(&s(b"item1"));
    assert_eq!(list.size(), 1);
    assert!(list.exists(&s(b"item1")));
}

#[test]
fn string_list_insert_and_remove_idx() {
    let mut list = StringList::new();
    list.insert(0, &s(b"item3"));
    list.insert(0, &s(b"item1"));
    list.insert(1, &s(b"item2"));
    assert_eq!(list.join(b", ").bytes(), b"item1, item2, item3");

    list.remove_idx(1);
    assert_eq!(list.join(b", ").bytes(), b"item1, item3");
}

#[test]
fn string_list_dup() {
    let mut list = StringList::new();
    list.add(&s(b"item1"));
    list.add(&s(b"item2"));
    let copy = list.dup();
    assert_eq!(copy.join(b", ").bytes(), b"item1, item2");
}

#[test]
fn string_list_sort() {
    let mut list = StringList::new();
    for item in [b"c", b"a", b"b", b"d"] {
        list.add_z(item);
    }
    list.sort(SortOrder::Asc);
    assert_eq!(list.join(b", ").bytes(), b"a, b, c, d");
    list.sort(SortOrder::Desc);
    assert_eq!(list.join(b", ").bytes(), b"d, c, b, a");
}

#[test]
fn string_list_merge_anti() {
    let mut list = StringList::new();
    let mut anti = StringList::new();
    for item in [b"item1", b"item3", b"item4", b"item5"] {
        list.add_z(item);
    }
    for item in [b"item2", b"item3"] {
        anti.add_z(item);
    }
    let merged = list.merge_anti(&anti);
    assert_eq!(merged.join(b", ").bytes(), b"item1, item4, item5");
}

// -------------------------------------------------------------------------------------------------------------------------------
// KeyValue

#[test]
fn key_value_put_get_exists() {
    let mut store = KeyValue::new();

    store.put(&s(b"str-key"), &Some(s(b"str-value")));
    store.put(&s(b"str-key-int"), &Some(s(b"str-int-value")));

    assert_eq!(store.get(&s(b"str-key")).unwrap().bytes(), b"str-value");
    assert_eq!(
        store.get(&s(b"str-key-int")).unwrap().bytes(),
        b"str-int-value"
    );
    assert!(store.get(&s(b"missing")).is_none());
    assert!(store.key_exists(&s(b"str-key")));
    assert!(!store.key_exists(&s(b"none")));
}

#[test]
fn key_value_get_default() {
    let mut store = KeyValue::new();
    store.put(&s(b"one"), &Some(s(b"value-one")));

    let missing_default = Some(s(b"default"));
    assert_eq!(
        store
            .get_default(&s(b"missing"), &missing_default)
            .unwrap()
            .bytes(),
        b"default"
    );
    assert_eq!(
        store
            .get_default(&s(b"one"), &missing_default)
            .unwrap()
            .bytes(),
        b"value-one"
    );
}

#[test]
fn key_value_null_and_update() {
    let mut store = KeyValue::new();
    store.put(&s(b"key"), &None);
    assert!(store.get(&s(b"key")).is_none());
    // A null value can be changed to non-null (and back).
    store.put(&s(b"key"), &Some(s(b"now-a-value")));
    assert_eq!(store.get(&s(b"key")).unwrap().bytes(), b"now-a-value");
    store.put(&s(b"key"), &Some(s(b"updated")));
    assert_eq!(store.get(&s(b"key")).unwrap().bytes(), b"updated");
}

#[test]
fn key_value_add_builds_list() {
    let mut store = KeyValue::new();
    store.add(&s(b"k"), &Some(s(b"v1")));
    store.add(&s(b"k"), &Some(s(b"v2")));
    store.add(&s(b"k"), &Some(s(b"v3")));

    let values = store.get_list(&s(b"k"));
    assert_eq!(values.len(), 3);
    assert_eq!(values[0].as_ref().unwrap().bytes(), b"v1");
    assert_eq!(values[1].as_ref().unwrap().bytes(), b"v2");
    assert_eq!(values[2].as_ref().unwrap().bytes(), b"v3");

    // A missing key yields a list with a single NULL, matching kvGetList().
    let missing = store.get_list(&s(b"missing"));
    assert_eq!(missing.len(), 1);
    assert!(missing[0].is_none());
}

#[test]
fn key_value_remove_and_dup() {
    let mut store = KeyValue::new();
    store.put(&s(b"keep"), &Some(s(b"v")));
    store.put(&s(b"remove"), &Some(s(b"v")));
    store.remove(&s(b"remove"));
    assert!(!store.key_exists(&s(b"remove")));
    // Removing an absent key is a no-op.
    store.remove(&s(b"remove"));

    let dup = store.dup();
    assert!(dup.key_exists(&s(b"keep")));
    assert_eq!(dup.get(&s(b"keep")).unwrap().bytes(), b"v");
}

#[test]
fn key_value_insertion_order_preserved() {
    let mut store = KeyValue::new();
    store.put(&s(b"first"), &Some(s(b"1")));
    store.put(&s(b"second"), &Some(s(b"2")));
    store.put(&s(b"third"), &Some(s(b"3")));

    let keys = store.key_list();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[0].bytes(), b"first");
    assert_eq!(keys[1].bytes(), b"second");
    assert_eq!(keys[2].bytes(), b"third");
    assert_eq!(store.len(), 3);
}
