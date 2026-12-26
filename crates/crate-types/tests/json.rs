//! Tests ported from upstream `test/src/module/common/type/jsonTest.c`.

use crate_types::json::{JsonRead, JsonWrite, json_from_var, json_to_var, json_validate};
use crate_types::string::String;
use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};
use crate_types::string_list::StringList;
use crate_types::variant::{
    Variant, VariantType, var_int64, var_new_int, var_new_uint, var_str, var_type,
};

fn assert_panic_contains<F: FnOnce()>(f: F, expected: &str) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::panic::set_hook(previous);
    match result {
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = payload.downcast_ref::<std::string::String>() {
                s.clone()
            } else {
                "(unknown)".to_string()
            };
            assert!(
                msg.contains(expected),
                "expected panic message to contain '{}', got '{}'",
                expected,
                msg
            );
        }
        Ok(_) => panic!(
            "expected a panic with '{}', but the call returned normally",
            expected
        ),
    }
}

fn ss(text: &str) -> String {
    String::from_bytes(text.as_bytes())
}

fn to_json(v: Option<&Variant>) -> String {
    json_from_var(v)
}

// -------------------------------------------------------------------------------------------------------------------------------
// JsonRead tests
// -------------------------------------------------------------------------------------------------------------------------------

#[test]
fn json_read_error_no_data() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("")).read_str();
        },
        "expected data",
    );
}

#[test]
fn json_read_error_invalid_type() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("x")).read_str();
        },
        "invalid type at: x",
    );
}

#[test]
fn json_read_error_missing_comma() {
    let mut read = JsonRead::new(&ss("\r[\ttrue true]"));
    read.array_begin();
    assert!(read.read_bool());
    read.consume_white_space();
    assert_panic_contains(
        || {
            read.read_bool();
        },
        "missing comma at: true]",
    );
}

#[test]
fn json_read_error_unexpected_comma() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss(" ,\"a\"")).read_str();
        },
        "unexpected comma at: ,\"a\"",
    );

    let mut read = JsonRead::new(&ss("[,true]"));
    read.array_begin();
    assert_panic_contains(
        || {
            read.read_bool();
        },
        "unexpected comma at: ,true]",
    );

    assert_panic_contains(
        || {
            json_validate(&ss("{\"a\":,\"b\"}"));
        },
        "unexpected comma at: ,\"b\"}",
    );
}

#[test]
fn json_read_error_mismatched_container_end() {
    let mut read = JsonRead::new(&ss("\r{ ] "));
    read.object_begin();
    read.consume_white_space();
    assert_panic_contains(
        || {
            read.object_end();
        },
        "expected } but found ] at: ] ",
    );
}

#[test]
fn json_read_error_no_digits() {
    let mut read = JsonRead::new(&ss("a"));
    assert_panic_contains(
        || {
            read.read_number();
        },
        "no digits found at: a",
    );
}

#[test]
fn json_read_error_number_too_large() {
    let big = "9999999999999999999999999999999999999999999999999999999999999999";
    assert_panic_contains(
        || {
            JsonRead::new(&ss(big)).read_number();
        },
        "invalid number at: ",
    );
}

#[test]
fn json_read_error_invalid_ascii_encoding() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("\"\\u1111")).read_str();
        },
        "unable to decode at: \\u1111",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("\"\\u00x1")).read_str();
        },
        "unable to decode at: \\u00x1",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("\"\\u00a")).read_str();
        },
        "unable to decode at: \\u00a",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("\"\\u0000\"")).read_str();
        },
        "unable to decode at: \\u0000",
    );
}

#[test]
fn json_read_error_max_depth() {
    let mut depth_array = String::new();
    for _ in 0..32 {
        depth_array.cat_chr(b'[');
    }
    depth_array.cat_chr(b'{');
    assert_panic_contains(
        || {
            json_validate(&depth_array);
        },
        "maximum depth of 32 exceeded at: {",
    );

    let mut depth_object = String::new();
    for _ in 0..32 {
        depth_object.cat_z(b"{\"a\":");
    }
    depth_object.cat_chr(b'[');
    assert_panic_contains(
        || {
            json_validate(&depth_object);
        },
        "maximum depth of 32 exceeded at: [",
    );
}

#[test]
fn json_read_error_invalid_escape() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("\"\\xy")).read_str();
        },
        "invalid escape character at: \\xy",
    );
}

#[test]
fn json_read_error_unterminated_string() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("\"")).read_str();
        },
        "expected '\"' but found null delimiter",
    );
}

#[test]
fn json_read_error_invalid_bool() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("fase")).read_bool();
        },
        "expected boolean at: fase",
    );
}

#[test]
fn json_read_error_invalid_integers() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("-2147483649")).read_int();
        },
        "is out of range for int",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("2147483648")).read_int();
        },
        "is out of range for int",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("9223372036854775808")).read_int64();
        },
        "is out of range for int64",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("-1")).read_uint();
        },
        "is out of range for uint",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("4294967296")).read_uint();
        },
        "is out of range for uint",
    );
    assert_panic_contains(
        || {
            JsonRead::new(&ss("-1")).read_uint64();
        },
        "is out of range for uint64",
    );
}

#[test]
fn json_read_int64_min() {
    // Regression (round 73 fuzz): upstream's test/fuzz/corpus/json/value.json contains
    // -9223372036854775808. The reader used to reach the negation in cvt_z_sub_n_to_int64 and
    // panic with "attempt to negate with overflow" instead of returning INT64_MIN.
    let value = json_to_var(&ss("-9223372036854775808")).expect("valid JSON number");
    assert_eq!(var_type(&value), VariantType::Int64, "type is int64");
    assert_eq!(var_int64(&value), i64::MIN, "value is INT64_MIN");
}

#[test]
fn json_read_error_invalid_null() {
    assert_panic_contains(
        || {
            JsonRead::new(&ss("nil")).read_null();
        },
        "expected null at: nil",
    );
}

#[test]
fn json_read_error_escape_in_key() {
    let mut read = JsonRead::new(&ss("{\"\\\""));
    read.object_begin();
    read.consume_white_space();
    assert_panic_contains(
        || {
            read.read_key();
        },
        "escape character not allowed in key at: \\\"",
    );
}

#[test]
fn json_read_error_unterminated_key() {
    let mut read = JsonRead::new(&ss("{\""));
    read.object_begin();
    read.consume_white_space();
    assert_panic_contains(
        || {
            read.read_key();
        },
        "expected '\"' but found null delimiter",
    );
}

#[test]
fn json_read_error_missing_colon_after_key() {
    let mut read = JsonRead::new(&ss("\r{ \"key1\"xxx"));
    read.object_begin();
    assert_panic_contains(
        || {
            read.read_key();
        },
        "expected : after key 'key1' at: xxx",
    );
}

#[test]
fn json_read_scalar() {
    let mut read = JsonRead::new(&ss("\rtrue\t"));
    assert!(read.read_bool());
    assert_panic_contains(
        || {
            read.read_bool();
        },
        "JSON read is complete",
    );
}

#[test]
fn json_read_complex() {
    const TEST_VARIANT: &str = "[-1,true,\"zxv\",{\"key1\":null,\"key2\":777}]";

    let json_text_base: std::string::String = "\t\r\n ".to_owned()
        + "[\n"
        + "    {"
        + "        \"key1\"\t: \"\\u0076\\na\\tlu e\\f\\b\\/\\\\\\\"\\r1\","
        + "        \"key2\"\t: 777,"
        + "        \"key3\"\t: 777,"
        + "        \"key4\"\t: 9223372036854775807"
        + "    },"
        + "    \"abc\\/\","
        + "    \"def\","
        + "    null,"
        + "    [\"a\", \"b\"],"
        + "    123,"
        + "    18446744073709551615,"
        + "    -1,"
        + "    -9223372036854775807,"
        + "    [true, {\"key1\":null,\"key1\":\"value1\"}],"
        + "    true,"
        + "    ";

    let json_text = json_text_base + TEST_VARIANT + "," + "    false\n" + "]" + " ";

    let input = json_text.clone() + "]";
    let mut read = JsonRead::new(&ss(&input));

    read.array_begin();
    read.consume_white_space();
    assert_panic_contains(
        || {
            read.array_end();
        },
        "expected ] but found { at: ",
    );

    read.object_begin();

    assert!(!read.read_key_expect(&ss("key0")));
    let key = read.read_key();
    assert_eq!(key.bytes(), b"key1");
    read.consume_white_space();
    assert_panic_contains(
        || {
            read.read_key();
        },
        "key has already been read at: ",
    );

    let str_val = read.read_str().unwrap();
    assert_eq!(str_val.bytes(), b"v\na\tlu e\x0c\x08/\\\"\r1");

    assert_panic_contains(
        || {
            read.read_str();
        },
        "key has not been read at: ",
    );

    assert_panic_contains(
        || {
            read.read_key_require(&ss("key1"));
        },
        "required key 'key1' not found",
    );

    read.read_key_require(&ss("key2"));
    read.consume_white_space();
    assert_panic_contains(
        || {
            read.read_str();
        },
        "expected 'str' but found 'nmbr' at: ",
    );
    assert_eq!(read.read_int(), 777);

    assert!(read.read_key_expect_z(b"key4"));
    assert_eq!(read.read_int64(), i64::MAX);

    let key5_id = str_id_from_zn(b"key5", 4, STRING_ID_SEQ_NONE);
    assert!(!read.read_key_expect_str_id(key5_id));

    assert_panic_contains(
        || {
            read.read_key_require_str_id(key5_id);
        },
        "required key 'key5' not found",
    );
    assert_panic_contains(
        || {
            read.read_key_require_z(b"key5");
        },
        "required key 'key5' not found",
    );

    read.object_end();

    assert_eq!(read.read_str().unwrap().bytes(), b"abc/");
    let def_id = read.read_str_id();
    assert!(def_id != 0);
    assert_eq!(read.read_str(), None);

    let str_lst = read.read_str_lst();
    assert_eq!(str_lst.size(), 2);
    assert_eq!(str_lst.get(0).bytes(), b"a");
    assert_eq!(str_lst.get(1).bytes(), b"b");

    assert_eq!(read.read_uint(), 123);
    assert_eq!(read.read_uint64(), 18446744073709551615u64);
    assert_eq!(read.read_int(), -1);
    assert_eq!(read.read_int64(), -9223372036854775807i64);

    read.skip();
    assert!(read.read_bool());

    let var = read.read_var().unwrap();
    let json_out = to_json(Some(&var));
    assert_eq!(json_out.bytes(), ss(TEST_VARIANT).bytes());

    assert!(!read.read_bool());
    read.array_end();

    assert_panic_contains(
        || {
            read.array_end();
        },
        "JSON read is complete",
    );
}

#[test]
fn json_read_variant() {
    let var = json_to_var(&ss("\"test\""));
    assert_eq!(var_str(var.as_ref().unwrap()).bytes(), b"test");
}

#[test]
fn json_read_validate() {
    let json_text: std::string::String = "\t\r\n ".to_owned()
        + "[\n"
        + "    {"
        + "        \"key1\"\t: \"\\u0076\\na\\tlu e\\f\\b\\/\\\\\\\"\\r1\","
        + "        \"key2\"\t: 777,"
        + "        \"key3\"\t: 777,"
        + "        \"key4\"\t: 9223372036854775807"
        + "    },"
        + "    \"abc\\/\","
        + "    \"def\","
        + "    null,"
        + "    [\"a\", \"b\"],"
        + "    123,"
        + "    18446744073709551615,"
        + "    -1,"
        + "    -9223372036854775807,"
        + "    [true, {\"key1\":null,\"key1\":\"value1\"}],"
        + "    true,"
        + "    \"extra\","
        + "    false\n"
        + "]"
        + " ";

    json_validate(&ss(&json_text));
    json_validate(&ss("[\"\\u0041\",\"\\u1234\"]"));
    json_validate(&ss("[\"\\u003c\",\"\\uFFFF\"]"));

    assert_panic_contains(
        || {
            json_validate(&ss("\"\\u0041"));
        },
        "expected '\"' but found null delimiter",
    );
    assert_panic_contains(
        || {
            json_validate(&ss("\"\\u000"));
        },
        "unable to decode at: \\u000",
    );
    assert_panic_contains(
        || {
            json_validate(&ss("\""));
        },
        "expected '\"' but found null delimiter",
    );
    assert_panic_contains(
        || {
            json_validate(&ss("\"\\"));
        },
        "expected '\"' but found null delimiter",
    );
    assert_panic_contains(
        || {
            json_validate(&ss("{\"key\"x"));
        },
        "expected : after key at: x",
    );

    let input = format!("{}]", json_text);
    assert_panic_contains(
        || {
            json_validate(&ss(&input));
        },
        "characters after JSON at: ]",
    );
}

// -------------------------------------------------------------------------------------------------------------------------------
// JsonWrite tests
// -------------------------------------------------------------------------------------------------------------------------------

#[test]
fn json_write_complex() {
    let mut write = JsonWrite::new();

    write.array_begin();
    write.write_bool(true);
    write.write_int(55);
    write.write_int64(i64::MIN);
    write.write_str(Some(&ss("two\nlines")));

    write.object_begin();
    assert_panic_contains(
        || {
            write.write_bool(false);
        },
        "key has not been written",
    );

    let long_key = "1234567890123456789012345678901234567890123456789012345678901234567";
    assert_panic_contains(
        || {
            write.key_z(long_key.as_bytes());
        },
        "must not be longer than 66 bytes",
    );

    write.key(&ss("flag"));
    assert_panic_contains(
        || {
            write.key(&ss("flag"));
        },
        "key has already been written",
    );

    write.write_bool(false);

    let key5_id = str_id_from_zn(b"key5", 4, STRING_ID_SEQ_NONE);
    write.key_str_id(key5_id);
    write.write_str(Some(&ss("898")));

    write.key_z(b"val");
    write.write_uint64(u64::MAX);
    write.object_end();

    let mut list = StringList::new();
    list.add_z(b"a");
    list.add_z(b"\n\"a\\\r\t\x08bc");
    write.write_str_lst(&list);

    write.write_uint(66);
    write.write_json(None);
    write.write_json(Some(&ss("{}")));
    write.write_z(None);
    write.write_z(Some(b"a string\x0c"));
    let hill_id = str_id_from_zn(b"hilly", 5, STRING_ID_SEQ_NONE);
    write.write_str_id(hill_id);
    write.write_var(None);
    write.write_str(None);
    write.array_end();

    assert_panic_contains(
        || {
            write.write_uint(66);
        },
        "JSON write is complete",
    );

    let result = write.result().bytes();

    let expected = concat!(
        "[",
        "true,",
        "55,",
        "-9223372036854775808,",
        "\"two\\nlines\",",
        "{",
        "\"flag\":false,",
        "\"key5\":\"898\",",
        "\"val\":18446744073709551615",
        "},",
        "[\"a\",\"\\n\\\"a\\\\\\r\\t\\bbc\"],",
        "66,",
        "null,",
        "{},",
        "null,",
        "\"a string\\f\",",
        "\"hilly\",",
        "null,",
        "null",
        "]",
    );
    assert_eq!(result, expected.as_bytes());
}

#[test]
fn json_write_variant() {
    let result = json_from_var(None);
    assert_eq!(result.bytes(), b"null");

    let v = var_new_uint(47);
    let result = json_from_var(Some(&v));
    assert_eq!(result.bytes(), b"47");

    let v = var_new_int(-99);
    let result = json_from_var(Some(&v));
    assert_eq!(result.bytes(), b"-99");
}

#[test]
fn json_round_trip() {
    let json = concat!(
        "[\n",
        "    {",
        "        \"key1\": \"value1\",",
        "        \"key2\": 777,",
        "        \"key3\": -42,",
        "        \"key4\": true,",
        "        \"key5\": null,",
        "        \"key6\": [1, 2, 3]",
        "    },",
        "    \"hello\",",
        "    false,",
        "    12345",
        "]"
    );

    let var = json_to_var(&ss(json));
    assert!(var.is_some());

    let output = json_from_var(var.as_ref());
    let output_str = std::string::String::from_utf8_lossy(output.bytes());
    assert!(!output_str.is_empty());

    let _var2 = json_to_var(&output);
    assert!(_var2.is_some());
}

#[test]
fn json_empty_structures() {
    json_validate(&ss("{}"));
    json_validate(&ss("[]"));
    json_validate(&ss("\"\""));
    json_validate(&ss("0"));
    json_validate(&ss("true"));
    json_validate(&ss("false"));
    json_validate(&ss("null"));
}

#[test]
fn json_nested_objects() {
    let json = "{\"a\":{\"b\":{\"c\":42}}}";
    json_validate(&ss(json));
    let var = json_to_var(&ss(json));
    assert!(var.is_some());
    let output = json_from_var(var.as_ref());
    assert!(!output.bytes().is_empty());
}

#[test]
fn json_all_scalar_types() {
    let json = "{\"int\": -42, \"uint\": 999, \"string\": \"hello\", \"bool\": true, \"null_val\": null, \"float_like\": 3}";
    json_validate(&ss(json));
    let var = json_to_var(&ss(json));
    assert!(var.is_some());
    let output = json_from_var(var.as_ref());
    assert!(!output.bytes().is_empty());
}
