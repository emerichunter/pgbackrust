//! JSON reader/writer ported from pgBackRest `src/common/type/json.c` (2087 lines) and `json.h` (203
//! lines).
#![allow(missing_docs, missing_debug_implementations)]

use crate::convert::{CVT_BASE10_BUFFER_SIZE, cvt_uint64_to_z};
use crate::key_value::KeyValue;
use crate::string::String;
use crate::string_id::{STRID_MAX, STRING_ID_SEQ_NONE, StringId, str_id_from_zn, str_id_to_zn};
use crate::string_list::StringList;
use crate::variant::{
    Variant, VariantList, VariantType, var_new_int64, var_new_kv, var_new_str, var_new_str_z,
    var_new_uint64, var_new_var_lst, var_type,
};

// ---------------------------------------------------------------------------
// JsonType
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonType {
    Bool,
    Null,
    Number,
    String,
    ArrayBegin,
    ArrayEnd,
    ObjectBegin,
    ObjectEnd,
}

impl JsonType {
    fn name(&self) -> &'static str {
        match self {
            JsonType::Bool => "bool",
            JsonType::Null => "null",
            JsonType::Number => "nmbr",
            JsonType::String => "str",
            JsonType::ArrayBegin => "ary-b",
            JsonType::ArrayEnd => "ary-e",
            JsonType::ObjectBegin => "obj-b",
            JsonType::ObjectEnd => "obj-e",
        }
    }

    fn is_scalar(&self) -> bool {
        matches!(
            self,
            JsonType::Bool | JsonType::Null | JsonType::Number | JsonType::String
        )
    }

    fn is_container(&self) -> bool {
        !self.is_scalar()
    }
}

// ---------------------------------------------------------------------------
// Read state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct JsonReadStack {
    type_: JsonType,
    first: bool,
}

const JSON_READ_DEPTH_MAX: usize = 32;

// ---------------------------------------------------------------------------
// Number parsing result
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub enum NumberResult {
    U64(u64),
    I64(i64),
}

// ---------------------------------------------------------------------------
// JsonRead
// ---------------------------------------------------------------------------

pub struct JsonRead {
    json: Vec<u8>,
    pos: usize,
    stack: Vec<JsonReadStack>,
    key: bool,
    complete: bool,
}

impl JsonRead {
    pub fn new(input: &String) -> Self {
        Self {
            json: input.bytes().to_vec(),
            pos: 0,
            stack: Vec::new(),
            key: false,
            complete: false,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.json.get(self.pos).copied()
    }

    fn remaining_str(&self) -> std::string::String {
        std::string::String::from_utf8_lossy(&self.json[self.pos..]).into_owned()
    }

    pub fn consume_white_space(&mut self) {
        while let Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn type_next_ignore_comma(&mut self) -> JsonType {
        self.consume_white_space();
        if self.peek() != Some(b',') {
            return self.type_next();
        }
        let pos_before = self.pos;
        self.pos += 1;
        let result = self.type_next();
        self.pos = pos_before;
        result
    }

    pub fn type_next(&mut self) -> JsonType {
        self.consume_white_space();
        if self.pos >= self.json.len() {
            panic!("expected data");
        }
        match self.json[self.pos] {
            b'"' => JsonType::String,
            b'-' | b'0'..=b'9' => JsonType::Number,
            b't' | b'f' => JsonType::Bool,
            b'n' => JsonType::Null,
            b'[' => JsonType::ArrayBegin,
            b']' => JsonType::ArrayEnd,
            b'{' => JsonType::ObjectBegin,
            b'}' => JsonType::ObjectEnd,
            _ => panic!("invalid type at: {}", self.remaining_str()),
        }
    }

    fn push(&mut self, type_: JsonType, key: bool) {
        if self.complete {
            panic!("JSON read is complete");
        }

        let type_actual = self.type_next_ignore_comma();
        if type_actual != type_ {
            panic!(
                "expected '{}' but found '{}' at: {}",
                type_.name(),
                type_actual.name(),
                self.remaining_str()
            );
        }

        if self.stack.is_empty() {
            if self.peek() == Some(b',') {
                panic!("unexpected comma at: {}", self.remaining_str());
            }
            if type_.is_scalar() {
                self.complete = true;
                return;
            }
        }

        let has_existing_stack = !self.stack.is_empty();
        if has_existing_stack {
            let (item_type, item_first) = {
                let item = self.stack.last().unwrap();
                (item.type_, item.first)
            };

            if key {
                if self.key {
                    panic!("key has already been read at: {}", self.remaining_str());
                }
                self.key = true;
            } else if item_type == JsonType::ObjectBegin {
                if !self.key {
                    panic!("key has not been read at: {}", self.remaining_str());
                }
                self.key = false;
            }

            if item_first && (item_type != JsonType::ObjectBegin || key) {
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.consume_white_space();
                } else {
                    panic!("missing comma at: {}", self.remaining_str());
                }
            } else {
                if self.peek() == Some(b',') {
                    panic!("unexpected comma at: {}", self.remaining_str());
                }
                self.stack.last_mut().unwrap().first = true;
            }
        }

        if type_.is_container() {
            if self.stack.len() >= JSON_READ_DEPTH_MAX {
                panic!("maximum depth of 32 exceeded at: {}", self.remaining_str());
            }
            self.stack.push(JsonReadStack {
                type_,
                first: false,
            });
        }
    }

    fn pop(&mut self, type_: JsonType) {
        if self.complete {
            panic!("JSON read is complete");
        }

        let expected_char = match type_ {
            JsonType::ArrayEnd => b']',
            JsonType::ObjectEnd => b'}',
            _ => panic!("invalid pop type"),
        };

        let actual = self.type_next();
        if actual != type_ {
            panic!(
                "expected {} but found {} at: {}",
                expected_char as char,
                self.json.get(self.pos).copied().unwrap_or_default() as char,
                self.remaining_str()
            );
        }

        self.stack.pop();
        if self.stack.is_empty() {
            self.complete = true;
        }
    }

    // -----------------------------------------------------------------------
    // Public read API
    // -----------------------------------------------------------------------

    pub fn array_begin(&mut self) {
        self.push(JsonType::ArrayBegin, false);
        self.pos += 1;
    }

    pub fn array_end(&mut self) {
        self.pop(JsonType::ArrayEnd);
        self.pos += 1;
    }

    pub fn read_bool(&mut self) -> bool {
        self.push(JsonType::Bool, false);
        if self.json[self.pos..].starts_with(b"true") {
            self.pos += 4;
            return true;
        }
        if self.json[self.pos..].starts_with(b"false") {
            self.pos += 5;
            return false;
        }
        panic!("expected boolean at: {}", self.remaining_str());
    }

    pub fn read_int(&mut self) -> i32 {
        self.push(JsonType::Number, false);
        let n = self.read_number_raw();
        match n {
            NumberResult::U64(v) => {
                if v > i32::MAX as u64 {
                    panic!("{} is out of range for int", v);
                }
                v as i32
            }
            NumberResult::I64(v) => {
                if v < i32::MIN as i64 {
                    panic!("{} is out of range for int", v);
                }
                v as i32
            }
        }
    }

    pub fn read_int64(&mut self) -> i64 {
        self.push(JsonType::Number, false);
        let n = self.read_number_raw();
        match n {
            NumberResult::U64(v) => {
                if v > i64::MAX as u64 {
                    panic!("{} is out of range for int64", v);
                }
                v as i64
            }
            NumberResult::I64(v) => v,
        }
    }

    pub fn read_uint(&mut self) -> u32 {
        self.push(JsonType::Number, false);
        let n = self.read_number_raw();
        match n {
            NumberResult::I64(v) => {
                panic!("{} is out of range for uint", v);
            }
            NumberResult::U64(v) => {
                if v > u32::MAX as u64 {
                    panic!("{} is out of range for uint", v);
                }
                v as u32
            }
        }
    }

    pub fn read_uint64(&mut self) -> u64 {
        self.push(JsonType::Number, false);
        let n = self.read_number_raw();
        match n {
            NumberResult::I64(v) => {
                panic!("{} is out of range for uint64", v);
            }
            NumberResult::U64(v) => v,
        }
    }

    pub fn read_null(&mut self) {
        self.push(JsonType::Null, false);
        if self.json[self.pos..].starts_with(b"null") {
            self.pos += 4;
            return;
        }
        panic!("expected null at: {}", self.remaining_str());
    }

    pub fn object_begin(&mut self) {
        self.push(JsonType::ObjectBegin, false);
        self.pos += 1;
    }

    pub fn object_end(&mut self) {
        self.pop(JsonType::ObjectEnd);
        self.pos += 1;
    }

    pub fn read_key(&mut self) -> String {
        self.push(JsonType::String, true);
        self.read_key_raw()
    }

    fn read_key_raw(&mut self) -> String {
        if self.peek() != Some(b'"') {
            panic!("expected '\"' but found null delimiter");
        }
        self.pos += 1;
        let start = self.pos;
        loop {
            match self.json.get(self.pos) {
                Some(b'"') => {
                    let key = String::from_bytes(&self.json[start..self.pos]);
                    self.pos += 1;
                    self.consume_white_space();
                    if self.peek() != Some(b':') {
                        panic!(
                            "expected : after key '{}' at: {}",
                            key.log_text(),
                            self.remaining_str()
                        );
                    }
                    self.pos += 1;
                    return key;
                }
                Some(b'\\') => {
                    panic!(
                        "escape character not allowed in key at: {}",
                        self.remaining_str()
                    );
                }
                Some(_) => self.pos += 1,
                None => panic!("expected '\"' but found null delimiter"),
            }
        }
    }

    pub fn read_key_expect(&mut self, key: &String) -> bool {
        self.consume_white_space();
        let idx = self.stack.len() - 1;
        while self.type_next_ignore_comma() != JsonType::ObjectEnd {
            let pos_before = self.pos;
            let first_before = self.stack[idx].first;
            self.push(JsonType::String, true);
            let key_next = self.read_key_raw();
            let cmp = key.bytes().cmp(key_next.bytes());
            if cmp == std::cmp::Ordering::Equal {
                return true;
            }
            if cmp == std::cmp::Ordering::Less {
                self.pos = pos_before;
                self.key = false;
                self.stack[idx].first = first_before;
                return false;
            }
            self.skip_value();
        }
        false
    }

    pub fn read_key_expect_str_id(&mut self, key_id: StringId) -> bool {
        let mut buf = [0u8; STRID_MAX];
        let size = str_id_to_zn(key_id, &mut buf);
        self.read_key_expect(&String::from_bytes(&buf[..size]))
    }

    pub fn read_key_expect_z(&mut self, key: &[u8]) -> bool {
        self.read_key_expect(&String::from_bytes(key))
    }

    pub fn read_key_require(&mut self, key: &String) {
        if !self.read_key_expect(key) {
            panic!("required key '{}' not found", key.log_text());
        }
    }

    pub fn read_key_require_str_id(&mut self, key_id: StringId) {
        let mut buf = [0u8; STRID_MAX];
        let size = str_id_to_zn(key_id, &mut buf);
        self.read_key_require(&String::from_bytes(&buf[..size]))
    }

    pub fn read_key_require_z(&mut self, key: &[u8]) {
        self.read_key_require(&String::from_bytes(key))
    }

    pub fn read_str(&mut self) -> Option<String> {
        if self.type_next_ignore_comma() == JsonType::Null {
            self.read_null();
            return None;
        }
        self.push(JsonType::String, false);
        Some(self.read_string_body())
    }

    fn read_string_body(&mut self) -> String {
        if self.peek() != Some(b'"') {
            panic!("expected '\"' but found null delimiter");
        }
        self.pos += 1;
        let mut result = String::new();
        let mut no_escape = None;

        loop {
            match self.json.get(self.pos) {
                Some(b'"') => {
                    if let Some(start) = no_escape {
                        result.cat_z(&self.json[start..self.pos]);
                    }
                    self.pos += 1;
                    return result;
                }
                Some(b'\\') => {
                    if let Some(start) = no_escape {
                        result.cat_z(&self.json[start..self.pos]);
                        no_escape = None;
                    }
                    self.pos += 1;
                    match self.json.get(self.pos) {
                        Some(b'"') => {
                            let _ = result.cat_chr(b'"');
                        }
                        Some(b'\\') => {
                            let _ = result.cat_chr(b'\\');
                        }
                        Some(b'/') => {
                            let _ = result.cat_chr(b'/');
                        }
                        Some(b'n') => {
                            let _ = result.cat_chr(b'\n');
                        }
                        Some(b'r') => {
                            let _ = result.cat_chr(b'\r');
                        }
                        Some(b't') => {
                            let _ = result.cat_chr(b'\t');
                        }
                        Some(b'b') => {
                            let _ = result.cat_chr(0x08);
                        }
                        Some(b'f') => {
                            let _ = result.cat_chr(0x0c);
                        }
                        Some(b'u') => {
                            self.pos += 1;
                            if self.pos + 4 > self.json.len()
                                || !self.json[self.pos..self.pos + 2].starts_with(b"00")
                                || !self.json[self.pos + 2..self.pos + 4]
                                    .iter()
                                    .all(|b| b.is_ascii_hexdigit())
                            {
                                let err_pos = self.pos.saturating_sub(2);
                                panic!(
                                    "unable to decode at: {}",
                                    std::string::String::from_utf8_lossy(&self.json[err_pos..])
                                        .into_owned()
                                );
                            }
                            self.pos += 2;
                            let hex0 = (self.json[self.pos] as char).to_digit(16).unwrap();
                            let hex1 = (self.json[self.pos + 1] as char).to_digit(16).unwrap();
                            let decode_val = (hex0 * 16 + hex1) as u8;
                            if decode_val == 0 {
                                let err_pos = self.pos.saturating_sub(4);
                                panic!(
                                    "unable to decode at: {}",
                                    std::string::String::from_utf8_lossy(
                                        &self.json[err_pos..self.pos + 2]
                                    )
                                    .into_owned()
                                );
                            }
                            let _ = result.cat_chr(decode_val);
                            self.pos += 1;
                        }
                        Some(_) => {
                            panic!(
                                "invalid escape character at: {}",
                                std::string::String::from_utf8_lossy(&self.json[self.pos - 1..])
                                    .into_owned()
                            );
                        }
                        None => {
                            panic!("expected '\"' but found null delimiter");
                        }
                    }
                }
                Some(_) => {
                    if no_escape.is_none() {
                        no_escape = Some(self.pos);
                    }
                }
                None => {
                    panic!("expected '\"' but found null delimiter");
                }
            }
            self.pos += 1;
        }
    }

    pub fn read_str_id(&mut self) -> StringId {
        let s = self.read_str();
        match s {
            None => 0,
            Some(s) => {
                let mut buf = [0u8; STRID_MAX];
                let bytes = s.bytes();
                let size = bytes.len().min(STRID_MAX);
                buf[..size].copy_from_slice(&bytes[..size]);
                str_id_from_zn(&buf[..size], size, STRING_ID_SEQ_NONE)
            }
        }
    }

    pub fn read_str_lst(&mut self) -> StringList {
        let mut result = StringList::new();
        self.array_begin();
        while self.type_next_ignore_comma() != JsonType::ArrayEnd {
            if let Some(s) = self.read_str() {
                result.add(&s);
            }
        }
        self.array_end();
        result
    }

    pub fn skip(&mut self) {
        self.skip_value();
    }

    fn skip_value(&mut self) {
        match self.type_next_ignore_comma() {
            JsonType::Bool => {
                self.read_bool();
            }
            JsonType::Null => {
                self.read_null();
            }
            JsonType::Number => {
                self.push(JsonType::Number, false);
                self.read_number_raw();
            }
            JsonType::String => {
                self.push(JsonType::String, false);
                self.skip_string_body();
            }
            JsonType::ArrayBegin => {
                self.array_begin();
                while self.type_next_ignore_comma() != JsonType::ArrayEnd {
                    self.skip_value();
                }
                self.array_end();
            }
            _ => {
                self.object_begin();
                while self.type_next_ignore_comma() != JsonType::ObjectEnd {
                    self.push(JsonType::String, true);
                    self.skip_string_body();
                    self.consume_white_space();
                    if self.peek() != Some(b':') {
                        panic!("expected : after key at: {}", self.remaining_str());
                    }
                    self.pos += 1;
                    self.skip_value();
                }
                self.object_end();
            }
        }
    }

    fn skip_string_body(&mut self) {
        if self.peek() != Some(b'"') {
            panic!("expected '\"' but found null delimiter");
        }
        self.pos += 1;
        loop {
            match self.json.get(self.pos) {
                Some(b'"') => {
                    self.pos += 1;
                    return;
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.json.get(self.pos) {
                        Some(b'u') => {
                            self.pos += 1;
                            let mut digit_idx = 0;
                            while digit_idx < 4
                                && self.pos + digit_idx < self.json.len()
                                && self.json[self.pos + digit_idx].is_ascii_hexdigit()
                            {
                                digit_idx += 1;
                            }
                            if digit_idx != 4 {
                                let err_pos = self.pos.saturating_sub(2);
                                panic!(
                                    "unable to decode at: {}",
                                    std::string::String::from_utf8_lossy(&self.json[err_pos..])
                                        .into_owned()
                                );
                            }
                            self.pos += 3;
                        }
                        Some(b'\0') => {
                            panic!("expected '\"' but found null delimiter");
                        }
                        Some(_) => {}
                        None => {
                            panic!("expected '\"' but found null delimiter");
                        }
                    }
                }
                Some(_) => {}
                None => {
                    panic!("expected '\"' but found null delimiter");
                }
            }
            self.pos += 1;
        }
    }

    pub fn read_number(&mut self) -> NumberResult {
        self.read_number_raw()
    }

    fn read_number_raw(&mut self) -> NumberResult {
        let pos = self.pos;
        let json = &self.json;
        let rem = &json[pos..];
        let is_negative = rem.first() == Some(&b'-');

        let digit_start = if is_negative { 1 } else { 0 };
        let mut digits: usize = 0;
        while digit_start + digits < rem.len() && rem[digit_start + digits].is_ascii_digit() {
            digits += 1;
        }

        if digits == 0 {
            panic!("no digits found at: {}", self.remaining_str());
        }
        if digits >= CVT_BASE10_BUFFER_SIZE {
            panic!("invalid number at: {}", self.remaining_str());
        }

        let total_size = digits + if is_negative { 1 } else { 0 };
        self.pos += total_size;

        if is_negative {
            NumberResult::I64(crate::convert::cvt_z_sub_n_to_int64(
                &self.json[pos..pos + total_size],
                0,
                total_size,
            ))
        } else {
            NumberResult::U64(crate::convert::cvt_z_sub_n_to_uint64(
                &self.json[pos..pos + total_size],
                0,
                total_size,
            ))
        }
    }

    pub fn read_var(&mut self) -> Option<Variant> {
        Some(self.read_var_recurse())
    }

    fn read_var_recurse(&mut self) -> Variant {
        match self.type_next_ignore_comma() {
            JsonType::Bool => Variant::Bool(self.read_bool()),
            JsonType::Null => {
                self.read_null();
                Variant::Null
            }
            JsonType::Number => {
                self.push(JsonType::Number, false);
                let n = self.read_number_raw();
                match n {
                    NumberResult::U64(v) => var_new_uint64(v),
                    NumberResult::I64(v) => var_new_int64(v),
                }
            }
            JsonType::String => {
                if let Some(s) = self.read_str() {
                    var_new_str(&s)
                } else {
                    var_new_str_z(b"")
                }
            }
            JsonType::ArrayBegin => {
                let mut list = VariantList::new();
                self.array_begin();
                while self.type_next_ignore_comma() != JsonType::ArrayEnd {
                    list.add(&self.read_var_recurse());
                }
                self.array_end();
                var_new_var_lst(&list)
            }
            _ => {
                let mut kv = KeyValue::new();
                self.object_begin();
                while self.type_next_ignore_comma() != JsonType::ObjectEnd {
                    let key = self.read_key();
                    let value = self.read_var_recurse();
                    kv.put_var(&key, &Some(value));
                }
                self.object_end();
                var_new_kv(&kv)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// JsonWrite
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct JsonWriteStack {
    type_: JsonType,
    first: bool,
    key_last: [u8; 67],
}

impl JsonWriteStack {
    fn new(type_: JsonType) -> Self {
        Self {
            type_,
            first: false,
            key_last: [0u8; 67],
        }
    }
}

pub struct JsonWrite {
    json: String,
    stack: Vec<JsonWriteStack>,
    key: bool,
    complete: bool,
}

impl JsonWrite {
    pub fn new() -> Self {
        Self {
            json: String::new(),
            stack: Vec::new(),
            key: false,
            complete: false,
        }
    }

    pub fn new_with_string(json: String) -> Self {
        Self {
            json,
            stack: Vec::new(),
            key: false,
            complete: false,
        }
    }

    fn push(&mut self, type_: JsonType, key: Option<&String>) {
        if self.complete {
            panic!("JSON write is complete");
        }

        if self.stack.is_empty() && type_.is_scalar() {
            self.complete = true;
            return;
        }

        let needs_comma = if let Some(item) = self.stack.last() {
            if let Some(k) = key {
                if self.key {
                    panic!("key has already been written");
                }
                if item.key_last[0] != 0 {
                    let null_pos = item.key_last.iter().position(|b| *b == 0).unwrap_or(67);
                    let last_key = String::from_bytes(&item.key_last[..null_pos]);
                    if k.bytes().cmp(last_key.bytes()) != std::cmp::Ordering::Greater {
                        panic!(
                            "key '{}' is not after prior key '{}'",
                            k.log_text(),
                            last_key.log_text()
                        );
                    }
                }
                if k.size() >= 66 {
                    panic!("key '{}' must not be longer than 66 bytes", k.log_text());
                }
                self.key = true;
            } else if item.type_ == JsonType::ObjectBegin {
                if !self.key {
                    panic!("key has not been written");
                }
                self.key = false;
            }

            item.first && (item.type_ != JsonType::ObjectBegin || key.is_some())
        } else {
            false
        };

        if needs_comma {
            self.json.cat_chr(b',');
        } else if let Some(item) = self.stack.last_mut() {
            item.first = true;
        }

        if let Some(k) = key {
            let item = self.stack.last_mut().unwrap();
            item.key_last[..k.size()].copy_from_slice(k.bytes());
            item.key_last[k.size()] = 0;
        }

        if type_.is_container() {
            self.stack.push(JsonWriteStack::new(type_));
        }
    }

    fn pop(&mut self) {
        self.stack.pop();
        if self.stack.is_empty() {
            self.complete = true;
        }
    }

    pub fn array_begin(&mut self) -> &mut Self {
        self.push(JsonType::ArrayBegin, None);
        self.json.cat_chr(b'[');
        self
    }

    pub fn array_end(&mut self) -> &mut Self {
        self.pop();
        self.json.cat_chr(b']');
        self
    }

    pub fn write_bool(&mut self, value: bool) -> &mut Self {
        self.push(JsonType::Bool, None);
        if value {
            self.json.cat_z(b"true");
        } else {
            self.json.cat_z(b"false");
        }
        self
    }

    pub fn write_int(&mut self, value: i32) -> &mut Self {
        self.push(JsonType::Number, None);
        let mut buf = [0u8; CVT_BASE10_BUFFER_SIZE];
        let size = crate::convert::cvt_int_to_z(value, &mut buf, CVT_BASE10_BUFFER_SIZE);
        self.json.cat_zn(&buf, size);
        self
    }

    pub fn write_int64(&mut self, value: i64) -> &mut Self {
        self.push(JsonType::Number, None);
        let mut buf = [0u8; CVT_BASE10_BUFFER_SIZE];
        let size = crate::convert::cvt_int64_to_z(value, &mut buf, CVT_BASE10_BUFFER_SIZE);
        self.json.cat_zn(&buf, size);
        self
    }

    pub fn write_uint(&mut self, value: u32) -> &mut Self {
        self.push(JsonType::Number, None);
        let mut buf = [0u8; CVT_BASE10_BUFFER_SIZE];
        let size = crate::convert::cvt_uint_to_z(value, &mut buf, CVT_BASE10_BUFFER_SIZE);
        self.json.cat_zn(&buf, size);
        self
    }

    pub fn write_uint64(&mut self, value: u64) -> &mut Self {
        self.push(JsonType::Number, None);
        let mut buf = [0u8; CVT_BASE10_BUFFER_SIZE];
        let size = cvt_uint64_to_z(value, &mut buf, CVT_BASE10_BUFFER_SIZE);
        self.json.cat_zn(&buf, size);
        self
    }

    pub fn write_null(&mut self) -> &mut Self {
        self.push(JsonType::Null, None);
        self.json.cat_z(b"null");
        self
    }

    pub fn object_begin(&mut self) -> &mut Self {
        self.push(JsonType::ObjectBegin, None);
        self.json.cat_chr(b'{');
        self
    }

    pub fn object_end(&mut self) -> &mut Self {
        self.pop();
        self.json.cat_chr(b'}');
        self
    }

    pub fn key(&mut self, key: &String) -> &mut Self {
        self.push(JsonType::String, Some(key));
        self.json.cat_chr(b'"');
        self.json.cat(key);
        self.json.cat_z(b"\":");
        self
    }

    pub fn key_str_id(&mut self, key_id: StringId) -> &mut Self {
        let mut buf = [0u8; STRID_MAX + 4];
        let size = str_id_to_zn(key_id, &mut buf[1..]);
        let key_str = String::from_bytes(&buf[1..1 + size]);
        buf[0] = b'"';
        buf[1 + size] = b'"';
        buf[2 + size] = b':';
        self.push(JsonType::String, Some(&key_str));
        self.json.cat_zn(&buf[..3 + size], 3 + size);
        self
    }

    pub fn key_z(&mut self, key: &[u8]) -> &mut Self {
        self.key(&String::from_bytes(key))
    }

    pub fn write_str(&mut self, value: Option<&String>) -> &mut Self {
        match value {
            None => self.write_null(),
            Some(s) => {
                self.push(JsonType::String, None);
                self.json.cat_chr(b'"');
                escape_string_into(&mut self.json, s.bytes());
                self.json.cat_chr(b'"');
                self
            }
        }
    }

    pub fn write_str_fmt(&mut self, format: &str) -> &mut Self {
        self.write_str(Some(&String::from_std_str(format)))
    }

    pub fn write_str_id(&mut self, value: StringId) -> &mut Self {
        self.push(JsonType::String, None);
        let mut buf = [0u8; STRID_MAX + 3];
        buf[0] = b'"';
        let size = str_id_to_zn(value, &mut buf[1..]);
        buf[1 + size] = b'"';
        self.json.cat_zn(&buf, 2 + size);
        self
    }

    pub fn write_str_lst(&mut self, list: &StringList) -> &mut Self {
        self.array_begin();
        for i in 0..list.size() {
            self.write_str(Some(list.get(i)));
        }
        self.array_end()
    }

    pub fn write_z(&mut self, value: Option<&[u8]>) -> &mut Self {
        match value {
            None => self.write_null(),
            Some(s) => self.write_str(Some(&String::from_bytes(s))),
        }
    }

    pub fn write_json(&mut self, value: Option<&String>) -> &mut Self {
        match value {
            None => self.write_null(),
            Some(s) => {
                self.push(JsonType::String, None);
                self.json.cat(s);
                self
            }
        }
    }

    pub fn write_var(&mut self, value: Option<&Variant>) -> &mut Self {
        self.write_var_recurse(value);
        self
    }

    fn write_var_recurse(&mut self, value: Option<&Variant>) {
        if let Some(v) = value {
            match var_type(v) {
                VariantType::Bool => {
                    self.write_bool(crate::variant::var_bool(v));
                }
                VariantType::Int => {
                    self.write_int(crate::variant::var_int(v));
                }
                VariantType::Int64 => {
                    self.write_int64(crate::variant::var_int64(v));
                }
                VariantType::Null => {
                    self.write_null();
                }
                VariantType::KeyValue => {
                    let kv = crate::variant::var_kv(v);
                    {
                        // Upstream writes null only when the KeyValue pointer is NULL. An empty
                        // KeyValue is an empty JSON object, and the distinction is visible on the
                        // wire (`info --output=json` emits {} rather than null).
                        let key_list = kv.key_list();
                        let mut sorted: Vec<&String> = key_list.into_iter().collect();
                        sorted.sort_by(|a, b| a.bytes().cmp(b.bytes()));
                        self.object_begin();
                        for key in &sorted {
                            self.key(key);
                            let entry = kv.get_var(key);
                            match entry {
                                None | Some(None) => {
                                    self.write_null();
                                }
                                Some(Some(inner)) => {
                                    self.write_var_recurse(Some(inner));
                                }
                            }
                        }
                        self.object_end();
                    }
                }
                VariantType::String => {
                    let s = crate::variant::var_str(v);
                    // An empty String is "" on the wire, not null.
                    self.write_str(Some(s));
                }
                VariantType::UInt => {
                    self.write_uint(crate::variant::var_uint(v));
                }
                VariantType::UInt64 => {
                    self.write_uint64(crate::variant::var_uint64(v));
                }
                VariantType::VariantList => {
                    let list = crate::variant::var_var_lst(v);
                    // An empty VariantList is [] on the wire, not null (same rule as KeyValue).
                    self.array_begin();
                    for i in 0..list.size() {
                        self.write_var_recurse(Some(list.get(i)));
                    }
                    self.array_end();
                }
            }
        } else {
            self.write_null();
        }
    }

    pub fn result(&self) -> &String {
        assert!(self.complete, "JSON write is not complete");
        &self.json
    }
}

impl Default for JsonWrite {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// String escaping
// ---------------------------------------------------------------------------

fn escape_string_into(output: &mut String, bytes: &[u8]) {
    let mut no_escape_start = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => {
                if let Some(start) = no_escape_start {
                    output.cat_z(&bytes[start..i]);
                    no_escape_start = None;
                }
                match bytes[i] {
                    b'"' => {
                        let _ = output.cat_z(b"\\\"");
                    }
                    b'\\' => {
                        let _ = output.cat_z(b"\\\\");
                    }
                    b'\n' => {
                        let _ = output.cat_z(b"\\n");
                    }
                    b'\r' => {
                        let _ = output.cat_z(b"\\r");
                    }
                    b'\t' => {
                        let _ = output.cat_z(b"\\t");
                    }
                    0x08 => {
                        let _ = output.cat_z(b"\\b");
                    }
                    0x0c => {
                        let _ = output.cat_z(b"\\f");
                    }
                    _ => unreachable!(),
                }
            }
            _ => {
                if no_escape_start.is_none() {
                    no_escape_start = Some(i);
                }
            }
        }
        i += 1;
    }
    if let Some(start) = no_escape_start {
        output.cat_z(&bytes[start..]);
    }
}

// ---------------------------------------------------------------------------
// Top-level helpers
// ---------------------------------------------------------------------------

/// Convert a JSON string to a Variant. Mirrors `jsonToVar()`.
pub fn json_to_var(json_str: &String) -> Option<Variant> {
    let mut read = JsonRead::new(json_str);
    read.read_var()
}

/// Convert a Variant to a JSON string. Mirrors `jsonFromVar()`.
pub fn json_from_var(value: Option<&Variant>) -> String {
    let mut write = JsonWrite::new();
    write.write_var(value);
    write.result().dup()
}

/// Validate a JSON string. Mirrors `jsonValidate()`.
pub fn json_validate(json_str: &String) {
    let mut read = JsonRead::new(json_str);
    read.skip();
    read.consume_white_space();
    if read.pos < read.json.len() {
        panic!("characters after JSON at: {}", read.remaining_str());
    }
}
