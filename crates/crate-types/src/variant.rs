//! Variant data type ported from pgBackRest `src/common/type/variant.c`.
//!
//! A tagged union that stores one of: bool, int, int64, uint, uint64, string, KeyValue, or
//! VariantList. Accessor functions type-check and panic on type mismatch, matching upstream's
//! `ASSERT(varType(this) == ...)`. The `*Force` variants attempt coercion (e.g. int->bool, string->int)
//! and panic with the upstream error message when coercion fails.

use crate::convert::{
    cvt_bool_to_const_z, cvt_int_to_z, cvt_int64_to_z, cvt_uint_to_z, cvt_uint64_to_z,
    cvt_z_to_int, cvt_z_to_int64, cvt_z_to_uint, cvt_z_to_uint64,
};
use crate::key_value::KeyValue;
use crate::string::String;

/// Variant types matching upstream `VariantType` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VariantType {
    /// Boolean value.
    Bool,
    /// Signed 32-bit integer value.
    Int,
    /// Signed 64-bit integer value.
    Int64,
    /// KeyValue map value.
    KeyValue,
    /// Null value (JSON null support).
    Null,
    /// String (byte-oriented) value.
    String,
    /// Unsigned 32-bit integer value.
    UInt,
    /// Unsigned 64-bit integer value.
    UInt64,
    /// VariantList value.
    VariantList,
}

/// Upstream type name strings for error messages.
const VARIANT_TYPE_NAME: &[&str; 9] = &[
    "bool",
    "int",
    "int64",
    "KeyValue",
    "null",
    "String",
    "unsigned int",
    "uint64",
    "VariantList",
];

fn variant_type_name(t: VariantType) -> &'static str {
    VARIANT_TYPE_NAME[t as usize]
}

/// Variant union type. Mirrors upstream `Variant` struct hierarchy.
#[derive(Clone, Debug)]
pub enum Variant {
    /// Boolean value (`varTypeBool`).
    Bool(bool),
    /// Signed 32-bit integer value (`varTypeInt`).
    Int(i32),
    /// Signed 64-bit integer value (`varTypeInt64`).
    Int64(i64),
    /// KeyValue map (`varTypeKeyValue`).
    KeyValue(KeyValue),
    /// Null value (`varTypeNull`).
    Null,
    /// String value (`varTypeString`).
    String(String),
    /// Unsigned 32-bit integer value (`varTypeUInt`).
    UInt(u32),
    /// Unsigned 64-bit integer value (`varTypeUInt64`).
    UInt64(u64),
    /// VariantList value (`varTypeVariantList`).
    VariantList(VariantList),
}

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

/// Create a bool variant. Mirrors `varNewBool()`.
#[must_use]
pub fn var_new_bool(data: bool) -> Variant {
    Variant::Bool(data)
}

/// Create an int variant. Mirrors `varNewInt()`.
#[must_use]
pub fn var_new_int(data: i32) -> Variant {
    Variant::Int(data)
}

/// Create an int64 variant. Mirrors `varNewInt64()`.
#[must_use]
pub fn var_new_int64(data: i64) -> Variant {
    Variant::Int64(data)
}

/// Create a KeyValue variant (takes ownership via clone). Mirrors `varNewKv()`.
#[must_use]
pub fn var_new_kv(data: &KeyValue) -> Variant {
    Variant::KeyValue(data.clone())
}

/// Create a string variant. Mirrors `varNewStr()`.
#[must_use]
pub fn var_new_str(data: &String) -> Variant {
    Variant::String(data.dup())
}

/// Create a string variant from raw bytes. Mirrors `varNewStrZ()`.
#[must_use]
pub fn var_new_str_z(data: &[u8]) -> Variant {
    Variant::String(String::from_z(data))
}

/// Create a uint variant. Mirrors `varNewUInt()`.
#[must_use]
pub fn var_new_uint(data: u32) -> Variant {
    Variant::UInt(data)
}

/// Create a uint64 variant. Mirrors `varNewUInt64()`.
#[must_use]
pub fn var_new_uint64(data: u64) -> Variant {
    Variant::UInt64(data)
}

/// Create a VariantList variant. Mirrors `varNewVarLst()`.
#[must_use]
pub fn var_new_var_lst(data: &VariantList) -> Variant {
    Variant::VariantList(data.clone())
}

/// Duplicate a variant. Mirrors `varDup()`.
#[must_use]
pub fn var_dup(this: &Variant) -> Variant {
    this.clone()
}

// ---------------------------------------------------------------------------
// Type accessor
// ---------------------------------------------------------------------------

/// Get the type of a variant. Mirrors `varType()`.
#[must_use]
pub fn var_type(this: &Variant) -> VariantType {
    match this {
        Variant::Bool(_) => VariantType::Bool,
        Variant::Int(_) => VariantType::Int,
        Variant::Int64(_) => VariantType::Int64,
        Variant::KeyValue(_) => VariantType::KeyValue,
        Variant::Null => VariantType::Null,
        Variant::String(_) => VariantType::String,
        Variant::UInt(_) => VariantType::UInt,
        Variant::UInt64(_) => VariantType::UInt64,
        Variant::VariantList(_) => VariantType::VariantList,
    }
}

// ---------------------------------------------------------------------------
// Strict accessors (panic on wrong type)
// ---------------------------------------------------------------------------

fn assert_type(this: &Variant, expected: VariantType) {
    let actual = var_type(this);
    if actual != expected {
        panic!(
            "assertion 'varType(this) == varType{}' failed",
            variant_type_name(expected)
        );
    }
}

/// Get the bool value. Mirrors `varBool()`.
pub fn var_bool(this: &Variant) -> bool {
    assert_type(this, VariantType::Bool);
    match this {
        Variant::Bool(v) => *v,
        _ => unreachable!(),
    }
}

/// Get the int value. Mirrors `varInt()`.
pub fn var_int(this: &Variant) -> i32 {
    assert_type(this, VariantType::Int);
    match this {
        Variant::Int(v) => *v,
        _ => unreachable!(),
    }
}

/// Get the int64 value. Mirrors `varInt64()`.
pub fn var_int64(this: &Variant) -> i64 {
    assert_type(this, VariantType::Int64);
    match this {
        Variant::Int64(v) => *v,
        _ => unreachable!(),
    }
}

/// Get the KeyValue. Mirrors `varKv()`.
pub fn var_kv(this: &Variant) -> &KeyValue {
    assert_type(this, VariantType::KeyValue);
    match this {
        Variant::KeyValue(v) => v,
        _ => unreachable!(),
    }
}

/// Get the string. Mirrors `varStr()`.
pub fn var_str(this: &Variant) -> &String {
    assert_type(this, VariantType::String);
    match this {
        Variant::String(v) => v,
        _ => unreachable!(),
    }
}

/// Get the uint value. Mirrors `varUInt()`.
pub fn var_uint(this: &Variant) -> u32 {
    assert_type(this, VariantType::UInt);
    match this {
        Variant::UInt(v) => *v,
        _ => unreachable!(),
    }
}

/// Get the uint64 value. Mirrors `varUInt64()`.
pub fn var_uint64(this: &Variant) -> u64 {
    assert_type(this, VariantType::UInt64);
    match this {
        Variant::UInt64(v) => *v,
        _ => unreachable!(),
    }
}

/// Get the VariantList. Mirrors `varVarLst()`.
pub fn var_var_lst(this: &Variant) -> &VariantList {
    assert_type(this, VariantType::VariantList);
    match this {
        Variant::VariantList(v) => v,
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Force accessors (coerce)
// ---------------------------------------------------------------------------

/// Force to bool. Mirrors `varBoolForce()`.
pub fn var_bool_force(this: &Variant) -> bool {
    match this {
        Variant::Bool(v) => *v,
        Variant::Int(v) => *v != 0,
        Variant::Int64(v) => *v != 0,
        Variant::Null => false,
        Variant::String(v) => {
            let bool_strings: &[&[u8]; 12] = &[
                b"n", b"f", b"0", b"no", b"false", b"off", b"y", b"t", b"1", b"yes", b"true", b"on",
            ];
            let bytes = v.bytes();
            let mut idx: usize = 0;
            while idx < bool_strings.len() {
                if bytes.len() == bool_strings[idx].len() {
                    let mut matched = true;
                    for i in 0..bytes.len() {
                        if bytes[i].to_ascii_lowercase() != bool_strings[idx][i] {
                            matched = false;
                            break;
                        }
                    }
                    if matched {
                        break;
                    }
                }
                idx += 1;
            }
            if idx == bool_strings.len() {
                panic!("unable to convert str '{}' to bool", v.log_text());
            }
            idx / (bool_strings.len() / 2) != 0
        }
        Variant::UInt(v) => *v != 0,
        Variant::UInt64(v) => *v != 0,
        _ => {
            panic!(
                "unable to force {} to bool",
                variant_type_name(var_type(this))
            );
        }
    }
}

/// Force to int. Mirrors `varIntForce()`.
pub fn var_int_force(this: &Variant) -> i32 {
    match this {
        Variant::Bool(v) => *v as i32,
        Variant::Int(v) => *v,
        Variant::Int64(v) => {
            if *v > i32::MAX as i64 || *v < i32::MIN as i64 {
                panic!("unable to convert int64 {} to int", *v);
            }
            *v as i32
        }
        Variant::String(v) => cvt_z_to_int(v.bytes()),
        Variant::UInt(v) => {
            if *v > i32::MAX as u32 {
                panic!("unable to convert unsigned int {} to int", *v);
            }
            *v as i32
        }
        Variant::UInt64(v) => {
            if *v > i32::MAX as u64 {
                panic!("unable to convert uint64 {} to int", *v);
            }
            *v as i32
        }
        _ => {
            panic!(
                "unable to force {} to int",
                variant_type_name(var_type(this))
            );
        }
    }
}

/// Force to int64. Mirrors `varInt64Force()`.
pub fn var_int64_force(this: &Variant) -> i64 {
    match this {
        Variant::Bool(v) => *v as i64,
        Variant::Int(v) => *v as i64,
        Variant::Int64(v) => *v,
        Variant::String(v) => cvt_z_to_int64(v.bytes()),
        Variant::UInt(v) => *v as i64,
        Variant::UInt64(v) => {
            if *v > i64::MAX as u64 {
                panic!("unable to convert uint64 {} to int64", *v);
            }
            *v as i64
        }
        _ => {
            panic!(
                "unable to force {} to int64",
                variant_type_name(var_type(this))
            );
        }
    }
}

/// Force to uint. Mirrors `varUIntForce()`.
pub fn var_uint_force(this: &Variant) -> u32 {
    match this {
        Variant::Bool(v) => *v as u32,
        Variant::Int(v) => {
            if *v >= 0 {
                *v as u32
            } else {
                panic!("unable to convert int {} to unsigned int", *v);
            }
        }
        Variant::Int64(v) => {
            if *v >= 0 && *v <= u32::MAX as i64 {
                *v as u32
            } else {
                panic!("unable to convert int64 {} to unsigned int", *v);
            }
        }
        Variant::UInt(v) => *v,
        Variant::UInt64(v) => {
            if *v <= u32::MAX as u64 {
                *v as u32
            } else {
                panic!("unable to convert uint64 {} to unsigned int", *v);
            }
        }
        Variant::String(v) => cvt_z_to_uint(v.bytes()),
        _ => {
            panic!(
                "unable to force {} to unsigned int",
                variant_type_name(var_type(this))
            );
        }
    }
}

/// Force to uint64. Mirrors `varUInt64Force()`.
pub fn var_uint64_force(this: &Variant) -> u64 {
    match this {
        Variant::Bool(v) => *v as u64,
        Variant::Int(v) => {
            if *v >= 0 {
                *v as u64
            } else {
                panic!("unable to convert int {} to uint64", *v);
            }
        }
        Variant::Int64(v) => {
            if *v >= 0 {
                *v as u64
            } else {
                panic!("unable to convert int64 {} to uint64", *v);
            }
        }
        Variant::UInt(v) => *v as u64,
        Variant::UInt64(v) => *v,
        Variant::String(v) => cvt_z_to_uint64(v.bytes()),
        _ => {
            panic!(
                "unable to force {} to uint64",
                variant_type_name(var_type(this))
            );
        }
    }
}

/// Force to String. Mirrors `varStrForce()`.
pub fn var_str_force(this: &Variant) -> String {
    match this {
        Variant::Bool(v) => String::from_z(cvt_bool_to_const_z(*v)),
        Variant::Int(v) => {
            let mut buf = [0u8; 64];
            let size = cvt_int_to_z(*v, &mut buf, 64);
            String::from_bytes(&buf[..size])
        }
        Variant::Int64(v) => {
            let mut buf = [0u8; 64];
            let size = cvt_int64_to_z(*v, &mut buf, 64);
            String::from_bytes(&buf[..size])
        }
        Variant::String(v) => v.dup(),
        Variant::UInt(v) => {
            let mut buf = [0u8; 64];
            let size = cvt_uint_to_z(*v, &mut buf, 64);
            String::from_bytes(&buf[..size])
        }
        Variant::UInt64(v) => {
            let mut buf = [0u8; 64];
            let size = cvt_uint64_to_z(*v, &mut buf, 64);
            String::from_bytes(&buf[..size])
        }
        _ => {
            panic!(
                "unable to force {} to String",
                variant_type_name(var_type(this))
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Equality
// ---------------------------------------------------------------------------

/// Test if two variants are equal. Mirrors `varEq()`.
/// Panics for KeyValue and VariantList types, matching upstream.
#[must_use]
pub fn var_eq(this1: &Option<Variant>, this2: &Option<Variant>) -> bool {
    match (this1, this2) {
        (None, None) => true,
        (None, _) | (_, None) => false,
        (Some(v1), Some(v2)) => {
            let t1 = var_type(v1);
            let t2 = var_type(v2);
            if t1 != t2 {
                return false;
            }
            match t1 {
                VariantType::Bool => var_bool(v1) == var_bool(v2),
                VariantType::Int => var_int(v1) == var_int(v2),
                VariantType::Int64 => var_int64(v1) == var_int64(v2),
                VariantType::Null => true,
                VariantType::String => var_str(v1).eq(var_str(v2)),
                VariantType::UInt => var_uint(v1) == var_uint(v2),
                VariantType::UInt64 => var_uint64(v1) == var_uint64(v2),
                VariantType::KeyValue | VariantType::VariantList => {
                    panic!("unable to test equality for {}", variant_type_name(t1));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Log
// ---------------------------------------------------------------------------

/// Render variant for logging. Mirrors `varToLog()`.
pub fn var_to_log(this: &Variant) -> String {
    match this {
        Variant::Bool(v) => {
            let bool_str = String::from_z(cvt_bool_to_const_z(*v));
            String::from_bytes(format!("{{{}}}", bool_str.log_text()).as_bytes())
        }
        Variant::Int(v) => String::from_bytes(format!("{{{}}}", *v).as_bytes()),
        Variant::Int64(v) => String::from_bytes(format!("{{{}}}", *v).as_bytes()),
        Variant::KeyValue(_) => String::from_bytes(b"{KeyValue}"),
        Variant::Null => String::from_bytes(b"{null}"),
        Variant::String(v) => {
            // Upstream varToLog delegates to strToLog, which formats the value as {"value"}.
            let mut result = String::from_bytes(b"{\"");
            result.cat(v);
            result.cat_z(b"\"}");
            result
        }
        Variant::UInt(v) => String::from_bytes(format!("{{{}}}", *v).as_bytes()),
        Variant::UInt64(v) => String::from_bytes(format!("{{{}}}", *v).as_bytes()),
        Variant::VariantList(_) => String::from_bytes(b"{VariantList}"),
    }
}

// =========================================================================
// VariantList — lightweight Vec<Variant> wrapper
// =========================================================================

/// VariantList, matching upstream `variantList.c/h`.
///
/// A growable list of Variant values. Functions mirror `varLstNew`, `varLstAdd`, etc.
#[derive(Clone, Debug)]
pub struct VariantList {
    items: Vec<Variant>,
}

impl VariantList {
    /// Create a new empty list. Mirrors `varLstNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Number of items. Mirrors `varLstSize()`.
    #[must_use]
    pub fn size(&self) -> u32 {
        self.items.len() as u32
    }

    /// True when empty. Mirrors `varLstEmpty()`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Add a variant. Mirrors `varLstAdd()`.
    pub fn add(&mut self, data: &Variant) -> &Self {
        self.items.push(data.clone());
        self
    }

    /// Get by index. Mirrors `varLstGet()`.
    #[must_use]
    pub fn get(&self, idx: u32) -> &Variant {
        &self.items[idx as usize]
    }

    /// Duplicate. Mirrors `varLstDup()`.
    #[must_use]
    pub fn dup(&self) -> Self {
        self.clone()
    }

    /// Create from a StringList. Mirrors `varLstNewStrLst()`.
    #[must_use]
    pub fn from_string_list(source: &crate::string_list::StringList) -> Option<Self> {
        if source.is_empty() {
            return Some(Self::new());
        }
        let mut result = Self::new();
        for i in 0..source.size() {
            result.add(&Variant::String(source.get(i).dup()));
        }
        Some(result)
    }
}

impl Default for VariantList {
    fn default() -> Self {
        Self::new()
    }
}
