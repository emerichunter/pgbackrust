//! PgBackRust type primitives ported from pgBackRest `src/common/type`.
//!
//! Rounds 1 + 7a: byte buffer and hex helpers, plus the core containers (String, StringId, List,
//! StringList, KeyValue) that everything else is built on.
//! Round 7b: Variant, Convert, Object, and the string.h gap functions.
//! Round 7c: JSON parser/writer.
//! Round 7d: full encode codec (base64, base64url, hex), cvtTimeToZ, strNewTime/strCatTime,
//!   strNewEncode/strCatEncode.
//!
//! Parity notes (AGENTS.md R5):
//!
//! - [`Buffer`] mirrors `src/common/type/buffer.c`: `used <= size <= size_alloc`, a `size` that can
//!   be a clamped view of a larger allocation (upstream `bufSizeLimit()`/`bufResize()`), and a
//!   buffer that is **never** NUL-terminated (`bufUsed()` counts payload bytes only).
//! - Hex encoding matches `encodeToStrHex()` in `src/common/encode.c`: two lowercase characters per
//!   byte, no separators, no prefix.
//! - Hex decoding matches `decodeToBinValidateHex()`/`encodeToBin*` in `src/common/encode.c`: both
//!   `0-9a-f` and `0-9A-F` are accepted, everything else is rejected, and the error message text is
//!   byte-identical to the upstream `FormatError` messages.
//! - [`String`](string::String) is byte-oriented (arbitrary bytes survive round-trip), unlike
//!   `std::string::String`; this matches upstream's byte buffer + length model.
//! - [`StringId`](string_id::StringId) reproduces the 5-/6-bit packing from `stringId.c`,
//!   verified against the upstream header constants (e.g. `STRID5("gz", 0x3470)`).
//! - [`List`], [`StringList`] and [`KeyValue`] reproduce insert-order, comparator-driven find, and
//!   `kvAdd` list-accumulation semantics.
//! - [`Variant`](variant::Variant) reproduces the tagged-union from `variant.c` with all access
//!   and coercion semantics.
//! - [`Convert`](convert) reproduces the type-to/from-string conversions from `convert.c`.
//! - [`Object`](object::Object) reproduces the generic named-object container pattern.

pub mod buffer;
/// Convert C types — to/from string conversions (round 7b).
pub mod convert;
pub mod encode;
/// JSON reader/writer (round 7c).
pub mod json;
/// Generic key-value store (round 7a).
pub mod key_value;
/// Generic list (round 7a).
pub mod list;
/// Generic named-object container (round 7b).
pub mod object;
/// Byte-oriented string (round 7a + 7b gap functions).
pub mod string;
/// StringId short-string packing (round 7a).
pub mod string_id;
/// StringList (round 7a).
pub mod string_list;
/// Variant tagged union (round 7b).
pub mod variant;

pub use buffer::Buffer;
pub use convert::{
    CVT_BASE10_BUFFER_SIZE, CVT_BOOL_BUFFER_SIZE, CVT_DIV_BUFFER_SIZE, CVT_PCT_BUFFER_SIZE,
    CVT_VARINT128_BUFFER_SIZE, cvt_bool_to_const_z, cvt_bool_to_z, cvt_char_to_z, cvt_div_to_z,
    cvt_int_to_z, cvt_int32_from_zig_zag, cvt_int32_to_zig_zag, cvt_int64_from_zig_zag,
    cvt_int64_to_z, cvt_int64_to_zig_zag, cvt_mode_to_z, cvt_pct_to_uint, cvt_pct_to_z,
    cvt_size_to_z, cvt_time_to_z, cvt_uint_to_z, cvt_uint64_from_var_int128,
    cvt_uint64_to_var_int128, cvt_uint64_to_z, cvt_z_sub_n_to_int, cvt_z_sub_n_to_int_base,
    cvt_z_sub_n_to_int64, cvt_z_sub_n_to_int64_base, cvt_z_sub_n_to_uint, cvt_z_sub_n_to_uint_base,
    cvt_z_sub_n_to_uint64, cvt_z_sub_n_to_uint64_base, cvt_z_to_int, cvt_z_to_int_base,
    cvt_z_to_int64, cvt_z_to_int64_base, cvt_z_to_mode, cvt_z_to_uint, cvt_z_to_uint_base,
    cvt_z_to_uint64, cvt_z_to_uint64_base,
};
pub use encode::{
    EncodeError, EncodingType, decode_hex, decode_to_bin, decode_to_bin_size, encode_hex,
    encode_to_str, encode_to_str_size,
};
pub use json::{
    JsonRead, JsonType, JsonWrite, NumberResult, json_from_var, json_to_var, json_validate,
};
pub use key_value::KeyValue;
pub use list::List;
pub use object::Object;
/// The crate-level byte string; re-exported under [`ByteString`] as well so consumers that also
/// import `std::string::String` can disambiguate.
pub use string::String;
pub use string::String as ByteString;
pub use string_id::StringId;
pub use string_list::StringList;
pub use variant::{
    Variant, VariantList, VariantType, var_bool, var_bool_force, var_dup, var_eq, var_int,
    var_int_force, var_int64, var_int64_force, var_kv, var_new_bool, var_new_int, var_new_int64,
    var_new_kv, var_new_str, var_new_str_z, var_new_uint, var_new_uint64, var_new_var_lst, var_str,
    var_str_force, var_to_log, var_type, var_uint, var_uint_force, var_uint64, var_uint64_force,
    var_var_lst,
};
