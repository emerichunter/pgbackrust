//! PgBackRust type primitives ported from pgBackRest `src/common/type`.
//!
//! Rounds 1 + 7a: byte buffer and hex helpers, plus the core containers (String, StringId, List,
//! StringList, KeyValue) that everything else is built on.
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

pub mod buffer;
pub mod encode;
/// KeyValue store (round 7a): ordered pairs with put/add/get/dedup semantics.
pub mod key_value;
/// Generic list (round 7a): add/insert/remove/find/sort with a caller comparator.
pub mod list;
/// Byte-oriented string (round 7a): raw bytes that round-trip exactly.
pub mod string;
/// StringId short-string packing (round 7a): 5/6-bit encodings verified against upstream.
pub mod string_id;
/// StringList (round 7a): String list with split/join semantics.
pub mod string_list;

pub use buffer::Buffer;
pub use encode::{EncodeError, decode_hex, encode_hex};
pub use key_value::KeyValue;
pub use list::List;
/// The crate-level byte string; re-exported under [`ByteString`] as well so consumers that also
/// import `std::string::String` can disambiguate.
pub use string::String;
pub use string::String as ByteString;
pub use string_id::StringId;
pub use string_list::StringList;
