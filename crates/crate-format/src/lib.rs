//! PgBackRust port of pgBackRest `src/common/format`.
//!
//! Three modules mirroring the upstream units:
//!
//! - [`format`] — repository format constants, [`repo_format_validate`] and [`repo_format_digest`]
//! - [`cipher_block_format`] — format header detection for encrypted files, the `CipherBlockFormat`
//!   and `CipherBlockFormatHeader` IO filters
//! - [`cipher_spec_map`] — a key-id → [`CipherSpec`] map for key rotation
//!
//! ## Dependencies
//!
//! - [`crate_error`] — error types (FormatError, CryptoError, AssertError)
//! - [`crate_types::Buffer`] — byte buffer
//! - [`crate_crypto`] — `CipherSpec`, `CIPHER_BLOCK_MAGIC`, hash type constants
//! - [`crate_pack`] — pack serialization for wire format
//! - [`crate_io::filter`] + [`crate_io::filter_group`] — IO filter trait and group

pub mod cipher_block_format;
pub mod cipher_spec_map;
pub mod format;

pub use cipher_block_format::{
    CIPHER_BLOCK_FORMAT_FILTER_TYPE, CIPHER_BLOCK_FORMAT_HEADER_FILTER_TYPE,
    CIPHER_BLOCK_FORMAT_HEADER_SIZE, CIPHER_BLOCK_FORMAT_HEADER_SIZE_MAX,
    CIPHER_BLOCK_FORMAT_MAGIC, CIPHER_BLOCK_FORMAT_MAGIC_SIZE, CIPHER_BLOCK_FORMAT_MARKER_KEY,
    CIPHER_BLOCK_FORMAT_MARKER_NONE, CIPHER_BLOCK_FORMAT_SIZE,
    cipher_block_format_filter_group_read_add, cipher_block_format_filter_group_read_add_map,
    cipher_block_format_filter_group_write_add, cipher_block_format_header_new_pack,
    cipher_block_format_header_read, cipher_block_format_key_id, cipher_block_format_new,
    cipher_block_format_new_pack, cipher_block_format_result,
};
pub use cipher_spec_map::{
    CIPHER_SPEC_MAP_ID_DEFAULT, CipherSpecMap, cipher_spec_map_add, cipher_spec_map_add_time,
    cipher_spec_map_dup, cipher_spec_map_find, cipher_spec_map_get, cipher_spec_map_get_idx,
    cipher_spec_map_id_current, cipher_spec_map_id_current_set, cipher_spec_map_new,
    cipher_spec_map_new_pack, cipher_spec_map_pack, cipher_spec_map_remove, cipher_spec_map_size,
    cipher_spec_map_time, cipher_spec_map_to_log,
};
pub use format::{
    PROJECT_NAME, PROJECT_VERSION, REPOSITORY_FORMAT_5, REPOSITORY_FORMAT_6, REPOSITORY_FORMAT_MAX,
    REPOSITORY_FORMAT_MIN, repo_format_digest, repo_format_validate,
};
