//! Crate-crypto — port of pgBackRest `src/common/crypto`.
//!
//! Everything pgBackRest encrypts or hashes goes through this crate, and every byte it emits has
//! to be readable by the C implementation. The compatibility surfaces are:
//!
//! - [`cipher_block`] — the OpenSSL `enc` layout (`Salted__` + salt + AES-256-CBC), including
//!   `EVP_BytesToKey` key derivation
//! - [`spec`] — the cipher spec and its pack serialization
//! - [`hash`] / [`xxhash`] — digest values used in manifests, checksums and bundle ids
//!
//! ## Dependencies (approved exception, AGENTS.md section 3)
//!
//! The primitives come from RustCrypto (`aes`, `cbc`, `hmac`, `sha2`, `sha1`, `md-5`,
//! `xxhash-rust`). The parts that decide whether bytes match OpenSSL — [`evp`] and
//! [`cipher_block`] — are our own code. No `unsafe`, no FFI, no OpenSSL linkage.
//!
//! ## References
//!
//! - Upstream: `/root/pgbackrest/src/common/crypto/`
//! - Oracle: the `openssl` CLI, used by the parity tests for byte-level checks

pub mod cipher_block;
pub mod common;
pub mod evp;
pub mod hash;
pub mod spec;
pub mod xxhash;

pub use cipher_block::{
    CIPHER_BLOCK_MAGIC, CIPHER_BLOCK_MAGIC_SIZE, CipherBlock, CipherBlockHeader, CipherMode,
    PKCS5_SALT_LEN, cipher_block_filter_group_add, cipher_block_new_pack, decrypt_one_shot,
    decrypt_one_shot_raw, encrypt_one_shot, encrypt_one_shot_with_salt,
};
pub use hash::{
    CryptoHash, HASH_TYPE_MD5, HASH_TYPE_MD5_SIZE, HASH_TYPE_SHA1, HASH_TYPE_SHA1_SIZE,
    HASH_TYPE_SHA256, HASH_TYPE_SHA256_SIZE, hash_one, hash_type_size, hmac_one,
};
pub use spec::{
    CIPHER_BLOCK_FILTER_TYPE, CIPHER_MODE_DECRYPT, CIPHER_MODE_ENCRYPT, CIPHER_TYPE_AES_256_CBC,
    CIPHER_TYPE_NONE, CRYPTO_HASH_FILTER_TYPE, CipherSpec,
};
pub use xxhash::{XX_HASH_FILTER_TYPE, XX_HASH_SIZE_MAX, XxHash, xx_hash_one};
