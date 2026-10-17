//! `EVP_BytesToKey` — the key-derivation function upstream relies on.
//!
//! OpenSSL is what produces the encrypted format pgBackRest writes, so this function is the
//! single most compatibility-critical piece of the crate. It is **our** code, not a dependency,
//! and the parity tests check its output against the real `openssl` CLI.
//!
//! Reference: OpenSSL `crypto/evp/evp_key.c`, called from `cipherBlock.c:178-181` with
//! `count = 1`.
//!
//! ```text
//! D_1 = H(pass || salt)
//! D_2 = H(D_1 || pass || salt)
//! D_n = H(D_(n-1) || pass || salt)
//! key = (D_1 || D_2 || ...)[0..key_len]
//! iv  = (D_1 || D_2 || ...)[key_len..key_len + iv_len]
//! ```
//!
//! The chain is consumed as one continuous byte stream. With SHA-1 the key takes `D_1` (20) plus
//! 12 bytes of `D_2`, and the IV is the remaining 8 bytes of `D_2` followed by the first 8 of
//! `D_3`. This was confirmed against `openssl enc`: the alternative (restarting the IV at the
//! start of the digest that completed the key) yields different ciphertext.

use crate_error::Result;

use crate::hash::hash_one;

/// AES-256 key length.
pub const KEY_LEN: usize = 32;
/// AES block / IV length.
pub const IV_LEN: usize = 16;

/// Derive the AES-256 key and IV for `pass` and `salt` with the given digest.
///
/// `digest` is the StringId of the hash (`sha1` or `sha256`); upstream takes it from the cipher
/// spec so that a repository written by an older format still derives the same key.
///
/// The digest chain is consumed as one continuous stream: the 32 key bytes are the first 32
/// bytes of `D_1 || D_2 || ...` and the 16 IV bytes are the next 16, even when the key ends in
/// the middle of a digest. This was verified against `openssl enc` for both digests, because the
/// alternative (restarting the IV at the beginning of the digest that completed the key) produces
/// different ciphertext.
///
/// # Errors
/// Propagates the hash errors (unknown digest).
pub fn evp_bytes_to_key(
    digest: u64,
    pass: &[u8],
    salt: &[u8; 8],
) -> Result<([u8; KEY_LEN], [u8; IV_LEN])> {
    let total = KEY_LEN + IV_LEN;
    let mut material: Vec<u8> = Vec::with_capacity(total + 32);
    let mut prev: Vec<u8> = Vec::new();

    while material.len() < total {
        // prev is empty on the first pass, exactly like OpenSSL's initial `addmd == 0`.
        let mut input = Vec::with_capacity(prev.len() + pass.len() + salt.len());
        input.extend_from_slice(&prev);
        input.extend_from_slice(pass);
        input.extend_from_slice(salt);

        let digest_bytes = hash_one(digest, &input)?;
        material.extend_from_slice(&digest_bytes);
        prev = digest_bytes;
    }

    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&material[..KEY_LEN]);

    let mut iv = [0u8; IV_LEN];
    iv.copy_from_slice(&material[KEY_LEN..total]);

    Ok((key, iv))
}
