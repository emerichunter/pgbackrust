//! Hash — port of `src/common/crypto/hash.c` and `hash.h`.
//!
//! SHA-1, SHA-256 and MD-5, one-shot and streaming, plus HMAC. The hash type values are
//! upstream StringIds (`common.h:37-42`): `md5` = 0x748d0, `sha1` = 0x7412131 (STRID6),
//! `sha256` = 0x3dde05130. Those values are computed with the same STRID5/STRID6 function the C
//! build uses and cross-checked in the crate's parity tests against upstream's own
//! `build/lib/common/string_id.py`.
//!
//! Upstream reaches the digest through `EVP_get_digestbyname(strIdToZ(type))`
//! (`common.c:93-105`), so the StringId carries the algorithm name. Here the id is matched
//! directly, which is the same mapping without the string round-trip.

use crate_error::{Error, Result, error_type_by_name};
use crate_types::Buffer;

use sha2::Digest as _;

/// `hashTypeMd5` — `STRID5("md5", 0x748d0)`.
pub const HASH_TYPE_MD5: u64 = 0x748d0;
/// `hashTypeSha1` — `STRID6("sha1", 0x7412131)`.
pub const HASH_TYPE_SHA1: u64 = 0x7412131;
/// `hashTypeSha256` — `STRID5("sha256", 0x3dde05130)`.
pub const HASH_TYPE_SHA256: u64 = 0x3dde05130;

/// MD-5 digest size in bytes (`HASH_TYPE_MD5_SIZE`).
pub const HASH_TYPE_MD5_SIZE: usize = 16;
/// SHA-1 digest size in bytes (`HASH_TYPE_SHA1_SIZE`).
pub const HASH_TYPE_SHA1_SIZE: usize = 20;
/// SHA-256 digest size in bytes (`HASH_TYPE_SHA256_SIZE`).
pub const HASH_TYPE_SHA256_SIZE: usize = 32;

/// Digest output size for a hash type, or `None` when the type is unknown.
#[must_use]
pub const fn hash_type_size(hash_type: u64) -> Option<usize> {
    match hash_type {
        HASH_TYPE_MD5 => Some(HASH_TYPE_MD5_SIZE),
        HASH_TYPE_SHA1 => Some(HASH_TYPE_SHA1_SIZE),
        HASH_TYPE_SHA256 => Some(HASH_TYPE_SHA256_SIZE),
        _ => None,
    }
}

/// The `assert` error upstream raises for an unknown digest name (`common.c:104-105`).
fn unknown_digest(hash_type: u64) -> Error {
    let error_type = error_type_by_name("assert").expect("assert error type is registered");
    Error::throw(error_type, format!("unable to load digest '{hash_type:?}'"))
}

/// Digest state for the three hash types upstream supports.
enum State {
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}

/// Streaming hash context, mirroring upstream `CryptoHash`.
pub struct CryptoHash {
    hash_type: u64,
    state: State,
}

impl CryptoHash {
    /// Start a streaming hash.
    ///
    /// # Errors
    /// AssertError `unable to load digest '<type>'` when the type is not one of the three.
    pub fn new(hash_type: u64) -> Result<Self> {
        let state = match hash_type {
            HASH_TYPE_MD5 => State::Md5(md5::Md5::new()),
            HASH_TYPE_SHA1 => State::Sha1(sha1::Sha1::new()),
            HASH_TYPE_SHA256 => State::Sha256(sha2::Sha256::new()),
            _ => return Err(unknown_digest(hash_type)),
        };

        Ok(Self { hash_type, state })
    }

    /// Feed data into the hash.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.state {
            State::Md5(hasher) => hasher.update(data),
            State::Sha1(hasher) => hasher.update(data),
            State::Sha256(hasher) => hasher.update(data),
        }
    }

    /// Finalize the hash and reset it, matching upstream's re-initialized EVP context.
    #[must_use]
    pub fn final_hash(&mut self) -> Vec<u8> {
        match &mut self.state {
            State::Md5(hasher) => {
                let digest = hasher.finalize_reset();
                digest.to_vec()
            }
            State::Sha1(hasher) => {
                let digest = hasher.finalize_reset();
                digest.to_vec()
            }
            State::Sha256(hasher) => {
                let digest = hasher.finalize_reset();
                digest.to_vec()
            }
        }
    }

    /// Finalize the hash into a `Buffer`, as upstream's `cryptoHashOne` returns.
    #[must_use]
    pub fn result(&mut self) -> Buffer {
        Buffer::from_bytes(&self.final_hash())
    }

    /// The hash type this context was created with.
    #[must_use]
    pub const fn hash_type(&self) -> u64 {
        self.hash_type
    }
}

impl std::fmt::Debug for CryptoHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoHash")
            .field("hash_type", &format_args!("{:#x}", self.hash_type))
            .finish()
    }
}

/// One-shot hash, mirroring `cryptoHashOne()`.
///
/// # Errors
/// AssertError for an unknown hash type.
pub fn hash_one(hash_type: u64, data: &[u8]) -> Result<Vec<u8>> {
    let mut hasher = CryptoHash::new(hash_type)?;
    hasher.update(data);
    Ok(hasher.final_hash())
}

/// One-shot HMAC, mirroring `cryptoHmacOne()`.
///
/// # Errors
/// AssertError for an unknown hash type.
pub fn hmac_one(hash_type: u64, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use hmac::{KeyInit as _, Mac as _};

    let digest = match hash_type {
        HASH_TYPE_MD5 => {
            let mut mac = hmac::Hmac::<md5::Md5>::new_from_slice(key)
                .map_err(|_| unknown_digest(hash_type))?;
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        HASH_TYPE_SHA1 => {
            let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(key)
                .map_err(|_| unknown_digest(hash_type))?;
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        HASH_TYPE_SHA256 => {
            let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key)
                .map_err(|_| unknown_digest(hash_type))?;
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        _ => return Err(unknown_digest(hash_type)),
    };

    Ok(digest)
}
