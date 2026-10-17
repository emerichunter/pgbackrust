//! Cipher spec — port of `src/common/crypto/spec.h` and `spec.c`.
//!
//! The spec is what the caller hands to the cipher: which cipher, which passphrase, and which
//! digest `EVP_BytesToKey` must use. The digest is chosen by the repository format
//! (`src/command/stanza/common.c:41-44`), not by this crate, and it is stored with the backup so
//! an older format still derives the same key.
//!
//! ## Pack serialization (`cipherSpecPack`, spec.c:100-120)
//!
//! ```text
//! strId type
//! if type != none:
//!     strId digest
//!     bin   pass
//! ```
//!
//! This is a compatibility surface: it crosses the wire in protocol messages and is stored in
//! repository config.

use crate_error::{Error, Result, error_type_by_name};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::Buffer;

/// `cipherTypeNone` — `STRID5("none", 0x2b9ee0)`.
pub const CIPHER_TYPE_NONE: u64 = 0x2b9ee0;
/// `cipherTypeAes256Cbc` — `STRID5("aes-256-cbc", 0xc43dfbbcdcca10)`.
pub const CIPHER_TYPE_AES_256_CBC: u64 = 0xc43dfbbcdcca10;

/// `cipherModeEncrypt` — `STRID5("encrypt", 0x521990dc50)`.
pub const CIPHER_MODE_ENCRYPT: u64 = 0x521990dc50;
/// `cipherModeDecrypt` — `STRID5("decrypt", 0x521990ca40)`.
pub const CIPHER_MODE_DECRYPT: u64 = 0x521990ca40;

/// Filter type for the block cipher IO filter — `STRID5("cipher-blk", 0x16c16e45441230)`.
pub const CIPHER_BLOCK_FILTER_TYPE: u64 = 0x16c16e45441230;
/// Filter type for the hash IO filter — `STRID5("hash", 0x44c280)`.
pub const CRYPTO_HASH_FILTER_TYPE: u64 = 0x44c280;

/// Cipher spec: type, digest and passphrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CipherSpec {
    /// `CipherType` StringId.
    cipher_type: u64,
    /// `HashType` StringId used by `EVP_BytesToKey`, or `0` when the format decides.
    digest: u64,
    /// Passphrase bytes. Empty when `cipher_type` is [`CIPHER_TYPE_NONE`].
    pass: Vec<u8>,
}

impl CipherSpec {
    /// Create a spec, mirroring `cipherSpecNew()`.
    ///
    /// # Errors
    /// AssertError when the type is `none` but a passphrase is supplied, or the converse, or the
    /// passphrase is empty (spec.c:31-33).
    pub fn new(cipher_type: u64, digest: u64, pass: &[u8]) -> Result<Self> {
        let is_none = cipher_type == CIPHER_TYPE_NONE;

        if is_none != pass.is_empty() {
            let error_type = error_type_by_name("assert").expect("assert error type is registered");
            return Err(Error::throw(
                error_type,
                "assertion '(type == cipherTypeNone) == (pass == NULL)' failed",
            ));
        }

        Ok(Self {
            cipher_type,
            digest: if is_none { 0 } else { digest },
            pass: pass.to_vec(),
        })
    }

    /// A spec with no encryption.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            cipher_type: CIPHER_TYPE_NONE,
            digest: 0,
            pass: Vec::new(),
        }
    }

    /// The cipher type StringId.
    #[must_use]
    pub const fn cipher_type(&self) -> u64 {
        self.cipher_type
    }

    /// The digest StringId (`0` when unset).
    #[must_use]
    pub const fn digest(&self) -> u64 {
        self.digest
    }

    /// The passphrase.
    #[must_use]
    pub fn pass(&self) -> &[u8] {
        &self.pass
    }

    /// Read a spec from a pack reader, mirroring `cipherSpecNewPack()`.
    ///
    /// # Errors
    /// FormatError on malformed input.
    pub fn from_pack(reader: &mut PackRead<'_>) -> Result<Self> {
        let cipher_type = reader.read_str_id(ReadParam::Default)?;

        if cipher_type == CIPHER_TYPE_NONE {
            return Ok(Self::none());
        }

        let digest = reader.read_str_id(ReadParam::Default)?;
        let pass = reader.read_bin(IdParam::Default)?.unwrap_or_default();

        Ok(Self {
            cipher_type,
            digest,
            pass,
        })
    }

    /// Write a spec into a pack writer, mirroring `cipherSpecPack()`.
    ///
    /// # Errors
    /// AssertError from the writer (non-increasing field id).
    pub fn pack(&self, writer: &mut PackWrite<'_>) -> Result<()> {
        writer.write_str_id(self.cipher_type, WriteParam::Default)?;

        if self.cipher_type != CIPHER_TYPE_NONE {
            writer.write_str_id(self.digest, WriteParam::Default)?;
            let pass = Buffer::from_bytes(&self.pass);
            writer.write_bin(Some(&pass), IdParam::Default)?;
        }

        Ok(())
    }

    /// Pack the spec on its own (header included), for tests and wire comparisons.
    ///
    /// # Errors
    /// AssertError from the writer.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut writer = PackWrite::new(64);
        self.pack(&mut writer)?;
        writer.write_end()?;
        Ok(writer.result().to_vec())
    }

    /// Unpack a spec from bytes produced by [`CipherSpec::to_bytes`].
    ///
    /// # Errors
    /// FormatError on malformed input.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut reader = PackRead::new(data);
        Self::from_pack(&mut reader)
    }
}
