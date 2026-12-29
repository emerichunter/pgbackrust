//! cipherBlock — port of `src/common/crypto/cipherBlock.c`.
//!
//! The file format is the one OpenSSL's `enc` writes, which is why pgBackRest repositories are
//! readable with `openssl enc -d`:
//!
//! ```text
//! "Salted__" || salt[8] || AES-256-CBC(plaintext padded with PKCS#7)
//! ```
//!
//! `header: None` writes the salt without the magic, saving the eight magic bytes for artifacts
//! that carry their own framing (backup files), as upstream documents in `cipherBlock.h:24-30`.
//!
//! Streaming behaviour mirrors the C filter: the header is emitted on the first chunk, complete
//! blocks are emitted as they arrive, and an undecrypted final block is held until `finish` so
//! that padding can be validated.

use aes::Aes256;
use cbc::cipher::{Block, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

use crate_error::{Error, Result, error_type_by_name};

use crate::evp::{IV_LEN, KEY_LEN, evp_bytes_to_key};

/// `CIPHER_BLOCK_MAGIC` — the eight bytes OpenSSL writes before a salted payload.
pub const CIPHER_BLOCK_MAGIC: [u8; 8] = *b"Salted__";
/// Length of [`CIPHER_BLOCK_MAGIC`].
pub const CIPHER_BLOCK_MAGIC_SIZE: usize = 8;
/// `PKCS5_SALT_LEN` — salt length in bytes.
pub const PKCS5_SALT_LEN: usize = 8;
/// AES block size.
pub const CIPHER_BLOCK_SIZE: usize = 16;

/// Encrypt or decrypt, mirroring `CipherMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherMode {
    /// Encrypt (`cipherModeEncrypt`).
    Encrypt,
    /// Decrypt (`cipherModeDecrypt`).
    Decrypt,
}

/// What precedes the payload, mirroring `CipherBlockHeader`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherBlockHeader {
    /// `Salted__` then the salt (upstream default, OpenSSL compatible).
    Magic,
    /// Salt only, saving eight bytes.
    None,
}

/// CryptoError with the upstream message text.
fn crypto_error(message: &str) -> Error {
    let error_type = error_type_by_name("crypto").expect("crypto error type is registered");
    Error::throw(error_type, message)
}

/// The initialized cipher, either direction.
enum Cipher {
    Encrypt(Box<cbc::Encryptor<Aes256>>),
    Decrypt(Box<cbc::Decryptor<Aes256>>),
}

/// Streaming block cipher, mirroring upstream `CipherBlock`.
///
/// `Debug` never prints the passphrase or derived key, so a cipher can be logged safely.
pub struct CipherBlock {
    mode: CipherMode,
    raw: bool,
    pass: Vec<u8>,
    digest: u64,
    /// Test hook: a fixed salt. `None` generates one with the OS CSPRNG.
    fixed_salt: Option<[u8; PKCS5_SALT_LEN]>,
    salt_done: bool,
    cipher: Option<Cipher>,
    /// Partially received header while decrypting.
    header_buf: Vec<u8>,
    /// Bytes that do not yet form a complete block.
    pending: Vec<u8>,
}

impl CipherBlock {
    /// Start a cipher, generating a random salt when encrypting.
    #[must_use]
    pub fn new(mode: CipherMode, pass: &[u8], digest: u64, header: CipherBlockHeader) -> Self {
        Self {
            mode,
            raw: header == CipherBlockHeader::None,
            pass: pass.to_vec(),
            digest,
            fixed_salt: None,
            salt_done: false,
            cipher: None,
            header_buf: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// Start a cipher with a caller-supplied salt.
    ///
    /// Only for tests and for reproducing a known artifact; production encryption must let the
    /// salt come from the OS CSPRNG.
    #[must_use]
    pub fn with_salt(
        mode: CipherMode,
        pass: &[u8],
        digest: u64,
        header: CipherBlockHeader,
        salt: [u8; PKCS5_SALT_LEN],
    ) -> Self {
        Self {
            fixed_salt: Some(salt),
            ..Self::new(mode, pass, digest, header)
        }
    }

    /// Whether the salt has been written or read.
    #[must_use]
    pub const fn salt_done(&self) -> bool {
        self.salt_done
    }

    /// Feed a chunk of input, appending output to `out`.
    ///
    /// # Errors
    /// CryptoError `cipher header invalid` when decrypting data whose magic is wrong.
    pub fn process(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        match self.mode {
            CipherMode::Encrypt => {
                if !self.salt_done {
                    self.start_encrypt(out)?;
                }

                self.pending.extend_from_slice(data);
                self.emit_full_blocks(out);
            }
            CipherMode::Decrypt => {
                if !self.salt_done {
                    self.read_header(data)?;
                } else {
                    self.pending.extend_from_slice(data);
                }

                self.emit_all_but_last_block(out);
            }
        }

        Ok(())
    }

    /// Flush the cipher. For encryption this emits the PKCS#7 padding block; for decryption it
    /// validates and removes the padding.
    ///
    /// # Errors
    /// CryptoError `cipher header missing` when no header was seen, `unable to flush` when the
    /// final block or its padding is invalid.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        match self.mode {
            CipherMode::Encrypt => {
                // Upstream still writes a header when the input was empty (cipherBlock.c:316-324).
                if !self.salt_done {
                    self.start_encrypt(out)?;
                }

                let remainder = self.pending.len();
                let pad = CIPHER_BLOCK_SIZE - (remainder % CIPHER_BLOCK_SIZE);
                let mut block: Block<Aes256> = Default::default();
                block[..remainder].copy_from_slice(&self.pending);
                for byte in &mut block[remainder..] {
                    *byte = pad as u8;
                }

                self.pending.clear();
                self.encrypt_block(&mut block);
                out.extend_from_slice(&block[..]);
            }
            CipherMode::Decrypt => {
                if !self.salt_done {
                    return Err(crypto_error("cipher header missing"));
                }

                if self.pending.len() != CIPHER_BLOCK_SIZE {
                    return Err(crypto_error("unable to flush"));
                }

                let mut block: Block<Aes256> = Default::default();
                block.copy_from_slice(&self.pending);
                self.pending.clear();
                self.decrypt_block(&mut block);

                let pad = block[CIPHER_BLOCK_SIZE - 1] as usize;
                if pad == 0
                    || pad > CIPHER_BLOCK_SIZE
                    || block[CIPHER_BLOCK_SIZE - pad..]
                        .iter()
                        .any(|b| *b as usize != pad)
                {
                    return Err(crypto_error("unable to flush"));
                }

                out.extend_from_slice(&block[..CIPHER_BLOCK_SIZE - pad]);
            }
        }

        Ok(())
    }

    /// Emit the header and initialize the encryptor.
    fn start_encrypt(&mut self, out: &mut Vec<u8>) -> Result<()> {
        if !self.raw {
            out.extend_from_slice(&CIPHER_BLOCK_MAGIC);
        }

        let salt = match self.fixed_salt {
            Some(salt) => salt,
            None => crate::common::random_salt()?,
        };
        out.extend_from_slice(&salt);

        self.init_cipher(&salt, true)?;
        self.salt_done = true;

        Ok(())
    }

    /// Consume the header bytes and initialize the decryptor.
    fn read_header(&mut self, data: &[u8]) -> Result<()> {
        self.header_buf.extend_from_slice(data);

        let needed = if self.raw {
            PKCS5_SALT_LEN
        } else {
            CIPHER_BLOCK_MAGIC_SIZE + PKCS5_SALT_LEN
        };

        if self.header_buf.len() < needed {
            return Ok(());
        }

        if !self.raw && self.header_buf[..CIPHER_BLOCK_MAGIC_SIZE] != CIPHER_BLOCK_MAGIC {
            return Err(crypto_error("cipher header invalid"));
        }

        let salt_start = if self.raw { 0 } else { CIPHER_BLOCK_MAGIC_SIZE };
        let mut salt = [0u8; PKCS5_SALT_LEN];
        salt.copy_from_slice(&self.header_buf[salt_start..salt_start + PKCS5_SALT_LEN]);

        let rest = self.header_buf[needed..].to_vec();
        self.header_buf.clear();

        self.init_cipher(&salt, false)?;
        self.salt_done = true;
        self.pending.extend_from_slice(&rest);

        Ok(())
    }

    /// Derive the key and IV and build the cipher.
    fn init_cipher(&mut self, salt: &[u8; PKCS5_SALT_LEN], encrypt: bool) -> Result<()> {
        let (key, iv) = evp_bytes_to_key(self.digest, &self.pass, salt)?;

        let key: [u8; KEY_LEN] = key;
        let iv: [u8; IV_LEN] = iv;

        self.cipher = Some(if encrypt {
            Cipher::Encrypt(Box::new(
                cbc::Encryptor::<Aes256>::new_from_slices(&key, &iv)
                    .map_err(|_| crypto_error("unable to initialize cipher"))?,
            ))
        } else {
            Cipher::Decrypt(Box::new(
                cbc::Decryptor::<Aes256>::new_from_slices(&key, &iv)
                    .map_err(|_| crypto_error("unable to initialize cipher"))?,
            ))
        });

        Ok(())
    }

    /// Encrypt every complete block currently buffered.
    fn emit_full_blocks(&mut self, out: &mut Vec<u8>) {
        let blocks = self.pending.len() / CIPHER_BLOCK_SIZE;

        if blocks == 0 {
            return;
        }

        let consumed = blocks * CIPHER_BLOCK_SIZE;
        out.reserve(consumed);

        // Take a copy so the loop does not hold a borrow of `self.pending` while the cipher
        // needs `&mut self`.
        let batch = self.pending[..consumed].to_vec();

        for chunk in batch.chunks_exact(CIPHER_BLOCK_SIZE) {
            let mut block: Block<Aes256> = Default::default();
            block.copy_from_slice(chunk);
            self.encrypt_block(&mut block);
            out.extend_from_slice(&block[..]);
        }

        self.pending.drain(..consumed);
    }

    /// Decrypt every complete block except the last, which is held for padding validation.
    fn emit_all_but_last_block(&mut self, out: &mut Vec<u8>) {
        // Emit `len - 1` complete blocks and hold the final block for padding validation. The
        // blocks are decrypted from a copy so the cipher borrow and the pending buffer borrow never
        // overlap, and the processed prefix is removed with a single front `drain` (O(n) once)
        // rather than one `drain` per block (O(n) each, which made decryption of a WAL segment or
        // any large artifact quadratic).
        let blocks = self.pending.len().saturating_sub(CIPHER_BLOCK_SIZE) / CIPHER_BLOCK_SIZE;

        if blocks == 0 {
            return;
        }

        let consumed = blocks * CIPHER_BLOCK_SIZE;
        out.reserve(consumed);

        let batch = self.pending[..consumed].to_vec();

        for chunk in batch.chunks_exact(CIPHER_BLOCK_SIZE) {
            let mut block: Block<Aes256> = Default::default();
            block.copy_from_slice(chunk);
            self.decrypt_block(&mut block);
            out.extend_from_slice(&block[..]);
        }

        self.pending.drain(..consumed);
    }

    fn encrypt_block(&mut self, block: &mut Block<Aes256>) {
        match &mut self.cipher {
            Some(Cipher::Encrypt(cipher)) => cipher.encrypt_block(block),
            _ => unreachable!("encrypt path requires an initialized encryptor"),
        }
    }

    fn decrypt_block(&mut self, block: &mut Block<Aes256>) {
        match &mut self.cipher {
            Some(Cipher::Decrypt(cipher)) => cipher.decrypt_block(block),
            _ => unreachable!("decrypt path requires an initialized decryptor"),
        }
    }
}

impl std::fmt::Debug for CipherBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omits pass, key and IV: a Debug log must never leak key material.
        f.debug_struct("CipherBlock")
            .field("mode", &self.mode)
            .field("raw", &self.raw)
            .field("salt_done", &self.salt_done)
            .field("pending", &self.pending.len())
            .finish()
    }
}

/// Encrypt a whole buffer, mirroring `cipherBlockNew` + process + flush.
///
/// # Errors
/// CryptoError from the cipher.
pub fn encrypt_one_shot(
    pass: &[u8],
    digest: u64,
    header: CipherBlockHeader,
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut cipher = CipherBlock::new(CipherMode::Encrypt, pass, digest, header);
    one_shot(&mut cipher, data)
}

/// Encrypt with a fixed salt. Test-only; production must use [`encrypt_one_shot`].
///
/// # Errors
/// CryptoError from the cipher.
pub fn encrypt_one_shot_with_salt(
    pass: &[u8],
    digest: u64,
    header: CipherBlockHeader,
    salt: [u8; PKCS5_SALT_LEN],
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut cipher = CipherBlock::with_salt(CipherMode::Encrypt, pass, digest, header, salt);
    one_shot(&mut cipher, data)
}

/// Decrypt a whole buffer.
///
/// # Errors
/// CryptoError `cipher header invalid`, `cipher header missing` or `unable to flush`.
pub fn decrypt_one_shot(pass: &[u8], digest: u64, data: &[u8]) -> Result<Vec<u8>> {
    let mut cipher = CipherBlock::new(CipherMode::Decrypt, pass, digest, CipherBlockHeader::Magic);
    one_shot(&mut cipher, data)
}

/// Decrypt a whole buffer that begins with the salt instead of the magic.
///
/// This is the `cipherBlockHeaderNone` variant: the first eight bytes of `data` are the salt and
/// everything after them is ciphertext. The repository format header takes the place of the magic
/// (`PGBR<nnn><marker>`), so the salt still begins at offset 8 and the header itself is consumed
/// by the caller before this is used.
///
/// # Errors
/// CryptoError `cipher header missing` or `unable to flush`.
pub fn decrypt_one_shot_raw(pass: &[u8], digest: u64, data: &[u8]) -> Result<Vec<u8>> {
    let mut cipher = CipherBlock::new(CipherMode::Decrypt, pass, digest, CipherBlockHeader::None);
    one_shot(&mut cipher, data)
}

fn one_shot(cipher: &mut CipherBlock, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + CIPHER_BLOCK_SIZE * 2);
    cipher.process(data, &mut out)?;
    cipher.finish(&mut out)?;
    Ok(out)
}

// ── Pack constructors ────────────────────────────────────────────────────

/// Deserialise a `CipherBlock` from its pack representation.
///
/// Mirrors `cipherBlockNewPack()` (cipherBlock.c:447-463).
///
/// Pack layout:
/// ```text
/// u64   mode       (CIPHER_MODE_ENCRYPT or CIPHER_MODE_DECRYPT)
/// spec  CipherSpec (type, digest, pass)
/// u32   header     (0 = Magic, 1 = None)
/// ```
///
/// # Errors
/// FormatError when the pack is malformed, or crypto errors from the spec/passphrase.
pub fn cipher_block_new_pack(pack_data: &[u8]) -> Result<CipherBlock> {
    use crate::spec::CipherSpec;
    use crate_pack::{PackRead, ReadParam};

    let mut reader = PackRead::new(pack_data);

    let mode_u64 = reader.read_u64(ReadParam::Default)?;
    let spec = CipherSpec::from_pack(&mut reader)?;
    let header_u32 = reader.read_u32(ReadParam::Default)?;

    let mode = if mode_u64 == crate::spec::CIPHER_MODE_DECRYPT {
        CipherMode::Decrypt
    } else {
        CipherMode::Encrypt
    };

    let header = if header_u32 == 0 {
        CipherBlockHeader::Magic
    } else {
        CipherBlockHeader::None
    };

    Ok(CipherBlock::new(mode, spec.pass(), spec.digest(), header))
}

/// Add a block cipher if the repository is encrypted.
///
/// Mirrors `cipherBlockFilterGroupAdd()` (cipherBlock.c:466-482): when the cipher type is
/// [`CIPHER_TYPE_NONE`] the function is a no-op.
///
/// In the C IO framework this inserts a filter into a group; here it returns `Some(cipher)` when
/// the repository is encrypted so the caller can run the cipher inline.
#[must_use]
pub fn cipher_block_filter_group_add(
    mode: CipherMode,
    spec: &crate::spec::CipherSpec,
) -> Option<CipherBlock> {
    if spec.cipher_type() == crate::spec::CIPHER_TYPE_NONE {
        None
    } else {
        Some(CipherBlock::new(
            mode,
            spec.pass(),
            spec.digest(),
            CipherBlockHeader::Magic,
        ))
    }
}
