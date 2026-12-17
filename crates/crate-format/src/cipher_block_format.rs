//! Cipher Block Format — port of `src/common/format/cipherBlockFormat.c` and `.h`.
//!
//! Encryption of a file written at a repository format, which is the format header in front of
//! the content and the digest the format derives the key with. Everything the format defines is
//! here so that the block cipher itself has no knowledge of the repository.
//!
//! A writer knows the format, so it writes the header itself and encrypts the content raw behind
//! it. A reader cannot know the format until it has read the header, so the read side is a filter
//! that parses the header, works out from it what the content is encrypted with, and passes
//! everything after it through a block cipher of its own.
//!
//! A file whose key cannot be determined from where the file is located stores the key in its
//! header.
//!
//! # Header format
//!
//! The header is 8 bytes: 4-byte magic `PGBR`, 3-digit ASCII format number, 1-byte marker.
//! Optionally followed by a key id byte-length and the key id itself.
//!
//! ```text
//! PGBR<nnn><marker>[<keyLen><keyId>]
//! ```
//!
//! Where marker is `_` (none) or `K` (key follows).

use crate_crypto::{
    CIPHER_BLOCK_MAGIC, CIPHER_BLOCK_MAGIC_SIZE, CIPHER_TYPE_NONE, CipherBlock, CipherBlockHeader,
    CipherMode, CipherSpec,
};
use crate_error::{Error, Result, error_type_by_name};
use crate_io::filter::Filter;
use crate_io::filter_group::FilterGroup;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::Buffer;

use crate::cipher_spec_map::{
    CIPHER_SPEC_MAP_ID_DEFAULT, CipherSpecMap, cipher_spec_map_add, cipher_spec_map_dup,
    cipher_spec_map_get, cipher_spec_map_new, cipher_spec_map_new_pack, cipher_spec_map_size,
};
use crate::format::{
    REPOSITORY_FORMAT_5, REPOSITORY_FORMAT_6, repo_format_digest, repo_format_validate,
};

/// Format header magic — `CIPHER_BLOCK_FORMAT_MAGIC`.
pub const CIPHER_BLOCK_FORMAT_MAGIC: &[u8; 4] = b"PGBR";
/// Length of [`CIPHER_BLOCK_FORMAT_MAGIC`].
pub const CIPHER_BLOCK_FORMAT_MAGIC_SIZE: usize = 4;
/// Marker byte indicating no key id in the header.
pub const CIPHER_BLOCK_FORMAT_MARKER_NONE: u8 = b'_';
/// Marker byte indicating a key id follows.
pub const CIPHER_BLOCK_FORMAT_MARKER_KEY: u8 = b'K';
/// Number of ASCII digits used for the format number.
pub const CIPHER_BLOCK_FORMAT_SIZE: usize = 3;
/// Maximum key id length (single byte length field, max 255).
pub const CIPHER_BLOCK_FORMAT_KEY_SIZE_MAX: usize = 255;
/// Total header size: magic + format + marker.
pub const CIPHER_BLOCK_FORMAT_HEADER_SIZE: usize =
    CIPHER_BLOCK_FORMAT_MAGIC_SIZE + CIPHER_BLOCK_FORMAT_SIZE + 1;
/// Max possible size of the header: fixed part + length byte + longest key id.
pub const CIPHER_BLOCK_FORMAT_HEADER_SIZE_MAX: usize =
    CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 + CIPHER_BLOCK_FORMAT_KEY_SIZE_MAX;

/// Filter type for the cipher block format filter — `STRID5("cipher-fmt", 0x28d36e45441230)`.
pub const CIPHER_BLOCK_FORMAT_FILTER_TYPE: u64 = 0x28d36e45441230;
/// Filter type for the format header filter — `STRID5("cipher-hdr", 0x24446e45441230)`.
pub const CIPHER_BLOCK_FORMAT_HEADER_FILTER_TYPE: u64 = 0x24446e45441230;

/// Parse the first 8 bytes of an encrypted file to determine the repository format.
///
/// A file that begins with [`CIPHER_BLOCK_FORMAT_MAGIC`] (`PGBR`) has a format header with
/// 3 ASCII digits and a marker byte. A file that begins with [`CIPHER_BLOCK_MAGIC`]
/// (`Salted__`) was written at format 5.
///
/// # Errors
/// - `FormatError` on invalid header (bad digits, unknown marker, unsupported format).
/// - `CryptoError` when the bytes match neither magic nor format header.
pub fn cipher_block_format_header_read(
    header: &[u8; CIPHER_BLOCK_FORMAT_HEADER_SIZE],
) -> Result<u32> {
    let format_error_type = error_type_by_name("format").expect("format error type is registered");
    let crypto_error_type = error_type_by_name("crypto").expect("crypto error type is registered");

    if header[..CIPHER_BLOCK_FORMAT_MAGIC_SIZE] == *CIPHER_BLOCK_FORMAT_MAGIC {
        for digit_idx in 0..CIPHER_BLOCK_FORMAT_SIZE {
            let byte = header[CIPHER_BLOCK_FORMAT_MAGIC_SIZE + digit_idx];

            if !byte.is_ascii_digit() {
                return Err(Error::throw(format_error_type, "invalid cipher header"));
            }
        }

        let format_str: String = header
            [CIPHER_BLOCK_FORMAT_MAGIC_SIZE..CIPHER_BLOCK_FORMAT_HEADER_SIZE - 1]
            .iter()
            .map(|b| *b as char)
            .collect::<String>();

        let format: u32 = format_str.parse::<u32>().unwrap_or(0);

        repo_format_validate(format)?;

        let marker = header[CIPHER_BLOCK_FORMAT_HEADER_SIZE - 1];

        if marker != CIPHER_BLOCK_FORMAT_MARKER_NONE && marker != CIPHER_BLOCK_FORMAT_MARKER_KEY {
            return Err(Error::throw(format_error_type, "invalid cipher header"));
        }

        Ok(format)
    } else if header[..CIPHER_BLOCK_MAGIC_SIZE] != CIPHER_BLOCK_MAGIC {
        Err(Error::throw(crypto_error_type, "cipher header invalid"))
    } else {
        Ok(REPOSITORY_FORMAT_5)
    }
}

/// Read the key id from the start of an encrypted file buffer.
///
/// Mirrors `cipherBlockFormatKeyId()`. The buffer must contain at least the header bytes. Returns
/// `CIPHER_SPEC_MAP_ID_DEFAULT` (`"0"`) when the file has no key id (format 5 / no-key header).
///
/// # Errors
/// - `CryptoError` `cipher header missing` when the buffer is shorter than the header size (8).
/// - `FormatError` `invalid cipher header` when the header is malformed (zero-length key id,
///   truncated key id bytes, invalid format/marker).
pub fn cipher_block_format_key_id(buffer: &[u8]) -> Result<String> {
    let format_error_type = error_type_by_name("format").expect("format error type is registered");
    let crypto_error_type = error_type_by_name("crypto").expect("crypto error type is registered");

    // A file too short to hold a header cannot have one (upstream: "cipher header missing")
    if buffer.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE {
        return Err(Error::throw(crypto_error_type, "cipher header missing"));
    }

    let header: &[u8; CIPHER_BLOCK_FORMAT_HEADER_SIZE] = &buffer[..CIPHER_BLOCK_FORMAT_HEADER_SIZE]
        .try_into()
        .expect("buffer length checked above");

    // Parse the header; returns format >= 6 or format 5 (magic file)
    let format = cipher_block_format_header_read(header)?;

    // The key id follows the marker and its length byte for format >= 6 with the key marker
    if format >= REPOSITORY_FORMAT_6
        && header[CIPHER_BLOCK_FORMAT_HEADER_SIZE - 1] == CIPHER_BLOCK_FORMAT_MARKER_KEY
    {
        // Need at least the length byte after the header
        if buffer.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 {
            return Err(Error::throw(format_error_type, "invalid cipher header"));
        }

        let key_size = buffer[CIPHER_BLOCK_FORMAT_HEADER_SIZE] as usize;

        // Marker indicates a key id but the length is zero
        if key_size == 0 {
            return Err(Error::throw(format_error_type, "invalid cipher header"));
        }

        // Need the full key id
        if buffer.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 + key_size {
            return Err(Error::throw(format_error_type, "invalid cipher header"));
        }

        let key_id = String::from_utf8_lossy(
            &buffer[CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1
                ..CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 + key_size],
        )
        .into_owned();

        Ok(key_id)
    } else {
        // File was encrypted with the default key (format 5 or format >=6 with no-key marker)
        Ok(CIPHER_SPEC_MAP_ID_DEFAULT.to_string())
    }
}

/// Build the header bytes for a given format and optional key id.
fn build_header_bytes(format: u32, key_id: Option<&str>) -> Vec<u8> {
    let marker = if key_id.is_some() {
        CIPHER_BLOCK_FORMAT_MARKER_KEY
    } else {
        CIPHER_BLOCK_FORMAT_MARKER_NONE
    };

    let format_str = format!("{:03}", format % 1000);
    let mut result = Vec::with_capacity(CIPHER_BLOCK_FORMAT_HEADER_SIZE_MAX);

    result.extend_from_slice(CIPHER_BLOCK_FORMAT_MAGIC);
    result.extend_from_slice(format_str.as_bytes());
    result.push(marker);

    if let Some(key_id) = key_id {
        result.push(key_id.len() as u8);
        result.extend_from_slice(key_id.as_bytes());
    }

    result
}

/// Read-side filter that parses a format header and decrypts content.
///
/// Mirrors upstream `CipherBlockFormat`. Buffers incoming bytes until the header is complete,
/// then creates a [`CipherBlock`] for decryption and passes all remaining data through it.
/// On internal errors (invalid header, format mismatch, cipher failure) this filter panics
/// because the [`Filter`] trait does not support fallible operations.
#[derive(Debug)]
pub struct CipherBlockFormatFilter {
    cipher_spec_map: CipherSpecMap,
    format_expected: u32,
    format: u32,
    header: [u8; CIPHER_BLOCK_FORMAT_HEADER_SIZE_MAX],
    header_size: usize,
    header_size_expected: usize,
    source_offset: usize,
    cipher: Option<CipherBlock>,
    cipher_finished: bool,
    input_same: bool,
}

impl CipherBlockFormatFilter {
    /// Create a read-side format filter.
    #[must_use]
    pub fn new(cipher_spec_map: &CipherSpecMap, format_expected: u32) -> Self {
        Self {
            cipher_spec_map: cipher_spec_map_dup(cipher_spec_map),
            format_expected,
            format: 0,
            header: [0u8; CIPHER_BLOCK_FORMAT_HEADER_SIZE_MAX],
            header_size: 0,
            header_size_expected: CIPHER_BLOCK_FORMAT_HEADER_SIZE,
            source_offset: 0,
            cipher: None,
            cipher_finished: false,
            input_same: false,
        }
    }

    /// Build the decrypt cipher from the parsed header format and key id.
    fn cipher_new(&mut self) {
        let key_id = if self.header_size > CIPHER_BLOCK_FORMAT_HEADER_SIZE {
            let key_len = self.header[CIPHER_BLOCK_FORMAT_HEADER_SIZE] as usize;
            String::from_utf8_lossy(&self.header[CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1..][..key_len])
                .into_owned()
        } else {
            CIPHER_SPEC_MAP_ID_DEFAULT.to_string()
        };

        let cipher_spec = cipher_spec_map_get(&self.cipher_spec_map, &key_id)
            .unwrap_or_else(|_| panic!("cipher_spec_map_get failed"));

        // Error when the format the caller expected is not the one the file was written with
        if self.format_expected != 0 && self.format_expected != self.format {
            panic!(
                "expected repository format {} but found {}",
                self.format_expected, self.format,
            );
        }

        let digest = if cipher_spec.digest() != 0 {
            cipher_spec.digest()
        } else {
            repo_format_digest(self.format)
        };

        self.cipher = Some(CipherBlock::new(
            CipherMode::Decrypt,
            cipher_spec.pass(),
            digest,
            CipherBlockHeader::None,
        ));
    }
}

impl Filter for CipherBlockFormatFilter {
    fn filter_type(&self) -> u64 {
        CIPHER_BLOCK_FORMAT_FILTER_TYPE
    }

    fn produces_output(&self) -> bool {
        true
    }

    fn input_same(&self) -> bool {
        self.input_same
    }

    fn done(&self) -> bool {
        self.cipher_finished
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        if let Some(input) = input {
            self.source_offset = 0;

            if self.cipher.is_none() {
                loop {
                    let mut copy_size = self.header_size_expected - self.header_size;

                    if copy_size > input.used() - self.source_offset {
                        copy_size = input.used() - self.source_offset;
                    }

                    let src = input.bytes();
                    self.header[self.header_size..self.header_size + copy_size]
                        .copy_from_slice(&src[self.source_offset..self.source_offset + copy_size]);
                    self.header_size += copy_size;
                    self.source_offset += copy_size;

                    if self.header_size < self.header_size_expected {
                        return;
                    }

                    if self.header_size_expected == CIPHER_BLOCK_FORMAT_HEADER_SIZE {
                        let fixed_header: [u8; CIPHER_BLOCK_FORMAT_HEADER_SIZE] = self.header
                            [..CIPHER_BLOCK_FORMAT_HEADER_SIZE]
                            .try_into()
                            .unwrap();

                        self.format = cipher_block_format_header_read(&fixed_header)
                            .unwrap_or_else(|e| {
                                panic!("cipherBlockFormat: {}", e.message());
                            });

                        if self.header[CIPHER_BLOCK_FORMAT_HEADER_SIZE - 1]
                            == CIPHER_BLOCK_FORMAT_MARKER_KEY
                        {
                            self.header_size_expected += 1;
                        }
                    } else if self.header_size_expected == CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 {
                        let key_size = self.header[CIPHER_BLOCK_FORMAT_HEADER_SIZE];

                        if key_size == 0 {
                            panic!("cipherBlockFormat: invalid cipher header");
                        }

                        self.header_size_expected += key_size as usize;
                    }

                    if self.header_size >= self.header_size_expected {
                        break;
                    }
                }

                self.cipher_new();
            }

            if self.source_offset < input.used() {
                let data = input.bytes()[self.source_offset..].to_vec();
                let mut out = Vec::new();
                self.cipher
                    .as_mut()
                    .unwrap()
                    .process(&data, &mut out)
                    .unwrap_or_else(|e| panic!("cipherBlockFormat decrypt: {}", e.message()));
                if !out.is_empty() {
                    let _ = output.append(&out);
                }
            }
        } else {
            let mut out = Vec::new();
            self.cipher
                .as_mut()
                .unwrap()
                .finish(&mut out)
                .unwrap_or_else(|e| panic!("cipherBlockFormat finish: {}", e.message()));
            self.cipher_finished = true;
            if !out.is_empty() {
                let _ = output.append(&out);
            }
        }
    }

    fn result(&mut self) -> Option<Vec<u8>> {
        let mut writer = PackWrite::new(64);
        let _ = writer.write_u32(self.format, WriteParam::Default);
        let _ = writer.write_end();
        Some(writer.result().to_vec())
    }
}

/// Write-side filter that prepends a format header before content.
///
/// Placed after the block cipher in the filter chain so the plaintext header comes before the
/// cipher output.
#[derive(Debug)]
pub struct CipherBlockFormatHeaderFilter {
    header: Buffer,
    header_offset: usize,
    source_offset: usize,
    input_same: bool,
}

impl CipherBlockFormatHeaderFilter {
    /// Create a header filter with the pre-built header bytes.
    #[must_use]
    pub fn new(header: &[u8]) -> Self {
        Self {
            header: Buffer::from_bytes(header),
            header_offset: 0,
            source_offset: 0,
            input_same: false,
        }
    }
}

impl Filter for CipherBlockFormatHeaderFilter {
    fn filter_type(&self) -> u64 {
        CIPHER_BLOCK_FORMAT_HEADER_FILTER_TYPE
    }

    fn produces_output(&self) -> bool {
        true
    }

    fn input_same(&self) -> bool {
        self.input_same
    }

    fn done(&self) -> bool {
        self.header_offset >= self.header.used() && !self.input_same
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        if let Some(input) = input {
            if self.header_offset < self.header.used() {
                let mut copy_size = self.header.used() - self.header_offset;

                if copy_size > output.remains() {
                    copy_size = output.remains();
                }

                let _ = output.append(
                    &self.header.bytes()[self.header_offset..self.header_offset + copy_size],
                );
                self.header_offset += copy_size;
            }

            if self.header_offset == self.header.used() {
                let mut copy_size = input.used() - self.source_offset;

                if copy_size > output.remains() {
                    copy_size = output.remains();
                }

                let _ = output
                    .append(&input.bytes()[self.source_offset..self.source_offset + copy_size]);
                self.source_offset += copy_size;
            }

            self.input_same =
                self.header_offset < self.header.used() || self.source_offset < input.used();

            if !self.input_same {
                self.source_offset = 0;
            }
        }
    }
}

/// Encrypt/decrypt filter wrapping [`CipherBlock`].
///
/// Used in the write-path filter chain for encrypting content before the header is prepended.
/// On cipher errors (wrong key, corrupted data) this filter panics because the [`Filter`] trait
/// is infallible.
#[derive(Debug)]
pub struct CipherBlockFilter {
    cipher: CipherBlock,
    finished: bool,
    pending: Vec<u8>,
}

impl CipherBlockFilter {
    /// Create an encrypt or decrypt filter.
    #[must_use]
    pub fn new(mode: CipherMode, pass: &[u8], digest: u64, header: CipherBlockHeader) -> Self {
        Self {
            cipher: CipherBlock::new(mode, pass, digest, header),
            finished: false,
            pending: Vec::new(),
        }
    }
}

impl Filter for CipherBlockFilter {
    fn filter_type(&self) -> u64 {
        crate_crypto::CIPHER_BLOCK_FILTER_TYPE
    }

    fn produces_output(&self) -> bool {
        true
    }

    fn input_same(&self) -> bool {
        false
    }

    fn done(&self) -> bool {
        self.finished && self.pending.is_empty()
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        if let Some(input) = input {
            self.cipher
                .process(input.bytes(), &mut self.pending)
                .unwrap_or_else(|e| panic!("CipherBlockFilter: {}", e.message()));
        } else {
            self.cipher
                .finish(&mut self.pending)
                .unwrap_or_else(|e| panic!("CipherBlockFilter finish: {}", e.message()));
            self.finished = true;
        }

        if !self.pending.is_empty() {
            let take = output.remains().min(self.pending.len());
            if take > 0 {
                let _ = output.append(&self.pending[..take]);
                self.pending.drain(..take);
            }
        }
    }
}

/// Create a read-side CipherBlockFormat filter.
#[must_use]
pub fn cipher_block_format_new(
    cipher_spec_map: &CipherSpecMap,
    format_expected: u32,
) -> Box<dyn Filter> {
    Box::new(CipherBlockFormatFilter::new(
        cipher_spec_map,
        format_expected,
    ))
}

/// Create a read-side CipherBlockFormat filter from its pack-encoded parameter list.
///
/// # Errors
/// Propagates pack read errors.
pub fn cipher_block_format_new_pack(param_list: &[u8]) -> Result<Box<dyn Filter>> {
    let mut reader = PackRead::new(param_list);
    let cipher_spec_map = cipher_spec_map_new_pack(&mut reader)?;
    let format = reader.read_u32(ReadParam::Default)?;

    Ok(Box::new(CipherBlockFormatFilter::new(
        &cipher_spec_map,
        format,
    )))
}

/// Extract the format result from a filter result pack.
///
/// # Errors
/// Propagates pack read errors.
pub fn cipher_block_format_result(result_pack: &[u8]) -> Result<u32> {
    let mut reader = PackRead::new(result_pack);
    reader.read_u32(ReadParam::Default)
}

/// Create a write-side header filter from its pack-encoded parameter list.
///
/// # Errors
/// Propagates pack read errors.
pub fn cipher_block_format_header_new_pack(param_list: &[u8]) -> Result<Box<dyn Filter>> {
    let mut reader = PackRead::new(param_list);
    let header_bytes = reader.read_bin(IdParam::Default)?.unwrap_or_default();
    Ok(Box::new(CipherBlockFormatHeaderFilter::new(&header_bytes)))
}

/// Add write filters to `filter_group`: an encrypt cipher and a format header filter.
///
/// Mirrors `cipherBlockFormatFilterGroupWriteAdd()`. No filters are added when `cipher_spec`
/// type is `none` (unencrypted).
pub fn cipher_block_format_filter_group_write_add(
    filter_group: &mut FilterGroup,
    cipher_spec: &CipherSpec,
    format: u32,
    key_id: Option<&str>,
) {
    if cipher_spec.cipher_type() != CIPHER_TYPE_NONE {
        let has_header = format >= REPOSITORY_FORMAT_6;

        let digest = if cipher_spec.digest() != 0 {
            cipher_spec.digest()
        } else {
            repo_format_digest(format)
        };

        let cipher_filter = CipherBlockFilter::new(
            CipherMode::Encrypt,
            cipher_spec.pass(),
            digest,
            if has_header {
                CipherBlockHeader::None
            } else {
                CipherBlockHeader::Magic
            },
        );
        filter_group.add(Box::new(cipher_filter));

        if has_header {
            let header_bytes = build_header_bytes(format, key_id);
            filter_group.add(Box::new(CipherBlockFormatHeaderFilter::new(&header_bytes)));
        }
    }
}

/// Add a read filter to `filter_group` for a file with format yet to be determined.
///
/// The key is stored under the default id ([`CIPHER_SPEC_MAP_ID_DEFAULT`]), so the file must not
/// contain a key id. Nothing is added when the repository is not encrypted.
pub fn cipher_block_format_filter_group_read_add(
    filter_group: &mut FilterGroup,
    cipher_spec: &CipherSpec,
) {
    if cipher_spec.cipher_type() != CIPHER_TYPE_NONE {
        let mut map = cipher_spec_map_new();
        cipher_spec_map_add(&mut map, CIPHER_SPEC_MAP_ID_DEFAULT, cipher_spec);
        filter_group.add(cipher_block_format_new(&map, 0));
    }
}

/// Add a read filter to `filter_group` for a file that may contain a key id.
///
/// An empty map means the repository is not encrypted and nothing is added.
pub fn cipher_block_format_filter_group_read_add_map(
    filter_group: &mut FilterGroup,
    cipher_spec_map: &CipherSpecMap,
) {
    if cipher_spec_map_size(cipher_spec_map) != 0 {
        filter_group.add(cipher_block_format_new(cipher_spec_map, 0));
    }
}
