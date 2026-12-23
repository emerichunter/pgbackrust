//! Per-file verify — port of `src/command/verify/file.c` and `file.h`.
//!
//! [`verify_file`] reads one repository file, applies the decryption and decompression the file's
//! storage requires, computes the SHA-1 of the plaintext and compares it with the checksum the
//! manifest (or the WAL file name) recorded, then compares the plaintext length with the recorded
//! size. The result is a [`VerifyResult`], one value per failure class, so the caller can report a
//! missing file, a checksum mismatch and an invalid size distinctly.
//!
//! The file's bytes travel through the same filter order as upstream: decryption first (the
//! compressed/encrypted repository content is read through it), then decompression, then the hash
//! and the byte count over the plaintext. The order matters: the checksum is over the *plaintext*
//! for a normally-stored file, but over the *stored* bytes for a file whose manifest recorded the
//! repository checksum (`rck`), which is expressed by passing `compress = None` and no cipher.

use crate_crypto::cipher_block::{decrypt_one_shot, decrypt_one_shot_raw};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_error::{Error, Result, error_type};
use crate_format::cipher_block_format::{
    CIPHER_BLOCK_FORMAT_HEADER_SIZE, CIPHER_BLOCK_FORMAT_MARKER_KEY,
    cipher_block_format_header_read, cipher_block_format_key_id,
};
use crate_format::cipher_spec_map::{
    CIPHER_SPEC_MAP_ID_DEFAULT, CipherSpecMap, cipher_spec_map_get,
};
use crate_format::format::{REPOSITORY_FORMAT_5, REPOSITORY_FORMAT_6, repo_format_digest};
use crate_io::compress::CompressType;
use crate_io::filter::Filter;
use crate_storage::storage::Storage;
use crate_types::Buffer;

/// The outcome of a single file check, mirroring `VerifyResult` (`file.h:12-20`).
///
/// The discriminants are the upstream enum values because the protocol carries the result as a
/// `u32` (`pckWriteU32P(..., verifyFile(...))`) and the receiving side casts it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VerifyResult {
    /// File verified OK (`verifyOk`).
    Ok = 0,
    /// File is missing (`verifyFileMissing`).
    Missing = 1,
    /// File checksum does not match (`verifyChecksumMismatch`).
    ChecksumMismatch = 2,
    /// File size does not match (`verifySizeInvalid`).
    SizeInvalid = 3,
    /// Some other error (`verifyOtherError`).
    OtherError = 4,
}

impl VerifyResult {
    /// Resolve a `u32` discriminant back to a result (`(VerifyResult)pckReadU32P(...)`).
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::Missing),
            2 => Some(Self::ChecksumMismatch),
            3 => Some(Self::SizeInvalid),
            4 => Some(Self::OtherError),
            _ => None,
        }
    }
}

/// The parameters of one file check (`verifyFile()`'s argument list, `file.h:31-33`).
///
/// The C function takes eight arguments; grouping them keeps the Rust signature within the
/// workspace's lint budget and makes the protocol decode a single value.
#[derive(Clone, Copy, Debug)]
pub struct VerifyFileParam<'a> {
    /// Fully qualified file name within the repository.
    pub file_path_name: &'a str,
    /// Offset to read in the file.
    pub offset: u64,
    /// Limit to read from the file, `None` for the rest of it.
    pub limit: Option<u64>,
    /// Compression applied to the stored file.
    pub compress_type: CompressType,
    /// Checksum recorded for the file (over the plaintext, or the stored bytes for `rck`).
    pub file_checksum: &'a [u8],
    /// Size recorded for the file.
    pub file_size: u64,
    /// Cipher keys to access the repository file, empty when it is not encrypted.
    pub cipher_spec_map: &'a CipherSpecMap,
    /// May the file begin with a repository format header (i.e. a WAL segment)?
    pub format_header: bool,
}

/// Verify one file in the repository (`verifyFile()`, `file.c:19-93`).
///
/// # Errors
/// A read, decryption or decompression error other than a missing file (which is reported as
/// [`VerifyResult::Missing`]), matching the exceptions `verifyFile()` lets escape.
pub fn verify_file(storage: &dyn Storage, param: &VerifyFileParam<'_>) -> Result<VerifyResult> {
    let Some(data) = read_plaintext(
        storage,
        param.file_path_name,
        param.offset,
        param.limit,
        param.compress_type,
        param.cipher_spec_map,
        param.format_header,
    )?
    else {
        return Ok(VerifyResult::Missing);
    };

    // Checksum first, then size, exactly the upstream order (file.c:78-85).
    if hash_one(HASH_TYPE_SHA1, &data)? != param.file_checksum {
        return Ok(VerifyResult::ChecksumMismatch);
    }

    if param.file_size != data.len() as u64 {
        return Ok(VerifyResult::SizeInvalid);
    }

    Ok(VerifyResult::Ok)
}

/// Read one repository file and return its plaintext (decrypted and decompressed).
///
/// Returns `None` when the file is missing (which [`verify_file`] reports as
/// [`VerifyResult::Missing`]). This is the read half of `verifyFile()` shared with the archive
/// WAL-header read, so the decryption/decompression order lives in one place.
pub(crate) fn read_plaintext(
    storage: &dyn Storage,
    file_path_name: &str,
    offset: u64,
    limit: Option<u64>,
    compress_type: CompressType,
    cipher_spec_map: &CipherSpecMap,
    format_header: bool,
) -> Result<Option<Vec<u8>>> {
    // A missing file is a result, not an error (`ignoreMissing = true` + a drain that reads none).
    if !storage.exists(file_path_name)? {
        return Ok(None);
    }

    let full = storage.open_read(file_path_name, 0, None)?;
    let stored = match limit {
        Some(limit) => {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(full.len());
            let end = usize::try_from(offset.saturating_add(limit))
                .unwrap_or(usize::MAX)
                .min(full.len());
            &full[start..end]
        }
        None if offset > 0 => {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(full.len());
            &full[start..]
        }
        None => &full[..],
    };

    // Decrypt (the file order upstream adds filters: decryption, then decompression).
    let mut data = if cipher_spec_map.is_empty() {
        stored.to_vec()
    } else if format_header {
        decrypt_format_header(stored, cipher_spec_map)?
    } else {
        let spec = cipher_spec_map_get(cipher_spec_map, CIPHER_SPEC_MAP_ID_DEFAULT)?;
        decrypt_one_shot(spec.pass(), spec.digest(), stored)?
    };

    // Decompress.
    if compress_type != CompressType::None {
        data = run_filter(compress_type.decompress_filter(false)?, &data);
    }

    Ok(Some(data))
}

/// Decrypt a file that begins with a repository format header (a WAL segment).
///
/// The header carries the repository format and, when present, the cipher key id. The header is
/// consumed first, then the remaining bytes begin with the salt, which [`decrypt_one_shot_raw`]
/// reads — exactly what `cipherBlockFormat` does on the read side.
fn decrypt_format_header(stored: &[u8], cipher_spec_map: &CipherSpecMap) -> Result<Vec<u8>> {
    let header_len = format_header_len(stored)?;
    let key_id = cipher_block_format_key_id(stored)?;
    let spec = cipher_spec_map_get(cipher_spec_map, &key_id)?;

    let format = format_of(stored)?;
    let digest = if spec.digest() != 0 {
        spec.digest()
    } else {
        repo_format_digest(format)
    };

    decrypt_one_shot_raw(spec.pass(), digest, &stored[header_len..])
}

/// Total length of the format header at the start of `stored`.
fn format_header_len(stored: &[u8]) -> Result<usize> {
    if stored.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE {
        return Err(Error::throw(error_type("crypto"), "cipher header missing"));
    }

    let format = format_of(stored)?;
    let has_key = format >= REPOSITORY_FORMAT_6
        && stored[CIPHER_BLOCK_FORMAT_HEADER_SIZE - 1] == CIPHER_BLOCK_FORMAT_MARKER_KEY;

    if has_key {
        if stored.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 {
            return Err(Error::throw(error_type("format"), "invalid cipher header"));
        }
        Ok(CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 + stored[CIPHER_BLOCK_FORMAT_HEADER_SIZE] as usize)
    } else {
        Ok(CIPHER_BLOCK_FORMAT_HEADER_SIZE)
    }
}

/// The repository format encoded in the header (`cipherBlockFormatHeaderRead`).
fn format_of(stored: &[u8]) -> Result<u32> {
    if stored.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE {
        return Ok(REPOSITORY_FORMAT_5);
    }

    let header: &[u8; CIPHER_BLOCK_FORMAT_HEADER_SIZE] = &stored[..CIPHER_BLOCK_FORMAT_HEADER_SIZE]
        .try_into()
        .expect("header length checked");
    cipher_block_format_header_read(header)
}

/// Run one filter over a whole buffer until it is done (`archiveGetFile()`'s drain loop).
fn run_filter(mut filter: Box<dyn Filter>, input: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(input.len() + 1024);

    let mut out = Buffer::new(input.len().saturating_add(1024));
    filter.process_in_out(Some(&Buffer::from_bytes(input)), &mut out);
    result.extend_from_slice(out.bytes());

    while filter.input_same() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        result.extend_from_slice(more.bytes());
    }

    while !filter.done() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        result.extend_from_slice(more.bytes());
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1};
    use crate_format::cipher_spec_map::cipher_spec_map_new;
    use crate_storage::posix::PosixStorage;
    use crate_storage::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT};

    fn temp_root(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "pgbr-verify-file-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp root");
        path
    }

    fn sha1(data: &[u8]) -> Vec<u8> {
        let mut hash = CryptoHash::new(HASH_TYPE_SHA1).expect("sha1");
        hash.update(data);
        hash.final_hash()
    }

    fn storage(root: &std::path::Path) -> PosixStorage {
        PosixStorage::new(
            root.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        )
    }

    #[test]
    fn missing_file_is_reported_as_missing() {
        let root = temp_root("missing");
        let storage = storage(&root);
        let map = cipher_spec_map_new();

        let result = verify_file(
            &storage,
            &VerifyFileParam {
                file_path_name: "backup/db/absent",
                offset: 0,
                limit: None,
                compress_type: CompressType::None,
                file_checksum: &[0u8; 20],
                file_size: 0,
                cipher_spec_map: &map,
                format_header: false,
            },
        )
        .expect("verify");

        assert_eq!(result, VerifyResult::Missing);
    }

    #[test]
    fn matching_checksum_and_size_is_ok() {
        let root = temp_root("ok");
        std::fs::write(root.join("f"), b"acefile").expect("write");
        let storage = storage(&root);
        let map = cipher_spec_map_new();

        let result = verify_file(
            &storage,
            &VerifyFileParam {
                file_path_name: "f",
                offset: 0,
                limit: None,
                compress_type: CompressType::None,
                file_checksum: &sha1(b"acefile"),
                file_size: 7,
                cipher_spec_map: &map,
                format_header: false,
            },
        )
        .expect("verify");

        assert_eq!(result, VerifyResult::Ok);
    }

    #[test]
    fn checksum_mismatch_and_size_invalid_are_distinct() {
        let root = temp_root("mismatch");
        std::fs::write(root.join("f"), b"acefile").expect("write");
        let storage = storage(&root);
        let map = cipher_spec_map_new();

        // Correct checksum, wrong size -> size invalid.
        let size_invalid = verify_file(
            &storage,
            &VerifyFileParam {
                file_path_name: "f",
                offset: 0,
                limit: None,
                compress_type: CompressType::None,
                file_checksum: &sha1(b"acefile"),
                file_size: 99,
                cipher_spec_map: &map,
                format_header: false,
            },
        )
        .expect("verify");
        assert_eq!(size_invalid, VerifyResult::SizeInvalid);

        // Wrong checksum with the right size -> checksum mismatch.
        let mismatch = verify_file(
            &storage,
            &VerifyFileParam {
                file_path_name: "f",
                offset: 0,
                limit: None,
                compress_type: CompressType::None,
                file_checksum: &[0u8; 20],
                file_size: 7,
                cipher_spec_map: &map,
                format_header: false,
            },
        )
        .expect("verify");
        assert_eq!(mismatch, VerifyResult::ChecksumMismatch);
    }

    #[test]
    fn truncated_file_is_a_checksum_mismatch() {
        let root = temp_root("truncated");
        std::fs::write(root.join("f"), b"ace").expect("write");
        let storage = storage(&root);
        let map = cipher_spec_map_new();

        let result = verify_file(
            &storage,
            &VerifyFileParam {
                file_path_name: "f",
                offset: 0,
                limit: None,
                compress_type: CompressType::None,
                file_checksum: &sha1(b"acefile"),
                file_size: 7,
                cipher_spec_map: &map,
                format_header: false,
            },
        )
        .expect("verify");

        assert_eq!(result, VerifyResult::ChecksumMismatch);
    }

    #[test]
    fn compressed_file_hashes_the_plaintext() {
        let root = temp_root("gz");
        let plain = b"compressed content that is long enough to matter";
        let mut filter = CompressType::Gz.compress_filter(6, false).expect("gz");
        let mut out = Buffer::new(4096);
        filter.process_in_out(Some(&Buffer::from_bytes(plain)), &mut out);
        while !filter.done() {
            let mut more = Buffer::new(4096);
            filter.process_in_out(None, &mut more);
            if more.used() == 0 {
                break;
            }
            let _ = out.append(more.bytes());
        }
        std::fs::write(root.join("f.gz"), out.bytes()).expect("write");
        let storage = storage(&root);
        let map = cipher_spec_map_new();

        let result = verify_file(
            &storage,
            &VerifyFileParam {
                file_path_name: "f.gz",
                offset: 0,
                limit: None,
                compress_type: CompressType::Gz,
                file_checksum: &sha1(plain),
                file_size: plain.len() as u64,
                cipher_spec_map: &map,
                format_header: false,
            },
        )
        .expect("verify");

        assert_eq!(result, VerifyResult::Ok);
    }

    #[test]
    fn result_round_trips_through_u32() {
        for (value, expected) in [
            (0u32, VerifyResult::Ok),
            (1, VerifyResult::Missing),
            (2, VerifyResult::ChecksumMismatch),
            (3, VerifyResult::SizeInvalid),
            (4, VerifyResult::OtherError),
        ] {
            assert_eq!(VerifyResult::from_u32(value), Some(expected));
            assert_eq!(expected as u32, value);
        }
        assert_eq!(VerifyResult::from_u32(5), None);
    }
}
