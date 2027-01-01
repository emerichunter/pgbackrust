//! PgBackRust port of pgBackRest `src/info/`.
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::if_same_then_else
)]
//!
//! Three modules handling the repository info files:
//!
//! - [`info_pg`] — PostgreSQL version, system id, and control data (`pgNN.version` files)
//! - [`info_archive`] — `archive.info`: database history for WAL archiving
//! - [`info_backup`] - `backup.info`: the list of backups with labels, types, sizes

pub mod info;
pub mod info_archive;
pub mod info_backup;
pub mod info_pg;
pub mod manifest;

use crate_crypto::cipher_block::{CipherBlockHeader, encrypt_one_shot};
use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1};
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_format::cipher_block_format::{
    CIPHER_BLOCK_FORMAT_HEADER_SIZE, CIPHER_BLOCK_FORMAT_MAGIC, CIPHER_BLOCK_FORMAT_MARKER_NONE,
};
use crate_format::format::{REPOSITORY_FORMAT_6, repo_format_digest};
use crate_storage::posix::PosixStorage;
use crate_storage::storage::write_options_default;
use crate_types::String;

pub const INFO_SECTION_BACKREST: &[u8] = b"backrest";
pub const INFO_KEY_FORMAT: &[u8] = b"backrest-format";
pub const INFO_KEY_VERSION: &[u8] = b"backrest-version";
pub const INFO_KEY_CHECKSUM: &[u8] = b"backrest-checksum";

/// Encrypt an info file body for storage, mirroring the cipher block filter chain in
/// `infoArchiveSaveFile()`/`infoBackupSaveFile()` (infoArchive.c:370-381).
///
/// At format 5 the output is `Salted__||salt||ciphertext` using SHA-1 (the historic default).
/// At format >= 6 the output is `PGBR<nnn>_||salt||ciphertext` using the format's digest, with
/// the cipher header replacing the magic so a reader can detect the format before decrypting.
///
/// When `cipher_spec` has `type == none` the plaintext is returned unchanged.
///
/// # Errors
/// CryptoError from the cipher when encrypting.
pub fn info_file_encrypt(data: &[u8], cipher_spec: &CipherSpec, format: u32) -> Result<Vec<u8>> {
    if cipher_spec.cipher_type() == CIPHER_TYPE_NONE {
        return Ok(data.to_vec());
    }

    let digest = if cipher_spec.digest() != 0 {
        cipher_spec.digest()
    } else {
        repo_format_digest(format)
    };

    if format >= REPOSITORY_FORMAT_6 {
        // Encrypt raw (salt only, no magic): the format header takes the place of the magic.
        let salt_content =
            encrypt_one_shot(cipher_spec.pass(), digest, CipherBlockHeader::None, data)?;

        // Build the format header: PGBR<nnn>_ with the no-key-id marker.
        let format_str = format!("{:03}", format % 1000);
        let mut header = Vec::with_capacity(CIPHER_BLOCK_FORMAT_HEADER_SIZE);
        header.extend_from_slice(CIPHER_BLOCK_FORMAT_MAGIC);
        header.extend_from_slice(format_str.as_bytes());
        header.push(CIPHER_BLOCK_FORMAT_MARKER_NONE);

        let mut result = Vec::with_capacity(CIPHER_BLOCK_FORMAT_HEADER_SIZE + salt_content.len());
        result.extend_from_slice(&header);
        result.extend_from_slice(&salt_content);
        Ok(result)
    } else {
        // Format 5: use the SSL magic (Salted__ + salt + ciphertext).
        encrypt_one_shot(cipher_spec.pass(), digest, CipherBlockHeader::Magic, data)
    }
}

#[derive(Clone, Debug)]
pub struct InfoSection {
    pub name: String,
    pub entries: Vec<(String, String)>,
}

/// Simple INI parser that allows duplicate sections. Needed because info files
/// have `[backrest]` twice (header and checksum footer).
fn parse_ini_allow_dup(bytes: &[u8]) -> Vec<InfoSection> {
    let mut sections: Vec<InfoSection> = Vec::new();
    let mut pos: usize = 0;

    while pos < bytes.len() {
        let line_start = pos;
        while pos < bytes.len() && bytes[pos] != b'\n' {
            pos += 1;
        }
        let line_end = pos;
        if pos < bytes.len() {
            pos += 1;
        }

        if line_start == line_end {
            continue;
        }

        let mut end = line_end;
        if end > line_start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        let line = &bytes[line_start..end];
        if line.len() == 0 {
            continue;
        }

        if line[0] == b'[' && line[line.len() - 1] == b']' {
            let sec_name = String::from_bytes(&line[1..line.len() - 1]);
            sections.push(InfoSection {
                name: sec_name,
                entries: Vec::new(),
            });
        } else {
            let eq = find_equal_sign(line, 0);
            if eq.is_some() {
                let key = String::from_bytes(&line[..eq.unwrap()]);
                let value = String::from_bytes(&line[eq.unwrap() + 1..]);
                if sections.len() > 0 {
                    let idx = sections.len() - 1;
                    sections[idx].entries.push((key, value));
                }
            }
        }
    }
    sections
}

fn find_equal_sign(bytes: &[u8], start: usize) -> Option<usize> {
    for idx in start..bytes.len() {
        if bytes[idx] == b'=' {
            return Some(idx);
        }
    }
    None
}

/// Compute the SHA-1 checksum over sections.
pub fn compute_info_checksum(sections: &[InfoSection], skip_backrest_checksum: bool) -> Vec<u8> {
    let mut hasher = CryptoHash::new(HASH_TYPE_SHA1).expect("sha1 should be available");
    hasher.update(b"{");
    let mut first_section = true;

    for sec in sections {
        let is_backrest = sec.name.bytes().eq(INFO_SECTION_BACKREST);

        if !first_section {
            hasher.update(b"},");
        }
        first_section = false;

        hasher.update(b"\"");
        hasher.update(sec.name.bytes());
        hasher.update(b"\":{");

        let mut first_key = true;
        for (key, value) in &sec.entries {
            if skip_backrest_checksum && is_backrest && key.bytes().eq(INFO_KEY_CHECKSUM) {
                continue;
            }
            if !first_key {
                hasher.update(b",");
            }
            first_key = false;
            hasher.update(b"\"");
            hasher.update(key.bytes());
            hasher.update(b"\":");
            hasher.update(value.bytes());
        }
    }
    hasher.update(b"}}");
    hasher.final_hash()
}

/// Encode bytes as lowercase hex string.
pub fn encode_hex_sha1(digest: &[u8]) -> String {
    let mut result = String::new();
    for b in digest {
        let hi = (b >> 4) & 0x0f;
        let lo = b & 0x0f;
        result.cat_chr(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 });
        result.cat_chr(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 });
    }
    result
}

/// Quote a string as a JSON value.
pub fn to_json_quoted(s: &String) -> String {
    let mut r = String::new();
    r.cat_chr(b'"');
    let bytes = s.bytes();
    for i in 0..bytes.len() {
        let b = bytes[i];
        let _ = match b {
            b'"' => r.cat_z(b"\\\""),
            b'\\' => r.cat_z(b"\\\\"),
            b'\n' => r.cat_z(b"\\n"),
            b'\r' => r.cat_z(b"\\r"),
            b'\t' => r.cat_z(b"\\t"),
            _ => r.cat_chr(b),
        };
    }
    r.cat_chr(b'"');
    r
}

/// Parse raw info file bytes, validate checksum, return sections (without backrest), format, version.
pub fn parse_info_bytes(bytes: &[u8]) -> Result<(Vec<InfoSection>, u32, String)> {
    let all_sections = parse_ini_allow_dup(bytes);
    let mut format: u32 = 0;
    let mut backrest_version = String::new();

    // Extract backrest info
    for sec in &all_sections {
        if sec.name.bytes().eq(INFO_SECTION_BACKREST) {
            for (key, value) in &sec.entries {
                if key.bytes().eq(INFO_KEY_FORMAT) {
                    let mut jr = crate_types::json::JsonRead::new(value);
                    format = jr.read_uint();
                } else if key.bytes().eq(INFO_KEY_VERSION) {
                    let mut jr = crate_types::json::JsonRead::new(value);
                    let vs = jr.read_str();
                    if let Some(vs_val) = vs {
                        backrest_version = vs_val;
                    }
                }
            }
        }
    }

    // Validate checksum using only non-checksum sections
    let mut expected_checksum: Option<String> = None;
    let mut checksum_sections: Vec<InfoSection> = Vec::new();

    for sec in &all_sections {
        if sec.name.bytes().eq(INFO_SECTION_BACKREST) {
            for (key, value) in &sec.entries {
                if key.bytes().eq(INFO_KEY_CHECKSUM) {
                    let mut jr = crate_types::json::JsonRead::new(value);
                    let es = jr.read_str();
                    if let Some(es_val) = es {
                        expected_checksum = Some(es_val);
                    }
                    break;
                }
            }
            // Only add backrest sections that DON'T have the checksum (i.e. the header)
            let has_checksum = sec
                .entries
                .iter()
                .any(|(k, _)| k.bytes().eq(INFO_KEY_CHECKSUM));
            if !has_checksum {
                checksum_sections.push(sec.clone());
            }
        } else {
            checksum_sections.push(sec.clone());
        }
    }

    if let Some(expected) = expected_checksum {
        let computed = compute_info_checksum(&checksum_sections, false);
        let computed_hex = encode_hex_sha1(&computed);
        if !computed_hex.bytes().eq(expected.bytes()) {
            return Err(Error::throw(
                error_type("checksum"),
                format!(
                    "invalid checksum, actual '{}' but expected '{}'",
                    computed_hex.log_text(),
                    expected.log_text()
                ),
            ));
        }
    }

    // Remove backrest sections
    let mut content_sections: Vec<InfoSection> = Vec::new();
    for sec in all_sections {
        if !sec.name.bytes().eq(INFO_SECTION_BACKREST) {
            content_sections.push(sec);
        }
    }

    if format == 0 {
        return Err(Error::throw(
            error_type("format"),
            "repository format not found\nHINT: is this a valid pgBackRest info file?",
        ));
    }

    Ok((content_sections, format, backrest_version))
}

/// Build full info file bytes from content sections. Adds backrest header and checksum footer.
///
/// # Errors
/// `FormatError` when a key or value contains a linefeed (mirrors the `infoSaveValue()` check the
/// manifest and info-pg save paths share).
pub fn build_info_bytes(sections: &[InfoSection], format: u32, version: &String) -> Result<String> {
    let backrest_name = String::from_bytes(INFO_SECTION_BACKREST);
    let fmt_str =
        crate_types::json::json_from_var(Some(&crate_types::variant::var_new_uint(format)));
    let ver_str = to_json_quoted(version);

    let backrest_entries: Vec<(String, String)> = vec![
        (String::from_bytes(INFO_KEY_FORMAT), fmt_str),
        (String::from_bytes(INFO_KEY_VERSION), ver_str),
    ];

    let mut all_for_checksum: Vec<InfoSection> = Vec::new();
    all_for_checksum.push(InfoSection {
        name: backrest_name.dup(),
        entries: backrest_entries.clone(),
    });
    for sec in sections {
        all_for_checksum.push(sec.clone());
    }

    let checksum_bytes = compute_info_checksum(&all_for_checksum, false);
    let checksum_hex = encode_hex_sha1(&checksum_bytes);
    let checksum_json = to_json_quoted(&checksum_hex);

    let mut result = String::new();

    // [backrest] header
    result.cat_z(b"[backrest]\n");
    for (key, value) in &backrest_entries {
        result.cat(key);
        result.cat_chr(b'=');
        result.cat(value);
        result.cat_chr(b'\n');
    }

    // Content sections
    for sec in sections {
        result.cat_chr(b'\n');
        result.cat_chr(b'[');
        result.cat(&sec.name);
        result.cat_z(b"]\n");
        for (key, value) in &sec.entries {
            info::info_check_linefeed(&sec.name.log_text(), &key.log_text(), &value.log_text())?;
            result.cat(key);
            result.cat_chr(b'=');
            result.cat(value);
            result.cat_chr(b'\n');
        }
    }

    // Checksum footer
    result.cat_z(b"\n[backrest]\n");
    result.cat_z(INFO_KEY_CHECKSUM);
    result.cat_chr(b'=');
    result.cat(&checksum_json);
    result.cat_chr(b'\n');

    Ok(result)
}

/// Decrypt an info file, detecting the repository format from the bytes themselves.
///
/// One of two layouts is accepted, and which one decides the digest the key derives with:
///
/// - **Format 5** — the file begins with `Salted__` (the cipher magic) and the key derives with
///   SHA-1. This is the same format `openssl enc -d -aes-256-cbc` reads.
/// - **Format >= 6** — the file begins with `PGBR<nnn><marker>`: the plaintext cipher format
///   header from `src/common/format/cipherBlockFormat.c`. The header replaces the magic (both are
///   exactly the same 8 bytes), so the salt still starts at offset 8 and everything behind the
///   header is encrypted raw. The digest follows the format: SHA-256 at format 6.
///
/// The header is parsed by [`cipher_block_format_header_read`], which validates the format digits,
/// rejects formats this version cannot read, and validates the marker.
///
/// # Errors
/// - `CryptoError` `cipher header missing` when the data is too short to hold a header, `cipher
///   header invalid` when the first bytes are neither the magic nor a format header, or `unable to
///   flush` when the passphrase is wrong (the padding check fails).
/// - `FormatError` `invalid cipher header` when the header digits or marker are invalid, or when
///   the header names a format this version cannot read.
pub fn info_decrypt_file(data: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    use crate_crypto::cipher_block::{CIPHER_BLOCK_MAGIC, decrypt_one_shot, decrypt_one_shot_raw};
    use crate_crypto::hash::HASH_TYPE_SHA1;
    use crate_format::cipher_block_format::{
        CIPHER_BLOCK_FORMAT_HEADER_SIZE, CIPHER_BLOCK_FORMAT_MAGIC, CIPHER_BLOCK_FORMAT_MAGIC_SIZE,
        CIPHER_BLOCK_FORMAT_MARKER_KEY, cipher_block_format_header_read,
    };
    use crate_format::format::repo_format_digest;

    let crypto_error = |message: &str| Error::throw(error_type("crypto"), message.to_string());

    // A file too short to hold a header cannot have one (cipherBlockFormat.c:265-267).
    if data.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE {
        return Err(crypto_error("cipher header missing"));
    }

    let header = &data[..CIPHER_BLOCK_FORMAT_HEADER_SIZE];

    // A file that begins with the magic was written at format 5, the only format there was before
    // the header (cipherBlockFormat.c:31-33). It derives with SHA-1 like every repository did then.
    if header == CIPHER_BLOCK_MAGIC {
        return decrypt_one_shot(passphrase, HASH_TYPE_SHA1, data).map_err(|err| {
            crypto_error(&format!(
                "{}\nHINT: is or was the repo encrypted?",
                err.message()
            ))
        });
    }

    // Format >= 6 writes the header in place of the magic and encrypts the content behind it raw,
    // so the header is consumed here and the salt follows it at the same offset as always.
    if header[..CIPHER_BLOCK_FORMAT_MAGIC_SIZE] == *CIPHER_BLOCK_FORMAT_MAGIC {
        let header_fixed: [u8; CIPHER_BLOCK_FORMAT_HEADER_SIZE] = header
            .try_into()
            .expect("header is exactly CIPHER_BLOCK_FORMAT_HEADER_SIZE bytes");
        let format = cipher_block_format_header_read(&header_fixed)?;

        // A key id in the header means the file was encrypted with a key stored in the info file's
        // `[cipher]` map rather than the default key. This entry point has only the one passphrase,
        // so the lookup fails exactly like cipherSpecMapGet against a map without the id
        // (cipherBlockFormat.c:157-171). Info files themselves never carry a key id.
        if header[CIPHER_BLOCK_FORMAT_HEADER_SIZE - 1] == CIPHER_BLOCK_FORMAT_MARKER_KEY {
            let key_size = data[CIPHER_BLOCK_FORMAT_HEADER_SIZE] as usize;

            // Marker indicates a key id but the length is zero (cipherBlockFormat.c:239-240).
            if key_size == 0 {
                return Err(Error::throw(error_type("format"), "invalid cipher header"));
            }

            // A file too short to hold the key id cannot have one (cipherBlockFormat.c:265-267).
            if data.len() < CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 + key_size {
                return Err(crypto_error("cipher header missing"));
            }

            let key_id = String::from_bytes(
                &data[CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1
                    ..CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1 + key_size],
            );

            return Err(Error::throw(
                error_type("crypto"),
                format!("unable to find cipher key '{}'", key_id.log_text()),
            ));
        }

        return decrypt_one_shot_raw(
            passphrase,
            repo_format_digest(format),
            &data[CIPHER_BLOCK_FORMAT_HEADER_SIZE..],
        )
        .map_err(|err| {
            crypto_error(&format!(
                "{}\nHINT: is or was the repo encrypted?",
                err.message()
            ))
        });
    }

    // Else the bytes must be the magic, since that is all a file with no header can begin with
    // (cipherBlockFormat.c:132-133).
    Err(crypto_error("cipher header invalid"))
}

/// Write an info file and its `.copy` companion through the storage writer.
///
/// This is the production path used by commands that create repository artifacts. It mirrors
/// `infoArchiveSaveFile()`/`infoBackupSaveFile()`: the same encrypted bytes are written twice,
/// once to the file and once to `file.copy`, through a storage write that is atomic, fsyncs the
/// file and the directory, and uses the repository file/path modes.
///
/// The plaintext `bytes` are encrypted here using `cipher_spec` and `format` so the same
/// ciphertext (identical salt) goes to both destinations (infoArchive.c:375, upstream writes one
/// buffer to both).
///
/// # Errors
/// Propagates any storage open/write/close error or a crypto error from the cipher.
pub fn info_save_file_to_storage(
    storage: &PosixStorage,
    file_name: &str,
    bytes: &[u8],
    cipher_spec: &CipherSpec,
    format: u32,
) -> Result<()> {
    // Encrypt once; the same ciphertext is written to the file and its copy so the salts match
    // (infoArchive.c:373-380).
    let encrypted = info_file_encrypt(bytes, cipher_spec, format)?;

    for path in [file_name.to_string(), format!("{file_name}.copy")] {
        let opts = write_options_default();
        let mut write = storage.new_write(&path, &opts);
        write.set_compression(None);
        write.open()?;
        write.write(&encrypted)?;
        write.close()?;
    }
    Ok(())
}
