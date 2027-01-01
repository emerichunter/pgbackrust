//! Info — port of `src/info/info.c` and `info.h`.
//!
//! The generic info-file object used by `backup.info`, `archive.info` and the manifests: the
//! repository format the file was written with, the version that wrote it and the cipher keys for
//! the files that depend on it. The `[cipher]` section of an info file holds the keys that
//! encrypted the files *below* it in the dependency chain — the manifest is encrypted with the key
//! in `backup.info`, the backup data files with the key in the manifest.
//!
//! # Format-6 cipher keys
//!
//! At format 6 the `[cipher]` section is a JSON map keyed by key id, e.g.
//! `cipher-pass={"0":{"digest":"sha256","key":"..."}}`, with an optional `cipher-pass-current`
//! naming the key new files are encrypted with and `cipher-pass-rotate` recording the last
//! rotation. A file that carries a key id in its format header selects the key by id; a file
//! without one uses the key with no id (`"0"`), falling back to the current id and then to the
//! single key when there is exactly one.

use crate_crypto::hash::{HASH_TYPE_SHA1, HASH_TYPE_SHA256};
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_format::cipher_spec_map::{
    CIPHER_SPEC_MAP_ID_DEFAULT, CipherSpecMap, cipher_spec_map_add, cipher_spec_map_add_time,
    cipher_spec_map_dup, cipher_spec_map_get, cipher_spec_map_id_current,
    cipher_spec_map_id_current_set, cipher_spec_map_new, cipher_spec_map_size,
    cipher_spec_map_time,
};
use crate_format::format::{PROJECT_VERSION, REPOSITORY_FORMAT_MAX, REPOSITORY_FORMAT_MIN};
use crate_types::json::{JsonWrite, json_from_var};
use crate_types::variant::{var_new_str, var_new_str_z, var_new_uint};
use crate_types::{EncodingType, String, decode_to_bin};

use super::{InfoSection, parse_info_bytes, to_json_quoted};

/// `[cipher]` section name.
pub const INFO_SECTION_CIPHER: &[u8] = b"cipher";
/// `cipher-pass` key — the map of cipher keys for dependent files.
pub const INFO_KEY_CIPHER_PASS: &[u8] = b"cipher-pass";
/// `cipher-pass-current` key — the id of the key new files are encrypted with.
pub const INFO_KEY_CIPHER_PASS_CURRENT: &[u8] = b"cipher-pass-current";
/// `time` key inside a format-6 cipher entry — per-key add time.
pub const INFO_KEY_CIPHER_TIME: &[u8] = b"time";
/// `digest` key inside a format-6 cipher entry.
pub const INFO_KEY_CIPHER_DIGEST: &[u8] = b"digest";
/// `key` key inside a format-6 cipher entry.
pub const INFO_KEY_CIPHER_KEY: &[u8] = b"key";

/// Info object — the base object of every info file (`struct Info`, info.c:28-32).
#[derive(Clone, Debug)]
pub struct Info {
    /// Repository format the file was written with.
    pub format: u32,
    /// pgBackRest version that wrote the file.
    pub backrest_version: String,
    /// Cipher keys for dependent files. Never `None`, empty when there are no keys.
    pub cipher_spec_map: CipherSpecMap,
    /// Returned by [`info_cipher_spec`] when there are no keys.
    cipher_spec_none: Option<CipherSpec>,
}

/// Create a new info object, mirroring `infoNew()` (info.c:100-122).
///
/// `cipher_spec_sub` is the cipher the file itself is read with; `None` when the repository is not
/// encrypted. It becomes the default key for dependent files under the id with no name.
#[must_use]
pub fn info_new(format: u32, cipher_spec_sub: Option<&CipherSpec>) -> Info {
    assert!(
        (REPOSITORY_FORMAT_MIN..=REPOSITORY_FORMAT_MAX).contains(&format),
        "assertion 'format >= REPOSITORY_FORMAT_MIN && format <= REPOSITORY_FORMAT_MAX' failed"
    );

    let mut info = Info {
        format,
        backrest_version: String::from_bytes(PROJECT_VERSION.as_bytes()),
        cipher_spec_map: cipher_spec_map_new(),
        cipher_spec_none: None,
    };

    info_cipher_spec_set(&mut info, cipher_spec_sub);

    info
}

/// Load a new info object from decrypted file bytes, mirroring `infoNewLoad()` (info.c:134-342).
///
/// The bytes must already be decrypted: the caller decides which filter a file needs based on
/// whether it begins with a format header, exactly as upstream does (info.h:45-47). Checksum
/// validation and the `[backrest]` header are handled here; every other section value is passed to
/// `callback` for the caller to process.
///
/// `cipher_spec` supplies the cipher type for the keys built from the `[cipher]` section.
///
/// # Errors
/// ChecksumError when the file checksum is invalid, FormatError when the format is missing or
/// unreadable, or a format error when a format-6 key cannot be decoded.
pub fn info_new_load(
    bytes: &[u8],
    cipher_spec: &CipherSpec,
    callback: &mut dyn FnMut(&str, &str, &str),
) -> Result<Info> {
    let (sections, format, version) = parse_info_bytes(bytes)?;

    let mut info = Info {
        format,
        backrest_version: version,
        cipher_spec_map: cipher_spec_map_new(),
        cipher_spec_none: None,
    };

    // A file with no cipher section has no encrypted dependent files.
    let cipher_map =
        info_cipher_spec_map_from_sections(&sections, format, cipher_spec.cipher_type())?;
    info_cipher_spec_map_set(&mut info, Some(&cipher_map));

    // Pass every remaining value to the caller, in file order.
    for section in &sections {
        if section.name.bytes() == INFO_SECTION_CIPHER {
            continue;
        }
        for (key, value) in &section.entries {
            callback(&section.name.log_text(), &key.log_text(), &value.log_text());
        }
    }

    Ok(info)
}

/// Repository format.
#[must_use]
pub const fn info_format(info: &Info) -> u32 {
    info.format
}

/// Set the repository format, mirroring `infoFormatSet()` (info.c:541-555).
pub fn info_format_set(info: &mut Info, format: u32) {
    assert!(
        (REPOSITORY_FORMAT_MIN..=REPOSITORY_FORMAT_MAX).contains(&format),
        "assertion 'format >= REPOSITORY_FORMAT_MIN && format <= REPOSITORY_FORMAT_MAX' failed"
    );
    info.format = format;
}

/// pgBackRest version that wrote the file.
#[must_use]
pub const fn info_backrest_version(info: &Info) -> &String {
    &info.backrest_version
}

/// Cipher keys for the files that require multiple keys, e.g. manifests.
///
/// Never NULL, empty when there are no keys (info.h:71-76).
#[must_use]
pub const fn info_cipher_spec_map(info: &Info) -> &CipherSpecMap {
    &info.cipher_spec_map
}

/// Default cipher spec or none when there are no keys, mirroring `infoCipherSpec()` (info.c:557-570).
///
/// # Errors
/// CryptoError when the map has keys but none under the default id.
pub fn info_cipher_spec(info: &Info) -> Result<&CipherSpec> {
    if let Some(cipher_spec_none) = &info.cipher_spec_none {
        return Ok(cipher_spec_none);
    }

    cipher_spec_map_get(&info.cipher_spec_map, CIPHER_SPEC_MAP_ID_DEFAULT)
}

/// Set cipher keys for dependent files, mirroring `infoCipherSpecMapSet()` (info.c:573-596).
///
/// `None` becomes an empty map so the getter never returns NULL.
pub fn info_cipher_spec_map_set(info: &mut Info, cipher_spec_map: Option<&CipherSpecMap>) {
    let cipher_spec_map = match cipher_spec_map {
        Some(cipher_spec_map) => cipher_spec_map_dup(cipher_spec_map),
        None => cipher_spec_map_new(),
    };

    info.cipher_spec_none = if cipher_spec_map_size(&cipher_spec_map) == 0 {
        Some(CipherSpec::none())
    } else {
        None
    };
    info.cipher_spec_map = cipher_spec_map;
}

/// Set a single cipher spec for dependent files under the default id, mirroring
/// `infoCipherSpecSet()` (info.c:646-679).
///
/// `None` (or a spec whose type is `none`) means dependent files are not encrypted.
pub fn info_cipher_spec_set(info: &mut Info, cipher_spec: Option<&CipherSpec>) {
    match cipher_spec {
        None => info_cipher_spec_map_set(info, None),
        Some(cipher_spec) if cipher_spec.cipher_type() == CIPHER_TYPE_NONE => {
            info_cipher_spec_map_set(info, None);
        }
        Some(cipher_spec) => {
            assert!(
                cipher_spec.digest() != 0,
                "assertion 'cipherSpecDigest(cipherSpec) != 0' failed"
            );

            let mut cipher_spec_map = cipher_spec_map_new();
            cipher_spec_map_add(
                &mut cipher_spec_map,
                CIPHER_SPEC_MAP_ID_DEFAULT,
                cipher_spec,
            );
            info_cipher_spec_map_set(info, Some(&cipher_spec_map));
        }
    }
}

/// Add a cipher key for dependent files under an id and make it current, mirroring
/// `infoCipherSpecAdd()` (info.c:599-626).
///
/// `time` is the time the key was added, zero when not recorded.
pub fn info_cipher_spec_add(info: &mut Info, id: &str, cipher_spec: &CipherSpec, time: i64) {
    assert!(
        cipher_spec.cipher_type() != CIPHER_TYPE_NONE,
        "assertion 'cipherSpecType(cipherSpec) != cipherTypeNone' failed"
    );
    assert!(
        cipher_spec.digest() != 0,
        "assertion 'cipherSpecDigest(cipherSpec) != 0' failed"
    );

    let mut cipher_spec_map = cipher_spec_map_dup(&info.cipher_spec_map);
    cipher_spec_map_add_time(&mut cipher_spec_map, id, cipher_spec, time);

    info.cipher_spec_none = None;
    info.cipher_spec_map = cipher_spec_map;
}

/// Time of the last cipher key rotation, which is the time the current key was added, zero when
/// none (info.h:90-95, info.c:646-658).
#[must_use]
pub fn info_cipher_rotate_time(info: &Info) -> i64 {
    let id_current = cipher_spec_map_id_current(&info.cipher_spec_map);
    match id_current {
        Some(id) => cipher_spec_map_time(&info.cipher_spec_map, id),
        None => 0,
    }
}

// NOTE: `infoCipherRotateTimeSet` was removed in upstream `545c05e2e651`. The per-key time is now
// set on [`infoCipherSpecAdd`], and the rotation-time getter reads it from the current key.
// This function is intentionally absent — callers must set `.time` on add instead.
// If a caller needs to set a rotation time after construction, re-derive it from the current key
// that was already added with the time recorded.

/// The bytes a format-6 subkey derives with.
///
/// A key that derives with SHA-1 was migrated from format 5 and is stored as its original text
/// (info.c:254-259). Every other format-6 key is base64 (info.c:233-261).
///
/// This checkout's upstream (`4c65010e7`) derives from the stored text for every digest.
/// Upstream `528a84366a15` (the v2.61 line) stores 256 random bits as base64 for non-SHA-1 keys
/// and derives from the decoded bytes. Both kinds of repository must be readable: the decoded
/// bytes are the pass only when they are exactly 32 (256 bits); a key that decodes to anything
/// else is the older text-pass scheme. A key that cannot be decoded at all is an error — falling
/// back to the text would silently derive the wrong key.
///
/// # Errors
/// FormatError when the key is not valid base64.
pub fn info_cipher_key_pass(key: &String, digest: u64) -> Result<Vec<u8>> {
    if digest == HASH_TYPE_SHA1 {
        return Ok(key.bytes().to_vec());
    }

    match decode_to_bin(EncodingType::Base64, key.bytes()) {
        Ok(decoded) if decoded.len() == 32 => Ok(decoded),
        Ok(_) => Ok(key.bytes().to_vec()),
        Err(err) => Err(Error::throw(error_type("format"), err.message())),
    }
}

/// Build the cipher key map from the `[cipher]` section of an info file, mirroring info.c:221-279.
///
/// `cipher_type` is the cipher type of the file itself: dependent files are encrypted with the
/// same cipher type as the info file that names their keys.
///
/// # Errors
/// FormatError when a format-6 key cannot be decoded.
pub fn info_cipher_spec_map_from_sections(
    sections: &[InfoSection],
    format: u32,
    cipher_type: u64,
) -> Result<CipherSpecMap> {
    let mut cipher_spec_map = cipher_spec_map_new();

    let mut cipher_pass: Option<&String> = None;
    let mut cipher_pass_current: Option<String> = None;

    for section in sections {
        if section.name.bytes() != INFO_SECTION_CIPHER {
            continue;
        }

        for (key, value) in &section.entries {
            if key.bytes() == INFO_KEY_CIPHER_PASS {
                cipher_pass = Some(value);
            } else if key.bytes() == INFO_KEY_CIPHER_PASS_CURRENT {
                let mut reader = crate_types::json::JsonRead::new(value);
                cipher_pass_current = reader.read_str();
            }
            // Legacy `cipher-pass-rotate` is ignored (upstream 545c05e2e651 removed it).
            // The per-key `time` is now stored inside each sub-key in the cipher-pass map.
        }
    }

    if let Some(cipher_pass) = cipher_pass {
        // Format >= 6 stores every key by id along with the digest it derives with.
        if format >= crate_format::format::REPOSITORY_FORMAT_6 {
            let value_var = crate_types::json::json_to_var(cipher_pass).ok_or_else(|| {
                Error::throw(error_type("format"), "cipher-pass is not a JSON map")
            })?;
            let key_kv = crate_types::variant::var_kv(&value_var);

            for id in key_kv.key_list() {
                let key_data_entry = key_kv
                    .get_var(id)
                    .ok_or_else(|| Error::throw(error_type("format"), "cipher key data missing"))?;
                let key_data_value = key_data_entry
                    .as_ref()
                    .ok_or_else(|| Error::throw(error_type("format"), "cipher key data missing"))?;
                let key_data = crate_types::variant::var_kv(key_data_value);

                let key = key_data
                    .get(&String::from_bytes(INFO_KEY_CIPHER_KEY))
                    .ok_or_else(|| Error::throw(error_type("format"), "cipher key missing"))?;
                let digest_name = key_data
                    .get(&String::from_bytes(INFO_KEY_CIPHER_DIGEST))
                    .ok_or_else(|| Error::throw(error_type("format"), "cipher digest missing"))?;

                let digest = match digest_name.log_text().as_str() {
                    "md5" => crate_crypto::hash::HASH_TYPE_MD5,
                    "sha1" => HASH_TYPE_SHA1,
                    "sha256" => HASH_TYPE_SHA256,
                    _ => {
                        return Err(Error::throw(
                            error_type("format"),
                            format!("unable to load digest '{}'", digest_name.log_text()),
                        ));
                    }
                };

                let pass = info_cipher_key_pass(key, digest)?;
                let cipher_spec = CipherSpec::new(cipher_type, digest, &pass)
                    .map_err(|err| Error::throw(error_type("assert"), err.message()))?;

                // Read the per-key add time, if present (upstream 545c05e2e651).
                // The time is a JSON integer stored as a Variant, so use get_var rather than
                // get (which only extracts strings) (KeyValue::get returns None for non-string values).
                let key_time = key_data
                    .get_var(&String::from_bytes(INFO_KEY_CIPHER_TIME))
                    .and_then(|opt_v| {
                        opt_v.map(|v| match v {
                            crate_types::variant::Variant::Int64(i) => *i,
                            crate_types::variant::Variant::UInt64(u) => *u as i64,
                            _ => 0,
                        })
                    })
                    .unwrap_or(0);

                cipher_spec_map_add_time(
                    &mut cipher_spec_map,
                    &id.log_text(),
                    &cipher_spec,
                    key_time,
                );
            }

            // The current key id, which only exists at format >= 6.
            if let Some(cipher_pass_current) = cipher_pass_current {
                cipher_spec_map_id_current_set(
                    &mut cipher_spec_map,
                    &cipher_pass_current.log_text(),
                );
            }
        }
        // Else there is one key with no id and no digest, which every repository derives with SHA-1.
        else {
            let mut reader = crate_types::json::JsonRead::new(cipher_pass);
            let pass = reader
                .read_str()
                .ok_or_else(|| Error::throw(error_type("format"), "cipher-pass is not a string"))?;

            let cipher_spec = CipherSpec::new(cipher_type, HASH_TYPE_SHA1, pass.bytes())
                .map_err(|err| Error::throw(error_type("assert"), err.message()))?;

            cipher_spec_map_add(
                &mut cipher_spec_map,
                CIPHER_SPEC_MAP_ID_DEFAULT,
                &cipher_spec,
            );
        }
    }

    Ok(cipher_spec_map)
}

/// Select the key used to encrypt a dependent file from an info file's cipher map.
///
/// A file that carries a key id in its format header selects the key by id. A file without one was
/// encrypted with the key with no id (`"0"`), which is what the read filter asks for
/// (cipherBlockFormat.c:157-171). When the map has no `"0"` key — e.g. a format-6 repository
/// created after key rotation — fall back to the current key id and then to the single key when
/// there is exactly one.
#[must_use]
pub fn info_cipher_spec_from_map(map: &CipherSpecMap) -> Option<CipherSpec> {
    if let Ok(cipher_spec) = cipher_spec_map_get(map, CIPHER_SPEC_MAP_ID_DEFAULT) {
        return Some(cipher_spec.clone());
    }

    if let Some(current) = cipher_spec_map_id_current(map) {
        if let Ok(cipher_spec) = cipher_spec_map_get(map, current) {
            return Some(cipher_spec.clone());
        }
    }

    if cipher_spec_map_size(map) == 1 {
        return Some(map.get_idx(0).cipher_spec.clone());
    }

    None
}

// ──── Save ─────────────────────────────────────────────────────────────

/// State for saving an info file, mirroring `InfoSave` (info.c:34-40).
///
/// The output is buffered in memory and the checksum is calculated incrementally from the same
/// canonical JSON representation the loader verifies.
#[derive(Debug)]
pub struct InfoSave {
    /// Written bytes so far.
    output: String,
    /// SHA-1 checksum accumulated from the values written so far.
    checksum: crate_crypto::hash::CryptoHash,
    /// The last section seen.
    section_last: Option<String>,
}

impl InfoSave {
    /// Create a save state with an empty output and a fresh checksum.
    ///
    /// # Panics
    /// Never: SHA-1 is always available.
    pub fn new() -> Self {
        let mut checksum =
            crate_crypto::hash::CryptoHash::new(HASH_TYPE_SHA1).expect("sha1 should be available");
        checksum.update(b"{");
        Self {
            output: String::new(),
            checksum,
            section_last: None,
        }
    }

    /// Check if the section should be saved, mirroring `infoSaveSection()` (info.c:345-361).
    ///
    /// The section must sort after the last section written (`section_last` is `None` when nothing
    /// has been written) and before `section_next` when the caller knows another section is coming.
    #[must_use]
    pub fn save_section(&self, section: &str, section_next: Option<&str>) -> bool {
        let after_last = self.section_last.as_ref().is_none_or(|last| {
            let last = String::from_bytes(last.bytes());
            last.compare(&String::from_bytes(section.as_bytes())) < 0
        });
        let before_next = section_next.is_none_or(|next| {
            String::from_bytes(next.as_bytes()).compare(&String::from_bytes(section.as_bytes())) > 0
        });

        after_last && before_next
    }

    /// Save a section header and a key/value pair, mirroring `infoSaveValue()` (info.c:364-416).
    ///
    /// `json_value` must be a JSON value (never an array — that would be confused with a section
    /// when the file is read back as INI).
    ///
    /// # Errors
    /// `FormatError` when the key or value contains a linefeed, which would split the single line
    /// the key/value is stored on and make the file unloadable.
    pub fn save_value(&mut self, section: &str, key: &str, json_value: &str) -> Result<()> {
        assert!(
            !json_value.is_empty(),
            "assertion 'strSize(jsonValue) != 0' failed"
        );
        assert!(
            !json_value.starts_with('['),
            "assertion 'strZ(jsonValue)[0] != [' failed"
        );

        // Each key/value in the ini file must be on a single line.
        info_check_linefeed(section, key, json_value)?;

        let section_bytes = section.as_bytes();
        let key_bytes = key.as_bytes();
        let value_bytes = json_value.as_bytes();
        let section_pg = String::from_bytes(section_bytes);
        let key_pg = String::from_bytes(key_bytes);

        // Save the section header when it is different from the last one.
        if self
            .section_last
            .as_ref()
            .is_none_or(|last| !last.eq(&section_pg))
        {
            if self.section_last.is_some() {
                self.checksum.update(b"},");
                self.output.cat_chr(b'\n');
            }

            self.checksum.update(b"\"");
            self.checksum.update(section_bytes);
            self.checksum.update(b"\":{");

            self.output.cat_chr(b'[');
            self.output.cat(&section_pg);
            self.output.cat_z(b"]\n");

            self.section_last = Some(String::from_bytes(section_bytes));
        } else {
            self.checksum.update(b",");
        }

        // Save the key/value. The key is fed as its JSON form plus a separator (info.c:74-81):
        // `"key":` — the C feeds jsonFromVar(VARSTR(key)) then INFO_CHECKSUM_KEY_VALUE_END_BUF.
        self.checksum.update(b"\"");
        self.checksum.update(key_bytes);
        self.checksum.update(b"\":");
        self.checksum.update(value_bytes);

        self.output.cat(&key_pg);
        self.output.cat_chr(b'=');
        self.output.cat_zn(value_bytes, value_bytes.len());
        self.output.cat_chr(b'\n');

        Ok(())
    }

    /// Finish the checksum and append the `[backrest]` checksum footer, mirroring the tail of
    /// `infoSave()` (info.c:522-531).
    ///
    /// Returns the complete written file.
    #[must_use]
    pub fn finish(mut self) -> String {
        self.checksum.update(b"}}");
        let checksum = encode_hex_sha1(&self.checksum.final_hash());

        self.output.cat_z(b"\n[backrest]\nbackrest-checksum=");
        self.output.cat(&to_json_quoted(&checksum));
        self.output.cat_chr(b'\n');

        self.output
    }
}

impl Default for InfoSave {
    fn default() -> Self {
        Self::new()
    }
}

/// Refuse a key or value containing a linefeed, mirroring the check upstream added to
/// `infoSaveValue()` (`info.c:388-391`).
///
/// Each key/value is stored on a single line, so a linefeed in either would split the line and
/// make the file unloadable. The key is rendered JSON-escaped in the message, exactly as upstream
/// formats it.
///
/// # Errors
/// `FormatError` `key/value contains a linefeed: section '<section>', key <key>` for a linefeed in
/// the key or the value.
pub fn info_check_linefeed(section: &str, key: &str, json_value: &str) -> Result<()> {
    let key_has_linefeed = key.bytes().any(|byte| byte == b'\n');
    let value_has_linefeed = json_value.bytes().any(|byte| byte == b'\n');

    if key_has_linefeed || value_has_linefeed {
        let key_json = json_from_var(Some(&var_new_str(&String::from_bytes(key.as_bytes()))));
        return Err(Error::throw(
            error_type("format"),
            format!(
                "key/value contains a linefeed: section '{}', key {}",
                section,
                key_json.log_text()
            ),
        ));
    }

    Ok(())
}

/// Check if the section should be saved.
///
/// See [`InfoSave::save_section`].
#[must_use]
pub fn info_save_section(
    info_save_data: &InfoSave,
    section: &str,
    section_next: Option<&str>,
) -> bool {
    info_save_data.save_section(section, section_next)
}

/// Save a JSON formatted value and update the checksum.
///
/// See [`InfoSave::save_value`].
///
/// # Errors
/// `FormatError` when the key or value contains a linefeed.
pub fn info_save_value(
    info_save_data: &mut InfoSave,
    section: &str,
    key: &str,
    json_value: &str,
) -> Result<()> {
    info_save_data.save_value(section, key, json_value)
}

/// Render the `[cipher]` section entries for a non-empty cipher map, mirroring the cipher block of
/// `infoSave()` (info.c:455-520).
///
/// The returned list always starts with `cipher-pass` and, when the map has a current id, ends with
/// `cipher-pass-current`. The rendering is shared by every info-like file that carries a `[cipher]`
/// section (info files and backup manifests) so the bytes cannot drift between them.
///
/// # Panics
/// When a key has no digest (a format-6 file cannot store a key no reader can derive), when the map
/// is empty, or when a pre-format-6 file stores more than one key.
#[must_use]
pub fn info_cipher_section_entries(
    format: u32,
    cipher_spec_map: &CipherSpecMap,
) -> Vec<(String, String)> {
    assert!(
        cipher_spec_map_size(cipher_spec_map) != 0,
        "the cipher section is only written for a non-empty map"
    );

    let cipher_pass_json: std::string::String =
        if format >= crate_format::format::REPOSITORY_FORMAT_6 {
            // Format >= 6 stores every key by id along with the digest it derives with.
            let mut json = JsonWrite::new();
            json.object_begin();

            for key_idx in 0..cipher_spec_map_size(cipher_spec_map) {
                let item = cipher_spec_map.get_idx(key_idx);

                // A key must have a digest to store. Release builds check this too (info.c:475).
                assert!(
                    item.cipher_spec.digest() != 0,
                    "cipher key must have a digest from format 6"
                );

                json.key_z(item.id.as_bytes()).object_begin();
                json.key_z(INFO_KEY_CIPHER_DIGEST)
                    .write_str(Some(&digest_name(item.cipher_spec.digest())));

                // A key that derives with SHA-1 is from format 5 and is stored as its text.
                // Format 6 keys are stored as base64 and decoded to the bytes they derive with
                // (info.c:486-489, upstream 528a84366a15).
                let key_value = if item.cipher_spec.digest() == HASH_TYPE_SHA1 {
                    item.cipher_spec.pass().to_vec()
                } else {
                    crate_types::encode_to_str(EncodingType::Base64, item.cipher_spec.pass())
                        .bytes()
                        .to_vec()
                };
                json.key_z(INFO_KEY_CIPHER_KEY).write_z(Some(&key_value));

                // Time the key was added, when recorded (upstream 545c05e2e651).
                if item.time != 0 {
                    json.key_z(INFO_KEY_CIPHER_TIME).write_int64(item.time);
                }

                json.object_end();
            }

            json.object_end();
            json.result().log_text()
        } else {
            // Else store only the key.
            assert!(
                cipher_spec_map_size(cipher_spec_map) == 1,
                "only one cipher key can be stored before format 6"
            );
            let item = cipher_spec_map.get_idx(0);
            assert!(
                item.cipher_spec.digest() == HASH_TYPE_SHA1,
                "cipher key must derive with sha1 before format 6"
            );

            json_from_var(Some(&var_new_str_z(item.cipher_spec.pass()))).log_text()
        };

    let mut entries = vec![(
        String::from_bytes(INFO_KEY_CIPHER_PASS),
        String::from_bytes(cipher_pass_json.as_bytes()),
    )];

    // Record the current key id, which only exists at format >= 6.
    if let Some(current) = cipher_spec_map_id_current(cipher_spec_map) {
        entries.push((
            String::from_bytes(INFO_KEY_CIPHER_PASS_CURRENT),
            json_from_var(Some(&var_new_str_z(current.as_bytes()))),
        ));
    }

    entries
}

/// Save the info object, mirroring `infoSave()` (info.c:419-536).
///
/// `callback` is invoked three times with `section_next` set to `"backrest"`, `"cipher"` and `None`
/// — the same contract as upstream `InfoSaveCallback`. Sections it writes between those points are
/// ordered by [`info_save_section`]. A typical callback either writes nothing for the first two
/// calls and everything for the last, or writes the sections that sort before `"cipher"` when
/// `section_next` is `"cipher"`.
///
/// Returns the complete written file bytes.
///
/// # Errors
/// `FormatError` when a written key or value contains a linefeed (propagated from the callback).
pub fn info_save(
    info: &Info,
    callback: &mut dyn FnMut(&mut InfoSave, Option<&str>) -> Result<()>,
) -> Result<String> {
    let mut info_save_data = InfoSave::new();

    // Add version and format.
    callback(&mut info_save_data, Some("backrest"))?;
    info_save_value(
        &mut info_save_data,
        "backrest",
        "backrest-format",
        &json_from_var(Some(&var_new_uint(info.format))).log_text(),
    )?;
    info_save_value(
        &mut info_save_data,
        "backrest",
        "backrest-version",
        &json_from_var(Some(&var_new_str_z(info.backrest_version.bytes()))).log_text(),
    )?;

    // Add cipher keys if defined.
    let cipher_spec_map = &info.cipher_spec_map;
    if cipher_spec_map_size(cipher_spec_map) != 0 {
        callback(&mut info_save_data, Some("cipher"))?;

        for (key, value) in info_cipher_section_entries(info.format, cipher_spec_map) {
            info_save_value(
                &mut info_save_data,
                "cipher",
                &key.log_text(),
                &value.log_text(),
            )?;
        }
    }

    // Flush out any additional sections.
    callback(&mut info_save_data, None)?;

    // Add checksum (this must be set after all other values or it will not be valid).
    Ok(info_save_data.finish())
}

/// The canonical name of a hash type StringId.
#[must_use]
fn digest_name(digest: u64) -> String {
    match digest {
        HASH_TYPE_SHA1 => String::from_bytes(b"sha1"),
        HASH_TYPE_SHA256 => String::from_bytes(b"sha256"),
        crate_crypto::hash::HASH_TYPE_MD5 => String::from_bytes(b"md5"),
        _ => String::from_bytes(format!("{digest:?}").as_bytes()),
    }
}

/// Hex encode a checksum, mirroring `strNewEncode(encodingHex, ...)` (info.c:300-301).
#[must_use]
fn encode_hex_sha1(digest: &[u8]) -> String {
    let mut result = String::new();
    for byte in digest {
        result.cat_chr(if byte >> 4 < 10 {
            b'0' + (byte >> 4)
        } else {
            b'a' + (byte >> 4) - 10
        });
        result.cat_chr(if byte & 0x0f < 10 {
            b'0' + (byte & 0x0f)
        } else {
            b'a' + (byte & 0x0f) - 10
        });
    }
    result
}

// ──── Helpers ──────────────────────────────────────────────────────────

/// Load info file(s) and throw an error for each attempt if none are successful, mirroring
/// `infoLoad()` (info.c:682-751).
///
/// `callback` is invoked with `try` starting at 0. It returns `Ok(true)` when a load succeeded,
/// `Ok(false)` when there are no more loads to try, or `Err` to record a failed attempt.
///
/// The error type of the first failure is preserved; a `FileMissingError` first failure is
/// replaced by the type of a later failure, and two different later failures collapse to a generic
/// `FileOpenError`.
///
/// # Errors
/// The aggregated load error when no attempt succeeded.
pub fn info_load(error_message: &str, callback: &mut dyn FnMut(u32) -> Result<bool>) -> Result<()> {
    let mut try_count = 0;
    let mut done = false; // Are all files tried?
    let mut loaded = false; // Was a file loaded?
    let mut load_error_type: Option<crate_error::ErrorTypeDef> = None;
    let mut load_error_message = std::string::String::new();

    while !done {
        match callback(try_count) {
            Ok(result) => {
                loaded = result;
                done = true;

                assert!(
                    loaded || try_count > 0,
                    "assertion 'loaded || try > 0' failed"
                );
            }
            Err(err) => {
                // Set error type if none has been set.
                if load_error_type.is_none() {
                    load_error_type = Some(err.error_type());
                    load_error_message = format!("{error_message}:");
                }
                // Else if the error type is different.
                else if load_error_type != Some(err.error_type()) {
                    let current = load_error_type.unwrap();

                    // Set type that is not file missing (which is likely the most common error).
                    if current == error_type("file-missing") {
                        load_error_type = Some(err.error_type());
                    }
                    // Else set a generic error.
                    else if err.error_type() != error_type("file-missing") {
                        load_error_type = Some(error_type("file-open"));
                    }
                }

                // Append the new error.
                load_error_message.push_str(&format!(
                    "\n{}: {}",
                    err.error_type().ident,
                    err.message()
                ));

                // Try again.
                try_count += 1;
            }
        }
    }

    // Error when no file was loaded.
    if !loaded {
        let load_error_type = load_error_type.unwrap_or_else(|| error_type("file-open"));
        return Err(Error::throw(load_error_type, load_error_message));
    }

    Ok(())
}
