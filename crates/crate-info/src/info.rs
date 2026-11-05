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
    CIPHER_SPEC_MAP_ID_DEFAULT, CipherSpecMap, cipher_spec_map_add, cipher_spec_map_dup,
    cipher_spec_map_get, cipher_spec_map_id_current, cipher_spec_map_id_current_set,
    cipher_spec_map_new, cipher_spec_map_size,
};
use crate_format::format::{PROJECT_VERSION, REPOSITORY_FORMAT_MAX, REPOSITORY_FORMAT_MIN};
use crate_types::json::{JsonWrite, json_from_var};
use crate_types::variant::{var_new_int64, var_new_str_z, var_new_uint};
use crate_types::{EncodingType, String, decode_to_bin};

use super::{InfoSection, parse_info_bytes, to_json_quoted};

/// `[cipher]` section name.
pub const INFO_SECTION_CIPHER: &[u8] = b"cipher";
/// `cipher-pass` key — the map of cipher keys for dependent files.
pub const INFO_KEY_CIPHER_PASS: &[u8] = b"cipher-pass";
/// `cipher-pass-current` key — the id of the key new files are encrypted with.
pub const INFO_KEY_CIPHER_PASS_CURRENT: &[u8] = b"cipher-pass-current";
/// `cipher-pass-rotate` key — time of the last key rotation.
pub const INFO_KEY_CIPHER_PASS_ROTATE: &[u8] = b"cipher-pass-rotate";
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
    /// Time of the last cipher key rotation, zero when none.
    pub cipher_rotate_time: i64,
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
        cipher_rotate_time: 0,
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
        cipher_rotate_time: 0,
        cipher_spec_none: None,
    };

    // A file with no cipher section has no encrypted dependent files.
    let (cipher_map, cipher_rotate_time) =
        info_cipher_spec_map_from_sections(&sections, format, cipher_spec.cipher_type())?;
    info.cipher_rotate_time = cipher_rotate_time;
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
pub fn info_cipher_spec_add(info: &mut Info, id: &str, cipher_spec: &CipherSpec) {
    assert!(
        cipher_spec.cipher_type() != CIPHER_TYPE_NONE,
        "assertion 'cipherSpecType(cipherSpec) != cipherTypeNone' failed"
    );
    assert!(
        cipher_spec.digest() != 0,
        "assertion 'cipherSpecDigest(cipherSpec) != 0' failed"
    );

    let mut cipher_spec_map = cipher_spec_map_dup(&info.cipher_spec_map);
    cipher_spec_map_add(&mut cipher_spec_map, id, cipher_spec);

    info.cipher_spec_none = None;
    info.cipher_spec_map = cipher_spec_map;
}

/// Time of the last cipher key rotation, zero when none (info.h:90-95).
#[must_use]
pub const fn info_cipher_rotate_time(info: &Info) -> i64 {
    info.cipher_rotate_time
}

/// Set the time of the last cipher key rotation, mirroring `infoCipherRotateTimeSet()`
/// (info.c:629-643).
pub fn info_cipher_rotate_time_set(info: &mut Info, cipher_rotate_time: i64) {
    assert!(
        cipher_rotate_time > 0,
        "assertion 'cipherRotateTime > 0' failed"
    );
    info.cipher_rotate_time = cipher_rotate_time;
}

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
/// Returns the map and the time of the last key rotation (zero when none).
///
/// # Errors
/// FormatError when a format-6 key cannot be decoded.
pub fn info_cipher_spec_map_from_sections(
    sections: &[InfoSection],
    format: u32,
    cipher_type: u64,
) -> Result<(CipherSpecMap, i64)> {
    let mut cipher_spec_map = cipher_spec_map_new();

    let mut cipher_pass: Option<&String> = None;
    let mut cipher_pass_current: Option<String> = None;
    let mut cipher_pass_rotate: i64 = 0;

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
            } else if key.bytes() == INFO_KEY_CIPHER_PASS_ROTATE {
                let mut reader = crate_types::json::JsonRead::new(value);
                cipher_pass_rotate = reader.read_int64();
            }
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

                cipher_spec_map_add(&mut cipher_spec_map, &id.log_text(), &cipher_spec);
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

    Ok((cipher_spec_map, cipher_pass_rotate))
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
            String::from_bytes(section.as_bytes()).compare(&String::from_bytes(next.as_bytes())) > 0
        });

        after_last && before_next
    }

    /// Save a section header and a key/value pair, mirroring `infoSaveValue()` (info.c:364-416).
    ///
    /// `json_value` must be a JSON value (never an array — that would be confused with a section
    /// when the file is read back as INI).
    pub fn save_value(&mut self, section: &str, key: &str, json_value: &str) {
        assert!(
            !json_value.is_empty(),
            "assertion 'strSize(jsonValue) != 0' failed"
        );
        assert!(
            !json_value.starts_with('['),
            "assertion 'strZ(jsonValue)[0] != [' failed"
        );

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
pub fn info_save_value(info_save_data: &mut InfoSave, section: &str, key: &str, json_value: &str) {
    info_save_data.save_value(section, key, json_value);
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
#[must_use]
pub fn info_save(info: &Info, callback: &mut dyn FnMut(&mut InfoSave, Option<&str>)) -> String {
    let mut info_save_data = InfoSave::new();

    // Add version and format.
    callback(&mut info_save_data, Some("backrest"));
    info_save_value(
        &mut info_save_data,
        "backrest",
        "backrest-format",
        &json_from_var(Some(&var_new_uint(info.format))).log_text(),
    );
    info_save_value(
        &mut info_save_data,
        "backrest",
        "backrest-version",
        &json_from_var(Some(&var_new_str_z(info.backrest_version.bytes()))).log_text(),
    );

    // Add cipher keys if defined.
    let cipher_spec_map = &info.cipher_spec_map;
    if cipher_spec_map_size(cipher_spec_map) != 0 {
        callback(&mut info_save_data, Some("cipher"));

        let cipher_pass_json: std::string::String =
            if info.format >= crate_format::format::REPOSITORY_FORMAT_6 {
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
                let cipher_spec = info_cipher_spec(info).expect("cipher key must be present");
                assert!(
                    cipher_spec.digest() == HASH_TYPE_SHA1,
                    "cipher key must derive with sha1 before format 6"
                );

                json_from_var(Some(&var_new_str_z(cipher_spec.pass()))).log_text()
            };

        info_save_value(
            &mut info_save_data,
            "cipher",
            "cipher-pass",
            &cipher_pass_json,
        );

        // Record the current key id, which only exists at format >= 6.
        if let Some(current) = cipher_spec_map_id_current(cipher_spec_map) {
            info_save_value(
                &mut info_save_data,
                "cipher",
                "cipher-pass-current",
                &json_from_var(Some(&var_new_str_z(current.as_bytes()))).log_text(),
            );
        }

        // Record the time of the last key rotation.
        if info.cipher_rotate_time != 0 {
            info_save_value(
                &mut info_save_data,
                "cipher",
                "cipher-pass-rotate",
                &json_from_var(Some(&var_new_int64(info.cipher_rotate_time))).log_text(),
            );
        }
    }

    // Flush out any additional sections.
    callback(&mut info_save_data, None);

    // Add checksum (this must be set after all other values or it will not be valid).
    info_save_data.finish()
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
                load_error_message.push_str(&format!("\n{}: {}", err.name(), err.message()));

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
