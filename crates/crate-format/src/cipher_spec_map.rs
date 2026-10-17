//! Cipher Spec Map — port of `src/common/format/cipherSpecMap.c` and `.h`.
//!
//! The keys used to encrypt a repository, stored by id. A file identifies its key by id, either
//! in the header or by where the file is stored. The meaning of an id is set by the caller:
//! `archive.info` numbers its keys and `backup.info` uses the backup set label.
//!
//! One key is current and new files are encrypted with it. Adding a key makes it current,
//! except for the key stored under [`CIPHER_SPEC_MAP_ID_DEFAULT`].
//!
//! # Pack serialization
//!
//! ```text
//! u32 count
//! for each key:
//!     str id
//!     pack cipherSpec
//! str idCurrent | null
//! ```

use crate_crypto::CipherSpec;
use crate_error::{Error, Result, error_type_by_name};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use std::default::Default;

/// Id for the key required by a file that contains no key id. In `archive.info` this is the key
/// preserved by migration, which is what files written before key ids existed were encrypted with.
pub const CIPHER_SPEC_MAP_ID_DEFAULT: &str = "0";

/// One key entry in the map.
#[derive(Clone, Debug)]
pub struct CipherSpecMapItem {
    /// Id associated with the key.
    pub id: String,
    /// Key and the digest it derives with.
    pub cipher_spec: CipherSpec,
}

/// A map of key ids to [`CipherSpec`]s.
#[derive(Clone, Debug)]
pub struct CipherSpecMap {
    /// Keys sorted by id.
    list: Vec<CipherSpecMapItem>,
    /// Current key id, or `None` when the map has only the default key.
    id_current: Option<String>,
}

impl CipherSpecMap {
    /// Create an empty map, mirroring `cipherSpecMapNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            list: Vec::new(),
            id_current: None,
        }
    }

    /// Number of keys in the map, mirroring `cipherSpecMapSize()`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// True when the map has no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Key by index, mirroring `cipherSpecMapGetIdx()`.
    ///
    /// # Panics
    /// When `idx` is out of range.
    #[must_use]
    pub fn get_idx(&self, idx: usize) -> &CipherSpecMapItem {
        &self.list[idx]
    }

    /// Key by id, mirroring `cipherSpecMapGet()`.
    ///
    /// # Errors
    /// - `CryptoError` when the id is not found.
    pub fn get(&self, id: &str) -> Result<&CipherSpec> {
        let error_type = error_type_by_name("crypto").expect("crypto error type is registered");

        for item in &self.list {
            if item.id == id {
                return Ok(&item.cipher_spec);
            }
        }

        Err(Error::throw(
            error_type,
            format!("unable to find cipher key '{id}'"),
        ))
    }

    /// Current key id, mirroring `cipherSpecMapIdCurrent()`.
    ///
    /// Returns `None` when the map has only the default key with no id.
    #[must_use]
    pub fn id_current(&self) -> Option<&str> {
        self.id_current.as_deref()
    }

    /// Set the current key id, mirroring `cipherSpecMapIdCurrentSet()`.
    ///
    /// The id must already be in the map.
    ///
    /// # Panics
    /// When `id` is not in the map.
    pub fn set_id_current(&mut self, id: &str) {
        for item in &self.list {
            if item.id == id {
                self.id_current = Some(item.id.clone());
                return;
            }
        }

        panic!("cipher_spec_map_id_current_set: id not found in map");
    }

    /// Add a key, mirroring `cipherSpecMapAdd()`.
    ///
    /// Makes the key current, except for a key stored under [`CIPHER_SPEC_MAP_ID_DEFAULT`]. The
    /// id must be unique.
    ///
    /// # Panics
    /// When `id` is empty or already present.
    pub fn add(&mut self, id: &str, cipher_spec: &CipherSpec) {
        assert!(!id.is_empty(), "assertion '!strEmpty(id)' failed");
        assert!(
            !self.has_id(id),
            "assertion 'lstFind(this->pub.list, &id) == NULL' failed"
        );

        let item = CipherSpecMapItem {
            id: id.to_string(),
            cipher_spec: cipher_spec.clone(),
        };

        self.list.push(item);
        self.list.sort_by(|a, b| a.id.cmp(&b.id));

        if id != CIPHER_SPEC_MAP_ID_DEFAULT {
            self.id_current = Some(id.to_string());
        }
    }

    fn has_id(&self, id: &str) -> bool {
        self.list.iter().any(|item| item.id == id)
    }
}

/// Create an empty map, mirroring `cipherSpecMapNew()`.
#[must_use]
pub fn cipher_spec_map_new() -> CipherSpecMap {
    CipherSpecMap::new()
}

/// Create a map from a pack, mirroring `cipherSpecMapNewPack()`.
///
/// # Errors
/// Propagates pack read errors.
pub fn cipher_spec_map_new_pack(reader: &mut PackRead<'_>) -> Result<CipherSpecMap> {
    let total = reader.read_u32(ReadParam::Default)?;
    let mut map = CipherSpecMap::new();

    for _ in 0..total {
        let id_bytes = reader.read_str(IdParam::Default)?;
        let id_bytes_default = id_bytes.unwrap_or_default();
        let id = String::from_utf8_lossy(&id_bytes_default);
        let cipher_spec = CipherSpec::from_pack(reader)?;

        let item = CipherSpecMapItem {
            id: id.to_string(),
            cipher_spec,
        };

        map.list.push(item);
    }

    map.list.sort_by(|a, b| a.id.cmp(&b.id));

    let id_current_bytes = reader.read_str(IdParam::Default)?;
    let id_current = id_current_bytes
        .as_ref()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .filter(|s| !s.is_empty());

    assert!(
        id_current.is_none() || id_current.as_ref().unwrap() != CIPHER_SPEC_MAP_ID_DEFAULT,
        "the key with no id is never current",
    );

    map.id_current = id_current;

    Ok(map)
}

/// Number of keys in the map, mirroring `cipherSpecMapSize()`.
#[must_use]
pub fn cipher_spec_map_size(map: &CipherSpecMap) -> usize {
    map.len()
}

/// Key by index, mirroring `cipherSpecMapGetIdx()`.
///
/// # Panics
/// When `idx` is out of range.
#[must_use]
pub fn cipher_spec_map_get_idx(map: &CipherSpecMap, idx: usize) -> &CipherSpecMapItem {
    map.get_idx(idx)
}

/// Key by id, mirroring `cipherSpecMapGet()`.
///
/// # Errors
/// - `CryptoError` when the id is not found.
pub fn cipher_spec_map_get<'a>(map: &'a CipherSpecMap, id: &str) -> Result<&'a CipherSpec> {
    map.get(id)
}

/// Current key id, mirroring `cipherSpecMapIdCurrent()`.
///
/// Returns `None` when the map has only the default key with no id.
#[must_use]
pub fn cipher_spec_map_id_current(map: &CipherSpecMap) -> Option<&str> {
    map.id_current()
}

/// Set the current key id, mirroring `cipherSpecMapIdCurrentSet()`.
///
/// The id must already be in the map.
///
/// # Panics
/// When `id` is not in the map.
pub fn cipher_spec_map_id_current_set(map: &mut CipherSpecMap, id: &str) {
    map.set_id_current(id);
}

/// Add a key and make it current, except for a key stored under [`CIPHER_SPEC_MAP_ID_DEFAULT`].
///
/// The id must be unique.
///
/// # Panics
/// When `id` is empty or already present.
pub fn cipher_spec_map_add(map: &mut CipherSpecMap, id: &str, cipher_spec: &CipherSpec) {
    map.add(id, cipher_spec);
}

/// Duplicate the map, mirroring `cipherSpecMapDup()`.
#[must_use]
pub fn cipher_spec_map_dup(map: &CipherSpecMap) -> CipherSpecMap {
    let mut result = CipherSpecMap::new();

    for item in &map.list {
        result.add(&item.id, &item.cipher_spec);
    }

    if let Some(id_current) = map.id_current() {
        result.set_id_current(id_current);
    }

    result
}

/// Write the map into a pack writer, mirroring `cipherSpecMapPack()`.
///
/// # Errors
/// Propagates pack write errors.
pub fn cipher_spec_map_pack(writer: &mut PackWrite<'_>, map: &CipherSpecMap) -> Result<()> {
    writer.write_u32(map.len() as u32, WriteParam::Default)?;

    for item in &map.list {
        writer.write_str(Some(item.id.as_bytes()), WriteParam::Default)?;
        item.cipher_spec.pack(writer)?;
    }

    let current_id = map.id_current();
    writer.write_str(current_id.map(|s| s.as_bytes()), WriteParam::Default)?;

    Ok(())
}

/// Log the map as `{ids: [id1, id2, ...]}`, mirroring `cipherSpecMapToLog()`.
///
/// Only the ids are logged, never the keys themselves.
pub fn cipher_spec_map_to_log(map: &CipherSpecMap) -> String {
    let mut result = String::from("{ids: [");

    for idx in 0..map.len() {
        if idx != 0 {
            result.push_str(", ");
        }

        result.push_str(&map.get_idx(idx).id);
    }

    result.push(']');
    result.push('}');

    result
}

impl Default for CipherSpecMap {
    fn default() -> Self {
        Self::new()
    }
}
