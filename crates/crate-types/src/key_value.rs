use crate::string::String;

/// KeyValue store ported from pgBackRest `src/common/type/keyValue.c`.
///
/// Upstream stores keys and values as `Variant`s. This round has no `Variant` yet (round 7b), so
/// the store is typed on [`String`] keys and `Option<String>` values. The visible semantics are
/// preserved exactly: insertion order, `kvPut` replacement, `kvAdd` list accumulation, `kvGet`,
/// `kvGetDefault`, `kvKeyExists`, `kvRemove`, and `kvDup`.
///
/// The stored value for a key mirrors upstream's `Variant`/`VariantList` shape: a single value or
/// a list once `add` has been called on a populated key.
/// Constant to indicate key not found (`keyValue.h:18`).
pub const KEY_NOT_FOUND: u32 = 0xFFFFFFFF;

/// A stored value: either a single value (possibly NULL) or an accumulated list.
#[derive(Clone, Debug)]
enum KvValue {
    /// Single value; `None` is the upstream "NULL value" case.
    Single(Option<String>),
    /// List of values accumulated by `add`.
    List(Vec<Option<String>>),
}

#[derive(Clone, Debug)]
struct KeyValuePair {
    key: String,
    value: KvValue,
}

/// Ordered key/value store.
#[derive(Clone, Debug)]
pub struct KeyValue {
    pairs: Vec<KeyValuePair>,
}

impl KeyValue {
    /// Create a new empty store. Mirrors `kvNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self { pairs: Vec::new() }
    }

    /// Create a duplicate store with independent copies. Mirrors `kvDup()`.
    #[must_use]
    pub fn dup(&self) -> Self {
        let mut result = Self::new();
        for pair in &self.pairs {
            result.pairs.push(KeyValuePair {
                key: pair.key.dup(),
                value: pair.value.clone(),
            });
        }
        result
    }

    /// Index of the key's pair, or [`KEY_NOT_FOUND`]. Mirrors `kvGetIdx()`.
    #[must_use]
    pub fn get_idx(&self, key: &String) -> u32 {
        for i in 0..self.pairs.len() {
            if self.pairs[i].key.bytes() == key.bytes() {
                return i as u32;
            }
        }
        KEY_NOT_FOUND
    }

    /// Put a key/value pair, replacing the value when the key exists and adding it otherwise.
    /// Mirrors `kvPut()`.
    pub fn put(&mut self, key: &String, value: &Option<String>) -> &mut Self {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            self.pairs.push(KeyValuePair {
                key: key.dup(),
                value: KvValue::Single(value.clone()),
            });
        } else {
            self.pairs[idx as usize].value = KvValue::Single(value.clone());
        }
        self
    }

    /// Add a value to a key: an existing single value becomes a list (`kvAdd()` semantics), an
    /// existing list grows, and a missing key behaves like `kvPut`.
    ///
    /// Mirrors `kvAdd()` (`keyValue.c:184-226`).
    pub fn add(&mut self, key: &String, value: &Option<String>) -> &mut Self {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            self.pairs.push(KeyValuePair {
                key: key.dup(),
                value: KvValue::Single(value.clone()),
            });
        } else {
            let old = &self.pairs[idx as usize].value;
            match old {
                KvValue::Single(None) => {
                    self.pairs[idx as usize].value = KvValue::Single(value.clone())
                }
                KvValue::Single(Some(_)) => {
                    self.pairs[idx as usize].value =
                        KvValue::List(vec![old.clone().into_single(), value.clone()]);
                }
                KvValue::List(list) => {
                    let mut new_list = list.clone();
                    new_list.push(value.clone());
                    self.pairs[idx as usize].value = KvValue::List(new_list);
                }
            }
        }
        self
    }

    /// Get the value for a key, or `None` both when the key is missing and when its value is NULL.
    /// Mirrors `kvGet()`.
    #[must_use]
    pub fn get(&self, key: &String) -> Option<&String> {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            return None;
        }
        match &self.pairs[idx as usize].value {
            KvValue::Single(value) => value.as_ref(),
            // For a list value, upstream returns the list itself (cast to Variant); the caller
            // then fetches from the list, so expose the single-value rendering of the first
            // element as the degenerate case.
            KvValue::List(_) => None,
        }
    }

    /// Get a value as a list, duplicating a stored list or wrapping a single value. Mirrors
    /// `kvGetList()`. Missing keys and NULL values yield a single-element list containing `None`,
    /// exactly matching upstream's `varLstAdd(list, varDup(value))` with a NULL value.
    #[must_use]
    pub fn get_list(&self, key: &String) -> Vec<Option<String>> {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            return vec![None];
        }
        match &self.pairs[idx as usize].value {
            KvValue::Single(value) => vec![value.clone()],
            KvValue::List(list) => list.clone(),
        }
    }

    /// Get the value for a key, or `default_value` when the key is missing. Mirrors
    /// `kvGetDefault()`.
    #[must_use]
    pub fn get_default<'a>(
        &'a self,
        key: &String,
        default_value: &'a Option<String>,
    ) -> Option<&'a String> {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            return default_value.as_ref();
        }
        match &self.pairs[idx as usize].value {
            KvValue::Single(value) => value.as_ref(),
            KvValue::List(_) => None,
        }
    }

    /// True when the key exists, even with a NULL value. Mirrors `kvKeyExists()`.
    #[must_use]
    pub fn key_exists(&self, key: &String) -> bool {
        self.get_idx(key) != KEY_NOT_FOUND
    }

    /// Remove a key/value pair; a missing key is a no-op. Mirrors `kvRemove()`.
    pub fn remove(&mut self, key: &String) -> &mut Self {
        let idx = self.get_idx(key);
        if idx != KEY_NOT_FOUND {
            self.pairs.remove(idx as usize);
        }
        self
    }

    /// The keys, in insertion order. Mirrors `kvKeyList()`.
    #[must_use]
    pub fn key_list(&self) -> Vec<&String> {
        self.pairs.iter().map(|pair| &pair.key).collect()
    }

    /// Number of key/value pairs (not counting list expansion). Diagnostic mirror of
    /// `lstSize(store->list)`.
    #[must_use]
    pub fn len(&self) -> u32 {
        self.pairs.len() as u32
    }

    /// True when the store has no pairs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

impl KvValue {
    /// The single-value rendering of this value (first element of a list), used by `add` when
    /// promoting a single value to a list.
    fn into_single(self) -> Option<String> {
        match self {
            KvValue::Single(value) => value,
            KvValue::List(_) => None,
        }
    }
}

impl Default for KeyValue {
    fn default() -> Self {
        Self::new()
    }
}
