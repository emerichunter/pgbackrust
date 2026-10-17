use crate::string::String;
use crate::variant::Variant;

/// KeyValue store ported from pgBackRest `src/common/type/keyValue.c`.
///
/// Keys are [`String`]s; values are [`Option<Variant>`] (None = upstream's NULL Variant pointer).
/// The visible semantics match upstream: insertion order, `kvPut` replacement, `kvAdd` list
/// accumulation, `kvGet`, `kvGetDefault`, `kvKeyExists`, `kvRemove`, and `kvDup`.
///
/// JSON support requires `put_var`/`get_var` for storing non-string Variant values.
/// Constant to indicate key not found (`keyValue.h:18`).
pub const KEY_NOT_FOUND: u32 = 0xFFFFFFFF;

/// A stored value: either a single value (possibly NULL) or an accumulated list.
#[derive(Clone, Debug)]
enum KvValue {
    /// Single value; `None` is the upstream "NULL value" case.
    Single(Option<Variant>),
    /// List of values accumulated by `add`.
    List(Vec<Option<Variant>>),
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
    /// Mirrors `kvPut()`. Wraps the string in a `Variant::String`.
    pub fn put(&mut self, key: &String, value: &Option<String>) -> &mut Self {
        let var = value.as_ref().map(|s| Variant::String(s.dup()));
        self.put_var(key, &var)
    }

    /// Add a value to a key: an existing single value becomes a list (`kvAdd()` semantics), an
    /// existing list grows, and a missing key behaves like `kvPut`.
    ///
    /// Mirrors `kvAdd()` (`keyValue.c:184-226`). Wraps the string in a `Variant::String`.
    pub fn add(&mut self, key: &String, value: &Option<String>) -> &mut Self {
        let var = value.as_ref().map(|s| Variant::String(s.dup()));
        self.add_var(key, &var)
    }

    /// Get the value for a key, or `None` both when the key is missing and when its value is NULL
    /// or not a string. Mirrors `kvGet()`.
    #[must_use]
    pub fn get(&self, key: &String) -> Option<&String> {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            return None;
        }
        match &self.pairs[idx as usize].value {
            KvValue::Single(value) => value.as_ref().and_then(|v| {
                if let Variant::String(s) = v {
                    Some(s)
                } else {
                    None
                }
            }),
            KvValue::List(_) => None,
        }
    }

    /// Get a value as a list, duplicating a stored list or wrapping a single value. Mirrors
    /// `kvGetList()`. Missing keys and NULL values yield a single-element list containing `None`.
    /// String values are returned as-is; other Variant types are converted via `var_str_force`.
    #[must_use]
    pub fn get_list(&self, key: &String) -> Vec<Option<String>> {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            return vec![None];
        }
        match &self.pairs[idx as usize].value {
            KvValue::Single(value) => {
                vec![value.as_ref().map(|v| {
                    if let Variant::String(s) = v {
                        s.dup()
                    } else {
                        // Should not happen for JSON; convert for safety
                        crate::variant::var_str_force(v)
                    }
                })]
            }
            KvValue::List(list) => list
                .iter()
                .map(|v| {
                    v.as_ref().map(|v| {
                        if let Variant::String(s) = v {
                            s.dup()
                        } else {
                            crate::variant::var_str_force(v)
                        }
                    })
                })
                .collect(),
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
            KvValue::Single(value) => value.as_ref().and_then(|v| {
                if let Variant::String(s) = v {
                    Some(s)
                } else {
                    None
                }
            }),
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

    /// Put a key/Variant pair, replacing the value when the key exists and adding it otherwise.
    /// This is the variant-level `kvPut()` used by JSON and other Variant-aware consumers.
    pub fn put_var(&mut self, key: &String, value: &Option<Variant>) -> &mut Self {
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

    /// Add a Variant value to a key (kvAdd semantics). When the key already has a single
    /// non-null value, it promotes to a list.
    pub fn add_var(&mut self, key: &String, value: &Option<Variant>) -> &mut Self {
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
                    self.pairs[idx as usize].value = KvValue::Single(value.clone());
                }
                KvValue::Single(Some(_)) => {
                    let old_val = match old {
                        KvValue::Single(v) => v.clone(),
                        _ => unreachable!(),
                    };
                    self.pairs[idx as usize].value = KvValue::List(vec![old_val, value.clone()]);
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

    /// Get the Variant value for a key. Returns `None` when the key is missing.
    /// Returns `Some(None)` when the value is null.
    /// Returns `Some(Some(&Variant))` for a non-null value.
    #[must_use]
    pub fn get_var(&self, key: &String) -> Option<Option<&Variant>> {
        let idx = self.get_idx(key);
        if idx == KEY_NOT_FOUND {
            return None;
        }
        match &self.pairs[idx as usize].value {
            KvValue::Single(value) => Some(value.as_ref()),
            KvValue::List(list) => {
                if list.is_empty() {
                    Some(None)
                } else {
                    Some(list[0].as_ref())
                }
            }
        }
    }
}

impl KvValue {
    /// The single-value rendering of this value (first element of a list), used by `add` when
    /// promoting a single value to a list.
    #[allow(dead_code)]
    fn into_single(self) -> Option<Variant> {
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
