use crate::list::{List, SortOrder, comparator_str};
use crate::string::String;

const LIST_NOT_FOUND: u32 = crate::list::LIST_NOT_FOUND;

/// StringList ported from pgBackRest `src/common/type/stringList.c`.
///
/// A [`List`] of [`String`] with the upstream insert-order, existence check, join, and sort
/// semantics. Items are stored by value; `add`/`insert` / `from_split` copy their input like the
/// upstream `strDup()` in the list's mem context.
#[derive(Debug)]
pub struct StringList {
    items: List<String>,
}

impl StringList {
    /// Create an empty list. Mirrors `strLstNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self { items: List::new() }
    }

    /// Split `source` on *every* occurrence of `delimiter`, keeping empty segments.
    ///
    /// Mirrors `strLstNewSplitZ()` (`stringList.c:34-76`). An empty source yields a single empty
    /// string.
    #[must_use]
    pub fn from_split(source: &String, delimiter: &[u8]) -> Self {
        let mut result = Self::new();
        let bytes = source.bytes();
        let mut base: usize = 0;

        loop {
            let mut match_idx: Option<usize> = None;
            if !delimiter.is_empty() {
                for i in base..bytes.len() {
                    let mut found = true;
                    for j in 0..delimiter.len() {
                        if i + j >= bytes.len() || bytes[i + j] != delimiter[j] {
                            found = false;
                            break;
                        }
                    }
                    if found {
                        match_idx = Some(i);
                        break;
                    }
                }
            }

            match match_idx {
                Some(m) => {
                    result.items.add(&String::from_bytes(&bytes[base..m]));
                    base = m + delimiter.len();
                }
                None => {
                    result.items.add(&String::from_bytes(&bytes[base..]));
                    break;
                }
            }
        }

        result
    }

    /// Number of items. Mirrors `strLstSize()`.
    #[must_use]
    pub fn size(&self) -> u32 {
        self.items.size()
    }

    /// True when the list has no items. Mirrors `strLstEmpty()`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Get the string at `idx`. Mirrors `strLstGet()`.
    #[must_use]
    pub fn get(&self, idx: u32) -> &String {
        self.items.get(idx)
    }

    /// Append a copy of `s`. Mirrors `strLstAdd()` (which `strDup`s the string).
    pub fn add(&mut self, s: &String) -> &String {
        self.items.add(s)
    }

    /// Append a copy of raw bytes. Mirrors `strLstAddZ()`.
    pub fn add_z(&mut self, bytes: &[u8]) -> &String {
        self.items.add(&String::from_bytes(bytes))
    }

    /// Insert a copy of `s` at `idx`. Mirrors `strLstInsert()`.
    ///
    /// # Panics
    /// If `idx > size`.
    pub fn insert(&mut self, idx: u32, s: &String) -> &String {
        self.items.insert(idx, s)
    }

    /// Append if missing, otherwise no-op. Mirrors `strLstAddIfMissing()` (comparator-based, so
    /// relies on byte equality).
    pub fn add_if_missing(&mut self, s: &String) -> &String {
        if self.find_idx(s) == LIST_NOT_FOUND {
            self.items.add(s)
        } else {
            self.get(self.find_idx(s))
        }
    }

    /// Index of the first item equal to `s`, or [`LIST_NOT_FOUND`]. Mirrors `strLstFindIdx()`
    /// with `required = false`.
    #[must_use]
    pub fn find_idx(&self, s: &String) -> u32 {
        self.items.find_idx(s, comparator_str)
    }

    /// Index of the first item equal to `s`.
    ///
    /// Mirrors `strLstFindIdx()` with `required = true`, which throws `AssertError` when missing.
    ///
    /// # Panics
    /// If `s` is not in the list, matching the upstream error message.
    #[must_use]
    pub fn find_idx_required(&self, s: &String) -> u32 {
        let result = self.find_idx(s);
        assert!(
            result != LIST_NOT_FOUND,
            "unable to find '{}' in string list",
            s.log_text()
        );
        result
    }

    /// True when an item equal to `s` exists. Mirrors `strLstExists()`.
    #[must_use]
    pub fn exists(&self, s: &String) -> bool {
        self.items.exists(s, comparator_str)
    }

    /// Join the items with `separator`. Mirrors `strLstJoin()`.
    #[must_use]
    pub fn join(&self, separator: &[u8]) -> String {
        let mut result = String::new();
        for i in 0..self.size() {
            if i != 0 {
                result.cat_z(separator);
            }
            result.cat(self.get(i));
        }
        result
    }

    /// Join the items with `separator`, quoting each with `quote`. Mirrors `strLstJoinQuote()`.
    #[must_use]
    pub fn join_quote(&self, separator: &[u8], quote: &[u8]) -> String {
        let mut result = String::new();
        for i in 0..self.size() {
            if i != 0 {
                result.cat_z(separator);
            }
            result.cat_z(quote);
            result.cat(self.get(i));
            result.cat_z(quote);
        }
        result
    }

    /// Deep copy. Mirrors `strLstDup()`.
    #[must_use]
    pub fn dup(&self) -> Self {
        let mut result = Self::new();
        for i in 0..self.size() {
            result.items.add(self.get(i));
        }
        result
    }

    /// Remove the first item equal to `s`. Mirrors `strLstRemove()`.
    pub fn remove(&mut self, s: &String) -> bool {
        self.items.remove(s, comparator_str)
    }

    /// Remove the item at `idx`. Mirrors `strLstRemoveIdx()`.
    pub fn remove_idx(&mut self, idx: u32) {
        self.items.remove_idx(idx)
    }

    /// Sort the list. Mirrors `strLstSort()`.
    pub fn sort(&mut self, order: SortOrder) {
        self.items.sort(order, comparator_str)
    }

    /// For sorted anti-merge: keep every item not present in `anti`.
    ///
    /// Mirrors `strLstMergeAnti()`. Both lists must be sorted ascending (byte order) or results
    /// are undefined; behavior is reproduced for the tested sorted inputs.
    #[must_use]
    pub fn merge_anti(&self, anti: &StringList) -> Self {
        let mut result = Self::new();
        let mut anti_idx: u32 = 0;
        for this_idx in 0..self.size() {
            let mut add = true;
            let list_item = self.get(this_idx);

            while anti_idx < anti.size() {
                let compare = list_item.compare(anti.get(anti_idx));
                if compare < 0 {
                    break;
                } else if compare == 0 {
                    add = false;
                    anti_idx += 1;
                    break;
                } else {
                    anti_idx += 1;
                }
            }

            if add {
                result.items.add(list_item);
            }
        }
        result
    }

    /// True when the list is sorted ascending, as a diagnostic for callers relying on order.
    #[must_use]
    pub fn is_sorted_asc(&self) -> bool {
        for i in 1..self.size() {
            if self.get(i - 1).compare(self.get(i)) > 0 {
                return false;
            }
        }
        true
    }

    /// A null-terminated-style array of the payloads of every item (trailing NUL per item, plus a
    /// final empty marker), mirroring `strLstPtr()` for interop with C-style consumers. Includes
    /// the terminating empty marker element.
    #[must_use]
    pub fn ptr(&self) -> Vec<Option<&[u8]>> {
        let mut result: Vec<Option<&[u8]>> = Vec::new();
        for i in 0..self.size() {
            result.push(Some(self.get(i).bytes()));
        }
        result.push(None);
        result
    }

    /// Borrow the underlying [`List`] for generic operations.
    #[must_use]
    pub fn as_list(&self) -> &List<String> {
        &self.items
    }

    /// Borrow a mutable [`List`] for generic operations.
    pub fn as_list_mut(&mut self) -> &mut List<String> {
        &mut self.items
    }
}

impl Default for StringList {
    fn default() -> Self {
        Self::new()
    }
}
