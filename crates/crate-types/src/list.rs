use std::cmp::Ordering;

/// Generic list ported from pgBackRest `src/common/type/list.c`.
///
/// Upstream lists store byte arrays and sort/find via a caller-supplied comparator
/// (`ListComparator`). Here the same surface is expressed with a generic [`List<T>`] and a
/// comparator function `fn(&T, &T) -> i32` returning -1/0/1 like the C.
#[derive(Debug)]
pub struct List<T> {
    items: Vec<T>,
}

/// Initial capacity of a list that has never been grown (`list.c:39`).
pub const LIST_INITIAL_SIZE: usize = 8;

/// Item was not found in the list (`list.h:37`).
pub const LIST_NOT_FOUND: u32 = 0xFFFFFFFF;

/// Comparator type mirroring `ListComparator` (`list.h:44`): -1 when `a < b`, 0 when equal, 1 when
/// `a > b`.
pub type ListComparator<T> = fn(&T, &T) -> i32;

/// Sort orders (`list.h:22-27`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortOrder {
    /// No sorting; list order is preserved.
    None,
    /// Ascending order.
    Asc,
    /// Descending order.
    Desc,
}

/// General purpose list comparator for upstream Strings. Mirrors `lstComparatorStr()`; byte
/// compare on the [`crate::String`] payload.
#[must_use]
pub fn comparator_str(a: &crate::string::String, b: &crate::string::String) -> i32 {
    a.compare(b)
}

/// General purpose list comparator for unsigned ints (`lstComparatorUInt()`).
#[must_use]
pub fn comparator_u_int(a: &u32, b: &u32) -> i32 {
    (*a > *b) as i32 - (*a < *b) as i32
}

/// General purpose list comparator for ints (`lstComparatorInt()`).
#[must_use]
pub fn comparator_int(a: &i32, b: &i32) -> i32 {
    (*a > *b) as i32 - (*a < *b) as i32
}

/// General purpose list comparator for byte strings (`lstComparatorZ()`).
#[must_use]
pub fn comparator_z(a: &[u8], b: &[u8]) -> i32 {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a[i] != b[i] {
            return if a[i] < b[i] { -1 } else { 1 };
        }
    }
    if a.len() == b.len() {
        0
    } else if a.len() < b.len() {
        -1
    } else {
        1
    }
}

impl<T> List<T> {
    /// Create a new empty list. Mirrors `lstNew()` with no comparator.
    #[must_use]
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Number of items in the list. Mirrors `lstSize()`.
    #[must_use]
    pub fn size(&self) -> u32 {
        self.items.len() as u32
    }

    /// True when the list has no items. Mirrors `lstEmpty()`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Clear all items. Mirrors `lstClear()`.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Get a reference to the item at `idx`.
    ///
    /// Mirrors `lstGet()`, which asserts the index is in range.
    ///
    /// # Panics
    /// If `idx >= size`, matching the upstream `AssertError`.
    #[must_use]
    pub fn get(&self, idx: u32) -> &T {
        assert!(
            (idx as usize) < self.items.len(),
            "cannot get index {idx} from list with {} value(s)",
            self.items.len()
        );
        &self.items[idx as usize]
    }

    /// Get a reference to the last item. Mirrors `lstGetLast()`.
    ///
    /// # Panics
    /// If the list is empty, matching the upstream `AssertError`.
    #[must_use]
    pub fn get_last(&self) -> &T {
        assert!(
            !self.items.is_empty(),
            "cannot get last from list with no values"
        );
        &self.items[self.items.len() - 1]
    }

    /// Remove the item at `idx`, shifting later items left. Mirrors `lstRemoveIdx()`.
    ///
    /// # Panics
    /// If `idx >= size`.
    pub fn remove_idx(&mut self, idx: u32) {
        assert!(
            (idx as usize) < self.items.len(),
            "remove index out of range"
        );
        self.items.remove(idx as usize);
    }

    /// Remove the last item. Mirrors `lstRemoveLast()`.
    ///
    /// # Panics
    /// If the list is empty, matching the upstream `AssertError`.
    pub fn remove_last(&mut self) {
        assert!(
            !self.items.is_empty(),
            "cannot remove last from list with no values"
        );
        self.items.pop();
    }

    /// Find the first item equal to `item` under `comparator`, returning its index, or
    /// [`LIST_NOT_FOUND`]. Mirrors `lstFindIdx()`.
    #[must_use]
    pub fn find_idx(&self, item: &T, comparator: ListComparator<T>) -> u32 {
        for i in 0..self.items.len() {
            if comparator(item, &self.items[i]) == 0 {
                return i as u32;
            }
        }
        LIST_NOT_FOUND
    }

    /// Find the first item equal to `item` under `comparator`. Mirrors `lstFind()`.
    #[must_use]
    pub fn find(&self, item: &T, comparator: ListComparator<T>) -> Option<&T> {
        let idx = self.find_idx(item, comparator);
        if idx != LIST_NOT_FOUND {
            Some(&self.items[idx as usize])
        } else {
            None
        }
    }

    /// Find the first item equal to `item`, or `None`. Mirrors `lstFindDefault()` with a NULL
    /// default.
    #[must_use]
    pub fn find_default(&self, item: &T, comparator: ListComparator<T>) -> Option<&T> {
        self.find(item, comparator)
    }

    /// True when an item equal to `item` exists. Mirrors `lstExists()`.
    #[must_use]
    pub fn exists(&self, item: &T, comparator: ListComparator<T>) -> bool {
        self.find_idx(item, comparator) != LIST_NOT_FOUND
    }

    /// Sort the list in place using `comparator`. Mirrors `lstSort()`.
    pub fn sort(&mut self, order: SortOrder, comparator: ListComparator<T>) {
        let descending = order == SortOrder::Desc;
        if order == SortOrder::None {
            return;
        }
        self.items.sort_by(|a: &T, b: &T| {
            let cmp = comparator(a, b);
            let ordering = match cmp {
                -1 => Ordering::Less,
                1 => Ordering::Greater,
                _ => Ordering::Equal,
            };
            if descending {
                ordering.reverse()
            } else {
                ordering
            }
        });
    }
}

impl<T: Clone> List<T> {
    /// Append a copy of `item` to the end of the list. Mirrors `lstAdd()`.
    pub fn add(&mut self, item: &T) -> &T {
        self.items.push(item.clone());
        &self.items[self.items.len() - 1]
    }

    /// Insert a copy of `item` at `idx`, shifting later items right. Mirrors `lstInsert()`.
    ///
    /// # Panics
    /// If `idx > size`.
    pub fn insert(&mut self, idx: u32, item: &T) -> &T {
        assert!(
            (idx as usize) <= self.items.len(),
            "insert index out of range"
        );
        self.items.insert(idx as usize, item.clone());
        &self.items[idx as usize]
    }

    /// Remove the first item equal to `item` under `comparator`. Mirrors `lstRemove()`.
    pub fn remove(&mut self, item: &T, comparator: ListComparator<T>) -> bool {
        let idx = self.find_idx(item, comparator);
        if idx != LIST_NOT_FOUND {
            self.remove_idx(idx);
            true
        } else {
            false
        }
    }
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self::new()
    }
}
