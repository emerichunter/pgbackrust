//! Named-object container ported from upstream patterns (cf. `src/common/type/object.h`).
//!
//! A growable list of named objects supporting add, find, get, size, sort by name, and
//! duplicate-name assertion. Mirrors the common object management pattern upstream uses with
//! `OBJ_NEW_BEGIN`/`OBJ_NEW_END` and the memory-context-based object lifecycle.
//!
//! The sort-by-name and find-by-name operations use byte comparison of the name bytes.

use crate::string::String;

/// A named object in the container.
#[derive(Clone, Debug)]
pub struct NamedObject<T: Clone> {
    /// Object name (used for lookup and sort).
    pub name: String,
    /// The object value.
    pub value: T,
}

/// Generic object container supporting add, find, get, size, sort-by-name, and duplicate-name
/// assertion.
#[derive(Clone, Debug)]
pub struct Object<T: Clone> {
    items: Vec<NamedObject<T>>,
}

impl<T: Clone> Object<T> {
    /// Create a new empty container.
    #[must_use]
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Number of objects. Mirrors the upstream object count pattern.
    #[must_use]
    pub fn size(&self) -> u32 {
        self.items.len() as u32
    }

    /// True when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Get the object at `idx`. Panics if out of range.
    #[must_use]
    pub fn get(&self, idx: u32) -> &NamedObject<T> {
        assert!(
            (idx as usize) < self.items.len(),
            "cannot get index {} from object container with {} value(s)",
            idx,
            self.items.len()
        );
        &self.items[idx as usize]
    }

    /// Find the index of the first object with the given name, or `None` if not found.
    #[must_use]
    pub fn find_idx(&self, name: &String) -> Option<u32> {
        for i in 0..self.items.len() {
            if self.items[i].name.eq(name) {
                return Some(i as u32);
            }
        }
        None
    }

    /// Find an object by name, or `None`.
    #[must_use]
    pub fn find(&self, name: &String) -> Option<&NamedObject<T>> {
        let idx = self.find_idx(name);
        match idx {
            Some(i) => Some(&self.items[i as usize]),
            None => None,
        }
    }

    /// Add a named object. Panics if the name already exists (duplicate-name assertion).
    pub fn add(&mut self, name: &String, value: &T) -> &Self {
        if self.find_idx(name).is_some() {
            panic!("object '{}' already exists", name.log_text());
        }
        self.items.push(NamedObject {
            name: name.dup(),
            value: value.clone(),
        });
        self
    }

    /// Sort objects by name in ascending byte order.
    pub fn sort(&mut self) {
        self.items
            .sort_by(|a: &NamedObject<T>, b: &NamedObject<T>| {
                let cmp = a.name.compare(&b.name);
                if cmp < 0 {
                    std::cmp::Ordering::Less
                } else if cmp > 0 {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            });
    }

    /// Clear all objects.
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

impl<T: Clone> Default for Object<T> {
    fn default() -> Self {
        Self::new()
    }
}
