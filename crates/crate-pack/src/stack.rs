//! Tag stack for the pack writer and reader.
//!
//! Container levels track the current object/array nesting (the implicit root is always present),
//! the last written/read field id, and the number of nulls counted since the last tag.

use crate_error::Result;

use crate::pack_type::{PackType, TypeMap};
use crate::varint::throw_format;

/// One level of container state — mirrors a `PackTagStackItem` in pack.c.
#[derive(Clone, Debug)]
pub(crate) struct Container {
    /// The type map for this container (`Array`, `Obj`, or `Unknown` for the implicit root).
    pub type_map: TypeMap,
    /// Last id written or read in this container.
    pub id_last: u32,
    /// Null fields counted since the last non-null tag (writer only).
    pub null_total: u32,
}

impl Container {
    #[must_use]
    pub(crate) const fn new(type_map: TypeMap) -> Self {
        Self {
            type_map,
            id_last: 0,
            null_total: 0,
        }
    }

    #[must_use]
    pub(crate) const fn obj() -> Self {
        Self::new(TypeMap::Obj)
    }

    #[must_use]
    pub(crate) const fn array() -> Self {
        Self::new(TypeMap::Array)
    }
}

/// Stack of container levels for the pack writer and reader.
///
/// A stack is never empty for a live writer/reader: the implicit root container is always present.
/// After `read_end` the stack is cleared and further reads produce errors.
#[derive(Debug)]
pub(crate) struct TagStack {
    containers: Vec<Container>,
}

impl TagStack {
    /// Create a new stack with the implicit root object.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            containers: vec![Container::new(TypeMap::Unknown)],
        }
    }

    /// The number of open containers (always at least 1 when the stack is live).
    #[must_use]
    pub(crate) fn depth(&self) -> usize {
        self.containers.len()
    }

    /// Borrow the current container.
    ///
    /// # Panics
    /// When the stack is empty (reader after `read_end`). Callers should check first.
    pub(crate) fn top(&self) -> &Container {
        self.containers.last().expect("tag stack empty")
    }

    /// Mutably borrow the current container.
    pub(crate) fn top_mut(&mut self) -> &mut Container {
        self.containers.last_mut().expect("tag stack empty")
    }

    /// Push a new container (array or obj begin).
    pub(crate) fn push(&mut self, container: Container) {
        self.containers.push(container);
    }

    /// Verify the top container matches `type_map` and return the container, or error.
    ///
    /// Mirrors `pckTagStackPopCheck` (pack.c:294-310): throws FormatError "not in %s".
    pub(crate) fn pop_check(&self, expected: TypeMap) -> Result<()> {
        let top = self.top();
        if top.type_map != expected {
            return Err(throw_format(format!(
                "not in {}",
                expected.pack_type().map_or("?", PackType::name)
            )));
        }
        Ok(())
    }

    /// Pop the current container (array or obj end). Caller must have validated with `pop_check`.
    pub(crate) fn pop(&mut self) {
        self.containers.pop();
    }

    /// Clear all containers (after read_end).
    pub(crate) fn clear(&mut self) {
        self.containers.clear();
    }

    /// Whether the stack has any containers (writer/reader is active).
    #[must_use]
    pub(crate) fn is_active(&self) -> bool {
        !self.containers.is_empty()
    }
}
