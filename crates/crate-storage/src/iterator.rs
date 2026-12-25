//! Storage iterator — port of `src/storage/iterator.c`.
//!
//! The iterator walks a path and returns the same [`StorageInfo`] the driver's list call produces,
//! in the order the caller asks for. It is the object behind `storageNewItr()`: a stack of lazily
//! listed directories, a compiled `--filter` expression, and a sort order. A filtered-out entry is
//! simply never returned by [`StorageIterator::more`]; when a path's own name does not match but
//! its content might, the path's content is still visited (and, for a descending sort, the path
//! itself is emitted after its content).
//!
//! Parity: `storageItrNew` (`iterator.c:112`), `storageItrMore` (`iterator.c:190`) and
//! `storageItrNext` (`iterator.c:246`). The port's whole-buffer `Storage::info_list` replaces
//! upstream's `storageInterfaceListP` driver call.

use crate_error::{Error, error_type};
use crate_system::reg_exp::{RegExp, reg_exp_match, reg_exp_new};
use crate_types::String as TString;
use crate_types::list::SortOrder;

use crate::storage::{FileType, InfoLevel, Storage, StorageFeature, StorageInfo};

/// Parameters for [`storage_new_itr`] (`StorageNewItrParam`, `src/storage/storage.h`).
#[derive(Debug, Clone)]
pub struct StorageNewItrParam {
    /// Level of info to return. `Default` resolves to `Detail` when the storage supports it,
    /// otherwise `Basic`.
    pub level: InfoLevel,
    /// Throw `PathMissingError` when the root path is missing?
    pub error_on_missing: bool,
    /// Return `None` when the root path is missing?
    pub null_on_missing: bool,
    /// Recurse into paths? (Requires a level of at least `Type`.)
    pub recurse: bool,
    /// Sort order for each listed directory.
    pub sort_order: SortOrder,
    /// Regular expression an entry name must match to be returned.
    pub expression: Option<String>,
}

impl Default for StorageNewItrParam {
    fn default() -> Self {
        Self {
            level: InfoLevel::Default,
            error_on_missing: false,
            null_on_missing: false,
            recurse: false,
            sort_order: SortOrder::None,
            expression: None,
        }
    }
}

/// One frame of the iterator stack (`StorageIteratorInfo`, `iterator.c:35-41`).
#[derive(Debug)]
struct ItrFrame {
    /// Sub-path the entries are under, or `None` for the root list.
    path_sub: Option<String>,
    /// The listed entries.
    list: Vec<StorageInfo>,
    /// Current index in the list.
    idx: usize,
    /// Skip reading path content on the next visit (descending sort).
    path_content_skip: bool,
}

/// Iterator over a storage path (`StorageIterator`).
pub struct StorageIterator<'a> {
    storage: &'a dyn Storage,
    path: String,
    level: InfoLevel,
    recurse: bool,
    sort_order: SortOrder,
    reg_exp: Option<RegExp>,
    stack: Vec<ItrFrame>,
    returned_next: bool,
    info_next: Option<StorageInfo>,
}

impl std::fmt::Debug for StorageIterator<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageIterator")
            .field("path", &self.path)
            .field("level", &self.level)
            .field("recurse", &self.recurse)
            .field("sort_order", &self.sort_order)
            .field("expression", &self.reg_exp.as_ref().map(|r| &r.expression))
            .field("stack", &self.stack)
            .field("returned_next", &self.returned_next)
            .finish_non_exhaustive()
    }
}

/// Create a new iterator (`storageNewItr`, `storage.c:354`).
///
/// Returns `Ok(None)` when the root path is missing and `null_on_missing` is set.
///
/// # Errors
/// `path-missing` when the root path is missing and `error_on_missing` is set, `format` for an
/// invalid `expression`, or any driver list error.
pub fn storage_new_itr<'a>(
    storage: &'a dyn Storage,
    path: &str,
    param: &StorageNewItrParam,
) -> Result<Option<StorageIterator<'a>>, Error> {
    // Resolve the default level from the storage's info-detail feature (`storageNewItr`).
    let level = if param.level == InfoLevel::Default {
        if storage.storage_feature(StorageFeature::InfoDetail) {
            InfoLevel::Detail
        } else {
            InfoLevel::Basic
        }
    } else {
        param.level
    };

    // Compile the filter; the workspace engine panics on an invalid expression, so validate first
    // and report upstream's `format` error instead.
    let reg_exp = match &param.expression {
        None => None,
        Some(expression) => {
            if !expression_can_parse(expression) {
                return Err(Error::throw(
                    error_type("format"),
                    "Invalid regular expression",
                ));
            }
            Some(reg_exp_new(&TString::from_std_str(expression)))
        }
    };

    let mut this = StorageIterator {
        storage,
        path: path.to_string(),
        level,
        recurse: param.recurse,
        sort_order: param.sort_order,
        reg_exp,
        stack: Vec::new(),
        returned_next: true,
        info_next: None,
    };

    // If the root path does not exist (`storageItrNew`, `iterator.c:157-165`).
    if !this.path_add(None)?.0 {
        if param.error_on_missing {
            return Err(Error::throw(
                error_type("path-missing"),
                format!("unable to list file info for missing path '{path}'"),
            ));
        }
        if param.null_on_missing {
            return Ok(None);
        }
    }

    Ok(Some(this))
}

impl StorageIterator<'_> {
    /// List a sub-path, sort it and push it on the stack (`storageItrPathAdd`, `iterator.c:53`).
    ///
    /// Returns `(exists, content)`.
    fn path_add(&mut self, path_sub: Option<&str>) -> Result<(bool, bool), Error> {
        let list_path = match path_sub {
            None => self.path.clone(),
            // An empty root must not produce a leading `/`, which the storage would treat as an
            // absolute path outside the base.
            Some(sub) if self.path.is_empty() => sub.to_string(),
            Some(sub) => format!("{}/{}", self.path, sub),
        };

        // A missing path has no list (`storageInterfaceListP` returns NULL for ENOENT).
        if !self
            .storage
            .info(&list_path, InfoLevel::Type, false)?
            .exists
        {
            return Ok((false, false));
        }

        let mut list = self.storage.info_list(&list_path, self.level)?;

        if list.is_empty() {
            return Ok((true, false));
        }

        // Sort if requested (`storageLstSort`).
        if self.sort_order != SortOrder::None {
            list.sort_by(|a, b| {
                a.name
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.name.as_deref().unwrap_or(""))
            });
            if self.sort_order == SortOrder::Desc {
                list.reverse();
            }
        }

        self.stack.push(ItrFrame {
            path_sub: path_sub.map(str::to_string),
            list,
            idx: 0,
            path_content_skip: false,
        });

        Ok((true, true))
    }

    /// Is there more info to be retrieved (`storageItrMore`, `iterator.c:190`)?
    ///
    /// # Errors
    /// Any driver list error while recursing.
    pub fn more(&mut self) -> Result<bool, Error> {
        // If next has not been called then return true.
        if !self.returned_next {
            return Ok(true);
        }

        while !self.stack.is_empty() {
            let top = self.stack.len() - 1;
            let mut broke = false;

            while self.stack[top].idx < self.stack[top].list.len() {
                let mut info = self.stack[top].list[self.stack[top].idx].clone();

                // Update the name when in a sub-path.
                if let Some(sub) = self.stack[top].path_sub.clone() {
                    info.name = Some(format!("{}/{}", sub, info.name.as_deref().unwrap_or("")));
                }

                let name = info.name.clone().unwrap_or_default();
                let skip = self.stack[top].path_content_skip;
                let path_content = info.file_type == FileType::Path
                    && self.recurse
                    && !skip
                    && self.path_add(Some(&name))?.1;
                self.stack[top].path_content_skip = false;

                // Skip an entry that does not match the expression.
                if let Some(reg_exp) = &self.reg_exp {
                    if !reg_exp_match(reg_exp, &TString::from_std_str(&name)) {
                        // Path content may match even when the path does not.
                        if path_content {
                            self.stack[top].idx += 1;
                            broke = true;
                            break;
                        }
                        self.stack[top].idx += 1;
                        continue;
                    }
                }

                // Descending sort outputs the path after its content.
                if path_content && self.sort_order == SortOrder::Desc {
                    self.stack[top].path_content_skip = true;
                    broke = true;
                    break;
                }

                self.returned_next = false;
                self.stack[top].idx += 1;
                self.info_next = Some(info);
                return Ok(true);
            }

            // Free the list when it is exhausted and still on top. If a path was pushed, its list
            // is on top now, so this wait is required (`iterator.c:224-232`).
            if !broke
                && self.stack[top].idx >= self.stack[top].list.len()
                && top == self.stack.len() - 1
            {
                self.stack.pop();
            }
        }

        Ok(false)
    }

    /// Get the next info (`storageItrNext`, `iterator.c:246`).
    ///
    /// Named `next_info` rather than `next` because `clippy::should_implement_trait` (denied by
    /// the workspace) reserves the `next` method name for [`Iterator`], whose error model cannot
    /// express the driver errors [`StorageIterator::more`] returns.
    ///
    /// # Panics
    /// If called without a preceding [`StorageIterator::more`] that returned `true`.
    #[must_use]
    pub fn next_info(&mut self) -> StorageInfo {
        self.returned_next = true;
        self.info_next
            .take()
            .expect("storage iterator next_info() called without more()")
    }
}

/// Whether the workspace regular-expression engine can parse `expr` without panicking.
///
/// Mirrors the grammar in `crate_system::reg_exp`: an escape must be followed by a character, a
/// character class must be terminated, and `+`/`{n}` must follow an atom. This is the same guard
/// `crate-command`'s `--filter` uses so the iterator reports upstream's `format` error rather than
/// panicking.
fn expression_can_parse(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut idx = 0;
    let mut prev_atom = false;

    while idx < bytes.len() {
        match bytes[idx] {
            b'\\' => {
                if idx + 1 >= bytes.len() {
                    return false;
                }
                idx += 2;
                prev_atom = true;
            }
            b'[' => {
                let mut end = idx + 1;
                if end < bytes.len() && bytes[end] == b'^' {
                    end += 1;
                }
                if end < bytes.len() && bytes[end] == b']' {
                    end += 1;
                }
                while end < bytes.len() && bytes[end] != b']' {
                    end += 1;
                }
                if end >= bytes.len() {
                    return false;
                }
                idx = end + 1;
                prev_atom = true;
            }
            b'+' => {
                if !prev_atom {
                    return false;
                }
                idx += 1;
                prev_atom = false;
            }
            b'{' => {
                if !prev_atom {
                    return false;
                }
                idx += 1;
                let mut found = false;
                while idx < bytes.len() && bytes[idx] != b'}' {
                    if !bytes[idx].is_ascii_digit() {
                        return false;
                    }
                    found = true;
                    idx += 1;
                }
                if idx >= bytes.len() || !found {
                    return false;
                }
                idx += 1;
                prev_atom = false;
            }
            _ => {
                idx += 1;
                prev_atom = true;
            }
        }
    }
    true
}
