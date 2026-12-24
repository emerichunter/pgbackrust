//! HTTP header map, upstream `src/common/io/http/header.c`.
//!
//! Headers are stored in an ordered [`KeyValue`] keyed case-sensitively by the name the caller
//! used. `add` appends to an existing value with `, ` (RFC 2616 §4.2 folding); `put` replaces.
//! Names in the redact list are replaced by `<redacted>` in every logged form.

use std::fmt;

use crate_types::String;
use crate_types::StringList;
use crate_types::key_value::KeyValue;
use crate_types::list::SortOrder;

/// An ordered, redactable HTTP header map, upstream `HttpHeader`.
pub struct HttpHeader {
    /// Names whose values must be redacted when logging, upstream `redactList`.
    redact_list: Option<StringList>,
    /// Header store, upstream `kv`.
    kv: KeyValue,
}

impl fmt::Debug for HttpHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpHeader")
            .field("kv", &self.kv)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for HttpHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut log = std::string::String::new();
        http_header_to_log(self, &mut log);
        formatter.write_str(&log)
    }
}

/// Create a header map, upstream `httpHeaderNew()`.
#[must_use]
pub fn http_header_new(redact_list: Option<&StringList>) -> HttpHeader {
    HttpHeader {
        redact_list: redact_list.map(StringList::dup),
        kv: KeyValue::new(),
    }
}

/// Duplicate a header map, upstream `httpHeaderDup()`. A `None` input duplicates to `None`.
#[must_use]
pub fn http_header_dup(
    header: Option<&HttpHeader>,
    redact_list: Option<&StringList>,
) -> Option<HttpHeader> {
    let header = header?;

    Some(HttpHeader {
        redact_list: match redact_list {
            Some(list) => Some(list.dup()),
            None => header.redact_list.as_ref().map(StringList::dup),
        },
        kv: header.kv.dup(),
    })
}

/// Add a header, folding a repeated name, upstream `httpHeaderAdd()`.
pub fn http_header_add<'a>(
    this: &'a mut HttpHeader,
    key: &String,
    value: &String,
) -> &'a mut HttpHeader {
    match this.kv.get(key) {
        Some(existing) => {
            let mut value_append = existing.dup();
            value_append.cat_z(b", ");
            value_append.cat(value);
            this.kv.put(key, &Some(value_append));
        }
        None => {
            this.kv.put(key, &Some(value.dup()));
        }
    }

    this
}

/// Get a value using the key, upstream `httpHeaderGet()`.
#[must_use]
pub fn http_header_get<'a>(this: &'a HttpHeader, key: &String) -> Option<&'a String> {
    this.kv.get(key)
}

/// Get the sorted list of keys, upstream `httpHeaderList()`.
#[must_use]
pub fn http_header_list(this: &HttpHeader) -> StringList {
    let mut result = StringList::new();

    for key in this.kv.key_list() {
        result.add(key);
    }

    result.sort(SortOrder::Asc);
    result
}

/// Put a header, replacing any existing value, upstream `httpHeaderPut()`.
pub fn http_header_put<'a>(
    this: &'a mut HttpHeader,
    key: &String,
    value: &String,
) -> &'a mut HttpHeader {
    this.kv.put(key, &Some(value.dup()));
    this
}

/// Put the `range` header when needed, upstream `httpHeaderPutRange()`.
pub fn http_header_put_range(
    this: &mut HttpHeader,
    offset: u64,
    limit: Option<u64>,
) -> &mut HttpHeader {
    if offset != 0 || limit.is_some() {
        let mut range = String::from_std_str(&format!("bytes={offset}-"));

        if let Some(limit) = limit {
            range.cat_z(format!("{}", offset + limit - 1).as_bytes());
        }

        let key = String::from_str("range");
        http_header_put(this, &key, &range);
    }

    this
}

/// Should the header be redacted when logging? upstream `httpHeaderRedact()`.
#[must_use]
pub fn http_header_redact(this: &HttpHeader, key: &String) -> bool {
    this.redact_list
        .as_ref()
        .is_some_and(|list| list.exists(key))
}

/// Render the header map for logging, upstream `httpHeaderToLog()`.
///
/// The order is the insertion order of the underlying store (upstream `kvKeyList`), not the
/// sorted order used by [`http_header_list`].
pub fn http_header_to_log(this: &HttpHeader, debug_log: &mut std::string::String) {
    debug_log.push('{');

    for (idx, key) in this.kv.key_list().into_iter().enumerate() {
        if idx != 0 {
            debug_log.push_str(", ");
        }

        if http_header_redact(this, key) {
            debug_log.push_str(&format!("{}: <redacted>", key.log_text()));
        } else {
            let value = http_header_get(this, key)
                .map_or_else(std::string::String::new, crate_types::String::log_text);
            debug_log.push_str(&format!("{}: '{value}'", key.log_text()));
        }
    }

    debug_log.push('}');
}
