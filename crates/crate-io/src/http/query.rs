//! HTTP query-string builder, upstream `src/common/io/http/query.c`.
//!
//! Keys and values are stored in an ordered [`KeyValue`] and rendered percent-encoded in sorted
//! key order, joined by `&`. Values for keys in the redact list are replaced by `<redacted>` in
//! every logged or rendered form where redaction is requested.

use std::fmt;

use crate::http::common::{http_uri_decode, http_uri_encode};
use crate_error::Error;
use crate_error::error_type;
use crate_error::name::ASSERT;
use crate_error::name::FORMAT;
use crate_types::String;
use crate_types::StringList;
use crate_types::key_value::KeyValue;
use crate_types::list::SortOrder;

/// An ordered, redactable HTTP query, upstream `HttpQuery`.
pub struct HttpQuery {
    /// Query store, upstream `kv`.
    kv: KeyValue,
    /// Keys whose values must be redacted when rendering, upstream `redactList`.
    redact_list: Option<StringList>,
}

impl fmt::Debug for HttpQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpQuery")
            .field("kv", &self.kv)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for HttpQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut log = std::string::String::new();
        http_query_to_log(self, &mut log);
        formatter.write_str(&log)
    }
}

/// Create a query, optionally from an initial key/value list, upstream `httpQueryNew()`.
#[must_use]
pub fn http_query_new(kv: Option<&KeyValue>, redact_list: Option<&StringList>) -> HttpQuery {
    HttpQuery {
        kv: kv.map_or_else(KeyValue::new, KeyValue::dup),
        redact_list: redact_list.map(StringList::dup),
    }
}

/// Create a query from an encoded query string, upstream `httpQueryNewStr()`.
///
/// # Errors
/// A `format` error when a pair does not split into exactly `key=value`.
pub fn http_query_new_str(query: &String) -> crate::Result<HttpQuery> {
    let mut this = HttpQuery {
        kv: KeyValue::new(),
        redact_list: None,
    };

    // Remove the initial `?` when present.
    let query = if query.begins_with_z(b"?") {
        query.sub(1)
    } else {
        query.dup()
    };

    let key_value_list = StringList::from_split(&query, b"&");

    for key_value_idx in 0..key_value_list.size() {
        let key_value = key_value_list.get(key_value_idx).dup();
        let split = StringList::from_split(&key_value, b"=");

        if split.size() != 2 {
            return Err(Error::throw(
                error_type(FORMAT),
                format!(
                    "invalid key/value '{}' in query '{}'",
                    key_value.log_text(),
                    query.log_text()
                ),
            ));
        }

        let key = http_uri_decode(Some(split.get(0)))?.unwrap();
        let value = http_uri_decode(Some(split.get(1)))?.unwrap();
        http_query_add(&mut this, &key, &value)?;
    }

    Ok(this)
}

/// Duplicate a query, upstream `httpQueryDup()`. A `None` input duplicates to `None`.
#[must_use]
pub fn http_query_dup(
    query: Option<&HttpQuery>,
    redact_list: Option<&StringList>,
) -> Option<HttpQuery> {
    let query = query?;

    Some(HttpQuery {
        kv: query.kv.dup(),
        redact_list: match redact_list {
            Some(list) => Some(list.dup()),
            None => query.redact_list.as_ref().map(StringList::dup),
        },
    })
}

/// Add a query item, erroring if the key exists, upstream `httpQueryAdd()`.
///
/// # Errors
/// An `assert` error when the key is already present.
pub fn http_query_add(this: &mut HttpQuery, key: &String, value: &String) -> crate::Result<()> {
    if this.kv.get(key).is_some() {
        return Err(Error::throw(
            error_type(ASSERT),
            format!("key '{}' already exists", key.log_text()),
        ));
    }

    this.kv.put(key, &Some(value.dup()));
    Ok(())
}

/// Get a value using the key, upstream `httpQueryGet()`.
#[must_use]
pub fn http_query_get<'a>(this: &'a HttpQuery, key: &String) -> Option<&'a String> {
    this.kv.get(key)
}

/// Get the sorted list of keys, upstream `httpQueryList()`.
#[must_use]
pub fn http_query_list(this: &HttpQuery) -> StringList {
    let mut result = StringList::new();

    for key in this.kv.key_list() {
        result.add(key);
    }

    result.sort(SortOrder::Asc);
    result
}

/// Merge another query's items into this one, upstream `httpQueryMerge()`.
///
/// # Errors
/// An `assert` error if a key already exists in this query.
pub fn http_query_merge(this: &mut HttpQuery, query: &HttpQuery) -> crate::Result<()> {
    for key in query.kv.key_list() {
        let value = query.kv.get(key).unwrap();
        http_query_add(this, key, value)?;
    }

    Ok(())
}

/// Put a query item, replacing any existing value, upstream `httpQueryPut()`.
pub fn http_query_put<'a>(
    this: &'a mut HttpQuery,
    key: &String,
    value: &String,
) -> &'a mut HttpQuery {
    this.kv.put(key, &Some(value.dup()));
    this
}

/// Should the query key be redacted when logging? upstream `httpQueryRedact()`.
#[must_use]
pub fn http_query_redact(this: &HttpQuery, key: &String) -> bool {
    this.redact_list
        .as_ref()
        .is_some_and(|list| list.exists(key))
}

/// Render the query for inclusion in an HTTP request, upstream `httpQueryRender()`.
///
/// With `redact` true the values of redacted keys become `<redacted>`. An empty query renders to
/// `None`.
#[must_use]
pub fn http_query_render(this: &HttpQuery, redact: bool) -> Option<String> {
    let key_list = http_query_list(this);

    if key_list.is_empty() {
        return None;
    }

    let mut result = String::new();

    for key_idx in 0..key_list.size() {
        let key = key_list.get(key_idx);

        if !result.empty() {
            result.cat_z(b"&");
        }

        let encoded_key = http_uri_encode(Some(key), false).unwrap();

        if redact && http_query_redact(this, key) {
            result.cat(&encoded_key);
            result.cat_z(b"=<redacted>");
        } else {
            let encoded_value = http_uri_encode(http_query_get(this, key), false).unwrap();
            result.cat(&encoded_key);
            result.cat_z(b"=");
            result.cat(&encoded_value);
        }
    }

    Some(result)
}

/// Render the query for logging, upstream `httpQueryToLog()`.
///
/// The order is the insertion order of the underlying store (upstream `kvKeyList`).
pub fn http_query_to_log(this: &HttpQuery, debug_log: &mut std::string::String) {
    debug_log.push('{');

    for (idx, key) in this.kv.key_list().into_iter().enumerate() {
        if idx != 0 {
            debug_log.push_str(", ");
        }

        if http_query_redact(this, key) {
            debug_log.push_str(&format!("{}: <redacted>", key.log_text()));
        } else {
            let value = http_query_get(this, key)
                .map_or_else(std::string::String::new, crate_types::String::log_text);
            debug_log.push_str(&format!("{}: '{value}'", key.log_text()));
        }
    }

    debug_log.push('}');
}
