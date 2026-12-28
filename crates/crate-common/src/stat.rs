//! Statistics collector ported from pgBackRest `src/common/stat.c` and `stat.h`.
//!
//! Collect simple statistics that can be output to a KeyValue for processing and logging. Each
//! stat has a String that identifies it uniquely and is also used in the output. Individual stats
//! do not need to be created in advance since they are created as needed at runtime. However,
//! [`stat_init`] must be called before any other `stat_*()` function.
//!
//! Statistics are held in a sorted map, so the JSON output is ordered by key ascending — the same
//! order upstream's `lstSort(sortOrderAsc)` guarantees and `jsonWrite` enforces.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate_types::json::JsonWrite;
use crate_types::string::String as CString;

/// Cumulative statistics keyed by name (`statLocalData.stat`, `stat.c:20-24`).
static STAT_LOCAL: Mutex<Option<BTreeMap<String, u64>>> = Mutex::new(None);

/// Initialize the stats collector (`statInit()`, `stat.c:31-52`).
///
/// A second call resets the collector rather than asserting, so tests and a following command in
/// the same process start from a clean list.
pub fn stat_init() {
    *STAT_LOCAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(BTreeMap::new());
}

/// Increment stat by one (`statInc()`, `stat.c:76-88`).
///
/// # Panics
/// When [`stat_init`] has not been called, matching upstream's `ASSERT(statLocalData.memContext
/// != NULL)`.
pub fn stat_inc(key: &str) {
    let mut guard = STAT_LOCAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let stats = guard
        .as_mut()
        .expect("statInit() must be called before statInc()");
    *stats.entry(key.to_string()).or_insert(0) += 1;
}

/// Output stats to JSON (`statToJson()`, `stat.c:91-118`).
///
/// Returns `None` when there are no stats (upstream returns a NULL `String`), else the object
/// `{"<key>":{"total":N},...}` ordered by key. An uninitialized collector has no stats, so it
/// yields `None` rather than tripping the upstream `ASSERT` — a command that never called
/// [`stat_init`] simply has nothing to report.
#[must_use]
pub fn stat_to_json() -> Option<CString> {
    let mut guard = STAT_LOCAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if guard.is_none() {
        *guard = Some(BTreeMap::new());
    }

    let stats = guard.as_ref().expect("just initialized");

    if stats.is_empty() {
        return None;
    }

    let mut json = JsonWrite::new();
    json.object_begin();

    for (key, total) in stats {
        json.key(&CString::from_std_str(key));
        json.object_begin();
        json.key_z(b"total");
        json.write_uint64(*total);
        json.object_end();
    }

    json.object_end();

    Some(CString::from_bytes(json.result().bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialise the global collector across the tests in this module.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn empty_collector_has_no_json() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stat_init();
        assert!(stat_to_json().is_none(), "no stats yet");
    }

    #[test]
    fn accumulates_and_sorts_by_key() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stat_init();

        stat_inc("tls.client");
        stat_inc("tls.client");
        stat_inc("http.session");

        let json = stat_to_json().expect("some stats");
        assert_eq!(
            json.log_text(),
            "{\"http.session\":{\"total\":1},\"tls.client\":{\"total\":2}}"
        );
    }

    #[test]
    #[should_panic(expected = "statInit() must be called before statInc()")]
    fn stat_inc_before_init_panics() {
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *STAT_LOCAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        stat_inc("x");
    }
}
