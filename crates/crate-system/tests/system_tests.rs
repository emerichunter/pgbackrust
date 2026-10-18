//! Tests for time and exec modules, ported from upstream
//! `test/src/module/common/{timeTest.c,execTest.c}`.

use crate_system::time::{
    date_parts_valid, day_of_year, epoch_from_parts, epoch_to_parts, sleep_m_sec, time_m_sec,
    time_parts_valid, tz_offset_seconds, tz_parts_valid, year_is_leap,
};

// ---------------------------------------------------------------------------
// Time tests (timeTest.c)
// ---------------------------------------------------------------------------

#[test]
fn time_m_sec_range() {
    let t = time_m_sec();
    // Between 2017 and 2100
    assert!(t > 1483228800000u64, "lower range check");
    assert!(t < 4102444800000u64, "upper range check");
}

#[test]
fn sleep_m_sec_zero() {
    let begin = time_m_sec();
    sleep_m_sec(0);
    let end = time_m_sec();
    assert!(end - begin < 20, "upper range check");
}

#[test]
fn sleep_m_sec_positive() {
    let begin = time_m_sec();
    sleep_m_sec(1400);
    let end = time_m_sec();
    assert!(end - begin >= 1400, "lower range check");
    assert!(end - begin < 1500, "upper range check");
}

#[test]
fn year_is_leap_checks() {
    assert!(year_is_leap(1996), "1996 is leap year");
    assert!(year_is_leap(2000), "2000 is leap year");
    assert!(!year_is_leap(2001), "2001 is not leap year");
    assert!(!year_is_leap(2100), "2100 is not leap year");
}

#[test]
fn day_of_year_values() {
    assert_eq!(day_of_year(1995, 3, 1), 60, "1995-03-01 day of year");
    assert_eq!(day_of_year(1996, 3, 1), 61, "1996-03-01 day of year");
}

#[test]
fn date_parts_valid_errors() {
    assert_panics(|| date_parts_valid(1969, 1, 1));
    assert_panics(|| date_parts_valid(1970, 0, 0));
    assert_panics(|| date_parts_valid(1970, 13, 0));
    assert_panics(|| date_parts_valid(1970, 12, 0));
    assert_panics(|| date_parts_valid(1970, 2, 29));
    date_parts_valid(1972, 2, 29); // valid
}

#[test]
fn time_parts_valid_errors() {
    assert_panics(|| time_parts_valid(-1, 0, 0));
    assert_panics(|| time_parts_valid(24, 0, 0));
    assert_panics(|| time_parts_valid(0, -1, 0));
    assert_panics(|| time_parts_valid(0, 60, 0));
    assert_panics(|| time_parts_valid(0, 0, -1));
    assert_panics(|| time_parts_valid(0, 0, 60));
    time_parts_valid(23, 59, 59); // valid
}

#[test]
fn tz_parts_valid_errors() {
    assert_panics(|| tz_parts_valid(-13, 0));
    assert_panics(|| tz_parts_valid(15, 0));
    assert_panics(|| tz_parts_valid(0, 5));
    assert_panics(|| tz_parts_valid(-12, 30));
    assert_panics(|| tz_parts_valid(14, 45));
    tz_parts_valid(-12, 0); // valid
    tz_parts_valid(14, 0); // valid
    tz_parts_valid(0, 15); // valid
    tz_parts_valid(13, 45); // valid
    tz_parts_valid(-3, 30); // valid
}

#[test]
fn tz_offset_seconds_values() {
    assert_eq!(
        tz_offset_seconds(-3, 30),
        -12600,
        "negative timezone offset"
    );
    assert_eq!(tz_offset_seconds(13, 45), 49500, "positive timezone offset");
}

#[test]
fn epoch_from_parts_values() {
    assert_eq!(
        epoch_from_parts(1970, 1, 1, 0, 0, 0, 0),
        0,
        "beginning of epoch"
    );
    assert_eq!(
        epoch_from_parts(1996, 3, 3, 3, 3, 3, 0),
        825822183,
        "march of leap year",
    );
    assert_eq!(
        epoch_from_parts(2000, 4, 4, 4, 4, 4, 0),
        954821044,
        "april of non-leap year",
    );
    assert_eq!(
        epoch_from_parts(2038, 1, 19, 3, 14, 7, 0),
        2147483647,
        "end of 32-bit signed int epoch",
    );
    assert_eq!(
        epoch_from_parts(2020, 1, 8, 9, 18, 15, tz_offset_seconds(-7, 0)),
        1578500295,
        "epoch with timezone",
    );
}

#[test]
fn epoch_to_parts_round_trip() {
    let test_cases = [
        (1970, 1, 1, 0, 0, 0, 0i64),
        (1996, 3, 3, 3, 3, 3, 825822183i64),
        (2000, 4, 4, 4, 4, 4, 954821044i64),
        // 2020-01-08 09:18:15 UTC-7 = 2020-01-08 16:18:15 UTC = epoch 1578500295
        (2020, 1, 8, 16, 18, 15, 1578500295i64),
    ];
    for (y, m, d, h, mi, s, epoch) in test_cases {
        let (y2, m2, d2, h2, mi2, s2) = epoch_to_parts(epoch);
        assert_eq!(y2, y, "year of {epoch}");
        assert_eq!(m2, m, "month of {epoch}");
        assert_eq!(d2, d, "day of {epoch}");
        assert_eq!(h2, h, "hour of {epoch}");
        assert_eq!(mi2, mi, "minute of {epoch}");
        assert_eq!(s2, s, "second of {epoch}");
    }
}

/// Assert that a call panics.
fn assert_panics<F: FnOnce()>(f: F) {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::panic::set_hook(hook);
    assert!(
        result.is_err(),
        "expected a panic, but the call returned normally"
    );
}
