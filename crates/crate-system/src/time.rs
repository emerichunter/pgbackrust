//! Time management ported from pgBackRest `src/common/time.c` and `time.h`.
//!
//! Parity:
//! - `timeMSec()`: uses `SystemTime::now()` (equivalent to `gettimeofday`).
//! - `sleepMSec()`: wraps `std::thread::sleep`.
//! - `datePartsValid`, `timePartsValid`, `tzPartsValid`: identical validation.
//! - `yearIsLeap`, `dayOfYear`, `tzOffsetSeconds`, `epochFromParts`: pure arithmetic.
//! - `epochToParts`: inverse of `epochFromParts`.

use std::time::SystemTime;

/// Epoch time in milliseconds (`TimeMSec`).
pub type TimeMSec = u64;

/// Milliseconds per second (`MSEC_PER_SEC`).
pub const MSEC_PER_SEC: TimeMSec = 1000;

/// Seconds per day (`SEC_PER_DAY`).
pub const SEC_PER_DAY: i64 = 86400;

/// Epoch time in milliseconds (`timeMSec()`).
#[must_use]
pub fn time_m_sec() -> TimeMSec {
    let now = SystemTime::now();
    let dur = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("time since epoch");
    dur.as_millis() as TimeMSec
}

/// Sleep for specified milliseconds (`sleepMSec()`).
pub fn sleep_m_sec(sleep_msec: TimeMSec) {
    if sleep_msec > 0 {
        std::thread::sleep(std::time::Duration::from_millis(sleep_msec));
    }
}

/// Is the year a leap year? (`yearIsLeap()`)
#[must_use]
pub fn year_is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

// Days per month for non-leap / leap years
static DAYS_PER_MONTH: [[u8; 12]; 2] = [
    [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31],
    [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31],
];

// Cumulative days per month
static CUMULATIVE_DAYS: [[u16; 12]; 2] = [
    [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334],
    [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335],
];

/// Are the date parts valid? (`datePartsValid()`).
///
/// # Panics
/// With format-style message when invalid.
pub fn date_parts_valid(year: i32, month: i32, day: i32) {
    let leap = year_is_leap(year);
    let max_day = DAYS_PER_MONTH[if leap { 1 } else { 0 }][(month - 1) as usize];
    if !(year >= 1970 && month > 0 && month <= 12 && day > 0 && day <= max_day as i32) {
        panic!("invalid date {:04}-{:02}-{:02}", year, month, day);
    }
}

/// Are the time parts valid? (`timePartsValid()`).
///
/// # Panics
/// With format-style message when invalid.
pub fn time_parts_valid(hour: i32, minute: i32, second: i32) {
    if !((0..24).contains(&hour) && (0..60).contains(&minute) && (0..60).contains(&second)) {
        panic!("invalid time {:02}:{:02}:{:02}", hour, minute, second);
    }
}

/// Are the timezone offset parts valid? (`tzPartsValid()`).
///
/// # Panics
/// With format-style message when invalid.
pub fn tz_parts_valid(tz_hour: i32, tz_minute: i32) {
    if !(((tz_hour > -12 && tz_hour < 14) && (tz_minute % 15 == 0))
        || (tz_hour == -12 && tz_minute == 0)
        || (tz_hour == 14 && tz_minute == 0))
    {
        panic!("invalid timezone {:02}{:02}", tz_hour, tz_minute);
    }
}

/// Get the signed timezone offset in seconds (`tzOffsetSeconds()`).
#[must_use]
pub fn tz_offset_seconds(tz_hour: i32, tz_minute: i32) -> i32 {
    tz_parts_valid(tz_hour, tz_minute);
    let sign = if tz_hour < 0 { -1 } else { 1 };
    let hour_abs = if tz_hour < 0 { -tz_hour } else { tz_hour };
    sign * (hour_abs * 3600 + tz_minute * 60)
}

/// Get days since the beginning of the year (`dayOfYear()`).
#[must_use]
pub fn day_of_year(year: i32, month: i32, day: i32) -> i32 {
    date_parts_valid(year, month, day);
    CUMULATIVE_DAYS[if year_is_leap(year) { 1 } else { 0 }][(month - 1) as usize] as i32 + day
}

/// Return epoch time from date/time parts (`epochFromParts()`).
///
/// Uses the formula from POSIX.
#[must_use]
pub fn epoch_from_parts(
    year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    tz_offset_second: i32,
) -> i64 {
    time_parts_valid(hour, minute, second);
    (-tz_offset_second as i64)
        + second as i64
        + minute as i64 * 60
        + hour as i64 * 3600
        + (day_of_year(year, month, day) as i64 - 1) * 86400
        + (year as i64 - 1900 - 70) * 31536000
        + ((year as i64 - 1900 - 69) / 4) * 86400
        - ((year as i64 - 1900 - 1) / 100) * 86400
        + ((year as i64 - 1900 + 299) / 400) * 86400
}

/// Decompose epoch seconds into UTC date/time parts.
///
/// Inverse of `epochFromParts` with `tzOffsetSecond = 0`. Used by `cvtTimeToZ`.
#[must_use]
pub fn epoch_to_parts(epoch: i64) -> (i32, i32, i32, i32, i32, i32) {
    let mut days = epoch / SEC_PER_DAY;
    let mut remaining = epoch % SEC_PER_DAY;

    if remaining < 0 {
        days -= 1;
        remaining += SEC_PER_DAY;
    }

    let hour = (remaining / 3600) as i32;
    let minute = ((remaining % 3600) / 60) as i32;
    let second = (remaining % 60) as i32;

    // Civil-from-days algorithm (Howard Hinnant)
    let z = days + 719468i64;
    let era = if z >= 0 {
        z / 146097i64
    } else {
        (z - 146096i64) / 146097i64
    };
    let doe = (z - era * 146097i64) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153u64;
    let day = (doy - (153 * mp + 2) / 5 + 1) as i32;
    let month_i = mp as i64 + if mp < 10 { 3i64 } else { -9i64 };
    let month = month_i as i32;
    let year = (if month <= 2 { y + 1 } else { y }) as i32;

    (year, month, day, hour, minute, second)
}
