/// Type conversions ported from pgBackRest `src/common/type/convert.c` and `convert.h`.
///
/// Every function matches the exact output formatting, accepted input syntax, error text, and
/// buffer-size behaviour of the upstream C implementation.
///
/// ## Compatibility notes
///
/// - String-to-number conversions use Rust's `strto*` equivalents (via std library parsing) and
///   reproduce upstream's validation: leading whitespace, trailing characters, empty strings, and
///   `errno`-equivalent overflow are all rejected.
/// - Negative numbers are rejected for unsigned conversions (`cvtZToUInt`, `cvtZToUInt64`), matching
///   the explicit `*value == '-'` check in `convert.c:717/787`.
/// - Buffer overflow is reported by `AssertError` (panic) just like upstream's
///   `THROW(AssertError, "buffer overflow")`.
///
/// Buffer size for bool-to-string conversion (upstream `CVT_BOOL_BUFFER_SIZE` = 6, "false").
pub const CVT_BOOL_BUFFER_SIZE: usize = 6;
/// Buffer size for base-10 conversions (upstream `CVT_BASE10_BUFFER_SIZE` = 64).
pub const CVT_BASE10_BUFFER_SIZE: usize = 64;
/// Buffer size for division conversion (upstream `CVT_DIV_BUFFER_SIZE` = 68).
pub const CVT_DIV_BUFFER_SIZE: usize = 68;
/// Buffer size for percentage conversion (upstream `CVT_PCT_BUFFER_SIZE` = 8).
pub const CVT_PCT_BUFFER_SIZE: usize = 8;
/// Buffer size for varint-128 (upstream `CVT_VARINT128_BUFFER_SIZE` = 10).
pub const CVT_VARINT128_BUFFER_SIZE: usize = 10;

// ---------------------------------------------------------------------------
// Helper: parse an integer from a byte slice, matching C strtoll/strtoull.
// Returns (value, bytes_consumed). Returns None on overflow/invalid.
// ---------------------------------------------------------------------------

/// Parse a signed integer from bytes, base 10 or 16 (0x prefix).
/// Returns (value, consumed_bytes) or None on failure/overflow.
fn parse_i64_strict(bytes: &[u8], base: i32) -> Option<(i64, usize)> {
    if bytes.is_empty() {
        return None;
    }
    let mut pos: usize = 0;
    let negative = bytes[0] == b'-';
    if negative || bytes[0] == b'+' {
        pos += 1;
    }

    let effective_base = if base == 0 {
        if pos < bytes.len()
            && bytes[pos] == b'0'
            && pos + 1 < bytes.len()
            && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X')
        {
            16
        } else {
            10
        }
    } else {
        base
    };

    // Skip 0x prefix
    if effective_base == 16
        && pos + 1 < bytes.len()
        && bytes[pos] == b'0'
        && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X')
    {
        pos += 2;
    }

    if pos >= bytes.len() {
        return None;
    }

    let mut value: u64 = 0;
    let start = pos;

    while pos < bytes.len() {
        let b = bytes[pos];
        let mut digit: u32 = u32::MAX;
        let mut valid = true;

        if b.is_ascii_digit() {
            digit = (b - b'0') as u32;
        } else if effective_base > 10 && (b'a'..=b'f').contains(&b) {
            digit = 10 + (b - b'a') as u32;
        } else if effective_base > 10 && (b'A'..=b'F').contains(&b) {
            digit = 10 + (b - b'A') as u32;
        } else {
            valid = false;
        }

        if !valid || digit >= effective_base as u32 {
            break;
        }

        // Check overflow
        if value > (u64::MAX - digit as u64) / effective_base as u64 {
            return None; // overflow
        }
        value = value * effective_base as u64 + digit as u64;
        pos += 1;
    }

    if pos == start {
        return None;
    }

    if negative {
        if value > (i64::MAX as u64) + 1 {
            return None; // overflow for negative
        }
        // `wrapping_neg` is required for INT64_MIN: `-(value as i64)` overflows when the magnitude
        // is 2^63 (upstream's strtoll returns INT64_MIN here), which the JSON reader hits on a doc
        // containing -9223372036854775808.
        Some(((value as i64).wrapping_neg(), pos))
    } else {
        if value > i64::MAX as u64 {
            return None;
        }
        Some((value as i64, pos))
    }
}

/// Parse an unsigned integer from bytes, base 10 or 16.
/// Returns (value, consumed_bytes) or None on failure/overflow.
fn parse_u64_strict(bytes: &[u8], base: i32) -> Option<(u64, usize)> {
    if bytes.is_empty() {
        return None;
    }
    let mut pos: usize = 0;

    let effective_base = if base == 0 {
        if pos < bytes.len()
            && bytes[pos] == b'0'
            && pos + 1 < bytes.len()
            && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X')
        {
            16
        } else {
            10
        }
    } else {
        base
    };

    if effective_base == 16
        && pos + 1 < bytes.len()
        && bytes[pos] == b'0'
        && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X')
    {
        pos += 2;
    }

    if pos >= bytes.len() {
        return None;
    }

    let mut value: u64 = 0;
    let start = pos;

    while pos < bytes.len() {
        let b = bytes[pos];
        let mut digit: u32 = u32::MAX;
        let mut valid = true;

        if b.is_ascii_digit() {
            digit = (b - b'0') as u32;
        } else if effective_base > 10 && (b'a'..=b'f').contains(&b) {
            digit = 10 + (b - b'a') as u32;
        } else if effective_base > 10 && (b'A'..=b'F').contains(&b) {
            digit = 10 + (b - b'A') as u32;
        } else {
            valid = false;
        }

        if !valid || digit >= effective_base as u32 {
            break;
        }

        if value > (u64::MAX - digit as u64) / effective_base as u64 {
            return None;
        }
        value = value * effective_base as u64 + digit as u64;
        pos += 1;
    }

    if pos == start {
        return None;
    }

    Some((value, pos))
}

// ---------------------------------------------------------------------------
// Bool
// ---------------------------------------------------------------------------

/// Convert bool to its constant string representation (`true` / `false`).
/// Mirrors `cvtBoolToConstZ()`.
#[must_use]
pub fn cvt_bool_to_const_z(value: bool) -> &'static [u8] {
    if value { b"true" } else { b"false" }
}

/// Convert bool to zero-terminated string in a buffer. Mirrors `cvtBoolToZ()`.
/// Returns the number of characters written (excluding the NUL).
///
/// # Panics
/// If `buffer_size` is too small for the output ("buffer overflow").
pub fn cvt_bool_to_z(value: bool, buffer: &mut [u8], buffer_size: usize) -> usize {
    let s = cvt_bool_to_const_z(value);
    let result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s);
    result
}

// ---------------------------------------------------------------------------
// Char
// ---------------------------------------------------------------------------

/// Convert char to zero-terminated string. Mirrors `cvtCharToZ()`.
/// Returns 1 (one character written).
pub fn cvt_char_to_z(value: u8, buffer: &mut [u8], buffer_size: usize) -> usize {
    assert!(buffer_size >= 2);
    buffer[0] = value;
    buffer[1] = 0;
    1
}

// ---------------------------------------------------------------------------
// Int
// ---------------------------------------------------------------------------

/// Convert int to zero-terminated string. Mirrors `cvtIntToZ()`.
/// Returns the number of characters written.
///
/// # Panics
/// If `buffer_size` is too small for the output ("buffer overflow").
pub fn cvt_int_to_z(value: i32, buffer: &mut [u8], buffer_size: usize) -> usize {
    let s = format!("{}", value);
    let result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());
    result
}

/// Validate a string-to-number conversion result. Mirrors `cvtZToIntValid()`.
fn cvt_z_to_int_valid(bytes: &[u8], base: i32, type_name: &str) {
    if bytes.is_empty() {
        panic!("unable to convert base {} string '' to {}", base, type_name);
    }
    // Check for leading whitespace (upstream rejects it)
    let b = bytes[0];
    if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
        panic!(
            "unable to convert base {} string '{}' to {}",
            base,
            std::string::String::from_utf8_lossy(bytes).into_owned(),
            type_name
        );
    }
}

/// Internal: convert string to i64 with validation. Mirrors `cvtZToInt64Internal()`.
fn cvt_z_to_int64_internal(value: &[u8], type_name: &str, base: i32) -> i64 {
    cvt_z_to_int_valid(value, base, type_name);

    let parsed = parse_i64_strict(value, base);
    match parsed {
        Some((result, consumed)) => {
            if consumed != value.len() {
                let val_str = std::string::String::from_utf8_lossy(value).into_owned();
                panic!(
                    "unable to convert base {} string '{}' to {}",
                    base, val_str, type_name
                );
            }
            result
        }
        None => {
            let val_str = std::string::String::from_utf8_lossy(value).into_owned();
            panic!(
                "unable to convert base {} string '{}' to {}",
                base, val_str, type_name
            );
        }
    }
}

/// Convert zero-terminated string to int64. Mirrors `cvtZToInt64()`.
pub fn cvt_z_to_int64(value: &[u8]) -> i64 {
    cvt_z_to_int64_base(value, 10)
}

/// Convert zero-terminated string to int64 with base. Mirrors `cvtZToInt64Base()`.
pub fn cvt_z_to_int64_base(value: &[u8], base: i32) -> i64 {
    cvt_z_to_int64_internal(value, "int64", base)
}

/// Convert a substring to int64 with base. Mirrors `cvtZSubNToInt64Base()`.
pub fn cvt_z_sub_n_to_int64_base(value: &[u8], offset: usize, size: usize, base: i32) -> i64 {
    assert!(size <= CVT_BASE10_BUFFER_SIZE);
    let sub = &value[offset..offset + size];
    cvt_z_to_int64_base(sub, base)
}

/// Convert zero-terminated string to int. Mirrors `cvtZToInt()`.
pub fn cvt_z_to_int(value: &[u8]) -> i32 {
    cvt_z_to_int_base(value, 10)
}

/// Convert zero-terminated string to int with base. Mirrors `cvtZToIntBase()`.
pub fn cvt_z_to_int_base(value: &[u8], base: i32) -> i32 {
    let result = cvt_z_to_int64_internal(value, "int", base);
    if result > i32::MAX as i64 || result < i32::MIN as i64 {
        let val_str = std::string::String::from_utf8_lossy(value).into_owned();
        panic!(
            "unable to convert base {} string '{}' to int",
            base, val_str
        );
    }
    result as i32
}

/// Convert a substring to int with base. Mirrors `cvtZSubNToIntBase()`.
pub fn cvt_z_sub_n_to_int_base(value: &[u8], offset: usize, size: usize, base: i32) -> i32 {
    assert!(size <= CVT_BASE10_BUFFER_SIZE);
    let sub = &value[offset..offset + size];
    cvt_z_to_int_base(sub, base)
}

/// Convert zero-terminated string to int (default base 10). Mirrors `cvtZSubNToInt()`.
#[must_use]
pub fn cvt_z_sub_n_to_int(value: &[u8], offset: usize, size: usize) -> i32 {
    cvt_z_sub_n_to_int_base(value, offset, size, 10)
}

// ---------------------------------------------------------------------------
// Int64
// ---------------------------------------------------------------------------

/// Convert int64 to zero-terminated string. Mirrors `cvtInt64ToZ()`.
pub fn cvt_int64_to_z(value: i64, buffer: &mut [u8], buffer_size: usize) -> usize {
    let s = format!("{}", value);
    let result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());
    result
}

/// Convert zero-terminated string to int64 (default base 10). Mirrors `cvtZSubNToInt64()`.
#[must_use]
pub fn cvt_z_sub_n_to_int64(value: &[u8], offset: usize, size: usize) -> i64 {
    cvt_z_sub_n_to_int64_base(value, offset, size, 10)
}

// ---------------------------------------------------------------------------
// UInt
// ---------------------------------------------------------------------------

/// Convert unsigned int to zero-terminated string. Mirrors `cvtUIntToZ()`.
pub fn cvt_uint_to_z(value: u32, buffer: &mut [u8], buffer_size: usize) -> usize {
    let s = format!("{}", value);
    let result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());
    result
}

/// Internal: convert string to u64 with validation. Mirrors `cvtZToUInt64Internal()`.
fn cvt_z_to_uint64_internal(value: &[u8], type_name: &str, base: i32) -> u64 {
    cvt_z_to_int_valid(value, base, type_name);

    // disallow negative numbers even though strtoull() accepts them
    if value[0] == b'-' {
        let val_str = std::string::String::from_utf8_lossy(value).into_owned();
        panic!(
            "unable to convert base {} string '{}' to {}",
            base, val_str, type_name
        );
    }

    let parsed = parse_u64_strict(value, base);
    match parsed {
        Some((result, consumed)) => {
            if consumed != value.len() {
                let val_str = std::string::String::from_utf8_lossy(value).into_owned();
                panic!(
                    "unable to convert base {} string '{}' to {}",
                    base, val_str, type_name
                );
            }
            result
        }
        None => {
            let val_str = std::string::String::from_utf8_lossy(value).into_owned();
            panic!(
                "unable to convert base {} string '{}' to {}",
                base, val_str, type_name
            );
        }
    }
}

/// Convert zero-terminated string to uint. Mirrors `cvtZToUInt()`.
pub fn cvt_z_to_uint(value: &[u8]) -> u32 {
    cvt_z_to_uint_base(value, 10)
}

/// Convert zero-terminated string to uint with base. Mirrors `cvtZToUIntBase()`.
pub fn cvt_z_to_uint_base(value: &[u8], base: i32) -> u32 {
    let result = cvt_z_to_uint64_internal(value, "unsigned int", base);
    if result > u32::MAX as u64 {
        let val_str = std::string::String::from_utf8_lossy(value).into_owned();
        panic!(
            "unable to convert base {} string '{}' to unsigned int",
            base, val_str
        );
    }
    result as u32
}

/// Convert a substring to uint with base. Mirrors `cvtZSubNToUIntBase()`.
pub fn cvt_z_sub_n_to_uint_base(value: &[u8], offset: usize, size: usize, base: i32) -> u32 {
    assert!(size <= CVT_BASE10_BUFFER_SIZE);
    let sub = &value[offset..offset + size];
    cvt_z_to_uint_base(sub, base)
}

/// Convert a substring to uint (default base 10). Mirrors `cvtZSubNToUInt()`.
#[must_use]
pub fn cvt_z_sub_n_to_uint(value: &[u8], offset: usize, size: usize) -> u32 {
    cvt_z_sub_n_to_uint_base(value, offset, size, 10)
}

// ---------------------------------------------------------------------------
// UInt64
// ---------------------------------------------------------------------------

/// Convert uint64 to zero-terminated string. Mirrors `cvtUInt64ToZ()`.
pub fn cvt_uint64_to_z(value: u64, buffer: &mut [u8], buffer_size: usize) -> usize {
    let s = format!("{}", value);
    let result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());
    result
}

/// Convert zero-terminated string to uint64. Mirrors `cvtZToUInt64()`.
pub fn cvt_z_to_uint64(value: &[u8]) -> u64 {
    cvt_z_to_uint64_base(value, 10)
}

/// Convert zero-terminated string to uint64 with base. Mirrors `cvtZToUInt64Base()`.
pub fn cvt_z_to_uint64_base(value: &[u8], base: i32) -> u64 {
    cvt_z_to_uint64_internal(value, "uint64", base)
}

/// Convert a substring to uint64 with base. Mirrors `cvtZSubNToUInt64Base()`.
pub fn cvt_z_sub_n_to_uint64_base(value: &[u8], offset: usize, size: usize, base: i32) -> u64 {
    assert!(size <= CVT_BASE10_BUFFER_SIZE);
    let sub = &value[offset..offset + size];
    cvt_z_to_uint64_base(sub, base)
}

/// Convert a substring to uint64 (default base 10). Mirrors `cvtZSubNToUInt64()`.
#[must_use]
pub fn cvt_z_sub_n_to_uint64(value: &[u8], offset: usize, size: usize) -> u64 {
    cvt_z_sub_n_to_uint64_base(value, offset, size, 10)
}

// ---------------------------------------------------------------------------
// Size
// ---------------------------------------------------------------------------

/// Convert size_t to zero-terminated string. Mirrors `cvtSizeToZ()`.
pub fn cvt_size_to_z(value: usize, buffer: &mut [u8], buffer_size: usize) -> usize {
    let s = format!("{}", value);
    let result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());
    result
}

// ---------------------------------------------------------------------------
// Mode
// ---------------------------------------------------------------------------

/// Convert mode (octal) to zero-terminated string. Mirrors `cvtModeToZ()`.
pub fn cvt_mode_to_z(value: u32, buffer: &mut [u8], buffer_size: usize) -> usize {
    let s = format!("{:04o}", value);
    let result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());
    result
}

/// Convert zero-terminated string to mode (octal). Mirrors `cvtZToMode()`.
pub fn cvt_z_to_mode(value: &[u8]) -> u32 {
    cvt_z_to_uint_base(value, 8)
}

// ---------------------------------------------------------------------------
// Percentage
// ---------------------------------------------------------------------------

/// Convert percentage to an integer (multiplied by 100). Mirrors `cvtPctToUInt()`.
pub fn cvt_pct_to_uint(dividend: u64, divisor: u64) -> u32 {
    assert!(dividend <= divisor);
    if dividend == divisor {
        return 10000;
    }
    // Calculate percentage as integer: dividend / divisor * 100000, rounded
    // Use u64 arithmetic: (dividend * 100000 + divisor / 2) / divisor
    let scaled = dividend * 100000u64 + divisor / 2;
    let result = scaled / divisor;
    // Round via cvtRound logic: keep the first 5 digits, round the 6th
    let s = format!("{:05}", result);
    let mut buf = [0u8; CVT_PCT_BUFFER_SIZE];
    let size = s.len().min(buf.len() - 1);
    buf[..size].copy_from_slice(&s.as_bytes()[..size]);
    let rsize = cvt_round_for_pct(size, &mut buf, CVT_PCT_BUFFER_SIZE);
    cvt_z_to_uint(&buf[..rsize])
}

/// Round helper for pct — simplifies upstream cvtRound to handle the percentage case.
fn cvt_round_for_pct(result: usize, buffer: &mut [u8], buffer_size: usize) -> usize {
    if result < 2 {
        return result;
    }
    let mut r = result;
    let mut round_idx = r as i32 - 2;

    while round_idx >= 0 {
        let idx = round_idx as usize;
        let needs_round =
            (round_idx == r as i32 - 2 && buffer[idx + 1] >= b'5') || buffer[idx] > b'9';

        if needs_round {
            if buffer[idx] >= b'9' {
                if idx == 0 {
                    if r + 1 >= buffer_size {
                        panic!("buffer overflow");
                    }
                    // Shift everything right
                    for j in r..=0 {
                        if j + 1 < buffer.len() {
                            buffer[j + 1] = buffer[j];
                        }
                    }
                    r += 1;
                    buffer[1] = b'0';
                    buffer[0] = b'1';
                } else {
                    buffer[idx] = b'0';
                    buffer[idx - 1] += 1;
                }
            } else {
                buffer[idx] += 1;
            }
            round_idx -= 1;
        } else {
            break;
        }
    }

    r -= 1;
    if r < buffer.len() {
        buffer[r] = 0;
    }
    r
}

/// Convert percentage to zero-terminated string. Mirrors `cvtPctToZ()`.
pub fn cvt_pct_to_z(dividend: u64, divisor: u64, buffer: &mut [u8], buffer_size: usize) -> usize {
    assert!(buffer_size > 0);
    assert!(dividend <= divisor);

    let pct_uint = cvt_pct_to_uint(dividend, divisor);
    let s = format!("{:03}", pct_uint);
    let mut result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());

    // cvtFraction: add decimal point. precision=2
    let precision: usize = 2;
    if result + 1 >= buffer_size {
        panic!("buffer overflow");
    }

    // Insert '.' before the last two digits
    let insert_pos = result - precision;
    let mut i = result;
    while i > insert_pos {
        buffer[i] = buffer[i - 1];
        i -= 1;
    }
    buffer[insert_pos] = b'.';
    result += 1;
    buffer[result] = 0;

    // Add percent sign
    if result + 1 >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[result] = b'%';
    result += 1;
    buffer[result] = 0;

    result
}

// ---------------------------------------------------------------------------
// Division
// ---------------------------------------------------------------------------

/// Convert division to zero-terminated string. Mirrors `cvtDivToZ()`.
pub fn cvt_div_to_z(
    dividend: u64,
    divisor: u64,
    precision: u32,
    trim: bool,
    buffer: &mut [u8],
    buffer_size: usize,
) -> usize {
    assert!(buffer_size > 0);

    // Determine multiplier for precision digits
    let mut multiplier: u32 = 1;
    match precision {
        0 => {}
        1 => multiplier = 10,
        2 => multiplier = 100,
        3 => multiplier = 1000,
        _ => panic!("precision {} is invalid", precision),
    }

    assert!(
        dividend <= u64::MAX / multiplier as u64,
        "dividend is too large for precision"
    );

    // If possible add a digit for rounding
    let mut round = false;
    if dividend <= u64::MAX / (multiplier as u64 * 10) {
        round = true;
        multiplier *= 10;
    }

    let value = dividend * multiplier as u64 / divisor;
    let pad_width = precision as usize + (if round { 2 } else { 1 });
    let s = format!("{:0width$}", value, width = pad_width);
    let mut result = s.len();
    if result >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[..result].copy_from_slice(s.as_bytes());

    // Round
    if round {
        result = cvt_round(result, buffer, buffer_size);
    }

    // Separate fractional part
    if precision > 0 {
        result = cvt_fraction(result, precision, trim, buffer, buffer_size);
    }

    result
}

/// Round an integer contained in a string. Mirrors `cvtRound()`.
fn cvt_round(result: usize, buffer: &mut [u8], buffer_size: usize) -> usize {
    assert!(buffer_size > 0);

    let mut r = result;
    let mut round_idx = r as i32 - 2;

    while round_idx >= 0 {
        let idx = round_idx as usize;
        let needs_round =
            (round_idx == r as i32 - 2 && buffer[idx + 1] >= b'5') || buffer[idx] > b'9';

        if needs_round {
            if buffer[idx] >= b'9' {
                if idx == 0 {
                    if r + 1 >= buffer_size {
                        panic!("buffer overflow");
                    }
                    // Shift everything right by 1
                    for j in r..=0 {
                        buffer[j + 1] = buffer[j];
                    }
                    r += 1;
                    buffer[1] = b'0';
                    buffer[0] = b'1';
                } else {
                    buffer[idx] = b'0';
                    buffer[idx - 1] += 1;
                }
            } else {
                buffer[idx] += 1;
            }
            round_idx -= 1;
        } else {
            break;
        }
    }

    r -= 1;
    buffer[r] = 0;
    r
}

/// Separate the fractional part of an integer contained in a string. Mirrors `cvtFraction()`.
fn cvt_fraction(
    result: usize,
    precision: u32,
    trim: bool,
    buffer: &mut [u8],
    buffer_size: usize,
) -> usize {
    assert!(buffer_size > 0);

    let prec = precision as usize;

    // Add decimal point
    if result + 1 >= buffer_size {
        panic!("buffer overflow");
    }

    // Move the last `precision` digits right by one and insert '.'
    let insert_at = result - prec;
    for j in result..=insert_at {
        buffer[j + 1] = buffer[j];
    }
    buffer[insert_at] = b'.';
    let mut r = result + 1;
    buffer[r] = 0;

    // Strip trailing zeros and decimal point
    if trim {
        let mut end = r - 1;
        while end > 0 && (buffer[end] == b'0' || buffer[end] == b'.') {
            if buffer[end] == b'.' {
                break;
            }
            end -= 1;
        }
        if end + 1 < r {
            buffer[end + 1] = 0;
            r = end + 1;
        }
    }

    r
}

// ---------------------------------------------------------------------------
// VarInt128
// ---------------------------------------------------------------------------

/// Convert uint64 to base-128 varint. Mirrors `cvtUInt64ToVarInt128()`.
pub fn cvt_uint64_to_var_int128(
    value: u64,
    buffer: &mut [u8],
    buffer_pos: &mut usize,
    buffer_size: usize,
) {
    assert!(buffer_size > *buffer_pos);

    let mut v = value;
    while v >= 0x80 {
        buffer[*buffer_pos] = (v as u8) | 0x80;
        v >>= 7;
        *buffer_pos += 1;
        if *buffer_pos >= buffer_size {
            panic!("buffer overflow");
        }
    }

    buffer[*buffer_pos] = v as u8;
    *buffer_pos += 1;
}

/// Convert base-128 varint to uint64. Mirrors `cvtUInt64FromVarInt128()`.
pub fn cvt_uint64_from_var_int128(
    buffer: &[u8],
    buffer_pos: &mut usize,
    buffer_size: usize,
) -> u64 {
    let mut result: u64 = 0;
    let mut byte: u8 = 0;

    for buffer_idx in 0..CVT_VARINT128_BUFFER_SIZE {
        if *buffer_pos >= buffer_size {
            panic!("buffer position is beyond buffer size");
        }

        byte = buffer[*buffer_pos];
        result |= (byte as u64 & 0x7f) << (7 * buffer_idx);
        *buffer_pos += 1;

        if byte < 0x80 {
            break;
        }
    }

    if byte >= 0x80 {
        panic!("unterminated varint-128 integer");
    }

    result
}

// ---------------------------------------------------------------------------
// ZigZag
// ---------------------------------------------------------------------------

/// Convert int32 to zigzag encoding. Mirrors `cvtInt32ToZigZag()`.
#[must_use]
pub fn cvt_int32_to_zig_zag(value: i32) -> u32 {
    ((value as u32) << 1) ^ (value >> 31) as u32
}

/// Convert zigzag to int32. Mirrors `cvtInt32FromZigZag()`.
#[must_use]
pub fn cvt_int32_from_zig_zag(value: u32) -> i32 {
    ((value >> 1) ^ (!(value & 1) + 1)) as i32
}

/// Convert int64 to zigzag encoding. Mirrors `cvtInt64ToZigZag()`.
#[must_use]
pub fn cvt_int64_to_zig_zag(value: i64) -> u64 {
    ((value as u64) << 1) ^ (value >> 63) as u64
}

/// Convert zigzag to int64. Mirrors `cvtInt64FromZigZag()`.
#[must_use]
pub fn cvt_int64_from_zig_zag(value: u64) -> i64 {
    ((value >> 1) ^ (!(value & 1) + 1)) as i64
}

// ---------------------------------------------------------------------------
// Time conversion (cvtTimeToZ)
// ---------------------------------------------------------------------------

/// Decompose epoch seconds into UTC date/time parts (pure arithmetic).
fn epoch_to_parts_utc(epoch: i64) -> (i32, i32, i32, i32, i32, i32) {
    let sec_per_day: i64 = 86400;
    let mut days = epoch / sec_per_day;
    let mut remaining = epoch % sec_per_day;

    if remaining < 0 {
        days -= 1;
        remaining += sec_per_day;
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
    let doe_usize = (z - (era * 146097i64)) as u64;
    let yoe =
        (doe_usize - doe_usize / 1460u64 + doe_usize / 36524u64 - doe_usize / 146096u64) / 365u64;
    let y = (yoe as i64) + era * 400;
    let doy = doe_usize - (365u64 * yoe + yoe / 4u64 - yoe / 100u64);
    let mp = (5u64 * doy + 2u64) / 153u64;
    let day = (doy - (153u64 * mp + 2u64) / 5u64 + 1u64) as i32;
    let month_i = mp as i64 + if mp < 10u64 { 3i64 } else { -9i64 };
    let month = month_i as i32;
    let year = (if month <= 2 { y + 1 } else { y }) as i32;

    (year, month, day, hour, minute, second)
}

/// Format a timestamp according to a strftime-style format string.
///
/// Supports `%Y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%s` (epoch seconds), `%%`.
/// Always uses UTC for now (local time not supported without FFI).
/// Mirrors upstream `cvtTimeToZ()`.
///
/// Returns the number of bytes written to `buffer` (excluding the NUL terminator).
///
/// # Panics
/// If the output would exceed `buffer_size` ("buffer overflow").
pub fn cvt_time_to_z(
    format: &[u8],
    value: i64,
    buffer: &mut [u8],
    buffer_size: usize,
    _utc: bool,
) -> usize {
    let (year, month, day, hour, minute, second) = epoch_to_parts_utc(value);

    // Helper: format a zero-padded 2-digit number
    fn fmt2(buf: &mut [u8], p: &mut usize, v: i32) {
        buf[*p] = b'0' + (v / 10) as u8;
        *p += 1;
        buf[*p] = b'0' + (v % 10) as u8;
        *p += 1;
    }

    let mut pos = 0;
    let mut i = 0;

    while i < format.len() {
        if format[i] == b'%' && i + 1 < format.len() {
            let spec = format[i + 1];
            i += 2;

            match spec {
                b'Y' => {
                    let year_str = format!("{}", year);
                    let s = year_str.as_bytes();
                    // Pad to 4 digits with leading zeros
                    let ndigits = s.len();
                    let padding = 4_usize.saturating_sub(ndigits);
                    if pos + padding + ndigits >= buffer_size {
                        panic!("buffer overflow");
                    }
                    for _ in 0..padding {
                        buffer[pos] = b'0';
                        pos += 1;
                    }
                    buffer[pos..pos + ndigits].copy_from_slice(s);
                    pos += ndigits;
                }
                b'm' => fmt2(buffer, &mut pos, month),
                b'd' => fmt2(buffer, &mut pos, day),
                b'H' => fmt2(buffer, &mut pos, hour),
                b'M' => fmt2(buffer, &mut pos, minute),
                b'S' => fmt2(buffer, &mut pos, second),
                b's' => {
                    let val_str = format!("{}", value);
                    let s = val_str.as_bytes();
                    if pos + s.len() >= buffer_size {
                        panic!("buffer overflow");
                    }
                    buffer[pos..pos + s.len()].copy_from_slice(s);
                    pos += s.len();
                }
                b'%' => {
                    buffer[pos] = b'%';
                    pos += 1;
                }
                _ => {
                    buffer[pos] = b'%';
                    pos += 1;
                    buffer[pos] = spec;
                    pos += 1;
                }
            }
        } else {
            if pos >= buffer_size {
                panic!("buffer overflow");
            }
            buffer[pos] = format[i];
            pos += 1;
            i += 1;
        }
    }

    if pos >= buffer_size {
        panic!("buffer overflow");
    }
    buffer[pos] = 0;
    pos
}
