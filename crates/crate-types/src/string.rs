use crate::string_list::StringList;
use std::cmp::Ordering;

const STRING_SIZE_MAX: usize = 1073741824;
const STRING_EXTRA_MIN: usize = 64;

fn check_size(size: usize) {
    assert!(
        size <= STRING_SIZE_MAX,
        "string size must be <= 1073741824 bytes"
    );
}

/// Byte-oriented string, ported from pgBackRest `src/common/type/string.c`.
///
/// Unlike `std::string::String` (UTF-8 only), this type holds arbitrary bytes and only converts to
/// text when formatting. Raw bytes round-trip exactly.
///
/// Like the upstream object, the payload length (`used`) is tracked separately from any trailing
/// terminator that [`String::z`] materializes, so requesting `z()` never changes [`String::size`].
///
#[derive(Debug)]
pub struct String {
    /// Allocation; `data[..used]` is the payload, `data[used]` may hold a NUL terminator.
    data: Vec<u8>,
    /// Bytes in use. Mirrors upstream `StringPub::size`.
    used: usize,
    /// Extra space allocated for expansion (after `used`). Mirrors upstream `StringPub::extra`.
    extra: usize,
}

impl String {
    /// Create a new empty string (concatenation starter). Mirrors `strNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            used: 0,
            extra: 0,
        }
    }

    /// Create a fixed-length string from raw bytes. Mirrors `strNewZN()`.
    #[must_use]
    pub fn from_bytes(source: &[u8]) -> Self {
        check_size(source.len());
        Self {
            data: source.to_vec(),
            used: source.len(),
            extra: 0,
        }
    }

    /// Create from NUL-terminated-like input, truncating at the first NUL. Mirrors `strNewZ()`.
    #[must_use]
    pub fn from_z(source: &[u8]) -> Self {
        let len = source
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(source.len());
        Self::from_bytes(&source[..len])
    }

    /// Create from a counted buffer, truncating at the first NUL within `size` bytes.
    /// Mirrors `strNewZN()`.
    #[must_use]
    pub fn from_z_n(source: &[u8], size: usize) -> Self {
        Self::from_z(&source[..size])
    }

    /// Create a string from a StringId. Mirrors `strNewStrId()`.
    #[must_use]
    pub fn from_string_id(str_id: crate::string_id::StringId) -> Self {
        let mut buf = [0u8; crate::string_id::STRID_MAX];
        let size = crate::string_id::str_id_to_zn(str_id, &mut buf);
        Self::from_bytes(&buf[..size])
    }

    /// Convenience over [`String::from_bytes`] for UTF-8 text.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn from_str(text: &str) -> Self {
        Self::from_bytes(text.as_bytes())
    }

    /// Used bytes, not counting any terminator. Mirrors `strSize()`.
    #[must_use]
    pub fn size(&self) -> usize {
        self.used
    }

    /// True when no bytes are used. Mirrors `strEmpty()`.
    #[must_use]
    pub fn empty(&self) -> bool {
        self.used == 0
    }

    /// The payload bytes. Mirrors `strZ()` without the terminator.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.data[..self.used]
    }

    /// The payload bytes plus a trailing NUL, i.e. what upstream callers pass to C APIs.
    ///
    /// Mirrors `strZ()`. The terminator is materialized on demand in the trailing slot and is not
    /// counted by [`String::size`].
    #[must_use]
    pub fn z(&mut self) -> &[u8] {
        if self.data.len() <= self.used {
            self.data.push(0);
        }
        self.data[self.used] = 0;
        &self.data[..=self.used]
    }

    /// Truncate the string to `used` bytes. Mirrors `strTruncIdx()`.
    pub fn truncate(&mut self, used_new: usize) {
        assert!(used_new <= self.used, "truncate past current size");
        self.used = used_new;
        if self.data.len() > self.used {
            self.data[self.used] = 0;
        }
    }

    /// Resize the string's payload to `new_size` bytes, zero-filling growth. Mirrors
    /// `strResize()`/`strNewFixed()` sizing intent.
    pub fn resize(&mut self, new_size: usize) {
        check_size(new_size);
        self.data.resize(new_size, 0);
        self.used = new_size;
    }

    /// Ensure space for `requested` more bytes, growing the allocation as needed.
    /// Mirrors the upstream `strResize()` helper (`string.c:395-429`).
    fn resize_for_append(&mut self, requested: usize) {
        if requested > self.extra {
            let total_new = self.used + requested;
            check_size(total_new);
            let new_extra = requested + (total_new / 2);
            self.extra = if new_extra < STRING_EXTRA_MIN {
                STRING_EXTRA_MIN
            } else {
                new_extra
            };
            let new_len = self.used + self.extra + 1;
            if self.data.len() < new_len {
                self.data.resize(new_len, 0);
            }
        }
    }

    // NOTE: `ensure_capacity` was removed; `resize_for_append` replaced it.

    /// Append another string. Mirrors `strCat()`.
    pub fn cat(&mut self, other: &String) -> &Self {
        self.cat_bytes(other.bytes())
    }

    /// Append raw bytes. Mirrors `strCatZ()`.
    pub fn cat_z(&mut self, other: &[u8]) -> &Self {
        self.cat_bytes(other)
    }

    fn cat_bytes(&mut self, other: &[u8]) -> &Self {
        if !other.is_empty() {
            self.resize_for_append(other.len());
            self.data[self.used..self.used + other.len()].copy_from_slice(other);
            self.used += other.len();
            self.extra -= other.len();
            self.data[self.used] = 0;
        }
        self
    }

    /// Append a single byte. Mirrors `strCatChr()`.
    pub fn cat_chr(&mut self, byte: u8) -> &Self {
        assert!(byte != 0);
        self.resize_for_append(1);
        self.data[self.used] = byte;
        self.used += 1;
        self.extra -= 1;
        self.data[self.used] = 0;
        self
    }

    /// Append at most `cat_size` bytes. Mirrors `strCatZN()`; a zero `cat_size` is a no-op.
    pub fn cat_zn(&mut self, source: &[u8], cat_size: usize) -> &Self {
        if cat_size != 0 {
            assert!(source.len() >= cat_size);
            self.cat_bytes(&source[..cat_size]);
        }
        self
    }

    /// Append the contents of a byte slice. Mirrors `strCatBuf()`.
    pub fn cat_buf(&mut self, source: &[u8]) -> &Self {
        self.cat_bytes(source)
    }

    /// Create a new string from a Rust `format!()` result. Mirrors `strNewFmt()`.
    ///
    /// The mapping is:
    /// upstream `strNewFmt("%s %d", str, n)` → `String::from_std_str(format!("{} {}", str, n))`.
    #[must_use]
    pub fn from_std_str(s: &str) -> Self {
        Self::from_bytes(s.as_bytes())
    }

    /// Append a Rust `format!()` result. Mirrors `strCatFmt()`.
    pub fn cat_std_str(&mut self, s: &str) -> &Self {
        self.cat_z(s.as_bytes())
    }

    /// Deep copy. Mirrors `strDup()`.
    #[must_use]
    pub fn dup(&self) -> Self {
        Self::from_bytes(self.bytes())
    }

    /// Trim ASCII whitespace from both ends, in place. Mirrors `strTrim()`.
    pub fn trim(&mut self) -> &Self {
        if self.used != 0 {
            let mut start: usize = 0;
            while start < self.used
                && (self.bytes()[start] == b' '
                    || self.bytes()[start] == b'\t'
                    || self.bytes()[start] == b'\r'
                    || self.bytes()[start] == b'\n')
            {
                start += 1;
            }
            let mut end: usize = self.used;
            while end > start
                && (self.bytes()[end - 1] == b' '
                    || self.bytes()[end - 1] == b'\t'
                    || self.bytes()[end - 1] == b'\r'
                    || self.bytes()[end - 1] == b'\n')
            {
                end -= 1;
            }

            let new_len = end - start;
            if start > 0 || new_len < self.used {
                self.data.copy_within(start..start + new_len, 0);
                self.used = new_len;
                self.data[self.used] = 0;
            }
        }
        self
    }

    /// First byte of the string, if any.
    #[must_use]
    pub fn first_byte(&self) -> Option<u8> {
        if self.empty() {
            None
        } else {
            Some(self.bytes()[0])
        }
    }

    /// Last byte of the string, if any.
    #[must_use]
    pub fn last_byte(&self) -> Option<u8> {
        if self.empty() {
            None
        } else {
            Some(self.bytes()[self.used - 1])
        }
    }

    /// C-style byte compare (-1, 0, 1). Mirrors `strCmp()`.
    #[must_use]
    pub fn compare(&self, other: &String) -> i32 {
        let a = self.bytes();
        let b = other.bytes();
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

    /// Equality of bytes. Mirrors `strEq()`.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn eq(&self, other: &String) -> bool {
        self.bytes() == other.bytes()
    }

    /// Equality against raw bytes. Mirrors `strEqZ()`.
    #[must_use]
    pub fn eq_z(&self, other: &[u8]) -> bool {
        self.bytes() == other
    }

    /// Upper-case the first byte (ASCII). Mirrors `strFirstUpper()`.
    pub fn first_upper(&mut self) -> &Self {
        if !self.empty() {
            let b = self.bytes()[0];
            if b.is_ascii_lowercase() {
                self.data[0] = b.to_ascii_uppercase();
            }
        }
        self
    }

    /// Lower-case the first byte (ASCII). Mirrors `strFirstLower()`.
    pub fn first_lower(&mut self) -> &Self {
        if !self.empty() {
            let b = self.bytes()[0];
            if b.is_ascii_uppercase() {
                self.data[0] = b.to_ascii_lowercase();
            }
        }
        self
    }

    /// Lower-case every byte (ASCII). Mirrors `strLower()`.
    pub fn lower(&mut self) -> &Self {
        for byte in &mut self.data[..self.used] {
            if byte.is_ascii_uppercase() {
                *byte = byte.to_ascii_lowercase();
            }
        }
        self
    }

    /// Substring from `start` to the end. Mirrors `strSub()`.
    #[must_use]
    pub fn sub(&self, start: usize) -> Self {
        assert!(start <= self.used, "sub start out of range");
        Self::from_bytes(&self.bytes()[start..])
    }

    /// Substring of `sub_size` bytes starting at `start`. Mirrors `strSubN()`.
    #[must_use]
    pub fn sub_n(&self, start: usize, sub_size: usize) -> Self {
        assert!(start <= self.used, "sub_n start out of range");
        assert!(start + sub_size <= self.used, "sub_n past end");
        Self::from_bytes(&self.bytes()[start..start + sub_size])
    }

    /// True when the string starts with `prefix`. Mirrors `strBeginsWith()`.
    #[must_use]
    pub fn begins_with(&self, prefix: &String) -> bool {
        self.begins_with_z(prefix.bytes())
    }

    /// True when the string starts with `prefix`. Mirrors `strBeginsWithZ()`.
    #[must_use]
    pub fn begins_with_z(&self, prefix: &[u8]) -> bool {
        if self.used < prefix.len() {
            return false;
        }
        &self.bytes()[..prefix.len()] == prefix
    }

    /// True when the string ends with `suffix`. Mirrors `strEndsWith()`.
    #[must_use]
    pub fn ends_with(&self, suffix: &String) -> bool {
        self.ends_with_z(suffix.bytes())
    }

    /// True when the string ends with `suffix`. Mirrors `strEndsWithZ()`.
    #[must_use]
    pub fn ends_with_z(&self, suffix: &[u8]) -> bool {
        if self.used < suffix.len() {
            return false;
        }
        &self.bytes()[self.used - suffix.len()..] == suffix
    }

    /// Index of the first occurrence of `byte`, or -1. Mirrors `strChr()`.
    #[must_use]
    pub fn chr(&self, byte: u8) -> i32 {
        self.data[..self.used]
            .iter()
            .position(|&other| other == byte)
            .map_or(-1, |idx| idx as i32)
    }

    /// Replace every occurrence of `find` with `replace`. Mirrors `strReplaceChr()`.
    pub fn replace_chr(&mut self, find: u8, replace: u8) -> &Self {
        for byte in &mut self.data[..self.used] {
            if *byte == find {
                *byte = replace;
            }
        }
        self
    }

    /// Truncate from index `idx` to the end. Mirrors `strTruncIdx()`.
    pub fn truncate_idx(&mut self, idx: i32) -> &Self {
        assert!(
            idx >= 0 && (idx as usize) <= self.used,
            "assertion 'idx >= 0 && (size_t)idx <= strSize(this)' failed"
        );
        self.truncate(idx as usize);
        self
    }

    /// Lossy UTF-8 rendering for log/message purposes. Arbitrary bytes are replaced per Rust's
    /// `from_utf8_lossy`, never used on the wire. Mirrors the `strToLog()` rendering intent.
    #[must_use]
    pub fn log_text(&self) -> std::string::String {
        std::string::String::from_utf8_lossy(self.bytes()).into_owned()
    }

    /// Return the file part of a path (everything after the last `/`, or the whole string).
    /// Mirrors `strBase()`.
    #[must_use]
    pub fn base(&self) -> Self {
        Self::from_z(self.base_z())
    }

    /// Return the file part of a path as a byte slice (no copy). Mirrors `strBaseZ()`.
    #[must_use]
    pub fn base_z(&self) -> &[u8] {
        if self.used == 0 {
            return b"";
        }
        let mut end = self.used;
        while end > 0 && self.data[end - 1] != b'/' {
            end -= 1;
        }
        &self.data[end..self.used]
    }

    /// Create a string from a timestamp, matching `strNewTimeP()` (`string.c:214-232`).
    ///
    /// Format uses `strftime`-style specifiers (`%Y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%%`).
    /// Uses UTC only (see convert.rs docs for the rationale).
    #[must_use]
    pub fn from_time(format: &[u8], timestamp: i64, utc: bool) -> Self {
        let mut buf = [0u8; 64];
        let n = crate::cvt_time_to_z(format, timestamp, &mut buf, 64, utc);
        Self::from_bytes(&buf[..n])
    }

    /// Append a timestamp, matching `strCatTimeP()` (`string.c:574-593`).
    pub fn cat_time(&mut self, format: &[u8], timestamp: i64, utc: bool) -> &Self {
        let mut buf = [0u8; 64];
        let n = crate::cvt_time_to_z(format, timestamp, &mut buf, 64, utc);
        self.cat_bytes(&buf[..n]);
        self
    }

    /// Create a string from binary data encoded with the specified type, matching `strNewEncode()`.
    #[must_use]
    pub fn from_encode(_type: crate::EncodingType, source: &[u8]) -> Self {
        crate::encode_to_str(_type, source)
    }

    /// Append encoded binary data, matching `strCatEncode()`.
    pub fn cat_encode(&mut self, _type: crate::EncodingType, source: &[u8]) -> &Self {
        let encoded = crate::encode_to_str(_type, source);
        self.cat(&encoded);
        self
    }

    /// Return the path part of a string (everything before the last `/`, or empty).
    /// Mirrors `strPath()`.
    #[must_use]
    pub fn path(&self) -> Self {
        if self.used == 0 {
            return Self::new();
        }
        let mut end = self.used;
        while end > 0 && self.data[end - 1] != b'/' {
            end -= 1;
        }
        let path_len = if end <= 1 { end } else { end - 1 };
        Self::from_bytes(&self.data[..path_len])
    }

    /// Combine with a base path to get an absolute path. Mirrors `strPathAbsolute()`.
    #[must_use]
    pub fn path_absolute(&self, base: &String) -> Self {
        if self.used == 0 {
            return Self::new();
        }

        // Path is already absolute
        if self.used > 0 && self.data[0] == b'/' {
            return self.dup();
        }

        // Base must be absolute
        if base.used == 0 || base.data[0] != b'/' {
            panic!("base path '{}' is not absolute", base.log_text());
        }

        let mut base_list = StringList::from_split(base, b"/");
        let mut path_list = StringList::from_split(self, b"/");

        while !path_list.is_empty() {
            let path_part = path_list.get(0);

            if path_part.size() == 0 {
                if path_list.size() == 1 {
                    path_list.remove_idx(0);
                    break;
                }
                panic!("'{}' is not a valid relative path", self.log_text());
            }

            let dotdot = String::from_bytes(b"..");
            let dot = String::from_bytes(b".");

            if path_part.eq(&dotdot) {
                let base_part = base_list.get(base_list.size() - 1);
                if base_part.size() == 0 {
                    panic!(
                        "relative path '{}' goes back too far in base path '{}'",
                        self.log_text(),
                        base.log_text()
                    );
                }
                base_list.remove_idx(base_list.size() - 1);
            } else if !path_part.eq(&dot) {
                base_list.add(path_part);
            }

            path_list.remove_idx(0);
        }

        let result = if base_list.size() == 1 {
            String::from_bytes(b"/")
        } else {
            base_list.join(b"/")
        };

        // Verify no stray .. or //
        let bytes = result.bytes();
        let mut stray = false;
        for i in 0..bytes.len() - 2 {
            if bytes[i] == b'/' && bytes[i + 1] == b'.' && bytes[i + 2] == b'.' {
                stray = true;
                break;
            }
        }
        for i in 0..bytes.len() - 1 {
            if bytes[i] == b'/' && bytes[i + 1] == b'/' {
                stray = true;
                break;
            }
        }
        if stray {
            panic!("result path '{}' is not absolute", result.log_text());
        }

        result
    }

    /// Pointer to zero-terminated string, or empty string (`strZNull()`). Returns an empty byte
    /// slice when the string is empty (rather than NULL), tailored for Rust consumers.
    #[must_use]
    pub fn z_null(&self) -> &[u8] {
        self.bytes()
    }

    /// Human-readable file-size formatting. Mirrors `strSizeFormat()`. Returns a new String.
    #[must_use]
    pub fn size_format(size: u64) -> Self {
        if size < 1024 {
            Self::from_bytes(format!("{}B", size).as_bytes())
        } else {
            let (divisor, suffix): (u64, &[u8]);

            if size < 1024 * 1024 {
                divisor = 1024;
                suffix = b"KB";
            } else if size < 1024 * 1024 * 1024 {
                divisor = 1024 * 1024;
                suffix = b"MB";
            } else {
                divisor = 1024 * 1024 * 1024;
                suffix = b"GB";
            }

            // Simple integer division for the size format.
            // Upstream uses cvtDivToZ with precision; we do integer division.
            let quotient = size / divisor;
            let mut result = Self::from_bytes(format!("{}", quotient).as_bytes());
            result.cat_z(suffix);
            result
        }
    }

    /// Get the payload bytes (alias for [`String::bytes`]) for `strZNull`-style access.
    /// Mirrors `strZNull()` which returns NULL for a NULL string (our type is always non-NULL so
    /// this always returns the payload).
    #[must_use]
    pub fn as_z_null(&self) -> &[u8] {
        self.bytes()
    }
}

impl Clone for String {
    fn clone(&self) -> Self {
        Self::from_bytes(self.bytes())
    }
}

impl std::cmp::PartialEq for String {
    fn eq(&self, other: &Self) -> bool {
        self.eq(other)
    }
}

impl std::cmp::PartialEq<&[u8]> for String {
    fn eq(&self, other: &&[u8]) -> bool {
        self.eq_z(other)
    }
}

impl std::cmp::PartialOrd for String {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let c = self.compare(other);
        if c < 0 {
            Some(Ordering::Less)
        } else if c > 0 {
            Some(Ordering::Greater)
        } else {
            Some(Ordering::Equal)
        }
    }
}

impl Default for String {
    fn default() -> Self {
        Self::new()
    }
}
