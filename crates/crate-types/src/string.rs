use std::cmp::Ordering;

const STRING_SIZE_MAX: usize = 1073741824;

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
#[derive(Debug)]
pub struct String {
    /// Allocation; `data[..used]` is the payload, `data[used]` may hold a NUL terminator.
    data: Vec<u8>,
    /// Bytes in use. Mirrors upstream `StringPub::size`.
    used: usize,
}

impl String {
    /// Create a new empty string (concatenation starter). Mirrors `strNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            used: 0,
        }
    }

    /// Create a fixed-length string from raw bytes. Mirrors `strNewZN()`.
    #[must_use]
    pub fn from_bytes(source: &[u8]) -> Self {
        check_size(source.len());
        Self {
            data: source.to_vec(),
            used: source.len(),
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

    /// Grow the allocation so `used + count` bytes can be written at the payload tail.
    fn ensure_capacity(&mut self, count: usize) {
        if self.data.len() < self.used + count {
            self.data.resize(self.used + count, 0);
        }
    }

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
            self.ensure_capacity(other.len());
            self.data[self.used..self.used + other.len()].copy_from_slice(other);
            self.used += other.len();
        }
        self
    }

    /// Append a single byte. Mirrors `strCatChr()`.
    pub fn cat_chr(&mut self, byte: u8) -> &Self {
        assert!(byte != 0);
        self.ensure_capacity(1);
        self.data[self.used] = byte;
        self.used += 1;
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
        for i in 0..self.used {
            if self.data[i] == byte {
                return i as i32;
            }
        }
        -1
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
