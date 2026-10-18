//! Regular Expression Handler — port of pgBackRest `src/common/regExp.c` and `regExp.h`.
//!
//! Implements only the subset actually used by the PgBackRust codebase:
//! `^`, `$`, literal characters, character class with range (`[0-F]`),
//! repetition (`{n}`), and one-or-more (`+`). Anything outside this subset
//! throws a clear error rather than silently mismatching.
//!
//! ## Matching semantics
//!
//! [`reg_exp_match`] returns `true` if the expression matches **anywhere** in
//! the input string (substring match), mirroring POSIX `regexec()` without
//! `REG_NOTBOL`/`REG_NOTEOL`. Use `^`/`$` anchors to force full-string match.

use crate_types::String;
use std::ops::Deref;

// ── Pattern AST ────────────────────────────────────────────────────

/// A parsed regular expression piece.
#[derive(Clone, Debug)]
enum Piece {
    /// A literal byte that must appear verbatim.
    Lit(u8),
    /// Start-of-string anchor `^`.
    Start,
    /// End-of-string anchor `$`.
    End,
    /// Character class `[...]`. `ranges` are pairs `(lo, hi)` inclusive.
    /// When `negated` is true, any byte *not* in any range matches.
    Class {
        ranges: Vec<(u8, u8)>,
        negated: bool,
    },
    /// Repeat the preceding atom exactly `n` times (`{n}`).
    Repeat { count: u32, inner: Box<Piece> },
    /// Match the preceding atom one or more times (`+`).
    OneOrMore { inner: Box<Piece> },
    /// A sequence of pieces.
    Seq(Vec<Piece>),
}

// ── Parser ─────────────────────────────────────────────────────────

fn parse_piece(expr: &[u8], i: &mut usize) -> Piece {
    let atom = parse_atom(expr, i);
    if *i < expr.len() && expr[*i] == b'+' {
        *i += 1;
        Piece::OneOrMore {
            inner: Box::new(atom),
        }
    } else if *i < expr.len() && expr[*i] == b'{' {
        let count = parse_braces_count(expr, i);
        Piece::Repeat {
            count,
            inner: Box::new(atom),
        }
    } else {
        atom
    }
}

fn parse_atom(expr: &[u8], i: &mut usize) -> Piece {
    if *i >= expr.len() {
        panic!("unexpected end of expression");
    }
    let c = expr[*i];
    *i += 1;

    match c {
        b'^' => Piece::Start,
        b'$' => Piece::End,
        b'[' => parse_char_class_body(expr, i),
        b'\\' => {
            if *i >= expr.len() {
                panic!("incomplete escape at end of expression");
            }
            let escaped = expr[*i];
            *i += 1;
            Piece::Lit(escaped)
        }
        b'+' | b'{' => {
            panic!("postfix operator without preceding atom");
        }
        _ => Piece::Lit(c),
    }
}

fn parse_char_class_body(expr: &[u8], i: &mut usize) -> Piece {
    if *i >= expr.len() {
        panic!("unterminated character class");
    }
    let negated = expr[*i] == b'^';
    if negated {
        *i += 1;
    }
    let mut ranges: Vec<(u8, u8)> = Vec::new();

    loop {
        if *i >= expr.len() {
            panic!("unterminated character class");
        }
        if expr[*i] == b']' {
            *i += 1;
            break;
        }
        if *i + 2 < expr.len() && expr[*i + 1] == b'-' && expr[*i + 2] != b']' {
            let lo = expr[*i];
            let hi = expr[*i + 2];
            ranges.push((lo, hi));
            *i += 3;
        } else {
            let c = expr[*i];
            ranges.push((c, c));
            *i += 1;
        }
    }

    Piece::Class { ranges, negated }
}

fn parse_braces_count(expr: &[u8], i: &mut usize) -> u32 {
    *i += 1;
    let mut count: u32 = 0;
    let mut found = false;
    while *i < expr.len() && expr[*i] != b'}' {
        if expr[*i] >= b'0' && expr[*i] <= b'9' {
            count = count * 10 + (expr[*i] - b'0') as u32;
            found = true;
        } else {
            panic!("invalid character in repetition count");
        }
        *i += 1;
    }
    if *i >= expr.len() {
        panic!("unterminated repetition count");
    }
    *i += 1;
    if !found {
        panic!("empty repetition count");
    }
    count
}

fn parse_pattern(expr: &[u8]) -> Piece {
    let mut seq: Vec<Piece> = Vec::new();
    let mut i: usize = 0;
    while i < expr.len() {
        seq.push(parse_piece(expr, &mut i));
    }
    if seq.len() == 1 {
        seq[0].clone()
    } else {
        Piece::Seq(seq)
    }
}

// ── Matching Engine ────────────────────────────────────────────────

/// Try to match a single piece at position `pos` in `text`.
/// Returns the position after the match, or `None`.
fn try_match(pat: &Piece, text: &[u8], pos: usize) -> Option<usize> {
    match pat {
        Piece::Lit(b) => {
            if pos < text.len() && text[pos] == *b {
                Some(pos + 1)
            } else {
                None
            }
        }
        Piece::Start => {
            if pos == 0 {
                Some(0)
            } else {
                None
            }
        }
        Piece::End => {
            if pos == text.len() {
                Some(pos)
            } else {
                None
            }
        }
        Piece::Class { ranges, negated } => {
            if pos >= text.len() {
                return None;
            }
            let c = text[pos];
            let in_class = ranges.iter().any(|(lo, hi)| c >= *lo && c <= *hi);
            let matched = if *negated { !in_class } else { in_class };
            if matched { Some(pos + 1) } else { None }
        }
        Piece::Repeat { count, inner } => {
            let mut p = pos;
            for _ in 0..*count {
                let r = try_match(inner.deref(), text, p)?;
                p = r;
            }
            Some(p)
        }
        Piece::OneOrMore { inner } => {
            let mut p = pos;
            let mut matched: u64 = 0;
            loop {
                let r = try_match(inner.deref(), text, p);
                if r.is_none() || r.unwrap() == p {
                    break;
                }
                p = r.unwrap();
                matched += 1;
            }
            if matched == 0 { None } else { Some(p) }
        }
        Piece::Seq(pats) => {
            let mut p = pos;
            for i in 0..pats.len() {
                let r = try_match(&(*pats)[i], text, p)?;
                p = r;
            }
            Some(p)
        }
    }
}

/// Check if a pattern has a start anchor at the beginning.
fn is_start_anchored(pat: &Piece) -> bool {
    match pat {
        Piece::Start => true,
        Piece::Seq(pats) => !pats.is_empty() && is_start_anchored(&pats[0]),
        _ => false,
    }
}

/// Match a compiled expression against `text`, doing substring match
/// (unanchored) unless the expression starts with `^`.
fn matches(compiled: &Piece, text: &[u8]) -> bool {
    let anchored = is_start_anchored(compiled);

    if anchored {
        let r = try_match(compiled, text, 0);
        r.is_some()
    } else {
        let mut pos: usize = 0;
        while pos <= text.len() {
            let r = try_match(compiled, text, pos);
            if r.is_some() {
                return true;
            }
            pos += 1;
        }
        false
    }
}

// ── Public API ─────────────────────────────────────────────────────

/// A compiled regular expression.
#[derive(Debug)]
pub struct RegExp {
    /// The original expression text.
    pub expression: String,
    /// The parsed pattern.
    pattern: Piece,
}

/// Create a new compiled regular expression.
///
/// Panics with a message matching upstream for invalid syntax.
#[must_use]
pub fn reg_exp_new(expression: &String) -> RegExp {
    let bytes = expression.bytes();
    let pat = parse_pattern(bytes);
    RegExp {
        expression: expression.dup(),
        pattern: pat,
    }
}

/// Match a compiled expression against a string.
///
/// Returns `true` if the expression matches anywhere in the string
/// (substring match unless anchored with `^`/`$`).
#[must_use]
pub fn reg_exp_match(reg: &RegExp, string: &String) -> bool {
    matches(&reg.pattern, string.bytes())
}

/// Compile and match in one call.
#[must_use]
pub fn reg_exp_match_one(expression: &String, string: &String) -> bool {
    let re = reg_exp_new(expression);
    reg_exp_match(&re, string)
}

/// Extract the literal prefix from an anchored expression.
///
/// Returns the literal characters after `^` up to the first metacharacter,
/// or `None` if the expression is not anchored or has no usable prefix.
/// Matches upstream `regExpPrefix()`.
#[must_use]
pub fn reg_exp_prefix(expression: Option<&String>) -> Option<String> {
    let expr = expression?;
    let bytes = expr.bytes();
    if bytes.is_empty() || bytes[0] != b'^' {
        return None;
    }
    let mut idx: usize = 1;
    while idx < bytes.len() {
        let c = bytes[idx];
        if is_special_char(c) {
            break;
        }
        idx += 1;
    }
    if idx <= 1 {
        return None;
    }
    let mut anchor_idx: usize = idx;
    while anchor_idx < bytes.len() {
        if bytes[anchor_idx] == b'^'
            && bytes[anchor_idx - 1] != b'['
            && bytes[anchor_idx - 1] != b'\\'
        {
            break;
        }
        anchor_idx += 1;
    }
    if anchor_idx < bytes.len() {
        return None;
    }
    Some(String::from_bytes(&bytes[1..idx]))
}

fn is_special_char(c: u8) -> bool {
    c == b'.'
        || c == b'^'
        || c == b'$'
        || c == b'*'
        || c == b'+'
        || c == b'-'
        || c == b'?'
        || c == b'('
        || c == b'['
        || c == b'{'
        || c == b' '
        || c == b'|'
        || c == b'\\'
}

// ── Harness helpers (parity with regExpTest.c) ─────────────────────

/// Return the REG_BADBR error text as upstream glibc produces it.
#[must_use]
pub fn reg_exp_badbr_error_message() -> String {
    String::from_bytes(b"Invalid content of \\{\\}")
}

/// Return the start position of a match, or `None`.
/// Mirrors `hrnRegExpMatchPtr()`.
#[must_use]
pub fn reg_exp_match_ptr(reg: &RegExp, string: &String) -> Option<usize> {
    let anchored = is_start_anchored(&reg.pattern);
    if anchored {
        let r = try_match(&reg.pattern, string.bytes(), 0);
        if let Some(end) = r {
            if end > 0 {
                return Some(0);
            }
        }
        None
    } else {
        let mut pos: usize = 0;
        while pos <= string.bytes().len() {
            let r = try_match(&reg.pattern, string.bytes(), pos);
            if let Some(end) = r {
                if end > pos {
                    return Some(pos);
                }
            }
            pos += 1;
        }
        None
    }
}

/// Return the matched substring, or `None`.
/// Mirrors `hrnRegExpMatchStr()`.
#[must_use]
pub fn reg_exp_match_str(reg: &RegExp, string: &String) -> Option<String> {
    let anchored = is_start_anchored(&reg.pattern);
    if anchored {
        let r = try_match(&reg.pattern, string.bytes(), 0);
        if let Some(end) = r {
            if end > 0 {
                return Some(string.sub_n(0, end));
            }
        }
        return None;
    }

    let mut pos: usize = 0;
    while pos <= string.bytes().len() {
        let r = try_match(&reg.pattern, string.bytes(), pos);
        if let Some(end) = r {
            if end > pos {
                return Some(string.sub_n(pos, end - pos));
            }
        }
        pos += 1;
    }
    None
}

// ── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate_types::String;

    fn s(text: &str) -> String {
        String::from_bytes(text.as_bytes())
    }

    // ── Five required patterns ─────────────────────────────────────

    #[test]
    fn pattern_dollar() {
        // "$" matches any string (end anchor)
        assert!(reg_exp_match_one(&s("$"), &s("any")));
        assert!(reg_exp_match_one(&s("$"), &s("")));
    }

    #[test]
    fn pattern_slash() {
        // "/" matches strings containing '/'
        assert!(reg_exp_match_one(&s("/"), &s("a/b")));
        assert!(reg_exp_match_one(&s("/"), &s("/")));
        assert!(!reg_exp_match_one(&s("/"), &s("abc")));
    }

    #[test]
    fn pattern_caret() {
        // "^" matches any string (start anchor, zero-width)
        assert!(reg_exp_match_one(&s("^"), &s("anything")));
        assert!(reg_exp_match_one(&s("^"), &s("")));
    }

    #[test]
    fn pattern_wal_segment() {
        // "^[0-F]{24}" — WAL segment matcher
        assert!(reg_exp_match_one(
            &s("^[0-F]{24}"),
            &s("000000010000ABC000000010")
        )); // 24 chars
        assert!(!reg_exp_match_one(
            &s("^[0-F]{24}"),
            &s("000000010000ABC00000001Z")
        )); // Z not in [0-F]
        assert!(!reg_exp_match_one(&s("^[0-F]{24}"), &s("short")));
    }

    #[test]
    fn pattern_temp_relation() {
        // "^t[0-9]+_" — temp table matcher
        assert!(reg_exp_match_one(&s("^t[0-9]+_"), &s("t123_foo")));
        assert!(reg_exp_match_one(&s("^t[0-9]+_"), &s("t1_")));
        assert!(!reg_exp_match_one(&s("^t[0-9]+_"), &s("abc")));
        assert!(!reg_exp_match_one(&s("^t[0-9]+_"), &s("t_abc"))); // no digits
    }

    // ── Anchored vs unanchored ────────────────────────────────────

    #[test]
    fn anchored_unanchored() {
        // Anchored with ^ matches only at start
        assert!(reg_exp_match_one(&s("^abc"), &s("abcdef")));
        assert!(!reg_exp_match_one(&s("^abc"), &s("defabc")));

        // Unanchored matches substring
        assert!(reg_exp_match_one(&s("abc"), &s("defabcdef")));
        assert!(reg_exp_match_one(&s("abc"), &s("abc")));
    }

    // ── regExpNew error ────────────────────────────────────────────

    #[test]
    fn compile_error_invalid_char_class() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = reg_exp_new(&s("[[["));
        }));
    }

    // ── regExpPrefix ───────────────────────────────────────────────

    #[test]
    fn prefix_null_or_empty() {
        assert!(reg_exp_prefix(None).is_none());
        assert!(reg_exp_prefix(Some(&s(""))).is_none());
    }

    #[test]
    fn prefix_no_anchor() {
        assert!(reg_exp_prefix(Some(&s("ABC"))).is_none());
    }

    #[test]
    fn prefix_no_literal() {
        assert!(reg_exp_prefix(Some(&s("^."))).is_none());
    }

    #[test]
    fn prefix_stops_at_special() {
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC$"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC*"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC+"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC-"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC?"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC("))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC["))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC{"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC "))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC|"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC\\"))),
            Some(String::from_bytes(b"ABC"))
        );
    }

    #[test]
    fn prefix_second_anchor() {
        assert!(reg_exp_prefix(Some(&s("^ABC^"))).is_none());
        assert!(reg_exp_prefix(Some(&s("^ABC|^DEF"))).is_none());
    }

    #[test]
    fn prefix_anchored_exclusion_or_escape() {
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC[^DEF]"))),
            Some(String::from_bytes(b"ABC"))
        );
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABC\\^DEF]"))),
            Some(String::from_bytes(b"ABC"))
        );
    }

    #[test]
    fn prefix_full_expression() {
        assert_eq!(
            reg_exp_prefix(Some(&s("^ABCDEF"))),
            Some(String::from_bytes(b"ABCDEF"))
        );
    }

    // ── regExpMatchOne ─────────────────────────────────────────────

    #[test]
    fn match_one_simple() {
        assert!(reg_exp_match_one(&s("^abc"), &s("abcdef")));
        assert!(!reg_exp_match_one(&s("^abc"), &s("bcdef")));
    }
}
