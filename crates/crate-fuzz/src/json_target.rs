//! The JSON fuzz target, mirroring upstream `test/fuzz/json.c`.
//!
//! Upstream runs `jsonValidate` (discarding the error on invalid input) and then `jsonToVar`. This
//! target reproduces that shape against the port's own reader and adds the round-trip upstream's
//! `jsonTest.c` asserts: the value the reader produces must re-emit and re-parse to the same bytes.
//! (Validate is deliberately laxer than the reader on escape characters — upstream
//! `jsonReadSkipStr` accepts any escape — so validate accepting a document does not imply the
//! reader accepts it, and this target does not assert that it does.)
//!
//! The port's JSON reader raises its own errors with `panic!` (upstream throws an `Error`), so an
//! input that says "this is not JSON" is an expected outcome and every other panic is a bug. The
//! whitelist below is the set of messages the reader itself produces; an out-of-bounds index, an
//! arithmetic overflow or an `unwrap` on `None` produces a message none of them match.

use crate::Outcome;
use crate::silent::catch_quiet;
use crate_types::{String, json_from_var, json_to_var, json_validate};

/// Message prefixes the JSON reader raises for invalid input; upstream's `JsonFormatError`/`AssertError`.
const READ_ERROR_PREFIXES: &[&str] = &[
    "expected",
    "invalid ",
    "unexpected comma",
    "missing comma",
    "maximum depth",
    "no digits",
    "unable to decode",
    "key has ",
    "required key ",
    "escape character",
    "characters after JSON",
    "unable to convert",
    "JSON read is complete",
];

/// Whether `message` is one of the reader's own rejection messages.
fn is_expected_read_error(message: &str) -> bool {
    READ_ERROR_PREFIXES
        .iter()
        .any(|prefix| message.starts_with(prefix))
}

/// Built-in seeds. `corpus/json/object.json` and `corpus/json/value.json` reproduce upstream's
/// `test/fuzz/corpus/json/`; the info document reuses the fixture this project already committed
/// against the real binary.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    vec![
        include_bytes!("../corpus/json/object.json").to_vec(),
        include_bytes!("../corpus/json/value.json").to_vec(),
        include_bytes!("../../crate-types/tests/fixtures/upstream-info.json").to_vec(),
    ]
}

/// Drive the port's JSON reader/writer over `data`.
#[must_use]
pub fn check(data: &[u8]) -> Outcome {
    let json = String::from_bytes(data);

    // Upstream runs `jsonValidate` first and discards invalid input (`test/fuzz/json.c`). Validate
    // uses the lenient skip path, which is deliberately laxer than the reader on escape characters
    // (upstream `jsonReadSkipStr` accepts any escape), so its result is not a precondition for the
    // reader. The only thing asserted is that it does not fail unexpectedly.
    if let Err(message) = catch_quiet(|| json_validate(&json)) {
        if !is_expected_read_error(&message) {
            return Outcome::Bug(format!("json_validate panicked unexpectedly: {message}"));
        }
    }

    // Read the JSON into a variant; a rejection is the expected result for invalid input.
    let value = match catch_quiet(|| json_to_var(&json)) {
        Ok(value) => value,
        Err(message) if is_expected_read_error(&message) => return Outcome::Expected,
        Err(message) => {
            return Outcome::Bug(format!("json_to_var panicked unexpectedly: {message}"));
        }
    };

    // Second round-trip: re-emit the value and read it back. A key longer than 66 bytes is a real
    // writer constraint upstream asserts (`jsonTest.c` "must not be longer than 66 bytes"), so the
    // reader accepting it and the writer refusing it is expected, not a bug.
    let emitted = match catch_quiet(|| json_from_var(value.as_ref())) {
        Ok(emitted) => emitted,
        Err(message) if message.contains("must not be longer than 66 bytes") => {
            return Outcome::Expected;
        }
        Err(message) => return Outcome::Bug(format!("json_from_var panicked: {message}")),
    };

    let revalue = match catch_quiet(|| {
        json_validate(&emitted);
        json_to_var(&emitted)
    }) {
        Ok(value) => value,
        Err(message) if is_expected_read_error(&message) => {
            return Outcome::Bug(format!(
                "the writer emitted JSON its own reader rejects: {message}"
            ));
        }
        Err(message) => {
            return Outcome::Bug(format!("re-reading emitted JSON panicked: {message}"));
        }
    };

    let reemitted = match catch_quiet(|| json_from_var(revalue.as_ref())) {
        Ok(text) => text,
        Err(message) => {
            return Outcome::Bug(format!("re-emitting the value panicked: {message}"));
        }
    };

    if emitted.bytes() != reemitted.bytes() {
        return Outcome::Bug(format!(
            "JSON serialization is not idempotent: first {}, second {}",
            emitted.log_text(),
            reemitted.log_text()
        ));
    }

    Outcome::Ok
}
