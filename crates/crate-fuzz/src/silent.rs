//! Panic-hook plumbing shared by the fuzz targets.
//!
//! The port's JSON reader signals invalid input with `panic!` (upstream throws an `Error` via
//! `longjmp`), and the fuzz driver catches those panics the way upstream's `CATCH_ANY` discards
//! an `Error`. Catching a panic that is the *expected* rejection must not print a backtrace, or a
//! run emits millions of lines of stderr, so the hook is suppressed for the duration of the call
//! and only restored when a bug is reported. The flag is per-thread and saved/restored, so the
//! nested `catch_unwind` inside the INI parser's JSON-value check is silenced too.

use std::any::Any;
use std::cell::Cell;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Once;

thread_local! {
    /// Per-thread flag: while set, the panic hook stays silent.
    static SUPPRESS: Cell<bool> = const { Cell::new(false) };
}

static INSTALL: Once = Once::new();

/// Install the process panic hook once: it forwards to the previously-installed hook (the default
/// one, which prints the message) unless suppression is active on the panicking thread.
fn install_hook() {
    INSTALL.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if !SUPPRESS.with(Cell::get) {
                previous(info);
            }
        }));
    });
}

/// RAII guard that silences the hook on drop, restoring the previous value.
struct Suppress {
    previous: bool,
}

impl Suppress {
    /// Enter suppression on the current thread.
    fn enter() -> Self {
        Self {
            previous: SUPPRESS.with(|flag| flag.replace(true)),
        }
    }
}

impl Drop for Suppress {
    fn drop(&mut self) {
        SUPPRESS.with(|flag| flag.set(self.previous));
    }
}

/// Run `f`, catching any panic. On success returns `Ok(value)`; on a panic returns
/// `Err(message)` with the panic payload rendered as a string.
///
/// The panic hook is silenced while `f` runs, so the expected rejections do not flood stderr.
pub fn catch_quiet<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    install_hook();
    let result = {
        let _suppress = Suppress::enter();
        panic::catch_unwind(AssertUnwindSafe(f))
    };
    result.map_err(|payload| render_payload(payload.as_ref()))
}

/// Silence the panic hook for the duration of `f`. Used to wrap a whole `check`, so a nested
/// `catch_unwind` inside a parser is quiet as well.
pub fn quiet<R>(f: impl FnOnce() -> R) -> R {
    install_hook();
    let _suppress = Suppress::enter();
    f()
}

/// Render a panic payload the way `panic!`/`assert!` produce it: a `&str` or a `String`, with a
/// fallback for a non-string payload such as `panic_any`.
fn render_payload(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "(non-string panic payload)".to_string()
    }
}
