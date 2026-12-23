//! Exit routines, upstream `src/command/exit.c`.
//!
//! Only the signal half is ported: [`exit_init`] installs the handlers that terminate the process
//! when it receives `SIGHUP`, `SIGINT` or `SIGTERM` (upstream `exitOnSignal()`), and ignores
//! `SIGPIPE` so a broken write reports `EPIPE` instead of killing the process. The forked server
//! child calls it, exactly as `cmdServer()` does after the fork, so a signal sent to the child
//! ends it rather than leaving it running.

use std::sync::atomic::{AtomicBool, Ordering};

use crate_error::code;
use crate_system::os;

/// `exitInProgress` — prevents a signal from calling `exit()` recursively while exit is running.
static EXIT_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Terminate the process on a signal, upstream `exitOnSignal()`.
extern "C" fn exit_on_signal(_signal: i32) {
    // Ignore the signal when exit is already in progress so the first exit completes.
    if !EXIT_IN_PROGRESS.swap(true, Ordering::SeqCst) {
        std::process::exit(code::TERM);
    }
}

/// Set the standard signal handlers, upstream `exitInit()`.
pub fn exit_init() {
    // Reset in case this process was forked by a process that was already exiting.
    EXIT_IN_PROGRESS.store(false, Ordering::SeqCst);

    let _ = os::signal_set_handler(os::SIGHUP, exit_on_signal);
    let _ = os::signal_set_handler(os::SIGINT, exit_on_signal);
    let _ = os::signal_set_handler(os::SIGTERM, exit_on_signal);

    // Ignore SIGPIPE and check for EPIPE errors on write() instead.
    let _ = os::signal_set_ignore(os::SIGPIPE);
}
