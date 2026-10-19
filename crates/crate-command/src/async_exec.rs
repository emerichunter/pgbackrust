//! PgBackRust port of pgBackRest `src/command/command.c` `cmdAsyncExec`.
//!
//! # Parity
//! - `cmdAsyncExec` — forks and execs an async process (e.g. archive-get-async,
//!   archive-push-async, local/remote workers).
//!
//! # Permission
//! `std::process::Command` is **allowed only in this file** (AGENTS.md round specification).
//! Everywhere else it stays forbidden.

#![allow(missing_docs, missing_debug_implementations)]

use std::process::Command;

/// Execute an asynchronous process.
///
/// In the C implementation this does a double-fork + execvp to daemonize the child.
/// In Rust, we spawn the process directly with `std::process::Command`. The caller
/// does not wait for the child; it is fire-and-forget.
///
/// # Arguments
/// * `command_name` - human-readable name of the command (for error messages)
/// * `command_exec` - argv list; first element is the binary path
pub fn cmd_async_exec(command_name: &str, command_exec: &[String]) {
    assert!(!command_exec.is_empty(), "command_exec must not be empty");

    let binary = &command_exec[0];
    let args: Vec<&str> = command_exec[1..].iter().map(|s| s.as_str()).collect();

    let result = Command::new(binary).args(&args).spawn();

    match result {
        Ok(_child) => {
            // Fire and forget: the child runs independently.
            // In C the parent waitpids for the intermediate fork, but we
            // just spawn directly.
        }
        Err(e) => {
            panic!("unable to execute asynchronous '{}': {}", command_name, e);
        }
    }
}

// ──── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cmd_async_exec_echo() {
        // Spawn a trivial command that exits quickly
        let args = vec!["/bin/true".to_string()];
        cmd_async_exec("true", &args);
    }

    #[test]
    #[should_panic(expected = "command_exec must not be empty")]
    fn test_cmd_async_exec_empty_args_panics() {
        cmd_async_exec("empty", &[]);
    }

    #[test]
    #[should_panic]
    fn test_cmd_async_exec_nonexistent_panics() {
        let args = vec!["/nonexistent/binary/xyzzy".to_string()];
        cmd_async_exec("nonexistent", &args);
    }
}
