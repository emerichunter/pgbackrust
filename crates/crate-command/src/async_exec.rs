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

use std::process::{Command, Stdio};

use crate_protocol::{CommandSpec, TransportProcess};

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

/// Spawn the remote transport process described by `spec` (`execOpen()` for the protocol helper).
///
/// This is the workspace's permitted process spawn for the protocol transport: the helper builds a
/// [`CommandSpec`] and hands it here through [`install_remote_transport_spawner`]. The child's
/// standard input, output and error are piped exactly as upstream `execOpen()` opens them
/// (`src/common/exec.c:333-382`).
fn remote_transport_spawn(spec: &CommandSpec) -> std::io::Result<TransportProcess> {
    let mut builder = Command::new(&spec.command);
    builder.args(&spec.param);
    builder
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = builder.spawn()?;

    let stdin = child.stdin.take().expect("child stdin is piped");
    let stdout = child.stdout.take().expect("child stdout is piped");
    let stderr = child.stderr.take();

    Ok(TransportProcess {
        child,
        stdin,
        stdout,
        stderr,
    })
}

/// Install the real remote transport spawner into the protocol helper (`protocolRemoteExec`).
///
/// The protocol crate builds the command description but does not execute it; this is the
/// production wiring that gives it an executor. Upstream's `protocolRemoteExec` is "a separate
/// function solely so that it can be shimmed during testing" (`src/protocol/helper.c:655`); this is
/// the production side of that seam, and tests install their own.
pub fn install_remote_transport_spawner() {
    crate_protocol::remote_transport_spawner_set(std::sync::Arc::new(remote_transport_spawn));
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

    /// The transport spawner hands back a live child whose standard input/output are connected, so
    /// the protocol can run over them exactly as it does over `execOpen()`'s pipes.
    #[test]
    fn remote_transport_spawn_wires_the_pipes() {
        use std::io::{Read as _, Write as _};

        let spec = CommandSpec {
            command: "/bin/cat".to_string(),
            param: vec![],
        };

        let mut process = remote_transport_spawn(&spec).expect("spawn cat");
        process.stdin.write_all(b"transport").expect("write stdin");
        drop(process.stdin);

        let mut output = Vec::new();
        process
            .stdout
            .read_to_end(&mut output)
            .expect("read stdout");
        assert_eq!(output, b"transport");

        assert!(process.child.wait().expect("wait for cat").success());
    }
}
