//! Execute process ported from pgBackRest `src/common/exec.c` and `exec.h`.
//!
//! Uses `std::process::Command` for spawning (no fork/execvp). Gaps documented in
//! `crates/crate-system/src/lib.rs`.
//!
//! Parity:
//! - `exec_new`: constructor matching `execNew()`.
//! - `exec_one`: spawn, capture stdout, check exit, throw with upstream error format.
//! - Error text for non-zero exit:
//!   `"{name} terminated unexpectedly [{exit}]{sep}{stderr}"`.
//! - Error text for signal: `"{name} terminated unexpectedly on signal {sig}"`.

use crate::time::TimeMSec;
use crate_types::{String, StringList};
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};

/// Exec process object, simplified port of upstream `Exec` struct.
///
/// Simplified: no IoRead/IoWrite wrappers, no file descriptors.
#[derive(Debug)]
pub struct Exec {
    /// Command to execute (public).
    pub command: String,
    /// Parameter list.
    param: StringList,
    /// Display name for log/error messages.
    #[allow(dead_code)]
    name: String,
    /// Timeout in milliseconds.
    #[allow(dead_code)]
    timeout: TimeMSec,
    /// Child process handle.
    child: Option<Child>,
}

/// Create a new exec object, matching `execNew()`.
///
/// If `command` is `None`, the first item in `param` is the command.
/// If `param` is `None`, an empty list is created.
#[must_use]
pub fn exec_new(
    command: Option<&String>,
    param: Option<&StringList>,
    name: &String,
    timeout: TimeMSec,
) -> Exec {
    let param_owned = match param {
        Some(p) => p.dup(),
        None => StringList::new(),
    };

    let mut exec = Exec {
        command: match command {
            Some(c) => c.dup(),
            None => String::new(),
        },
        param: param_owned,
        name: name.dup(),
        timeout,
        child: None,
    };

    if let Some(cmd_val) = command {
        exec.command = cmd_val.dup();
        exec.param.insert(0, &exec.command);
    }

    exec
}

/// Open (spawn) the process (`execOpen()`).
///
/// Simplified: spawns via `std::process::Command`. Does not set up crate-io wrappers.
pub fn exec_open(exec: &mut Exec) {
    // Command::new requires AsRef<OsStr>, satisfied by std::string::String
    let cmd_str = std::string::String::from_utf8_lossy(exec.command.bytes()).into_owned();

    let mut cmd = Command::new(cmd_str);

    for i in 1..exec.param.size() {
        cmd.arg(exec.param.get(i).log_text());
    }

    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let child: Child = cmd.spawn().expect("unable to spawn process");
    exec.child = Some(child);
}

/// Read all data from a pipe into stdout format.
fn read_all_stdout(reader: &mut std::process::ChildStdout) -> Vec<u8> {
    let mut result = Vec::new();
    let mut buf = [0u8; 8192];

    loop {
        let n = Read::read(reader, &mut buf).expect("unable to read from pipe");
        if n == 0 {
            break;
        }
        result.extend(&buf[..n]);
    }

    result
}

/// Read all data from a stderr pipe.
fn read_all_stderr(reader: &mut std::process::ChildStderr) -> Vec<u8> {
    let mut result = Vec::new();
    let mut buf = [0u8; 8192];

    loop {
        let n = Read::read(reader, &mut buf).expect("unable to read from pipe");
        if n == 0 {
            break;
        }
        result.extend(&buf[..n]);
    }

    result
}

/// Run a command and capture stdout. Matches `execOne()`.
///
/// The first element of `list` is the command, remaining are arguments.
///
/// # Errors
/// Returns with an error matching upstream for non-zero exit or signal termination.
pub fn exec_one(list: &StringList) -> String {
    let name = list.get(0);
    let mut exec = exec_new(None, Some(list), name, 60000);
    exec_open(&mut exec);

    let mut child = exec.child.take().unwrap();

    // Close stdin so the child can exit
    child.stdin = None;

    // Read stdout and stderr before waiting (pipes fill)
    let stdout_bytes = read_all_stdout(child.stdout.as_mut().expect("open stdout"));
    let stderr_bytes = read_all_stderr(child.stderr.as_mut().expect("open stderr"));

    let status: ExitStatus = child.wait().expect("unable to wait on child process");

    if let Some(exit_code) = status.code() {
        if exit_code != 0 {
            let mut stderr = String::from_bytes(&stderr_bytes);
            stderr.trim();
            let sep = if stderr.size() > 0 { ": " } else { "" };
            panic!(
                "{} terminated unexpectedly [{}{}{}",
                name.log_text(),
                exit_code,
                sep,
                stderr.log_text(),
            );
        }
    } else if let Some(sig) = status.signal() {
        panic!(
            "{} terminated unexpectedly on signal {}",
            name.log_text(),
            sig,
        );
    }

    // Return trimmed stdout
    let mut result = String::from_bytes(&stdout_bytes);
    result.trim();
    result
}
