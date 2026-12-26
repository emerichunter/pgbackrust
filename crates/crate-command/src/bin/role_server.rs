//! Role-command server entry point for integration tests.
//!
//! Upstream `main.c` runs `cmdLocal`/`cmdRemote` over stdin/stdout when the command role is `local`
//! or `remote`. This binary is the same entry point used by the spawned-child integration test: the
//! test starts it as a real child process, speaks the protocol over its pipes, and kills it on
//! every exit path.

use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::process;

use crate_command::local::cmd_local;
use crate_command::remote::cmd_remote;
use crate_config::config::{cfg_command_role, cfg_option_uint};
use crate_config::{ConfigCommandRole, ConfigOption};
use crate_error::{Error, error_type};
use crate_io::Buffer;
use crate_io::read::{IoReadDriver, Read};
use crate_io::write::{IoWriteDriver, Write};
use crate_protocol::protocol::{PROTOCOL_SERVICE_LOCAL, PROTOCOL_SERVICE_REMOTE};
use crate_protocol::server::protocol_server_new;

/// Read driver over the process's stdin.
struct StdinDriver {
    inner: std::io::Stdin,
    eof: bool,
}

impl IoReadDriver for StdinDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.inner.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_error::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self.inner.read(&mut scratch).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                "unable to read from stdin",
            )
        })?;

        if read == 0 {
            self.eof = true;
        }

        let _ = buffer.append(&scratch[..read]);

        Ok(read)
    }
}

/// Write driver over the process's stdout.
struct StdoutDriver {
    inner: std::io::Stdout,
}

impl IoWriteDriver for StdoutDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.inner.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        // `std::io::Stdout` is line-buffered; the protocol is a binary stream, so flush after every
        // write or the bytes would sit in the line buffer until a newline arrives.
        self.inner
            .write_all(buffer.bytes())
            .and_then(|()| self.inner.flush())
            .map_err(|error| {
                Error::throw_sys(
                    error_type("file-write"),
                    error.raw_os_error().unwrap_or(0),
                    "unable to write to stdout",
                )
            })
    }
}

fn main() {
    let mut args = vec!["pgbackrust".to_string()];
    args.extend(std::env::args().skip(1));
    crate_config::load::cfg_load(&args);
    // The role process owns no command lock by default, but `cmdRemote` (process 0 of a
    // remote-required command) acquires one through `cmdLockAcquireP`, which needs the module
    // initialized from `lock-path`/`exec-id`.
    crate_command::lock::cmd_lock_init();
    if let Err(error) = crate_command::command::cmd_begin_try() {
        let _ = crate_command::command::cmd_exit_error(&error);
        process::exit(error.to_exit_status());
    }
    // `cfgLoadUpdateOption()`'s warnings run after the begin row (`config/load.c:551-560`).
    if let Err(error) = crate_command::command::cmd_load_warnings() {
        let _ = crate_command::command::cmd_exit_error(&error);
        process::exit(error.to_exit_status());
    }

    let role = cfg_command_role();
    let service = match role {
        ConfigCommandRole::Local => PROTOCOL_SERVICE_LOCAL,
        ConfigCommandRole::Remote => PROTOCOL_SERVICE_REMOTE,
        _ => {
            let error = Error::throw(
                error_type("command-invalid"),
                "role-server requires the local or remote command role",
            );
            let _ = crate_command::command::cmd_exit_error(&error);
            process::exit(error.to_exit_status());
        }
    };

    let name = format!("{service}-{}", cfg_option_uint(ConfigOption::Process));

    let read = Read::new_open(StdinDriver {
        inner: std::io::stdin(),
        eof: false,
    })
    .expect("open stdin read");
    let write = Write::new_open(StdoutDriver {
        inner: std::io::stdout(),
    })
    .expect("open stdout write");

    let mut server = match protocol_server_new(&name, service, Box::new(read), Box::new(write)) {
        Ok(server) => server,
        Err(error) => {
            let _ = crate_command::command::cmd_exit_error(&error);
            let end_message = format!("aborted with exception [{:03}]", error.code());
            let _ = crate_command::command::cmd_end_try(Some(&end_message));
            process::exit(error.to_exit_status());
        }
    };

    let result = match role {
        ConfigCommandRole::Local => cmd_local(&mut server),
        ConfigCommandRole::Remote => cmd_remote(&mut server),
        _ => unreachable!("role checked above"),
    };

    // `protocolFree()`: drop the cached protocol clients so the worker threads join.
    crate_protocol::protocol_free();

    // Release any lock the remote role acquired (`exitSafe()`, `command/exit.c:170-173`).
    let _ = crate_command::lock::cmd_lock_release_p(true);

    if let Err(error) = result {
        let _ = crate_command::command::cmd_exit_error(&error);
        let end_message = format!("aborted with exception [{:03}]", error.code());
        let _ = crate_command::command::cmd_end_try(Some(&end_message));
        process::exit(error.to_exit_status());
    }

    let _ = crate_command::command::cmd_end_try(None);
}
