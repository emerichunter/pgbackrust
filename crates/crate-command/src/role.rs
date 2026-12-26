//! The role-command server entry point (`src/main.c`'s local/remote branch).
//!
//! Upstream `main.c` runs `cmdLocal`/`cmdRemote` over standard input/output when the command role
//! is `local` or `remote` (`main.c:262-277`): the transport that started the process — the local
//! protocol pair or the SSH remote — carries the protocol on the process's standard streams. This
//! module is that branch, shared by the `pgbackrust` binary and the `role_server` test binary so
//! the remote invocation always lands in the same code path.

use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;

use crate_config::config::{cfg_command_role, cfg_option_uint};
use crate_config::{ConfigCommandRole, ConfigOption};
use crate_error::{Error, Result, error_type};
use crate_io::Buffer;
use crate_io::read::{IoReadDriver, Read};
use crate_io::write::{IoWriteDriver, Write};
use crate_protocol::protocol::{PROTOCOL_SERVICE_LOCAL, PROTOCOL_SERVICE_REMOTE};
use crate_protocol::server::{ProtocolServer, protocol_server_new};

use crate::local::cmd_local;
use crate::remote::cmd_remote;

/// Read driver over the process's standard input.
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

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> Result<usize> {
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

/// Write driver over the process's standard output.
struct StdoutDriver {
    inner: std::io::Stdout,
}

impl IoWriteDriver for StdoutDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.inner.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> Result<()> {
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

/// Run the local or remote role server over standard input/output (`main.c:262-277`).
///
/// The service name and the command handler follow the loaded role. The protocol greeting carries
/// the version the far side checks; a mismatch fails the client's greeting check rather than
/// misbehaving.
///
/// # Errors
/// `command-invalid` when the role is neither `local` nor `remote`, any error building the server,
/// and any non-fatal error from the served request loop.
pub fn role_server_run() -> Result<()> {
    let role = cfg_command_role();
    let service = match role {
        ConfigCommandRole::Local => PROTOCOL_SERVICE_LOCAL,
        ConfigCommandRole::Remote => PROTOCOL_SERVICE_REMOTE,
        _ => {
            return Err(Error::throw(
                error_type("command-invalid"),
                "role-server requires the local or remote command role",
            ));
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

    let mut server: ProtocolServer =
        protocol_server_new(&name, service, Box::new(read), Box::new(write))?;

    let result = match role {
        ConfigCommandRole::Local => cmd_local(&mut server),
        ConfigCommandRole::Remote => cmd_remote(&mut server),
        _ => unreachable!("role checked above"),
    };

    // `protocolFree()`: drop the cached protocol clients so the worker threads join and any
    // transport child is reaped.
    crate_protocol::protocol_free();

    result
}
