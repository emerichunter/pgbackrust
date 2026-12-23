//! The server ping command, upstream `src/command/server/ping.c`.
//!
//! `cmdServerPing()` connects to a running server with the TLS client, deliberately **without
//! certificate verification** (upstream passes `false` for the TLS client's verify flag), sends a
//! `noop` request through the protocol client and returns. The optional single command parameter
//! overrides the configured address; more than one is a `ParamInvalidError`.

use std::cell::RefCell;
use std::rc::Rc;

use crate_config::ConfigOption;
use crate_config::config::{cfg_command_param, cfg_option_str, cfg_option_uint, cfg_option_uint64};
use crate_error::{Error, Result, error_type, name};
use crate_io::socket::client::{IoClient, sck_client_new};
use crate_io::tls::client::{TlsClientNewParam, tls_client_new};
use crate_protocol::client::ProtocolClient;
use crate_protocol::protocol::PROTOCOL_SERVICE_REMOTE;

use crate::io::session_io;

/// Connect to a running server and send a ping (`cmdServerPing()`).
///
/// # Errors
/// `param-invalid` when more than one command parameter is given, and any connection, TLS or
/// protocol error from the client (for example `host-connect` when nothing is listening).
pub fn cmd_server_ping() -> Result<()> {
    // Check for a user-specified host.
    let mut host = cfg_option_str(ConfigOption::TlsServerAddress);
    let command_param = cfg_command_param();

    if command_param.len() == 1 {
        host = command_param[0].clone();
    } else if command_param.len() > 1 {
        return Err(Error::throw(
            error_type(name::PARAM_INVALID),
            "extra parameters found",
        ));
    }

    // Connect to the server without any verification. The write and read timeouts are both
    // `io-timeout`, exactly as upstream passes them to `sckClientNew`.
    let timeout = cfg_option_uint64(ConfigOption::IoTimeout);
    let port = cfg_option_uint(ConfigOption::TlsServerPort);

    let mut tls_client = tls_client_new(
        Box::new(sck_client_new(&host, port, timeout, timeout)),
        &host,
        timeout,
        timeout,
        false,
        TlsClientNewParam::default(),
    )?;

    let session = tls_client.open()?;
    let shared = Rc::new(RefCell::new(session));
    let (read, write) = session_io(shared);

    // Send ping.
    let name = format!("{PROTOCOL_SERVICE_REMOTE} socket protocol on '{host}'");
    let client = ProtocolClient::new(
        &name,
        PROTOCOL_SERVICE_REMOTE,
        Box::new(read),
        Box::new(write),
    )?;

    client.no_exit();
    client.no_op()?;

    Ok(())
}
