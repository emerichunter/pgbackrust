//! PgBackRust port of pgBackRest `src/command/local/local.c` — the coordinator-side local server.
//!
//! `cmdLocal` is the process the coordinator starts for the `local` role. It serves the command
//! handlers the coordinator needs over the local protocol pair, retrying a failed job on the
//! `job-retry` schedule. The peer is spawned by the coordinator (`protocolLocalGet`); this is the
//! server half.
//!
//! # Scope
//!
//! The handler list is the subset of upstream's `commandLocalHandlerList` that is ported:
//! `archive-push-file` and `restore-file`. The archive-get, backup and verify handlers arrive with
//! the commands that own them; the storage-remote proxy that makes a remote repository transparent
//! to this process is the next slice.

use crate_config::ConfigOption;
use crate_config::config::{cfg_option_uint, cfg_option_uint64};
use crate_error::Result;
use crate_protocol::server::{ProtocolServer, ProtocolServerHandler, protocol_server_process};

use crate::archive::archive_push_file_protocol;
use crate::restore::restore_file_protocol;

/// `PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE` = `STRID5("ap-f", 0x36e010)`
/// (`archive/push/protocol.h:15`).
const PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE: u64 = 0x36e010;

/// `PROTOCOL_COMMAND_RESTORE_FILE` = `STRID5("rs-f", 0x36e720)` (`restore/protocol.h:21`).
const PROTOCOL_COMMAND_RESTORE_FILE: u64 = 0x36e720;

/// Build the job retry interval list (`cfgCommandJobRetry()`, `config/config.c:104-127`).
///
/// Returns `None` when no retries are configured, matching the upstream `NULL`.
fn cfg_command_job_retry() -> Option<Vec<u64>> {
    let retry_total = cfg_option_uint(ConfigOption::JobRetry);

    if retry_total == 0 {
        return None;
    }

    let retry_interval = cfg_option_uint64(ConfigOption::JobRetryInterval);
    let mut result = Vec::with_capacity(retry_total as usize);

    for retry_idx in 0..retry_total {
        // The first retry is immediate, the rest wait the configured interval.
        result.push(if retry_idx == 0 { 0 } else { retry_interval });
    }

    Some(result)
}

/// The local command handler list (`commandLocalHandlerList`, `local.c:31-38`).
fn command_local_handler_list() -> Vec<ProtocolServerHandler> {
    vec![
        ProtocolServerHandler {
            command: PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE,
            open: None,
            process: Some(Box::new(archive_push_file_protocol)),
            process_session: None,
            close: None,
        },
        ProtocolServerHandler {
            command: PROTOCOL_COMMAND_RESTORE_FILE,
            open: None,
            process: Some(Box::new(restore_file_protocol)),
            process_session: None,
            close: None,
        },
    ]
}

/// Local command (`cmdLocal()`, `local.c:44-56`).
///
/// # Errors
/// Any non-fatal error from the request loop.
pub fn cmd_local(server: &mut ProtocolServer) -> Result<()> {
    let retry_interval = cfg_command_job_retry();

    protocol_server_process(
        server,
        retry_interval.as_deref(),
        &command_local_handler_list(),
    )
}
