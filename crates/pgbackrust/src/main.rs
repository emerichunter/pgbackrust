//! PgBackRust — the Rust rewrite of pgBackRest.
//!
//! Binary entry point. Reads argv, parses config, dispatches to command. Every command's failure
//! is reported through one handler — the upstream error code in brackets, then the message, then
//! the error's exit status — mirroring `main.c`'s single `CATCH_FATAL()` (`src/main.c:243-270`)
//! and `exitSafe()` (`src/command/exit.c:126-172`). A command cannot be added without inheriting
//! that handler, because the handler lives in [`main`] and every branch returns a [`Result`].

use std::process;

use crate_config::ConfigCommand;
use crate_config::parse::{CfgParseParam, cfg_parse};
use crate_error::{Error, Result, error_type};

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Parse the command line to determine the command. A parse failure predates the dispatcher
    // and keeps its own reporting (upstream runs `logInit()` partway through `cfgLoad()`, so its
    // pre-log failures are not routed through `exitSafe()` either).
    let parse_result = match cfg_parse(None, &args, &CfgParseParam::default()) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("{error}");
            process::exit(1);
        }
    };

    match run_command(&args, parse_result.command) {
        Ok(result) => process::exit(result),
        Err(error) => {
            // The one failure path: mirror `exitSafe()`'s `LOG_INTERNAL(logLevelError, ...,
            // errorCode(), errorMessage())` so the code, formatting and destination all come from
            // the same handler. The message is written even if a destination rejects it.
            let _ = crate_log::log_error(
                error.code() as u32,
                error.file(),
                error.function(),
                error.message(),
            );
            process::exit(error.to_exit_status());
        }
    }
}

/// Dispatch a parsed command, loading configuration and running the handler.
///
/// The single source of truth for how a command is found; every handler returns a [`Result`] so
/// its failure reaches [`main`]'s shared handler. A command with no handler yet produces the
/// upstream error for an unsupported command (`invalid command '<name>'`, code 48).
fn run_command(args: &[String], command: ConfigCommand) -> Result<i32> {
    match command {
        ConfigCommand::Backup => {
            crate_config::load::cfg_load(args);
            crate_command::backup::cmd_backup()?;
            Ok(0)
        }
        ConfigCommand::Info => {
            crate_config::load::cfg_load(args);
            crate_command::info::cmd_info();
            Ok(0)
        }
        ConfigCommand::Restore => {
            crate_config::load::cfg_load(args);
            crate_command::restore::cmd_restore()?;
            Ok(0)
        }
        ConfigCommand::StanzaCreate => {
            crate_config::load::cfg_load(args);
            crate_command::stanza::cmd_stanza_create()?;
            Ok(0)
        }
        ConfigCommand::RepoGet => {
            crate_config::load::cfg_load(args);
            crate_command::repo::cmd_storage_get()
        }
        ConfigCommand::RepoLs => {
            crate_config::load::cfg_load(args);
            crate_command::repo::cmd_storage_list()?;
            Ok(0)
        }
        ConfigCommand::RepoRm => {
            crate_config::load::cfg_load(args);
            crate_command::repo::cmd_storage_remove()?;
            Ok(0)
        }
        ConfigCommand::Version => {
            println!("pgBackRust {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        ConfigCommand::Help => {
            println!(
                "pgBackRust {} - pgBackRest compatibility layer",
                env!("CARGO_PKG_VERSION")
            );
            println!("Usage: pgbackrust [options] command [command-options]");
            println!();
            println!("Commands:");
            println!("  info     Display backup information");
            println!("  help     Display help");
            println!("  version  Display version");
            Ok(0)
        }
        // A command this binary does not implement is reported exactly as upstream reports a
        // command it does not recognize (`cfgParseCmd()`, `src/config/parse.c:428`).
        _ => Err(Error::throw(
            error_type("command-invalid"),
            format!(
                "invalid command '{}'",
                crate_config::parse::cfg_parse_command_name(command)
            ),
        )),
    }
}
