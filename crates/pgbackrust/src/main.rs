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

    // Capture the start time before anything else (`cmdInit()`, main.c:77).
    crate_command::command::cmd_init();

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
            // A failure from the lifecycle itself (e.g. the log destination could not be written):
            // report it through the same formatter and exit with its code.
            let _ = crate_command::command::cmd_exit_error(&error);
            process::exit(error.to_exit_status());
        }
    }
}

/// Dispatch a parsed command, loading configuration and running the handler.
///
/// The single source of truth for how a command is found; every handler returns a [`Result`] so
/// its failure reaches the shared error formatter. A command with no handler yet produces the
/// upstream error for an unsupported command (`invalid command '<name>'`, code 48).
fn run_command(args: &[String], command: ConfigCommand) -> Result<i32> {
    // Help and version do not touch configuration or the log (`help` is not ported this round).
    match command {
        ConfigCommand::Version => {
            println!("pgBackRust {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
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
            return Ok(0);
        }
        _ => {}
    }

    // Loading the configuration initializes logging and opens the command's log file
    // (`cfgLoad()` in load.c). Then the begin row is emitted, and on every exit path the end row
    // follows (`cmdBegin()`/`cmdEnd()`).
    crate_config::load::cfg_load(args);
    crate_command::command::cmd_begin_try()?;

    match dispatch_command(command) {
        Ok(code) => {
            crate_command::command::cmd_end_try(None)?;
            Ok(code)
        }
        Err(error) => {
            // Mirror `exitSafe()`: log the error through the range-aware formatter, then log the
            // command end with the aborted message.
            crate_command::command::cmd_exit_error(&error)?;
            let end_message = format!("aborted with exception [{:03}]", error.code());
            crate_command::command::cmd_end_try(Some(&end_message))?;
            Ok(error.to_exit_status())
        }
    }
}

/// Run one command handler without touching the lifecycle.
fn dispatch_command(command: ConfigCommand) -> Result<i32> {
    match command {
        ConfigCommand::Annotate => {
            crate_command::annotate::cmd_annotate()?;
            Ok(0)
        }
        ConfigCommand::ArchiveGet => crate_command::archive::cmd_archive_get(),
        ConfigCommand::ArchivePush => {
            crate_command::archive::cmd_archive_push()?;
            Ok(0)
        }
        ConfigCommand::Backup => {
            crate_command::backup::cmd_backup()?;
            Ok(0)
        }
        ConfigCommand::Check => {
            crate_command::check::cmd_check()?;
            Ok(0)
        }
        ConfigCommand::Expire => {
            crate_command::expire::cmd_expire()?;
            Ok(0)
        }
        ConfigCommand::Info => {
            crate_command::info::cmd_info();
            Ok(0)
        }
        ConfigCommand::Manifest => {
            crate_command::manifest::cmd_manifest()?;
            Ok(0)
        }
        ConfigCommand::Restore => {
            crate_command::restore::cmd_restore()?;
            Ok(0)
        }
        ConfigCommand::StanzaCreate => {
            crate_command::stanza::cmd_stanza_create()?;
            Ok(0)
        }
        ConfigCommand::Start => {
            crate_command::control::cmd_start()?;
            Ok(0)
        }
        ConfigCommand::Stop => {
            crate_command::control::cmd_stop()?;
            Ok(0)
        }
        ConfigCommand::RepoGet => crate_command::repo::cmd_storage_get(),
        ConfigCommand::RepoLs => {
            crate_command::repo::cmd_storage_list()?;
            Ok(0)
        }
        ConfigCommand::RepoRm => {
            crate_command::repo::cmd_storage_remove()?;
            Ok(0)
        }
        ConfigCommand::Verify => {
            crate_verify::cmd_verify()?;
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
