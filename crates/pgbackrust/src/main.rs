//! PgBackRust — the Rust rewrite of pgBackRest.
//!
//! Binary entry point. Reads argv, parses config, dispatches to command.

use std::process;

use crate_config::parse::{CfgParseParam, cfg_parse};

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Parse command-line to determine the command
    let parse_result = match cfg_parse(None, &args, &CfgParseParam::default()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            process::exit(1);
        }
    };

    if parse_result.command == crate_config::ConfigCommand::Backup {
        // Load configuration from args
        crate_config::load::cfg_load(&args);
        // Execute backup and report failures with the upstream error code.
        if let Err(error) = crate_command::backup::cmd_backup() {
            eprintln!("ERROR: [{}]: {}", error.code(), error.message());
            process::exit(error.to_exit_status());
        }
    } else if parse_result.command == crate_config::ConfigCommand::Info {
        // Load configuration from args
        crate_config::load::cfg_load(&args);
        // Execute info command
        crate_command::info::cmd_info();
    } else if parse_result.command == crate_config::ConfigCommand::Restore {
        // Load configuration from args
        crate_config::load::cfg_load(&args);
        // Execute restore and report failures with the upstream error code.
        if let Err(error) = crate_command::restore::cmd_restore() {
            eprintln!("ERROR: [{}]: {}", error.code(), error.message());
            process::exit(error.to_exit_status());
        }
    } else if parse_result.command == crate_config::ConfigCommand::StanzaCreate {
        // Load configuration from args
        crate_config::load::cfg_load(&args);
        // Execute stanza-create and report failures with the upstream error code.
        if let Err(error) = crate_command::stanza::cmd_stanza_create() {
            eprintln!("ERROR: {}", error.message());
            process::exit(error.to_exit_status());
        }
    } else if parse_result.command == crate_config::ConfigCommand::Version {
        println!("pgBackRust {}", env!("CARGO_PKG_VERSION"));
    } else if parse_result.command == crate_config::ConfigCommand::Help {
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
    } else {
        eprintln!("command '{}' not yet implemented", parse_result.command);
        process::exit(1);
    }
}
