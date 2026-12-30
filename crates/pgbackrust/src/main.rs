//! PgBackRust — the Rust rewrite of pgBackRest.
//!
//! Binary entry point. Reads argv, parses config, dispatches to command. Every command's failure
//! is reported through one handler — the upstream error code in brackets, then the message, then
//! the error's exit status — mirroring `main.c`'s single `CATCH_FATAL()` (`src/main.c:243-270`)
//! and `exitSafe()` (`src/command/exit.c:126-172`). A command cannot be added without inheriting
//! that handler, because the handler lives in [`main`] and every branch returns a [`Result`].

use std::process;

use crate_config::ConfigCommand;
use crate_config::ConfigCommandRole;
use crate_config::parse::{CfgParseParam, cfg_parse};
use crate_error::{Error, Result, error_type};

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Install the local-time zone provider before anything is logged or labelled. Upstream derives
    // every timestamp from libc `localtime_r()` (`convert.c:572`), which reads `TZ` and
    // `/etc/localtime`; without this hook the log layer defaults to UTC and a backup taken in a
    // non-UTC zone is dated an hour behind the reference's (docs/BUGS.md bug 10). The hook keeps
    // the first provider, so this is a no-op on any later call.
    crate_log::time::set_local_offset_hook(&crate_system::os::local_offset_hook);

    // Capture the start time before anything else (`cmdInit()`, main.c:77).
    crate_command::command::cmd_init();
    // Initialize the statistics collector (`statInit()`, main.c:84).
    crate_command::command::cmd_stat_init();

    // Parse the command line to determine the command. A parse failure predates the dispatcher
    // and keeps its own reporting (upstream runs `logInit()` partway through `cfgLoad()`, so its
    // pre-log failures are not routed through `exitSafe()` either). The error is still reported
    // the way upstream reports it: `ERROR: [<code>]: <message>` for a name that does not resolve
    // (command or option), and the console form (`P00  ERROR: [<code>]: <message>`) for a value
    // that does not validate.
    //
    // This is the command-extraction parse; `cfg_load()` immediately re-parses with the real log
    // settings. `no_reset_log_level` keeps this first pass from installing the bare warn level
    // `build_config()` uses for config-file warnings, so those warnings are emitted exactly once
    // by the authoritative parse inside `cfg_load()`.
    let parse_result = match cfg_parse(
        None,
        &args,
        &CfgParseParam {
            no_reset_log_level: true,
            ..CfgParseParam::default()
        },
    ) {
        Ok(result) => result,
        Err(error) => {
            let code = parse_error_code(&error);
            if parse_error_is_lookup(&error) {
                let prefix = "ERROR: ";
                let message = indent_continuation_lines(&error, prefix.len());
                eprintln!("{prefix}[{code:03}]: {message}");
            } else {
                // The console prefix without the code, which is what upstream indents
                // continuation lines (e.g. the HINT) to (`logPre()`/`logWriteIndent()`).
                let prefix = "P00  ERROR: ";
                let message = indent_continuation_lines(&error, prefix.len());
                println!("{prefix}[{code:03}]: {message}");
            }
            process::exit(code);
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
    // The protocol helper builds the remote SSH invocation but does not execute it: process
    // execution belongs to the command layer (`crate-command::async_exec`, AGENTS.md round
    // 76-repair). Install the executor on the thread that drives every command, so a remote
    // repository or PostgreSQL host can be reached exactly as upstream reaches it.
    crate_command::async_exec::install_remote_transport_spawner();

    // Loading the configuration initializes logging and opens the command's log file
    // (`cfgLoad()` in load.c). Then the begin row is emitted, and on every exit path the end row
    // follows (`cmdBegin()`/`cmdEnd()`). `help` and `version` load the configuration too: the
    // `version` command renders through the help renderer and reads `--output`.
    crate_config::load::cfg_load(args);
    crate_command::command::cmd_begin_try()?;

    // Initialize the lock module and acquire the command lock (`cfgLoad()`,
    // `config/load.c:551-557`). A command that requires no lock, or a `help` invocation, takes
    // none; a failure to acquire is reported through the shared handler with the `lock-acquire`
    // exit code.
    crate_command::lock::cmd_lock_init();

    // A command parsed after `help` (e.g. `help backup`) sets the help flag; the command that runs
    // is then `help`, not the parsed command (`main.c:105`: `cfgCommandHelp() ? cfgCmdHelp :
    // cfgCommand()`).
    let effective = if crate_config::config::cfg_command_help() {
        ConfigCommand::Help
    } else {
        command
    };

    let outcome = (|| {
        crate_command::lock::cmd_lock_begin()?;
        crate_command::command::cmd_load_warnings()?;
        // A `local`/`remote` role process serves the protocol over its standard streams rather than
        // running a command of its own (`main.c:262-277`). This is the branch the SSH remote
        // invocation lands in when the far side runs the same binary.
        match crate_config::config::cfg_command_role() {
            ConfigCommandRole::Local | ConfigCommandRole::Remote => {
                crate_command::role::role_server_run()?;
                Ok(0)
            }
            _ => dispatch_command(effective),
        }
    })();

    // Release any locks but ignore errors, as `exitSafe()` does (`command/exit.c:170-173`). A
    // process killed by a signal never reaches here; the kernel drops its `flock` on exit, so the
    // stale file is locked again by the next run instead of being permanently blocked.
    let _ = crate_command::lock::cmd_lock_release_p(true);

    match outcome {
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
            // Automatic expiration after the backup completes, gated on `expire-auto`
            // (`main.c:148-161`).
            crate_command::backup::cmd_expire_auto()?;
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
        ConfigCommand::StanzaDelete => {
            crate_command::stanza::cmd_stanza_delete()?;
            Ok(0)
        }
        ConfigCommand::StanzaUpgrade => {
            crate_command::stanza::cmd_stanza_upgrade()?;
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
        // `help` and `version` are both rendered by `cmdHelp()` (`main.c:266-270`).
        ConfigCommand::Help | ConfigCommand::Version => {
            crate_help::cmd_help()?;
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

/// The upstream error code for a command-line parse failure.
///
/// `cfgParse()` throws typed errors, but the parse engine surfaces them as text (the type is
/// carried for the command layer, not for this pre-log path). The code is what the exit status
/// uses, so it is recovered from the message the way the error type would name it.
fn parse_error_code(message: &str) -> i32 {
    if message.starts_with("invalid command") {
        48 // CommandInvalidError
    } else if message.starts_with("invalid option") {
        31 // OptionInvalidError
    } else if message.contains("is not allowed for") || message.starts_with("boolean option") {
        32 // OptionInvalidValueError
    } else if message.starts_with("option '") {
        31 // OptionInvalidError (must begin with --, set multiple times, ...)
    } else {
        1
    }
}

/// Whether a parse failure is a name that did not resolve (reported on stderr) rather than a
/// value that did not validate (reported on the console).
fn parse_error_is_lookup(message: &str) -> bool {
    message.starts_with("invalid command") || message.starts_with("invalid option")
}

/// Indent every line after the first to the width of the log prefix, the way
/// `logWriteIndent()` (`src/common/log.c:294-329`) does.
fn indent_continuation_lines(message: &str, indent: usize) -> String {
    let padding = " ".repeat(indent);
    message.replace('\n', &format!("\n{padding}"))
}
