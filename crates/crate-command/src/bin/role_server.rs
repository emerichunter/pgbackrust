//! Role-command server entry point for integration tests.
//!
//! Upstream `main.c` runs `cmdLocal`/`cmdRemote` over stdin/stdout when the command role is `local`
//! or `remote`. The `pgbackrust` binary runs that branch through
//! [`crate_command::role::role_server_run`]; this test binary runs the same code path as a real
//! child process so an integration test can start it, speak the protocol over its pipes, and kill
//! it on every exit path.

use std::process;

use crate_command::role::role_server_run;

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

    let result = role_server_run();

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
