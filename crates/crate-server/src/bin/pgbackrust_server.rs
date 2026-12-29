//! Server entry point.
//!
//! Upstream `main.c` runs `cmdServer(argListSize, argList)` for the `server` command. This binary
//! is the same entry point, used directly and by the integration tests, which start it as a real
//! child process (the server forks a grandchild per connection) and drive it with the protocol.

use std::process;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Install the local-time zone provider before anything is logged (docs/BUGS.md bug 10). The
    // server is a separate process from the main binary, so it installs the hook itself.
    crate_log::time::set_local_offset_hook(&crate_system::os::local_offset_hook);

    crate_config::load::cfg_load(&args);

    if let Err(error) = crate_server::cmd_server(&args) {
        eprintln!("ERROR: [{}]: {}", error.code(), error.message());
        process::exit(error.to_exit_status());
    }
}
