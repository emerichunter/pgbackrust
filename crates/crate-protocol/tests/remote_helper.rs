//! The remote half of the protocol helper — the SSH invocation, its failure semantics, and the
//! cleanup of the transport child.
//!
//! Upstream reaches a repository on another host by running itself there through `ssh` and talking
//! to it over the protocol (`src/protocol/helper.c`, `protocolRemoteParamSsh`/`protocolRemoteGet`).
//! The decisive part is the *invocation*: which binary is used, which options are passed, and how
//! a transport failure surfaces. Those are proved here without a live transport by driving the
//! exact command construction and by running fixture "remote commands" that stand in for `ssh`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_protocol::{
    CommandSpec, ProtocolStorageType, TransportProcess, protocol_free, protocol_remote_get,
    protocol_remote_param_ssh, remote_transport_spawner_set,
};

/// Serialises the tests that publish the global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

/// A unique temporary directory for one test.
fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-remote-helper-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp root");
    path
}

/// Load a `backup` main-role config with the given extra arguments.
fn load_conf(root: &Path, extra: &[String]) {
    // Every test that loads a config may start a transport; the shim is per-thread, so install it
    // on the calling test's thread.
    install_test_spawner();

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nlog-path={}\nlog-level-console=off\n",
            root.join("log").display()
        ),
    )
    .expect("write config");

    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
    ];
    args.extend(extra.iter().cloned());
    args.push("backup".to_string());

    crate_config::load::cfg_load(&args);
}

/// Write an executable fixture script and return its path.
fn write_script(root: &Path, name: &str, body: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::write(&path, body).expect("write script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod script");
    path
}

/// Whether a pid is still alive (`/proc` on Linux).
fn pid_alive(pid: i32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Install a spawner that really starts the transport, exactly as the command layer does in
/// production (`crate_command::async_exec::install_remote_transport_spawner`). Upstream's
/// `protocolRemoteExec` is "a separate function solely so that it can be shimmed during testing"
/// (`src/protocol/helper.c:655`); this test owns the shim, and it spawns a real process so the
/// failure and cleanup paths below are exercised rather than simulated.
fn install_test_spawner() {
    remote_transport_spawner_set(std::sync::Arc::new(|spec| {
        let mut builder = std::process::Command::new(&spec.command);
        builder.args(&spec.param);
        builder
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = builder.spawn()?;
        let stdin = child.stdin.take().expect("child stdin is piped");
        let stdout = child.stdout.take().expect("child stdout is piped");
        let stderr = child.stderr.take();

        Ok(TransportProcess {
            child,
            stdin,
            stdout,
            stderr,
        })
    }));
}

// ---------------------------------------------------------------------------
// The invocation
// ---------------------------------------------------------------------------

/// The SSH command line is built exactly as `protocolRemoteParamSsh` does: the three fixed `ssh -o`
/// settings, the optional `-p <port>`, the `user@host` target, and the joined remote command with
/// `repo-host-cmd` first and the `command:remote` role last.
#[test]
fn ssh_invocation_matches_upstream() {
    let _guard = TEST_LOCK.lock().unwrap();
    let root = temp_root("invocation");

    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            "--repo-host-user=pgbackrest".to_string(),
            "--repo-host-port=2222".to_string(),
            "--repo-host-cmd=/usr/bin/pgbackrest".to_string(),
        ],
    );

    let param = protocol_remote_param_ssh(ProtocolStorageType::Repo, 0);

    // The fixed ssh options, port and target.
    assert_eq!(
        &param[..8],
        &[
            "-o",
            "LogLevel=error",
            "-o",
            "Compression=no",
            "-o",
            "PasswordAuthentication=no",
            "-p",
            "2222",
        ]
    );
    assert_eq!(param[8], "pgbackrest@repo.example.com");

    // The final argument is the joined remote command.
    assert_eq!(param.len(), 10);
    let command = &param[9];

    assert!(
        command.starts_with("/usr/bin/pgbackrest "),
        "remote command runs repo-host-cmd: {command}"
    );
    assert!(
        command.ends_with(" backup:remote"),
        "remote command ends with the remote role: {command}"
    );
    for expected in [
        "--stanza=test",
        "--repo=1",
        "--remote-type=repo",
        "--log-level-stderr=error",
        "--log-level-console=off",
        "--log-level-file=off",
    ] {
        assert!(
            command.contains(expected),
            "remote command must contain {expected}: {command}"
        );
    }
    // The local config path must not be forwarded; the remote resolves its own config.
    assert!(
        !command.contains("--config="),
        "remote command must not carry the local config: {command}"
    );
}

/// Without a `repo-host-port` the `-p` argument is absent, exactly as upstream.
#[test]
fn ssh_invocation_omits_port_when_unset() {
    let _guard = TEST_LOCK.lock().unwrap();
    let root = temp_root("no-port");

    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            "--repo-host-user=pgbackrest".to_string(),
            "--repo-host-cmd=/usr/bin/pgbackrest".to_string(),
        ],
    );

    let param = protocol_remote_param_ssh(ProtocolStorageType::Repo, 0);

    assert_eq!(param[6], "pgbackrest@repo.example.com");
    assert!(!param.contains(&"-p".to_string()));
}

/// The helper hands the *exact* command line it built to the spawner: the configured `cmd-ssh` and
/// the argument list `protocol_remote_param_ssh` returns. Without this, the parameter-builder test
/// could stay green while `remote_ssh_open` passed a drifted command to the executor.
#[test]
fn remote_helper_hands_the_exact_ssh_command_to_the_spawner() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("handoff");

    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            "--repo-host-user=pgbackrest".to_string(),
            "--repo-host-port=2222".to_string(),
            "--cmd-ssh=/usr/bin/pgbackrest-ssh".to_string(),
        ],
    );

    let expected_param = protocol_remote_param_ssh(ProtocolStorageType::Repo, 0);

    // Replace the default shim with one that records the description and starts a real (but
    // short-lived) process, so the helper's handoff happens on a real spawn path.
    let captured: Arc<Mutex<Option<CommandSpec>>> = Arc::new(Mutex::new(None));
    let sink = Arc::clone(&captured);
    remote_transport_spawner_set(Arc::new(move |spec: &CommandSpec| {
        *sink.lock().unwrap() = Some(spec.clone());

        let mut builder = std::process::Command::new("/bin/true");
        builder
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = builder.spawn()?;

        Ok(TransportProcess {
            stdin: child.stdin.take().expect("child stdin is piped"),
            stdout: child.stdout.take().expect("child stdout is piped"),
            stderr: child.stderr.take(),
            child,
        })
    }));

    // The greeting handshake fails (the child writes nothing), but the helper must have built and
    // handed over the exact command first.
    let _ = protocol_remote_get(ProtocolStorageType::Repo, 0, true);

    let spec = captured
        .lock()
        .unwrap()
        .clone()
        .expect("the spawner was called with the command");
    assert_eq!(spec.command, "/usr/bin/pgbackrest-ssh");
    assert_eq!(spec.param, expected_param);

    protocol_free();
}

// ---------------------------------------------------------------------------
// Failure semantics
// ---------------------------------------------------------------------------

/// A `cmd-ssh` that does not exist reports the execute error the way upstream's failed `execvp`
/// does: `<name> terminated unexpectedly [102]: unable to execute '<cmd>': [2] <strerror>`.
#[test]
fn missing_transport_reports_execute_error() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("missing-transport");

    let missing = root.join("no-such-ssh");
    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            format!("--cmd-ssh={}", missing.display()),
        ],
    );

    let error = protocol_remote_get(ProtocolStorageType::Repo, 0, true)
        .expect_err("missing transport must fail");

    assert_eq!(error.name(), "execute");
    assert_eq!(error.code(), 102);
    assert!(
        error
            .message()
            .contains("terminated unexpectedly [102]: unable to execute '"),
        "message: {}",
        error.message()
    );
    assert!(error.message().contains("No such file or directory"));
    assert_eq!(error.to_exit_status(), 102);

    protocol_free();
}

/// A remote command that exits non-zero before speaking the protocol surfaces its exit code and
/// its standard error, and leaves no transport process behind.
#[test]
fn remote_command_exit_code_propagates() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("exit-code");

    let script = write_script(
        &root,
        "ssh-fixture",
        "#!/bin/sh\necho 'remote exploded' >&2\nexit 7\n",
    );
    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            format!("--cmd-ssh={}", script.display()),
        ],
    );

    let error = protocol_remote_get(ProtocolStorageType::Repo, 0, true)
        .expect_err("non-zero exit must fail");

    // code 7 is not a declared error type, so it maps to `unknown` (125) while the message keeps
    // the real exit code, exactly as upstream `errorTypeFromCode(WEXITSTATUS(status))` does.
    assert_eq!(error.name(), "unknown");
    assert!(
        error
            .message()
            .contains("terminated unexpectedly [7]: remote exploded"),
        "message: {}",
        error.message()
    );

    protocol_free();
}

/// A greeting whose protocol version does not match fails loudly with upstream's HINT, rather than
/// misbehaving.
#[test]
fn version_mismatch_is_refused() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("version");

    let script = write_script(
        &root,
        "ssh-fixture",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' '{{\"name\":\"{PROJECT_NAME}\",\"service\":\"remote\",\"version\":\"0.0.0\"}}'\nexit 0\n"
        ),
    );
    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            format!("--cmd-ssh={}", script.display()),
        ],
    );

    let error = protocol_remote_get(ProtocolStorageType::Repo, 0, true)
        .expect_err("version mismatch must fail");

    assert_eq!(error.name(), "protocol");
    assert!(
        error.message().contains(&format!(
            "expected value '{PROJECT_VERSION}' for greeting key 'version' but got '0.0.0'"
        )),
        "message: {}",
        error.message()
    );
    assert!(
        error.message().contains(&format!(
            "HINT: is the same version of {PROJECT_NAME} installed on the local and remote host?"
        )),
        "message: {}",
        error.message()
    );

    protocol_free();
}

/// A run that fails must reap the transport child: a fixture that closes its standard output and
/// then sleeps leaves the client with an unreadable transport, and the free path has to kill and
/// reap the still-running child.
#[test]
fn failed_run_reaps_transport_child() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("orphan");
    let pid_file = root.join("pid");

    // Write the pid, close stdout so the client read sees eof, then stay alive so the child would
    // be orphaned if the failure path did not reap it. `exec` keeps the pid (and the closed stdout)
    // while replacing the shell with the sleeping process, so no grandchild is left behind.
    let script = write_script(
        &root,
        "ssh-fixture",
        &format!(
            "#!/bin/sh\necho $$ > {}\nexec 1>&-\nexec sleep 60\n",
            pid_file.display()
        ),
    );
    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            format!("--cmd-ssh={}", script.display()),
        ],
    );

    protocol_remote_get(ProtocolStorageType::Repo, 0, true)
        .expect_err("unreadable remote must fail");

    let pid: i32 = std::fs::read_to_string(&pid_file)
        .expect("fixture wrote its pid")
        .trim()
        .parse()
        .expect("pid parses");
    assert!(
        !pid_alive(pid),
        "transport child must be reaped on the error path"
    );

    protocol_free();
    assert!(!pid_alive(pid), "transport child stays gone after free");
}

/// A failed start must not be cached, so a repeated get spawns fresh rather than returning a freed
/// client.
#[test]
fn remote_get_is_not_cached_on_failure() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("cache");

    let script = write_script(&root, "ssh-fixture", "#!/bin/sh\nexit 1\n");
    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            format!("--cmd-ssh={}", script.display()),
        ],
    );

    assert!(protocol_remote_get(ProtocolStorageType::Repo, 0, true).is_err());
    // A second attempt must spawn fresh rather than return a freed client.
    assert!(protocol_remote_get(ProtocolStorageType::Repo, 0, true).is_err());

    protocol_free();
}

/// `create=false` with no cached client returns `None` without starting a transport, matching the
/// upstream `protocolRemoteGet(..., create=false)` probe.
#[test]
fn remote_get_without_create_does_not_spawn() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("no-create");

    let script = write_script(&root, "ssh-fixture", "#!/bin/sh\nexit 0\n");
    load_conf(
        &root,
        &[
            "--stanza=test".to_string(),
            "--repo-host=repo.example.com".to_string(),
            format!("--cmd-ssh={}", script.display()),
        ],
    );

    let result = protocol_remote_get(ProtocolStorageType::Repo, 0, false).expect("probe succeeds");
    assert!(result.is_none(), "no client exists yet");

    protocol_free();
}
