//! End-to-end remote protocol over a real `sshd` on the loopback.
//!
//! This is the decisive check for the remote helper path: a repository on another "host" (the
//! loopback), reached by the SSH invocation upstream builds, with the protocol carried over the
//! child's standard input/output. The remote command is the real `role_server` binary in the
//! `remote` role, so the far side runs the same code path the `pgbackrust` binary runs.
//!
//! The environment provides a transport only sometimes; when it cannot start an `sshd` (no binary,
//! no permission to bind, no key material) the test reports its skip plainly and never silently.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use crate_protocol::{ProtocolStorageType, protocol_free, protocol_remote_get};

/// Serialises the tests that publish the global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-remote-e2e-{name}-{}-{}",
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

fn find_sshd() -> Option<PathBuf> {
    for candidate in ["/usr/sbin/sshd", "/usr/local/sbin/sshd"] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

fn find_binary(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin"] {
        let path = PathBuf::from(dir).join(name);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "root".to_string())
}

fn keygen(keygen: &Path, path: &Path) -> bool {
    Command::new(keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn write_script(root: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = root.join(name);
    std::fs::write(&path, body).expect("write script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// A started sshd that is always stopped and reaped.
struct Sshd {
    child: Child,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start sshd for the loopback, or explain why it cannot be started.
fn start_sshd(root: &Path, sshd: &Path, keygen_bin: &Path) -> Result<(Sshd, u16), String> {
    let host_key = root.join("host_key");
    let client_key = root.join("client_key");
    if !keygen(keygen_bin, &host_key) || !keygen(keygen_bin, &client_key) {
        return Err("ssh-keygen failed".to_string());
    }

    let authorized = root.join("authorized_keys");
    let client_pub = std::fs::read(client_key.with_extension("pub")).map_err(|e| e.to_string())?;
    std::fs::write(&authorized, client_pub).map_err(|e| e.to_string())?;

    let port = 22100 + (std::process::id() % 500) as u16;
    let config = root.join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey {}\n\
             AuthorizedKeysFile {}\n\
             PubkeyAuthentication yes\n\
             PasswordAuthentication no\n\
             PermitRootLogin yes\n\
             StrictModes no\n\
             UsePAM no\n\
             PidFile {}\n",
            host_key.display(),
            authorized.display(),
            root.join("sshd.pid").display(),
        ),
    )
    .map_err(|e| e.to_string())?;

    let child = Command::new(sshd)
        .arg("-D")
        .arg("-f")
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start sshd: {e}"))?;

    std::thread::sleep(Duration::from_millis(400));

    let mut sshd = Sshd { child };
    if sshd.child.try_wait().ok().flatten().is_some() {
        return Err("sshd exited during startup".to_string());
    }

    // Write the ssh wrapper now that the port and keys are known.
    let wrapper = write_script(
        root,
        "ssh-wrapper",
        &format!(
            "#!/bin/sh\nexec {} -i {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \"$@\"\n",
            find_binary("ssh")
                .ok_or_else(|| "no ssh client found".to_string())?
                .display(),
            client_key.display(),
        ),
    );
    let _ = wrapper;

    Ok((sshd, port))
}

#[test]
fn remote_ssh_loopback_round_trip() {
    let _guard = TEST_LOCK.lock().unwrap();
    protocol_free();
    let root = temp_root("loopback");

    let Some(sshd) = find_sshd() else {
        eprintln!("skipping remote_ssh_loopback_round_trip: no sshd binary found");
        return;
    };
    let Some(keygen_bin) = find_binary("ssh-keygen") else {
        eprintln!("skipping remote_ssh_loopback_round_trip: no ssh-keygen found");
        return;
    };
    if find_binary("ssh").is_none() {
        eprintln!("skipping remote_ssh_loopback_round_trip: no ssh client found");
        return;
    }

    let (_sshd, port) = match start_sshd(&root, &sshd, &keygen_bin) {
        Ok(parts) => parts,
        Err(reason) => {
            eprintln!("skipping remote_ssh_loopback_round_trip: {reason}");
            return;
        }
    };

    // The remote command is the real role_server binary; the remote learns its repository, stanza
    // and protocol version through the command line the local end builds and the greeting it sends.
    let role_server = env!("CARGO_BIN_EXE_role_server");

    // The remote's own config provides the host-specific paths the local end must not forward
    // (`log-path`, `lock-path`).
    let remote_conf = root.join("remote.conf");
    std::fs::write(
        &remote_conf,
        format!(
            "[global]\nlog-path={}\nlock-path={}\n",
            root.join("remote-log").display(),
            root.join("remote-lock").display()
        ),
    )
    .expect("write remote config");

    let wrapper = root.join("ssh-wrapper");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nlog-path={}\nlog-level-console=off\n",
            root.join("log").display()
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
        "--stanza=test".to_string(),
        "--repo-host=127.0.0.1".to_string(),
        format!("--repo-host-user={}", os_user()),
        format!("--repo-host-port={port}"),
        format!("--repo-host-cmd={role_server}"),
        format!("--repo-host-config={}", remote_conf.display()),
        format!("--cmd-ssh={}", wrapper.display()),
        "backup".to_string(),
    ];
    crate_config::load::cfg_load(&args);

    // The protocol helper builds the SSH invocation but does not execute it; this is the production
    // executor, the same one the `pgbackrust` binary installs (AGENTS.md round 76-repair).
    crate_command::async_exec::install_remote_transport_spawner();

    match protocol_remote_get(ProtocolStorageType::Repo, 0, true) {
        Ok(Some(_client)) => {
            // The noop handshake was answered across a real SSH connection.
        }
        Ok(None) => panic!("expected a remote client"),
        Err(error) => panic!("remote get over sshd failed: {}", error.message()),
    }

    protocol_free();
}
