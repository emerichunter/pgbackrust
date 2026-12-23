//! End-to-end remote storage: `cmdRemote` in a spawned child, driven by the storage proxy.
//!
//! This is the hop round 40 could not test. A real child process runs `cmdRemote` (through the
//! `role_server` test binary) over its pipes; the parent connects a [`ProtocolClient`], performs the
//! noop handshake the remote requires, builds a [`RemoteStorage`] proxy, and completes a storage
//! operation against the repository the child owns. The child is killed and reaped on every exit
//! path, including a panic.

use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate_error::{Error, Result, error_type};
use crate_io::Buffer;
use crate_io::read::{IoReadDriver, Read};
use crate_io::write::{IoWriteDriver, Write};
use crate_protocol::client::ProtocolClient;
use crate_storage::remote::storage_remote_new;
use crate_storage::storage::Storage;

/// Serialises the tests that publish the global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// Child transport
// ---------------------------------------------------------------------------

/// A read/write driver over a `std::io::Read + std::io::Write` child pipe.
struct PipeDriver<R> {
    inner: R,
    eof: bool,
}

impl<R: std::io::Read + AsRawFd> IoReadDriver for PipeDriver<R> {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.inner.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self.inner.read(&mut scratch).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                "unable to read from child",
            )
        })?;

        if read == 0 {
            self.eof = true;
        }

        let _ = buffer.append(&scratch[..read]);

        Ok(read)
    }
}

impl<R: std::io::Write + AsRawFd> IoWriteDriver for PipeDriver<R> {
    fn fd(&self) -> Option<i32> {
        Some(self.inner.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> Result<()> {
        self.inner.write_all(buffer.bytes()).map_err(|error| {
            Error::throw_sys(
                error_type("file-write"),
                error.raw_os_error().unwrap_or(0),
                "unable to write to child",
            )
        })
    }
}

/// A spawned `role_server` child, killed and reaped when dropped.
struct RoleChild {
    child: Child,
}

impl RoleChild {
    /// Spawn the role server with `args`, wiring its stdin/stdout to pipes.
    fn spawn(args: &[String]) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_role_server"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn role server");

        Self { child }
    }

    /// A protocol client speaking to the child over its pipes.
    fn client(&mut self, service: &str) -> Result<ProtocolClient> {
        let stdout = self.child.stdout.take().expect("child stdout");
        let stdin = self.child.stdin.take().expect("child stdin");

        let read = Read::new_open(PipeDriver {
            inner: stdout,
            eof: false,
        })
        .expect("open child read");
        let write = Write::new_open(PipeDriver {
            inner: stdin,
            eof: false,
        })
        .expect("open child write");

        ProtocolClient::new("child", service, Box::new(read), Box::new(write))
    }

    /// Whether the child has exited (polling briefly so a just-exited child is reaped).
    fn exited(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if self.child.try_wait().expect("try_wait").is_some() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for RoleChild {
    fn drop(&mut self) {
        // Every exit path cleans the child up.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-e2e-{name}-{}-{}",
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

/// The child arguments for a repo remote behind `repo`.
fn remote_args(root: &Path, repo: &Path) -> Vec<String> {
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n",
            repo.display(),
            root.join("log").display()
        ),
    )
    .expect("write config");

    vec![
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
        "--stanza=test".to_string(),
        "--process=1".to_string(),
        "--remote-type=repo".to_string(),
        "archive-push:remote".to_string(),
    ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The decisive test: `cmdRemote` in a spawned child serves a complete storage operation driven by
/// the proxy.
#[test]
fn child_serves_proxy_storage_operation() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("child-operation");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    let mut child = RoleChild::spawn(&remote_args(&root, &repo));

    let client = child.client("remote").expect("connect to child");
    // `cmdRemote` requires the noop handshake before it serves.
    client.no_op().expect("noop handshake");

    let storage = storage_remote_new(0o640, 0o750, true, 0, None, client, 0).expect("proxy");
    assert_eq!(storage.base_path(), repo.to_string_lossy());

    let name = "archive/test/11-1/000000010000000100000001";
    storage
        .create_dir("archive/test/11-1", 0o750, false, false)
        .expect("create path");

    let content = b"a wal segment reached the repository through the remote";
    storage
        .write_file(
            name,
            content,
            &crate_storage::storage::write_options_default(),
        )
        .expect("write through proxy");

    // The child wrote the file at the repository path it owns.
    let remote_file = repo.join(name);
    assert!(remote_file.exists(), "remote file must exist");
    assert_eq!(std::fs::read(&remote_file).expect("read remote"), content);

    // Read it back through the proxy.
    assert_eq!(
        storage.open_read(name, 0, None).expect("read back"),
        content
    );

    // A remote failure surfaces locally, not as a silent success.
    let error = storage
        .remove_file("missing-file", true)
        .expect_err("remote failure must surface");
    assert_eq!(error.name(), "file-remove");
    assert!(
        error
            .message()
            .contains("unable to remove file 'missing-file'")
    );

    storage.remove_file(name, true).expect("remove file");
    assert!(!remote_file.exists());

    storage
        .remove_dir("archive", true)
        .expect("remove tree through proxy");

    // Dropping the proxy drops the owning client, which sends `exit`; the child then exits.
    drop(storage);
    assert!(child.exited(), "child must exit after the client closes");
}

/// `cmdLocal` also runs in a spawned child, serving the local handler list over its pipes.
#[test]
fn child_local_serves_noop() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("child-local");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nlog-path={}\nlog-level-console=off\n",
            root.join("log").display()
        ),
    )
    .expect("write config");

    let mut child = RoleChild::spawn(&[
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
        "--stanza=test".to_string(),
        "--pg-path=/path/to/pg".to_string(),
        "--process=1".to_string(),
        "--remote-type=repo".to_string(),
        "archive-get:local".to_string(),
    ]);

    let client = child.client("local").expect("connect to child");
    client.no_op().expect("noop");

    drop(client);
    assert!(
        child.exited(),
        "local child must exit after the client closes"
    );
}

/// A child that dies before the handshake produces an error rather than a hang, and is cleaned up.
#[test]
fn child_exit_is_cleaned_up() {
    let mut child = RoleChild::spawn(&[
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        // A main-role command, so the role server refuses to start.
        "info".to_string(),
    ]);

    let begin = Instant::now();
    let result = child.client("remote");
    let elapsed = begin.elapsed();

    assert!(
        result.is_err(),
        "a child that cannot start must not hand back a client"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the client must not hang on a dead child (took {elapsed:?})"
    );

    assert!(child.exited(), "child must be gone after the failure");
}
