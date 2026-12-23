//! The server command and the ping client (`serverTest.c`).
//!
//! The server is exercised the way upstream does: it runs in its own process (it forks a
//! grandchild per connection) and the test drives it with a real protocol client. The ping client
//! is exercised against a TLS server on a loopback port, against a closed port, and with the
//! extra-parameters error. Every spawned process is killed and reaped on all exit paths.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate_error::{Error, Result, error_type};
use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_io::Buffer;
use crate_io::read::{IoReadDriver, Read};
use crate_io::socket::server::{IoServer, sck_server_new};
use crate_io::tls::server::tls_server_new;
use crate_io::write::{IoWriteDriver, Write};
use crate_pack::{IdParam, PackWrite, WriteParam};
use crate_protocol::client::ProtocolClient;

/// Serialises the ping tests, which publish the global configuration in this process.
static TEST_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// TCP read/write driver (test client transport)
// ---------------------------------------------------------------------------

/// Read/write driver over a connected TCP stream.
struct TcpDriver {
    stream: TcpStream,
    eof: bool,
}

impl IoReadDriver for TcpDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = std::io::Read::read(&mut self.stream, &mut scratch).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                "unable to read from test socket",
            )
        })?;

        if read == 0 {
            self.eof = true;
        }

        let _ = buffer.append(&scratch[..read]);

        Ok(read)
    }
}

impl IoWriteDriver for TcpDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> Result<()> {
        std::io::Write::write_all(&mut self.stream, buffer.bytes()).map_err(|error| {
            Error::throw_sys(
                error_type("file-write"),
                error.raw_os_error().unwrap_or(0),
                "unable to write to test socket",
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-server-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    fs::create_dir_all(&path).expect("create temp root");
    path
}

/// A port nothing is listening on.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local addr")
        .port()
}

/// Path to a committed test fixture.
fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// Ensure the TLS key has the permissions `tlsCertKeyLoad` requires.
///
/// Git only records the executable bit, so a checkout can leave the key world-readable; the
/// permission gate in `crate-io` requires `u=rw` (or `0640` when owned by root).
fn ensure_key_mode() {
    use std::os::unix::fs::PermissionsExt;

    let _ = fs::set_permissions(fixture("server.key"), fs::Permissions::from_mode(0o600));
}

/// Connect a protocol client to `port`.
fn connect_client(port: u16, service: &str) -> Result<ProtocolClient> {
    let stream = TcpStream::connect(("127.0.0.1", port)).map_err(|error| {
        Error::throw_sys(
            error_type("host-connect"),
            error.raw_os_error().unwrap_or(0),
            "unable to connect to test server",
        )
    })?;

    let read = Read::new_open(TcpDriver {
        stream: stream.try_clone().expect("clone socket"),
        eof: false,
    })?;
    let write = Write::new_open(TcpDriver { stream, eof: false })?;

    ProtocolClient::new("test client", service, Box::new(read), Box::new(write))
}

/// Wait until a server accepts a connection on `port`, or time out.
fn wait_listening(port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);

    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }

        thread::sleep(Duration::from_millis(25));
    }

    false
}

/// The direct children of `pid`, read from procfs.
fn children_of(pid: u32) -> Vec<u32> {
    let path = format!("/proc/{pid}/task/{pid}/children");
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };

    content
        .split_whitespace()
        .filter_map(|value| value.parse().ok())
        .collect()
}

/// Wait until `pid` has no children (or time out), returning whether it is childless.
fn wait_childless(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);

    while Instant::now() < deadline {
        if children_of(pid).is_empty() {
            return true;
        }

        thread::sleep(Duration::from_millis(25));
    }

    false
}

/// Wait until `pid` no longer exists (or time out), returning whether it is gone.
fn wait_pid_gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);

    while Instant::now() < deadline {
        if !Path::new(&format!("/proc/{pid}")).exists() {
            return true;
        }

        thread::sleep(Duration::from_millis(25));
    }

    false
}

/// A spawned server, killed and reaped when dropped.
struct ServerProcess {
    child: Child,
}

impl ServerProcess {
    fn spawn(config: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_pgbackrust-server"))
            .arg(format!("--config={}", config.display()))
            .arg("--allow-root")
            // The remote config handshake that supplies `process` to the child
            // (`src/protocol/helper.c`) is not ported, so the child takes it from the command line.
            .arg("--process=1")
            .arg("server")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");

        Self { child }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn exited(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(15);

        loop {
            if self.child.try_wait().expect("try_wait").is_some() {
                return true;
            }

            if Instant::now() >= deadline {
                return false;
            }

            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Write the server config file and return its path.
fn write_server_conf(root: &Path, port: u16, repo: &Path) -> PathBuf {
    ensure_key_mode();
    fs::create_dir_all(root.join("log")).expect("create log dir");

    let conf = root.join("pgbackrest.conf");
    fs::write(
        &conf,
        format!(
            "[global]\n\
             tls-server-address=127.0.0.1\n\
             tls-server-port={port}\n\
             tls-server-cert-file={cert}\n\
             tls-server-key-file={key}\n\
             repo1-path={repo}\n\
             log-path={log}\n\
             log-level-console=off\n\
             log-level-file=detail\n",
            cert = fixture("server.crt"),
            key = fixture("server.key"),
            repo = repo.display(),
            log = root.join("log").display(),
        ),
    )
    .expect("write server config");

    conf
}

// ---------------------------------------------------------------------------
// cmdServerPing
// ---------------------------------------------------------------------------

/// Load a `server-ping` configuration for the given port and command parameters.
fn load_ping_conf(root: &Path, port: u16, params: &[&str]) {
    fs::create_dir_all(root.join("log")).expect("create log dir");

    let conf = root.join("pgbackrest.conf");
    fs::write(
        &conf,
        format!(
            "[global]\nlog-path={}\nlog-level-console=off\n",
            root.join("log").display()
        ),
    )
    .expect("write ping config");

    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
        "--tls-server-address=127.0.0.1".to_string(),
        format!("--tls-server-port={port}"),
        // Keep the connect retry window short so the missing-server case fails promptly (the
        // socket client retries a refused connection until this timeout).
        "--io-timeout=1".to_string(),
        "server-ping".to_string(),
    ];
    for param in params {
        args.push((*param).to_string());
    }

    crate_config::load::cfg_load(&args);
}

/// More than one command parameter is a `ParamInvalidError`, exactly as upstream.
#[test]
fn ping_extra_parameters_errors() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let root = temp_root("ping-extra");

    load_ping_conf(&root, free_port(), &["host", "bogus"]);

    let error = crate_server::cmd_server_ping().expect_err("extra parameters must error");
    assert_eq!(error.name(), "param-invalid");
    assert_eq!(error.message(), "extra parameters found");
}

/// Pinging a port with nothing listening reports the connection failure, not a panic.
#[test]
fn ping_reports_missing_server() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let root = temp_root("ping-missing");

    let port = free_port();
    load_ping_conf(&root, port, &[]);
    let error = crate_server::cmd_server_ping().expect_err("missing server must error");
    assert_eq!(error.name(), "host-connect");
    assert!(
        error.message().contains(&format!("127.0.0.1:{port}")),
        "unexpected message: {}",
        error.message()
    );
}

/// A running TLS server answers the ping.
#[test]
fn ping_succeeds_against_tls_server() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let root = temp_root("ping-ok");
    let port = free_port();

    ensure_key_mode();
    let (tx, rx) = mpsc::channel();
    let server = thread::spawn(move || -> std::result::Result<(), String> {
        let mut socket_server = sck_server_new("127.0.0.1", u32::from(port), 20_000)
            .map_err(|e| e.message().to_string())?;
        let mut tls_server = tls_server_new(
            "127.0.0.1",
            None,
            &fixture("server.key"),
            &fixture("server.crt"),
            20_000,
        )
        .map_err(|e| e.message().to_string())?;

        tx.send(()).expect("signal ready");

        let session = socket_server
            .accept_session()
            .map_err(|e| e.message().to_string())?;
        let mut tls_session = tls_server
            .accept(Some(Box::new(session)))
            .map_err(|e| e.message().to_string())?
            .ok_or_else(|| "TLS accept returned no session".to_string())?;

        // Greeting the client checks, then the noop response: sessionId 1, type response, not
        // close, no data. Both are written before the request is consumed; the client reads the
        // greeting, writes its request and reads this buffered response.
        let greeting = format!(
            "{{\"name\":\"{PROJECT_NAME}\",\"service\":\"remote\",\"version\":\"{PROJECT_VERSION}\"}}\n"
        );
        let response = {
            let mut pack = PackWrite::new(1024);
            pack.write_u64(1, WriteParam::Default)
                .map_err(|e| e.message().to_string())?;
            pack.write_u32(0, WriteParam::DefaultWrite)
                .map_err(|e| e.message().to_string())?;
            pack.write_bool(false, WriteParam::Default)
                .map_err(|e| e.message().to_string())?;
            pack.write_pack(None, IdParam::Default)
                .map_err(|e| e.message().to_string())?;
            pack.write_end().map_err(|e| e.message().to_string())?;
            pack.result().to_vec()
        };

        {
            let write = tls_session.io_write();
            write
                .write_str(&greeting)
                .map_err(|e| e.message().to_string())?;
            write
                .write(&Buffer::from_bytes(&response))
                .map_err(|e| e.message().to_string())?;
            write.flush().map_err(|e| e.message().to_string())?;
        }

        // Keep the connection open until the client has read the response.
        thread::sleep(Duration::from_secs(2));

        Ok(())
    });

    rx.recv_timeout(Duration::from_secs(15))
        .expect("server ready");

    load_ping_conf(&root, port, &[]);
    crate_server::cmd_server_ping().expect("ping must succeed");

    server.join().expect("server thread").expect("server ok");
}

// ---------------------------------------------------------------------------
// cmdServer
// ---------------------------------------------------------------------------

/// The server serves a remote request in a forked child and reaps it after the client leaves.
#[test]
fn server_forks_child_per_connection() {
    let root = temp_root("server-fork");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let port = free_port();
    let conf = write_server_conf(&root, port, &repo);

    let server = ServerProcess::spawn(&conf);
    assert!(wait_listening(port), "server must start listening");

    let client = connect_client(port, "remote").expect("connect to server");
    client.no_op().expect("noop handshake");

    // The server has a child serving this connection.
    let deadline = Instant::now() + Duration::from_secs(15);
    while children_of(server.pid()).is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !children_of(server.pid()).is_empty(),
        "server must fork a child for the connection"
    );

    // A second noop is served by `cmdRemote`'s request loop in the child.
    client.no_op().expect("request loop serves the child");

    drop(client);

    assert!(
        wait_childless(server.pid()),
        "the child must be reaped after the client leaves"
    );
}

/// `SIGHUP` reloads the configuration and rebuilds the listener on the new port.
#[test]
fn server_reloads_on_sighup() {
    let root = temp_root("server-hup");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let port_first = free_port();
    let conf = write_server_conf(&root, port_first, &repo);

    let mut server = ServerProcess::spawn(&conf);
    assert!(wait_listening(port_first), "server must start listening");

    // Move the listener to a new port and reload.
    let port_second = free_port();
    write_server_conf(&root, port_second, &repo);
    crate_system::os::kill(server.pid() as i32, crate_system::os::SIGHUP).expect("send SIGHUP");

    assert!(
        wait_listening(port_second),
        "server must listen on the reloaded port"
    );

    // It keeps serving: a fresh connection completes the noop handshake.
    let client = connect_client(port_second, "remote").expect("connect after reload");
    client.no_op().expect("noop after reload");
    drop(client);

    crate_system::os::kill(server.pid() as i32, crate_system::os::SIGTERM).expect("send SIGTERM");
    assert!(server.exited(), "server must exit after SIGTERM");
}

/// `SIGTERM` stops the server and terminates the remaining children.
#[test]
fn server_terminates_child_on_sigterm() {
    let root = temp_root("server-term");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let port = free_port();
    let conf = write_server_conf(&root, port, &repo);

    let mut server = ServerProcess::spawn(&conf);
    assert!(wait_listening(port), "server must start listening");

    // Hold a connection open so a child exists when SIGTERM arrives.
    let client = connect_client(port, "remote").expect("connect to server");
    client.no_op().expect("noop handshake");

    let deadline = Instant::now() + Duration::from_secs(15);
    while children_of(server.pid()).is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !children_of(server.pid()).is_empty(),
        "server must have a child before SIGTERM"
    );
    let child_pids = children_of(server.pid());

    crate_system::os::kill(server.pid() as i32, crate_system::os::SIGTERM).expect("send SIGTERM");

    // The server exits and terminates the child rather than leaving an orphan.
    assert!(server.exited(), "server must exit after SIGTERM");
    for pid in child_pids {
        assert!(
            wait_pid_gone(pid),
            "child {pid} must not survive the server"
        );
    }

    drop(client);
}
