//! The `start`/`stop` commands and the shared control helper (`controlTest.c`).
//!
//! The stop file is the interface: `stop` creates `<lock-path>/<stanza|all>.stop` (mode `0770`
//! path, `0640` file) and refuses to run twice, and `start` removes it or warns that there was
//! none. `stop --force` reads the `.lock` files under the lock path — upstream's pid files — and
//! sends `SIGTERM` to the process holding each one, warning instead of failing for a stale
//! (unlocked) file, an invalid one, or a pid that no longer exists.
//!
//! Every spawned process is reaped on all exit paths, and the lock-file cases hold the `flock(2)`
//! directly through [`crate_system::os`] (the same call `lockRead()` makes) so the test never
//! leaves a holder behind.

use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate_command::control::{LockReadStatus, cmd_start, cmd_stop, lock_read, lock_stop_test};
use crate_config::ConfigOption;
use crate_config::config::cfg_option_str;
use crate_system::os;

/// Serialises the tests that publish a global configuration.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-control-{name}-{}-{}",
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

/// Load a configuration whose lock/log paths live under `root`.
fn load_conf(root: &Path, command: &str, extra: &[&str]) {
    let lock = root.join("lock");
    let log = root.join("log");
    fs::create_dir_all(&lock).expect("create lock dir");
    fs::create_dir_all(&log).expect("create log dir");

    let conf = root.join("pgbackrest.conf");
    fs::write(
        &conf,
        format!(
            "[global]\nlock-path={}\nlog-path={}\nlog-level-console=off\nlog-level-file=info\n",
            lock.display(),
            log.display()
        ),
    )
    .expect("write config");

    let mut args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--allow-root".to_string(),
    ];
    for value in extra {
        args.push((*value).to_string());
    }
    args.push(command.to_string());

    crate_config::load::cfg_load(&args);
}

/// Read every `<...>.log` file under the log path, concatenated.
fn read_log_files(root: &Path) -> String {
    let mut result = String::new();
    if let Ok(entries) = fs::read_dir(root.join("log")) {
        for entry in entries.flatten() {
            if entry.path().extension().is_some_and(|ext| ext == "log") {
                result.push_str(&fs::read_to_string(entry.path()).unwrap_or_default());
            }
        }
    }
    result
}

/// Hold an exclusive `flock(2)` on `path` (the same call `lockRead()` makes) for the guard's life.
struct LockHolder {
    _file: fs::File,
}

impl LockHolder {
    fn acquire(path: &Path) -> Self {
        let file = fs::OpenOptions::new()
            .read(true)
            .open(path)
            .expect("open lock file");
        os::flock_exclusive_nonblock(file.as_raw_fd()).expect("hold flock");
        Self { _file: file }
    }
}

/// Write a lock file in upstream's `lockWrite()` shape (`common/lock.c:377`).
fn write_lock_file(path: &Path, pid: i32) {
    fs::write(path, format!(r#"{{"execId":"test-1","pid":{pid}}}"#)).expect("write lock file");
}

/// Spawn a `sleep` child the force branch can signal.
fn spawn_sleeper() -> Child {
    std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep")
}

/// Wait for a child to exit within `timeout`, killing it on expiry so no process is leaked.
fn wait_gone(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("try_wait: {error}"),
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

// ---------------------------------------------------------------------------
// cmdStart() / cmdStop()
// ---------------------------------------------------------------------------

/// `cmdStop()` creates the stop file with upstream's modes and only warns on a second run.
#[test]
fn stop_creates_stop_file_then_warns_when_it_exists() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-create");
    load_conf(&root, "stop", &[]);

    cmd_stop().expect("first stop creates the stop file");

    let stop_file = root.join("lock/all.stop");
    assert!(stop_file.is_file(), "all.stop created");
    let lock_path = cfg_option_str(ConfigOption::LockPath);
    assert_eq!(lock_path, root.join("lock").display().to_string());
    assert_eq!(
        lock_read("all.stop", false).expect("lock read").status,
        LockReadStatus::Unlocked,
        "an unheld stop file reads as unlocked"
    );

    // The file's mode is upstream's 0640 (masked by the umask, which the test does not set).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&stop_file).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "stop file mode");
    }

    // A second stop only warns; there is no error.
    cmd_stop().expect("second stop warns");
    let log = read_log_files(&root);
    assert!(
        log.contains("WARN: stop file already exists for all stanzas"),
        "second stop warns; log was:\n{log}"
    );
}

/// `cmdStart()` removes an existing stop file and warns when there is none.
#[test]
fn start_removes_stop_file_and_warns_when_absent() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("start-removes");

    load_conf(&root, "stop", &[]);
    cmd_stop().expect("create stop file");
    assert!(root.join("lock/all.stop").is_file());

    load_conf(&root, "start", &[]);
    cmd_start().expect("start removes the stop file");
    assert!(!root.join("lock/all.stop").exists(), "stop file removed");

    // A start with no stop file only warns (and names the stanza when one is selected).
    cmd_start().expect("start warns");
    let log = read_log_files(&root);
    assert!(
        log.contains("WARN: stop file does not exist"),
        "start warns; log was:\n{log}"
    );

    load_conf(&root, "start", &["--stanza=db"]);
    cmd_start().expect("stanza start warns");
    let log = read_log_files(&root);
    assert!(
        log.contains("WARN: stop file does not exist for stanza db"),
        "stanza start warns; log was:\n{log}"
    );
}

/// `lockStopTest()` reports the stop file for the stanza and for all stanzas.
#[test]
fn lock_stop_test_reports_a_stop_file() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-test");
    load_conf(&root, "archive-push", &["--stanza=db"]);

    lock_stop_test().expect("no stop file");

    fs::write(root.join("lock/all.stop"), b"").expect("write all stop file");
    let error = lock_stop_test().expect_err("all stop file errors");
    assert_eq!(error.message(), "stop file exists for all stanzas");

    fs::remove_file(root.join("lock/all.stop")).expect("remove all stop file");
    fs::write(root.join("lock/db.stop"), b"").expect("write stanza stop file");
    let error = lock_stop_test().expect_err("stanza stop file errors");
    assert_eq!(error.message(), "stop file exists for stanza db");
}

/// `stop --force` signals the process holding a `.lock` file and reaps it.
#[test]
fn stop_force_signals_the_process_holding_a_lock_file() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-force");
    load_conf(&root, "stop", &["--force"]);

    let mut child = spawn_sleeper();
    let lock_file = root.join("lock/db-backup.lock");
    fs::create_dir_all(root.join("lock")).expect("lock dir");
    write_lock_file(&lock_file, child.id() as i32);

    // Hold the flock in this process; `stop` opening the file sees it as locked.
    let holder = LockHolder::acquire(&lock_file);

    cmd_stop().expect("force stop");

    assert!(
        wait_gone(&mut child, Duration::from_secs(5)),
        "stop must terminate the process holding the lock file"
    );
    drop(holder);

    assert!(
        !lock_file.exists(),
        "the lock file is removed after it is read"
    );

    let log = read_log_files(&root);
    assert!(
        log.contains(&format!("INFO: sent term signal to process {}", child.id())),
        "log names the signalled pid; log was:\n{log}"
    );
}

/// `stop --force` warns for a stale (unlocked) lock file and sends no signal.
#[test]
fn stop_force_warns_for_a_stale_lock_file() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-stale");
    load_conf(&root, "stop", &["--force"]);

    let lock_file = root.join("lock/db-archive.lock");
    write_lock_file(&lock_file, 1);

    // Not locked: the owning process is gone.
    cmd_stop().expect("force stop");

    assert!(
        !lock_file.exists(),
        "a stale lock file is removed after it is read"
    );
    let log = read_log_files(&root);
    assert!(
        log.contains(&format!(
            "WARN: unable to read lock file {}",
            lock_file.display()
        )),
        "stale lock file warns; log was:\n{log}"
    );
}

/// `stop --force` warns for a lock file whose contents are invalid.
#[test]
fn stop_force_warns_for_an_invalid_lock_file() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-invalid");
    load_conf(&root, "stop", &["--force"]);

    let lock_file = root.join("lock/db-partial.lock");
    fs::write(&lock_file, b" ").expect("write invalid lock file");
    let holder = LockHolder::acquire(&lock_file);

    cmd_stop().expect("force stop");
    drop(holder);

    let log = read_log_files(&root);
    assert!(
        log.contains(&format!(
            "WARN: unable to read lock file {}",
            lock_file.display()
        )),
        "invalid lock file warns; log was:\n{log}"
    );
}

/// `stop --force` warns, rather than failing, when the recorded pid no longer exists.
#[test]
fn stop_force_warns_when_the_pid_does_not_exist() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-badpid");
    load_conf(&root, "stop", &["--force"]);

    let lock_file = root.join("lock/db-backup.lock");
    // A pid that cannot exist, held so the file reads as valid.
    write_lock_file(&lock_file, -32768);
    let holder = LockHolder::acquire(&lock_file);

    cmd_stop().expect("force stop");
    drop(holder);

    let log = read_log_files(&root);
    assert!(
        log.contains("WARN: unable to send term signal to process -32768"),
        "bad pid warns; log was:\n{log}"
    );
}

/// `stop --force` with a stanza only processes that stanza's lock files.
#[test]
fn stop_force_ignores_other_stanzas_and_non_lock_files() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-stanza");
    load_conf(&root, "stop", &["--force", "--stanza=db"]);

    // Non-lock file, another stanza's lock file, and this stanza's lock file.
    fs::write(root.join("lock/db-junk.txt"), b"").expect("junk");
    write_lock_file(&root.join("lock/db1-backup.lock"), 1);
    write_lock_file(&root.join("lock/db-backup.lock"), 1);

    cmd_stop().expect("force stop");

    assert!(root.join("lock/db-junk.txt").exists(), "non-lock file kept");
    assert!(
        root.join("lock/db1-backup.lock").exists(),
        "other stanza lock file kept"
    );
    assert!(
        !root.join("lock/db-backup.lock").exists(),
        "this stanza lock file processed"
    );
}

/// `lock_read()` distinguishes missing, unlocked, invalid and valid lock files.
#[test]
fn lock_read_reports_every_status() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("lock-read");
    load_conf(&root, "stop", &[]);

    assert_eq!(
        lock_read("missing.lock", false).expect("read").status,
        LockReadStatus::Missing
    );

    let unlocked = root.join("lock/unlocked.lock");
    write_lock_file(&unlocked, 1);
    assert_eq!(
        lock_read("unlocked.lock", false).expect("read").status,
        LockReadStatus::Unlocked
    );

    let invalid = root.join("lock/invalid.lock");
    fs::write(&invalid, b"not json").expect("write invalid");
    let holder = LockHolder::acquire(&invalid);
    assert_eq!(
        lock_read("invalid.lock", false).expect("read").status,
        LockReadStatus::Invalid
    );
    drop(holder);

    let valid = root.join("lock/valid.lock");
    write_lock_file(&valid, 4242);
    let holder = LockHolder::acquire(&valid);
    let result = lock_read("valid.lock", true).expect("read");
    drop(holder);
    assert_eq!(result.status, LockReadStatus::Valid);
    assert_eq!(result.data.expect("data").process_id, 4242);
    assert!(!valid.exists(), "remove unlinks the file");
}

/// The stop file name follows `lockStopFileName()`: stanza or `all`.
#[test]
fn stop_file_name_uses_stanza_or_all() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("stop-name");
    load_conf(&root, "stop", &[]);

    let lock_path = cfg_option_str(ConfigOption::LockPath);
    assert_eq!(
        crate_command::control::lock_stop_file_name(None),
        format!("{lock_path}/all.stop")
    );
    assert_eq!(
        crate_command::control::lock_stop_file_name(Some("db")),
        format!("{lock_path}/db.stop")
    );
}

/// A stat failure other than `ENOENT` surfaces upstream's `FileOpenError` (`storageInfoP`).
#[test]
fn start_reports_a_stat_failure() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("start-statfail");

    // A lock path that is a regular file makes the lookup of `<lock>/db.stop` fail with ENOTDIR,
    // which upstream's storageInfoP throws on rather than treating as missing.
    load_conf(&root, "start", &["--stanza=db"]);
    let lock_file = root.join("lock");
    fs::remove_dir(&lock_file).expect("remove empty lock dir");
    fs::write(&lock_file, b"").expect("write lock path as a file");

    let error = cmd_start().expect_err("stat fails");
    assert!(
        error.message().starts_with(&format!(
            "unable to get info for path/file '{}/db.stop': [20] ",
            root.join("lock").display()
        )),
        "message was: {}",
        error.message()
    );
    assert_eq!(error.code(), crate_error::error_type("file-open").code);
}

// ---------------------------------------------------------------------------
// Cross-binary: the lock file and stop file are the interface with the oracle
// ---------------------------------------------------------------------------

/// The reference pgBackRest binary, when installed.
const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-65a32af7";

/// Write a standalone config (the oracle does not share our in-process configuration).
fn write_standalone_conf(root: &Path) -> PathBuf {
    let conf = root.join("pgbackrest.conf");
    fs::write(
        &conf,
        format!(
            "[global]\nlock-path={}\nlog-path={}\nlog-level-console=info\nlog-level-file=off\nlog-level-stderr=off\n",
            root.join("lock").display(),
            root.join("log").display(),
        ),
    )
    .expect("write standalone config");
    conf
}

/// The oracle's `stop --force` terminates a holder whose lock file is the shape our
/// [`lock_read`] accepts: the pid-file format is the interface between the two binaries.
#[test]
fn oracle_reads_the_lock_file_that_stop_reads() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("oracle-lock");
    fs::create_dir_all(root.join("lock")).expect("lock dir");
    fs::create_dir_all(root.join("log")).expect("log dir");
    let conf = write_standalone_conf(&root);

    let mut child = spawn_sleeper();
    let lock_file = root.join("lock/db-backup.lock");
    write_lock_file(&lock_file, child.id() as i32);
    let holder = LockHolder::acquire(&lock_file);

    let status = std::process::Command::new(ORACLE)
        .args([
            format!("--config={}", conf.display()),
            "--allow-root".to_string(),
            "--stanza=db".to_string(),
            "--force".to_string(),
            "stop".to_string(),
        ])
        .status()
        .expect("run oracle stop");
    assert!(status.success(), "oracle stop exits 0");

    assert!(
        wait_gone(&mut child, Duration::from_secs(5)),
        "the oracle must terminate the holder of our lock file format"
    );
    drop(holder);
}

/// Our `stop` and the oracle's `stop` agree on the stop-file name: each sees the file the other
/// created, and each `start` removes it.
#[test]
fn oracle_and_ours_agree_on_the_stop_file() {
    if !Path::new(ORACLE).exists() {
        eprintln!("skipping: reference binary not installed");
        return;
    }
    let _guard = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let root = temp_root("oracle-stopfile");
    fs::create_dir_all(root.join("lock")).expect("lock dir");
    fs::create_dir_all(root.join("log")).expect("log dir");

    // Our stop creates the stanza stop file.
    load_conf(&root, "stop", &["--stanza=db"]);
    cmd_stop().expect("our stop creates the stop file");
    assert!(root.join("lock/db.stop").is_file(), "db.stop created");

    // The oracle sees it and warns rather than creating a second one. The standalone config keeps
    // the console level on so the warning reaches stdout.
    let conf = write_standalone_conf(&root);
    let output = std::process::Command::new(ORACLE)
        .args([
            format!("--config={}", conf.display()),
            "--allow-root".to_string(),
            "--stanza=db".to_string(),
            "stop".to_string(),
        ])
        .output()
        .expect("run oracle stop");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("WARN: stop file already exists for stanza db"),
        "oracle sees our stop file: {stdout}"
    );

    // Our start removes it; the oracle then warns that it does not exist.
    load_conf(&root, "start", &["--stanza=db"]);
    cmd_start().expect("our start removes the stop file");
    assert!(!root.join("lock/db.stop").exists(), "db.stop removed");

    let conf = write_standalone_conf(&root);
    let output = std::process::Command::new(ORACLE)
        .args([
            format!("--config={}", conf.display()),
            "--allow-root".to_string(),
            "--stanza=db".to_string(),
            "start".to_string(),
        ])
        .output()
        .expect("run oracle start");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("WARN: stop file does not exist for stanza db"),
        "oracle sees no stop file after our start: {stdout}"
    );
}
