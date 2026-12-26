//! The repository lock, and its interoperability with the reference pgBackRest binary.
//!
//! `src/common/lock.c` is the specification. The decisive claim is not that a lock exists but that
//! it is **the same lock**: a run of this port and a run of the reference binary exclude each other
//! on a shared repository, because both take an advisory `flock(2)` on the same
//! `<stanza>-<type>-<repo>.lock` file under `lock-path`.
//!
//! The interop cases are skipped when no reference binary is installed; the same lock file and
//! `flock` are used either way, so the in-process cases still run.

use std::fs;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate_command::lock::{
    cmd_lock_acquire_p, cmd_lock_begin, cmd_lock_init, cmd_lock_release_p, cmd_lock_write,
};
use crate_common::lock::{self, LockReadStatus, LockWriteParam};
use crate_common::wait::Wait;
use crate_system::os;

/// Serialise the tests that publish a global configuration and share the process-global lock state.
static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Candidate reference binaries, best-known first; the first that exists is used.
fn oracle() -> Option<&'static str> {
    [
        "/root/.hermes/tools/pgbackrest-oracle-8a411902",
        "/root/.hermes/tools/pgbackrest-oracle",
        "/root/.hermes/tools/pgbackrest-oracle-65a32af7",
    ]
    .into_iter()
    .find(|path| Path::new(path).exists())
}

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-lock-{name}-{}-{}",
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

/// Load a configuration under `root` for `[test]` with a backup lock and the given log levels.
fn load_conf(root: &Path, command: &str, console: &str, file: &str) {
    let lock = root.join("lock");
    let log = root.join("log");
    let repo = root.join("repo");
    let pg = root.join("pgdata");
    for dir in [&lock, &log, &repo, &pg] {
        fs::create_dir_all(dir).expect("create dir");
    }

    let conf = root.join("pgbackrest.conf");
    fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlock-path={}\nlog-path={}\n\
             log-level-console={console}\nlog-level-file={file}\nlog-level-stderr=off\n\n\
             [test]\npg1-path={}\n",
            repo.display(),
            lock.display(),
            log.display(),
            pg.display(),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        command.to_string(),
    ];

    crate_config::load::cfg_load(&args);
}

fn lock_dir(root: &Path) -> PathBuf {
    root.join("lock")
}

// ── The command-layer lock: acquire, write, release ──────────────────────────────────────────────

/// `cmdLockAcquireP` / `cmdLockWrite` / `cmdLockReleaseP` through the shared `common/lock.c`
/// primitive in `crate-common`: the file, its JSON payload, and the release.
#[test]
fn command_lock_acquire_write_release() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("command");
    load_conf(&root, "backup", "off", "off");

    cmd_lock_init();
    assert!(cmd_lock_acquire_p().expect("acquire"), "lock acquired");

    // The lock file is `<stanza>-backup-<repo>.lock` and carries our JSON identity.
    let lock_file = lock_dir(&root).join("test-backup-1.lock");
    assert!(
        lock_file.exists(),
        "lock file exists at {}",
        lock_file.display()
    );
    let data = fs::read_to_string(&lock_file).expect("read lock file");
    assert!(
        data.contains("\"execId\"") && data.contains("\"pid\""),
        "lock file shape: {data}"
    );

    // Progress written through cmdLockWrite is readable through the primitive.
    cmd_lock_write(LockWriteParam {
        percent_complete: Some(5555),
        size_complete: Some(1_754_824),
        size: Some(3_159_000),
    })
    .expect("write lock data");
    let result = lock::lock_read_at(lock_file.to_str().expect("utf8 path"), false).expect("read");
    assert_eq!(result.status, LockReadStatus::Valid);
    let parsed = result.data.expect("valid data");
    assert_eq!(parsed.percent_complete, Some(5555));
    assert_eq!(parsed.size, Some(3_159_000));

    assert!(cmd_lock_release_p(false).expect("release"));
    assert!(!lock_file.exists(), "released lock file is removed");

    fs::remove_dir_all(&root).ok();
}

/// A waiting run proceeds once the lock is free: the Fibonacci-backoff `Wait` and
/// `lockAcquire(returnOnNoLock)` loop that upstream's async archive branches use.
#[test]
fn waiting_run_proceeds_once_the_lock_is_free() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("waiting");
    let dir = lock_dir(&root);
    fs::create_dir_all(&dir).expect("lock dir");
    let path = dir.join("waiting.lock");

    // Hold the lock on a plain descriptor, then release it from another thread while a waiter loops.
    let holder = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o640)
        .open(&path)
        .expect("open holder");
    os::flock_exclusive_nonblock(holder.as_raw_fd()).expect("hold flock");
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        drop(holder);
    });

    lock::lock_init(dir.to_str().expect("utf8 path"), "1-ours");
    let mut wait = Wait::new(2_000);
    let mut acquired = false;
    while wait.more() {
        if lock::lock_acquire("waiting.lock", true).expect("try") {
            acquired = true;
            break;
        }
    }
    releaser.join().expect("releaser");

    assert!(acquired, "waiter proceeded once the lock became free");
    assert!(lock::lock_release(false).expect("release"));

    fs::remove_dir_all(&root).ok();
}

// ── Interoperability with the reference binary ───────────────────────────────────────────────────

/// Our lock excludes the reference binary: it fails with its own `lock-acquire` message and exit
/// code 50.
#[test]
fn our_lock_excludes_the_reference_binary() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };
    let root = temp_root("we-hold");
    load_conf(&root, "backup", "info", "off");

    // Take the lock our own way.
    let dir = lock_dir(&root);
    lock::lock_init(dir.to_str().expect("utf8 path"), "1-ours");
    assert!(lock::lock_acquire("test-backup-1.lock", false).expect("hold"));

    let output = Command::new(oracle)
        .arg(format!(
            "--config={}",
            root.join("pgbackrest.conf").display()
        ))
        .arg("--stanza=test")
        .arg("--allow-root")
        .arg("backup")
        .output()
        .expect("run reference binary");

    let console = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(50),
        "exit code; console: {console}"
    );
    assert!(
        console.contains("unable to acquire lock on file")
            && console.contains("Resource temporarily unavailable")
            && console.contains("HINT: is another pgBackRest process running?"),
        "reference lock message: {console}"
    );

    lock::lock_release(false).expect("release");
    fs::remove_dir_all(&root).ok();
}

/// The reference binary's lock excludes us. The oracle is made to hold the lock by blocking it on
/// a FIFO it opens after acquiring (the `backup.info` it reads); we then cannot take the same lock.
#[test]
fn reference_binary_lock_excludes_us() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(oracle) = oracle() else {
        eprintln!("skipping: reference binary not installed");
        return;
    };
    let root = temp_root("they-hold");
    load_conf(&root, "backup", "off", "off");

    // A FIFO at the first file `backup` reads after taking the lock: opening it for read blocks
    // the oracle while it holds the lock.
    let fifo_dir = root.join("repo/backup/test");
    fs::create_dir_all(&fifo_dir).expect("backup dir");
    let fifo = fifo_dir.join("backup.info");
    let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(status.success(), "mkfifo succeeded");

    let mut holder: Child = Command::new(oracle)
        .arg(format!(
            "--config={}",
            root.join("pgbackrest.conf").display()
        ))
        .arg("--stanza=test")
        .arg("--allow-root")
        .arg("backup")
        .spawn()
        .expect("spawn reference holder");

    // Wait until the oracle holds the lock with valid contents.
    let dir = lock_dir(&root);
    let lock_path = dir.join("test-backup-1.lock");
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut held = false;
    while Instant::now() < deadline {
        if let Ok(result) = lock::lock_read_at(lock_path.to_str().expect("utf8 path"), false) {
            if result.status == LockReadStatus::Valid {
                held = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    assert!(held, "reference binary acquired the lock and holds it");

    // We are excluded, with upstream's message and no return-on-no-lock.
    lock::lock_init(dir.to_str().expect("utf8 path"), "2-ours");
    let error = lock::lock_acquire("test-backup-1.lock", false).expect_err("excluded");
    assert_eq!(error.code(), 50);
    assert!(
        error.message().contains("Resource temporarily unavailable")
            && error
                .message()
                .contains("HINT: is another pgBackRest process running?"),
        "message: {}",
        error.message()
    );

    let _ = holder.kill();
    let _ = holder.wait();
    fs::remove_dir_all(&root).ok();
}

/// `cmdLockBegin()` acquires only for a command that requires a lock, so an unlocked command does
/// not hold one it never needed.
#[test]
fn lock_begin_only_takes_a_lock_when_required() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = temp_root("required");
    // `info` needs no lock.
    load_conf(&root, "info", "off", "off");
    cmd_lock_init();
    cmd_lock_begin().expect("no lock required");
    assert!(
        !lock_dir(&root).join("test-backup-1.lock").exists(),
        "info took no lock"
    );

    // `backup` requires a backup lock.
    load_conf(&root, "backup", "off", "off");
    cmd_lock_init();
    cmd_lock_begin().expect("lock required and taken");
    assert!(
        lock_dir(&root).join("test-backup-1.lock").exists(),
        "backup took the lock"
    );
    cmd_lock_release_p(false).expect("release");

    fs::remove_dir_all(&root).ok();
}
