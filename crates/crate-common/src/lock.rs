//! Lock handler ported from pgBackRest `src/common/lock.c` and `lock.h`.
//!
//! ## Why this is interoperability
//!
//! The lock's value is that it is **the same lock** the reference pgBackRest binary takes. The
//! identity is:
//!
//! - the file name, `<stanza>-<archive|backup|restore>-<repo>.lock`, resolved under `lock-path`
//!   (`cmdLockFileName()`, `src/command/lock.c:36-52`);
//! - an advisory `flock(fd, LOCK_EX)` on that file, taken non-blocking (`LOCK_NB`);
//! - the file's payload, a flat JSON object `{"execId":"...","pid":N,...}` (`lockWrite()`).
//!
//! Both programs open the same path and `flock(2)` the same file, so a run of one excludes a run of
//! the other. There is no private scheme: if the reference binary holds the lock, [`lock_acquire`]
//! fails exactly as it would for a second reference run, and vice versa.
//!
//! ## No waiting, and no permanent stale lock
//!
//! `lockAcquire()` does not wait — it tries the lock once and either returns `false`
//! (`returnOnNoLock`) or throws `LockAcquireError` with the `HINT: is another pgBackRest process
//! running?` line. A lock file left behind by a process killed without releasing is **not**
//! permanent: the kernel drops the `flock` when the process dies, so the next run opens the same
//! stale file and locks it successfully. There is no pid check and no age check for acquisition —
//! only `lockRead()` (used by `stop --force`) distinguishes live from stale.
//!
//! ## Locks acquired through a matching exec-id
//!
//! A process spawned by the same original main process shares its `execId`. When such a process
//! cannot `flock` the file (the original still holds it) it reads the file's `execId`; if it
//! matches its own, the lock is treated as acquired without holding a descriptor
//! (`LOCK_ON_EXEC_ID`). Such a lock is released by simply forgetting it, never by unlinking the
//! file (another process still owns the real lock).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::sync::Mutex;

use crate_error::{Error, Result, error_type};
use crate_system::os;
use crate_types::json::JsonWrite;
use crate_types::string::String as CString;

/// File mode of a lock file (`STORAGE_MODE_FILE_DEFAULT`, `0640`).
const LOCK_FILE_MODE: u32 = 0o640;
/// File mode of a created lock path (`STORAGE_MODE_PATH_DEFAULT`, `0770`).
const LOCK_PATH_MODE: u32 = 0o770;

/// Data describing the process holding a lock (`LockData`, `lock.h:14-25`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockData {
    /// Process holding the lock (`processId`).
    pub process_id: i32,
    /// Exec id of the process holding the lock (`execId`).
    pub exec_id: String,
    /// Percentage complete * 100, when set (`percentComplete`).
    pub percent_complete: Option<u64>,
    /// Completed size of the backup in bytes, when set (`sizeComplete`).
    pub size_complete: Option<u64>,
    /// Total size of the backup in bytes, when set (`size`).
    pub size: Option<u64>,
}

/// Status of a lock-file read (`LockReadStatus`, `lock.h:64-73`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReadStatus {
    /// File is missing.
    Missing,
    /// File is not locked (the owning process died without removing it).
    Unlocked,
    /// File contents are invalid.
    Invalid,
    /// File is locked and its contents are valid.
    Valid,
}

/// Result of a lock-file read (`LockReadResult`, `lock.h:75-80`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReadResult {
    /// Status of file read.
    pub status: LockReadStatus,
    /// Lock data, present only when [`LockReadStatus::Valid`].
    pub data: Option<LockData>,
}

/// Optional fields written to a lock file (`LockWriteParam`, `lock.h:53-58`).
#[derive(Clone, Copy, Debug, Default)]
pub struct LockWriteParam {
    /// Percentage of backup complete * 100.
    pub percent_complete: Option<u64>,
    /// Completed size of the backup in bytes.
    pub size_complete: Option<u64>,
    /// Total size of the backup in bytes.
    pub size: Option<u64>,
}

/// A lock held by this process (`LockFile`, `lock.c:64-69`).
struct LockFile {
    /// Name of lock file.
    name: String,
    /// File descriptor for the lock file, `None` when the lock was taken through a matching exec id
    /// (`LOCK_ON_EXEC_ID`).
    file: Option<File>,
    /// Has the lock file been written?
    written: bool,
}

/// Local lock state (`lockLocal`, `lock.c:71-79`).
#[derive(Default)]
struct LockLocal {
    /// Lock path.
    path: Option<String>,
    /// Process exec id.
    exec_id: Option<String>,
    /// Locks held.
    locks: Vec<LockFile>,
}

static LOCK_LOCAL: Mutex<Option<LockLocal>> = Mutex::new(None);

/// Initialize the lock module (`lockInit()`, `lock.c:88-118`).
///
/// `path` is `lock-path` and `execId` is the process `exec-id`. A second call replaces the state,
/// so a test (or a following command in the same process) starts clean rather than tripping
/// upstream's one-shot assert.
pub fn lock_init(path: &str, exec_id: &str) {
    let mut guard = LOCK_LOCAL.lock().expect("lock mutex");
    *guard = Some(LockLocal {
        path: Some(path.to_string()),
        exec_id: Some(exec_id.to_string()),
        locks: Vec::new(),
    });
}

/// Whether [`lock_init`] has been called (`lockLocal.memContext != NULL`).
#[must_use]
pub fn lock_is_initialized() -> bool {
    LOCK_LOCAL.lock().expect("lock mutex").as_ref().is_some()
}

/// Exec id for this process, as set by [`lock_init`] (`lockExecId()`, `lock.c:124-132`).
#[must_use]
pub fn lock_exec_id() -> Option<String> {
    LOCK_LOCAL
        .lock()
        .expect("lock mutex")
        .as_ref()
        .and_then(|local| local.exec_id.clone())
}

/// Resolve a lock file's full path from the lock storage (`storagePathP`, `lock.c:177`).
fn lock_file_path(lock_file_name: &str) -> String {
    let guard = LOCK_LOCAL.lock().expect("lock mutex");
    let path = guard
        .as_ref()
        .and_then(|local| local.path.as_deref())
        .expect("lockInit() must be called before a lock operation");
    format!("{path}/{lock_file_name}")
}

/// The message for a failed lock acquisition (`lock.c:225-250`).
fn lock_acquire_error(lock_file_path: &str, err_no: i32) -> Error {
    let mut message = format!(
        "unable to acquire lock on file '{lock_file_path}': {}",
        strerror(err_no)
    );

    if err_no == libc_ewouldblock() {
        message.push_str("\nHINT: is another pgBackRest process running?");
    } else if err_no == libc_eacces() {
        message.push_str(&format!(
            "\nHINT: does '{}:{}' running pgBackRest have permissions on the '{}' file?",
            user_name(),
            group_name(),
            lock_file_path
        ));
    }

    Error::throw(error_type("lock-acquire"), message)
}

/// `EWOULDBLOCK` without pulling in a libc binding crate (the same value as `EAGAIN` on Linux).
fn libc_ewouldblock() -> i32 {
    11
}

/// `EACCES`.
fn libc_eacces() -> i32 {
    13
}

/// The `strerror()` text for an errno, with `std`'s ` (os error N)` suffix stripped so the message
/// matches upstream's `strerror(errNo)` bytes.
fn strerror(err_no: i32) -> String {
    let text = std::io::Error::from_raw_os_error(err_no).to_string();

    match text.rfind(" (os error ") {
        Some(idx) => text[..idx].to_string(),
        None => text,
    }
}

/// Acquire a lock (`lockAcquire()`, `lock.c:148-278`).
///
/// Returns `false` only when `return_on_no_lock` is set and the lock is held by another process
/// (`EWOULDBLOCK`).
///
/// # Errors
/// `assert` when this process already holds the named lock; `lock-acquire` on every failure to take
/// it (contention with `return_on_no_lock` unset, a permission error, a directory, ...).
pub fn lock_acquire(lock_file_name: &str, return_on_no_lock: bool) -> Result<bool> {
    // A lock on this file must not already be held by this process.
    {
        let guard = LOCK_LOCAL.lock().expect("lock mutex");
        let local = guard.as_ref().expect("lockInit() must be called");
        if local.locks.iter().any(|lock| lock.name == lock_file_name) {
            return Err(Error::throw(
                error_type("assert"),
                format!("lock on file '{lock_file_name}' already held"),
            ));
        }
    }

    let lock_file_path = lock_file_path(lock_file_name);
    let exec_id = lock_exec_id();

    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(LOCK_FILE_MODE)
            .open(&lock_file_path)
        {
            Ok(mut file) => {
                match os::flock_exclusive_nonblock(file.as_raw_fd()) {
                    Ok(()) => {
                        // The lock is ours. Record it and write our identity.
                        {
                            let mut guard = LOCK_LOCAL.lock().expect("lock mutex");
                            guard
                                .as_mut()
                                .expect("lockInit() must be called")
                                .locks
                                .push(LockFile {
                                    name: lock_file_name.to_string(),
                                    file: Some(file),
                                    written: false,
                                });
                        }
                        lock_write(lock_file_name, LockWriteParam::default())?;
                        return Ok(true);
                    }
                    Err(error) => {
                        // Save the error for reporting outside the loop and read the holder's
                        // execId from the file.
                        let err_no = error.raw_os_error().unwrap_or(0);
                        let holder_exec_id = lock_read_data_from_file(lock_file_name, &mut file)
                            .ok()
                            .map(|data| data.exec_id);

                        drop(file);

                        // Even though we were unable to lock the file, it may already be locked by
                        // another process with the same exec-id, i.e. spawned by the same original
                        // main process. If so, report the lock as successful.
                        if holder_exec_id.is_some() && holder_exec_id == exec_id {
                            let mut guard = LOCK_LOCAL.lock().expect("lock mutex");
                            guard
                                .as_mut()
                                .expect("lockInit() must be called")
                                .locks
                                .push(LockFile {
                                    name: lock_file_name.to_string(),
                                    file: None,
                                    written: false,
                                });
                            return Ok(true);
                        }

                        if return_on_no_lock && err_no == libc_ewouldblock() {
                            return Ok(false);
                        }
                        return Err(lock_acquire_error(&lock_file_path, err_no));
                    }
                }
            }
            Err(error) => {
                let err_no = error.raw_os_error().unwrap_or(0);

                // If the path does not exist then create it and retry.
                if err_no == 2 {
                    create_lock_path(&lock_file_path)?;
                    continue;
                }

                return Err(lock_acquire_error(&lock_file_path, err_no));
            }
        }
    }
}

/// Create the directory holding the lock file (`storagePathCreateP(..., strPath(lockFilePath))`,
/// `lock.c:199`).
fn create_lock_path(lock_file_path: &str) -> Result<()> {
    let parent = std::path::Path::new(lock_file_path)
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("/"));

    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    builder.mode(LOCK_PATH_MODE);

    match builder.create(&parent) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(Error::throw_sys(
            error_type("path-create"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to create path '{}'", parent.display()),
        )),
    }
}

/// Write data to a lock file (`lockWrite()`, `lock.c:377-455`).
///
/// # Errors
/// `assert` when the lock is not held by this process.
pub fn lock_write(lock_file_name: &str, param: LockWriteParam) -> Result<()> {
    let exec_id = lock_exec_id().unwrap_or_default();

    // Build the JSON object with upstream's key order (ascending): execId, pctCplt, pid, sz,
    // szCplt.
    let mut json = JsonWrite::new();
    json.object_begin();

    json.key_z(b"execId");
    json.write_str(Some(&CString::from_std_str(&exec_id)));

    if let Some(percent_complete) = param.percent_complete {
        json.key_z(b"pctCplt");
        json.write_uint64(percent_complete);
    }

    json.key_z(b"pid");
    json.write_int(std::process::id() as i32);

    if let Some(size) = param.size {
        json.key_z(b"sz");
        json.write_uint64(size);
    }

    if let Some(size_complete) = param.size_complete {
        json.key_z(b"szCplt");
        json.write_uint64(size_complete);
    }

    json.object_end();

    let lock_file_path = lock_file_path(lock_file_name);
    let payload = json.result().bytes().to_vec();

    let mut guard = LOCK_LOCAL.lock().expect("lock mutex");
    let local = guard.as_mut().expect("lockInit() must be called");

    let lock_file = local
        .locks
        .iter_mut()
        .find(|lock| lock.name == lock_file_name)
        .ok_or_else(|| {
            Error::throw(
                error_type("assert"),
                format!("lock file '{lock_file_name}' not found"),
            )
        })?;

    // A lock taken through a matching exec-id has no descriptor to write through; leave the real
    // holder's file untouched.
    let Some(file) = lock_file.file.as_mut() else {
        return Ok(());
    };

    if lock_file.written {
        // Seek to the beginning and truncate, in case the new write is shorter.
        file.seek(SeekFrom::Start(0)).map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to seek in '{lock_file_path}'"),
            )
        })?;
        file.set_len(0).map_err(|error| {
            Error::throw_sys(
                error_type("file-write"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to truncate '{lock_file_path}'"),
            )
        })?;
    }

    file.write_all(&payload).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to write to '{lock_file_path}'"),
        )
    })?;

    lock_file.written = true;

    Ok(())
}

/// Read a lock file held by another process (`lockRead()`, `lock.c:281-360`).
///
/// # Errors
/// A configured lock path is required; file-level failures are reported as a status, never an
/// error, matching upstream.
pub fn lock_read(lock_file_name: &str, remove: bool) -> Result<LockReadResult> {
    lock_read_at(&lock_file_path(lock_file_name), remove)
}

/// Read a lock file by full path (the core of [`lock_read`], also used where the caller resolves
/// the path from configuration directly).
///
/// # Errors
/// File-level failures are reported as a status, never an error, matching upstream.
pub fn lock_read_at(lock_file_path: &str, remove: bool) -> Result<LockReadResult> {
    let mut file = match File::open(lock_file_path) {
        Ok(file) => file,
        Err(_) => {
            return Ok(LockReadResult {
                status: LockReadStatus::Missing,
                data: None,
            });
        }
    };

    // Attempt a lock on the file: if a lock can be acquired then the original process died without
    // removing the lock.
    let result = if os::flock_exclusive_nonblock(file.as_raw_fd()).is_ok() {
        LockReadResult {
            status: LockReadStatus::Unlocked,
            data: None,
        }
    } else {
        // Else attempt to read the file. Any failure means the contents are invalid.
        match lock_read_data_from_file(lock_file_path, &mut file) {
            Ok(data) => LockReadResult {
                status: LockReadStatus::Valid,
                data: Some(data),
            },
            Err(_) => LockReadResult {
                status: LockReadStatus::Invalid,
                data: None,
            },
        }
    };

    // Remove the lock file if requested but do not report failures. Unlink before closing so
    // another process cannot create the file in the gap.
    if remove {
        let _ = fs::remove_file(lock_file_path);
    }

    Ok(result)
}

/// Read and parse the contents of an already-open lock file (`lockReadData()`, `lock.c:135-189`).
fn lock_read_data_from_file(lock_file_name: &str, file: &mut File) -> Result<LockData> {
    let mut buffer = Vec::new();

    if let Err(error) = file.read_to_end(&mut buffer) {
        return Err(Error::throw_sys(
            error_type("file-read"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to read lock file '{lock_file_name}'"),
        ));
    }

    let text = String::from_utf8_lossy(&buffer);

    parse_lock_data(&text).ok_or_else(|| {
        Error::throw(
            error_type("format"),
            format!("unable to read lock file '{lock_file_name}': invalid lock file"),
        )
    })
}

/// Release all locks held by this process (`lockRelease()`, `lock.c:459-511`).
///
/// # Errors
/// `assert` when no lock is held and `return_on_no_lock` is not set.
pub fn lock_release(return_on_no_lock: bool) -> Result<bool> {
    let mut guard = LOCK_LOCAL.lock().expect("lock mutex");
    let local = guard.as_mut().expect("lockInit() must be called");

    if local.locks.is_empty() {
        if !return_on_no_lock {
            return Err(Error::throw(
                error_type("assert"),
                "no lock is held by this process",
            ));
        }
        return Ok(false);
    }

    let base = local.path.clone().expect("lockInit() must be called");

    while !local.locks.is_empty() {
        let lock_file = local.locks.remove(0);

        // A lock acquired through a matching exec-id is not removed: another process still holds
        // the real lock on the file.
        if lock_file.file.is_some() {
            let _ = fs::remove_file(format!("{base}/{}", lock_file.name));
            // The descriptor closes when `lock_file` drops at the end of this iteration.
        }
    }

    Ok(true)
}

// ── The current user/group, for the permission HINT (`common/user.c`) ────────────────────────────

/// The effective uid/gid from `/proc/self/status`, the safe stand-in for `geteuid()`/`getegid()`.
fn effective_uid_gid() -> (u32, u32) {
    let mut uid = 0;
    let mut gid = 0;

    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(value) = rest.split_whitespace().nth(1) {
                    uid = value.parse().unwrap_or(0);
                }
            } else if let Some(rest) = line.strip_prefix("Gid:") {
                if let Some(value) = rest.split_whitespace().nth(1) {
                    gid = value.parse().unwrap_or(0);
                }
            }
        }
    }

    (uid, gid)
}

/// Look up a name by id in a colon-separated database (`/etc/passwd` or `/etc/group`).
fn lookup_name(path: &str, id: u32) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;

    for line in content.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 3 && fields[2].parse::<u32>().ok() == Some(id) {
            return Some(fields[0].to_string());
        }
    }

    None
}

/// The effective user name for the permission hint (`userName()`, `user.c`).
fn user_name() -> String {
    let (uid, _) = effective_uid_gid();
    lookup_name("/etc/passwd", uid).unwrap_or_else(|| uid.to_string())
}

/// The effective group name for the permission hint (`groupName()`, `user.c`).
fn group_name() -> String {
    let (_, gid) = effective_uid_gid();
    lookup_name("/etc/group", gid).unwrap_or_else(|| gid.to_string())
}

// ── Minimal flat-JSON parser for the lock payload ────────────────────────────────────────────────

/// Parse the lock file's flat JSON object into [`LockData`], returning `None` when it is malformed
/// or the required `execId`/`pid` keys are missing.
///
/// Deliberately lenient about unknown scalar keys and key order so a newer writer is still
/// readable, but strict about the shape `lockWrite()` emits.
fn parse_lock_data(content: &str) -> Option<LockData> {
    let mut parser = LockParser {
        bytes: content.as_bytes(),
        pos: 0,
    };

    parser.skip_whitespace();
    parser.expect(b'{')?;
    parser.skip_whitespace();

    if parser.peek() == Some(b'}') {
        return None;
    }

    let mut data = LockData::default();
    let mut exec_id: Option<String> = None;
    let mut process_id: Option<i32> = None;

    loop {
        parser.skip_whitespace();
        let key = parser.parse_string()?;
        parser.skip_whitespace();
        parser.expect(b':')?;
        parser.skip_whitespace();

        match key.as_str() {
            "execId" => exec_id = Some(parser.parse_string()?),
            "pid" => process_id = Some(parser.parse_number()?),
            "pctCplt" => data.percent_complete = Some(parser.parse_uint()?),
            "sz" => data.size = Some(parser.parse_uint()?),
            "szCplt" => data.size_complete = Some(parser.parse_uint()?),
            _ => parser.skip_value(0)?,
        }

        parser.skip_whitespace();
        match parser.peek() {
            Some(b',') => parser.pos += 1,
            Some(b'}') => {
                parser.pos += 1;
                break;
            }
            _ => return None,
        }
    }

    parser.skip_whitespace();

    data.exec_id = exec_id?;
    data.process_id = process_id?;
    Some(data)
}

/// A minimal JSON scanner for [`parse_lock_data`].
struct LockParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl LockParser<'_> {
    /// The current byte, if any.
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Skip JSON whitespace.
    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    /// Consume one expected byte.
    fn expect(&mut self, byte: u8) -> Option<()> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    /// Parse a JSON string with the escapes `lockWrite()` can emit.
    fn parse_string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut result = String::new();

        loop {
            match self.peek()? {
                b'"' => {
                    self.pos += 1;
                    return Some(result);
                }
                b'\\' => {
                    self.pos += 1;
                    match self.peek()? {
                        b'"' => result.push('"'),
                        b'\\' => result.push('\\'),
                        b'/' => result.push('/'),
                        b'b' => result.push('\u{0008}'),
                        b'f' => result.push('\u{000c}'),
                        b'n' => result.push('\n'),
                        b'r' => result.push('\r'),
                        b't' => result.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            result.push(char::from_u32(u32::from(code))?);
                        }
                        _ => return None,
                    }
                    self.pos += 1;
                }
                _ => {
                    let start = self.pos;
                    while !matches!(self.peek(), Some(b'"' | b'\\') | None) {
                        self.pos += 1;
                    }
                    result.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).ok()?);
                }
            }
        }
    }

    /// Parse the four hex digits of a `\uXXXX` escape.
    fn parse_hex4(&mut self) -> Option<u16> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            self.pos += 1;
            let digit = self.peek()?;
            let nibble = (digit as char).to_digit(16)?;
            value = value.checked_mul(16)?.checked_add(nibble as u16)?;
        }
        Some(value)
    }

    /// Parse a whole-number JSON value as an `i64`.
    fn parse_signed(&mut self) -> Option<i64> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return None;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse()
            .ok()
    }

    /// Parse a JSON number that fits an `i32` (the `pid` key).
    fn parse_number(&mut self) -> Option<i32> {
        i32::try_from(self.parse_signed()?).ok()
    }

    /// Parse a non-negative whole number (a `pctCplt`/`sz`/`szCplt` value).
    fn parse_uint(&mut self) -> Option<u64> {
        u64::try_from(self.parse_signed()?).ok()
    }

    /// Skip one JSON value to the next delimiter, bounded by `depth` for nested containers.
    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > 32 {
            return None;
        }

        match self.peek()? {
            b'"' => {
                self.parse_string()?;
            }
            b'{' | b'[' => {
                let open = self.peek()?;
                let close = if open == b'{' { b'}' } else { b']' };
                self.pos += 1;
                let mut nested = 1usize;
                while nested > 0 {
                    match self.peek()? {
                        b'"' => {
                            self.parse_string()?;
                        }
                        byte if byte == open => {
                            nested += 1;
                            self.pos += 1;
                        }
                        byte if byte == close => {
                            nested -= 1;
                            self.pos += 1;
                        }
                        _ => self.pos += 1,
                    }
                }
            }
            b't' => {
                if !self.consume_literal(b"true") {
                    return None;
                }
            }
            b'f' => {
                if !self.consume_literal(b"false") {
                    return None;
                }
            }
            b'n' => {
                if !self.consume_literal(b"null") {
                    return None;
                }
            }
            _ => {
                self.parse_signed()?;
            }
        }

        Some(())
    }

    /// Consume an exact literal (`true`/`false`/`null`).
    fn consume_literal(&mut self, literal: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialise the process-global lock state across the tests in this module.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "pgbr-lock-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    #[test]
    fn parse_reads_exec_id_and_pid() {
        let data = parse_lock_data(r#"{"execId":"test-1","pid":1234}"#).expect("valid");
        assert_eq!(data.exec_id, "test-1");
        assert_eq!(data.process_id, 1234);
        assert_eq!(data.percent_complete, None);
        assert_eq!(data.size, None);
        assert_eq!(data.size_complete, None);
    }

    #[test]
    fn parse_reads_the_full_lock_write_shape() {
        let data = parse_lock_data(
            r#"{"execId":"2-abc","pctCplt":5555,"pid":42,"sz":3159000,"szCplt":1754824}"#,
        )
        .expect("valid");
        assert_eq!(data.exec_id, "2-abc");
        assert_eq!(data.process_id, 42);
        assert_eq!(data.percent_complete, Some(5555));
        assert_eq!(data.size, Some(3_159_000));
        assert_eq!(data.size_complete, Some(1_754_824));
    }

    #[test]
    fn parse_rejects_malformed() {
        assert!(parse_lock_data("").is_none(), "empty file");
        assert!(parse_lock_data("{}").is_none(), "no keys");
        assert!(
            parse_lock_data(r#"{"execId":"test-1"}"#).is_none(),
            "missing pid"
        );
        assert!(parse_lock_data(r#"{"pid":1}"#).is_none(), "missing execId");
        assert!(parse_lock_data(r#"{"execId":"x","pid":}"#).is_none());
    }

    #[test]
    fn acquire_read_write_release_round_trip() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let path = temp_dir("roundtrip");
        let path_str = path.to_str().expect("utf8 path");

        lock_init(path_str, "1-test");
        assert_eq!(lock_exec_id().as_deref(), Some("1-test"));

        assert!(lock_acquire("test1.lock", false).expect("acquire"));

        // A second acquire of the same file by this process is an assert.
        let error = lock_acquire("test1.lock", false).expect_err("already held");
        assert_eq!(error.code(), error_type("assert").code);

        // The file carries our identity, written by lockWrite automatically on acquire.
        let data = std::fs::read_to_string(path.join("test1.lock")).expect("read lock file");
        assert_eq!(
            data,
            format!(r#"{{"execId":"1-test","pid":{}}}"#, std::process::id())
        );

        // An explicit write with progress fields.
        lock_write(
            "test1.lock",
            LockWriteParam {
                percent_complete: Some(5555),
                size_complete: Some(1_754_824),
                size: Some(3_159_000),
            },
        )
        .expect("write");
        let data = std::fs::read_to_string(path.join("test1.lock")).expect("read lock file");
        let parsed = parse_lock_data(&data).expect("valid");
        assert_eq!(parsed.percent_complete, Some(5555));
        assert_eq!(parsed.size, Some(3_159_000));
        assert_eq!(parsed.size_complete, Some(1_754_824));

        // lockRead sees it as locked and valid.
        let result = lock_read("test1.lock", false).expect("read");
        assert_eq!(result.status, LockReadStatus::Valid);

        assert!(lock_release(false).expect("release"));
        let error = lock_release(false).expect_err("no lock held");
        assert_eq!(error.code(), error_type("assert").code);
        assert!(!lock_release(true).expect("ignore no lock held"));

        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn contention_is_reported_and_returnable() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let path = temp_dir("contention");
        let path_str = path.to_str().expect("utf8 path");
        let lock_path = format!("{path_str}/test2.lock");

        // Hold the lock on a separate descriptor, as another process would.
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(LOCK_FILE_MODE)
            .open(&lock_path)
            .expect("open holder");
        os::flock_exclusive_nonblock(holder.as_raw_fd()).expect("hold flock");
        std::fs::write(&lock_path, r#"{"execId":"other","pid":9999}"#).expect("write holder");

        lock_init(path_str, "1-ours");

        let error = lock_acquire("test2.lock", false).expect_err("contended");
        assert_eq!(error.code(), error_type("lock-acquire").code);
        assert!(
            error.message().contains("Resource temporarily unavailable"),
            "message: {}",
            error.message()
        );
        assert!(
            error
                .message()
                .contains("HINT: is another pgBackRest process running?")
        );

        assert!(
            !lock_acquire("test2.lock", true).expect("return on no lock"),
            "returnOnNoLock returns false"
        );

        drop(holder);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn same_exec_id_is_treated_as_acquired() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let path = temp_dir("execid");
        let path_str = path.to_str().expect("utf8 path");
        let lock_path = format!("{path_str}/cleanup.lock");

        // Hold the lock on a separate descriptor (a spawned process sharing our exec id).
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(LOCK_FILE_MODE)
            .open(&lock_path)
            .expect("open holder");
        os::flock_exclusive_nonblock(holder.as_raw_fd()).expect("hold flock");
        let json = r#"{"execId":"1-test","pid":4242}"#;
        std::fs::write(&lock_path, json).expect("write holder");

        lock_init(path_str, "1-test");

        // Same exec-id: reported as acquired without a descriptor, and no write happens.
        assert!(lock_acquire("cleanup.lock", false).expect("acquire via exec id"));
        assert_eq!(
            std::fs::read_to_string(&lock_path).expect("read"),
            json,
            "the real holder's file is left untouched"
        );

        // Releasing must not unlink the file the real holder still owns.
        assert!(lock_release(false).expect("release"));
        assert!(std::path::Path::new(&lock_path).exists());

        drop(holder);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn stale_lock_file_is_unlocked() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let path = temp_dir("stale");
        let path_str = path.to_str().expect("utf8 path");
        std::fs::write(path.join("stale.lock"), r#"{"execId":"dead","pid":4321}"#)
            .expect("write stale lock");

        lock_init(path_str, "1-test");

        let result = lock_read("stale.lock", true).expect("read");
        assert_eq!(result.status, LockReadStatus::Unlocked);
        assert!(!path.join("stale.lock").exists(), "removed when requested");

        // A missing file reports Missing.
        let result = lock_read("absent.lock", false).expect("read");
        assert_eq!(result.status, LockReadStatus::Missing);

        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn directory_reports_the_system_error() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let path = temp_dir("dir");
        let path_str = path.to_str().expect("utf8 path");
        // A directory in place of the lock file: open(O_RDWR|O_CREAT) fails with EISDIR.
        std::fs::create_dir(path.join("adir")).expect("create dir");
        lock_init(path_str, "1-test");

        let error = lock_acquire("adir", false).expect_err("directory");
        assert_eq!(error.code(), error_type("lock-acquire").code);
        assert!(
            error.message().contains("Is a directory"),
            "message: {}",
            error.message()
        );

        std::fs::remove_dir_all(path).ok();
    }
}
