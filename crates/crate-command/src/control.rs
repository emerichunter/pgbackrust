//! PgBackRust port of pgBackRest `src/command/control/`.
//!
//! Three upstream files live here:
//!
//! - `common.c` — [`lock_stop_file_name`] (`lockStopFileName`) and [`lock_stop_test`]
//!   (`lockStopTest`), the shared helper for the `start`/`stop` commands and the role commands.
//! - `start.c` — [`cmd_start`] (`cmdStart`): remove the stop file so processes can run again, or
//!   warn that there was none.
//! - `stop.c` — [`cmd_stop`] (`cmdStop`): create the stop file so processes refuse to run, and,
//!   with `--force`, read each `.lock` file in the lock path and send `SIGTERM` to the process
//!   holding it.
//!
//! ## The lock file
//!
//! Upstream has no dedicated pid file: a running process holds a `.lock` file under `lock-path`
//! with `flock(2)` and writes a flat JSON object describing itself
//! (`{"execId":"...","pid":N,...}`, `lockWrite()`, `common/lock.c:377`). `stop --force` walks that
//! directory, and for every `.lock` file that matches the stanza prefix it asks [`lock_read`]
//! whether the file is currently locked. A file that is **not** locked is stale (the owning
//! process died without removing it) and is skipped with a warning; a locked file is parsed for
//! its `pid` and that process is sent `SIGTERM`. The JSON shape and the `.lock` extension are the
//! interface between two pgBackRest binaries, so they are reproduced here byte-for-byte. Only the
//! read half of `common/lock.c` is ported — the acquire/write half belongs to the lock round and
//! is not needed by `stop`.
//!
//! ## Scope
//!
//! `storageExists`/`storageRemove`/`storageList`/`storagePathCreate`/`storageWriteIo` are
//! expressed directly over `std::fs` with upstream's error types (`FileOpenError`,
//! `FileRemoveError`, `PathOpenError`, `PathCreateError`) and messages. The stop file is created
//! with the same modes (`0770` path, `0640` file) and the same no-truncate semantics.

use std::fs;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::OpenOptionsExt;

use crate_config::ConfigOption;
use crate_config::config::{cfg_option_bool, cfg_option_display, cfg_option_str, cfg_option_test};
use crate_error::{Error, Result, error_type};
use crate_log::{log_info, log_warn};
use crate_system::os;

/// `STOP_FILE_EXT` (`command/control/common.h:17`).
pub const STOP_FILE_EXT: &str = ".stop";
/// `LOCK_FILE_EXT` (`common/lock.h:31`).
pub const LOCK_FILE_EXT: &str = ".lock";

// ---------------------------------------------------------------------------
// command/control/common.c
// ---------------------------------------------------------------------------

/// Create the stop filename (`lockStopFileName()`, `command/control/common.c:19-29`).
///
/// The name is `<lock-path>/<stanza>.stop`, or `<lock-path>/all.stop` when no stanza is selected.
#[must_use]
pub fn lock_stop_file_name(stanza: Option<&str>) -> String {
    format!(
        "{}/{}{STOP_FILE_EXT}",
        cfg_option_str(ConfigOption::LockPath),
        stanza.unwrap_or("all")
    )
}

/// The selected stanza as `cfgOptionStrNull(cfgOptStanza)` sees it: `None` when the option is not
/// set, so `lockStopFileName()` falls back to the `all` stop file.
fn stanza_option() -> Option<String> {
    cfg_option_test(ConfigOption::Stanza).then(|| cfg_option_str(ConfigOption::Stanza))
}

/// Test for the existence of a stop file (`lockStopTest()`, `command/control/common.c:31-54`).
///
/// The current stanza (if any) is checked first, then all stanzas.
///
/// # Errors
/// `stop` (`StopError`) when a stop file exists, with upstream's message for the stanza or all
/// stanzas.
pub fn lock_stop_test() -> Result<()> {
    if cfg_option_test(ConfigOption::Stanza)
        && path_file_exists(&lock_stop_file_name(Some(&cfg_option_str(
            ConfigOption::Stanza,
        ))))?
    {
        return Err(Error::throw(
            error_type("stop"),
            format!(
                "stop file exists for stanza {}",
                cfg_option_display(ConfigOption::Stanza)
            ),
        ));
    }

    if path_file_exists(&lock_stop_file_name(None))? {
        return Err(Error::throw(
            error_type("stop"),
            "stop file exists for all stanzas",
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// command/control/start.c
// ---------------------------------------------------------------------------

/// Start command (`cmdStart()`, `command/control/start.c:14-38`).
///
/// Removes the stop file so processes may run. When there is no stop file it logs a warning
/// (naming the stanza when one is selected) rather than failing.
///
/// # Errors
/// `file-remove` (`FileRemoveError`) when a stop file exists but cannot be removed.
pub fn cmd_start() -> Result<()> {
    let stop_file = lock_stop_file_name(stanza_option().as_deref());

    if path_file_exists(&stop_file)? {
        // If the file cannot be removed, remove_stop_file() reports the failing error.
        remove_stop_file(&stop_file)?;
    } else {
        let suffix = if cfg_option_test(ConfigOption::Stanza) {
            format!(" for stanza {}", cfg_option_display(ConfigOption::Stanza))
        } else {
            String::new()
        };

        log_warn(
            "command/control/start",
            "cmdStart",
            &format!("stop file does not exist{suffix}"),
        )?;
    }

    Ok(())
}

/// Remove a stop file with upstream's `storageRemove()` error (`FileRemoveError`).
fn remove_stop_file(path: &str) -> Result<()> {
    fs::remove_file(path).map_err(|error| {
        Error::throw_sys(
            error_type("file-remove"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to remove file '{path}'"),
        )
    })
}

// ---------------------------------------------------------------------------
// command/control/stop.c
// ---------------------------------------------------------------------------

/// Stop command (`cmdStop()`, `command/control/stop.c:21-97`).
///
/// Creates the stop file (if it does not already exist) and, with `--force`, reads each lock file
/// in the lock path and sends `SIGTERM` to the process holding it. A second `stop` with the file
/// already present only warns.
///
/// # Errors
/// `path-create` when the lock path cannot be created, `file-open`/other storage errors when the
/// stop file cannot be written, and `path-open` when the lock path cannot be listed.
pub fn cmd_stop() -> Result<()> {
    let stop_file = lock_stop_file_name(stanza_option().as_deref());

    if !path_file_exists(&stop_file)? {
        // Create the lock path (ignore if already created), mode 0770 like storagePathCreateP().
        let lock_path = cfg_option_str(ConfigOption::LockPath);
        create_path(&lock_path)?;

        // Create the stop file without truncating an existing file.
        create_stop_file(&stop_file)?;

        // If --force was specified then send term signals to running processes.
        if cfg_option_bool(ConfigOption::Force) {
            stop_force()?;
        }
    } else {
        log_warn(
            "command/control/stop",
            "cmdStop",
            &format!(
                "stop file already exists for {}",
                if cfg_option_test(ConfigOption::Stanza) {
                    format!("stanza {}", cfg_option_display(ConfigOption::Stanza))
                } else {
                    "all stanzas".to_string()
                }
            ),
        )?;
    }

    Ok(())
}

/// The `--force` half of `cmdStop()` (`command/control/stop.c:40-83`).
fn stop_force() -> Result<()> {
    let lock_path = cfg_option_str(ConfigOption::LockPath);
    let stanza = stanza_option();
    let stanza_prefix = stanza.as_ref().map(|stanza| format!("{stanza}-"));

    // storageListP(storageLocal(), lockPath, .errorOnMissing = true), sorted ascending.
    let mut lock_path_file_list = list_path(&lock_path)?;
    lock_path_file_list.sort();

    // List of pids already signalled: a single process may hold several lock files.
    let mut pid_list: Vec<i32> = Vec::new();

    for lock_file in &lock_path_file_list {
        // Skip any file that is not a lock file, and any lock file of another stanza when a
        // stanza is selected.
        if !lock_file.ends_with(LOCK_FILE_EXT) {
            continue;
        }
        if let Some(prefix) = &stanza_prefix {
            if !lock_file.starts_with(prefix.as_str()) {
                continue;
            }
        }

        let lock_result = lock_read(lock_file, true)?;

        // A stale (unlocked) or malformed lock file is a warning, not an error.
        if lock_result.status != LockReadStatus::Valid {
            log_warn(
                "command/control/stop",
                "cmdStop",
                &format!("unable to read lock file {lock_path}/{lock_file}"),
            )?;
            continue;
        }

        let process_id = lock_result
            .data
            .expect("valid lock read carries data")
            .process_id;

        // Skip a process already signalled for an earlier lock file.
        if pid_list.contains(&process_id) {
            continue;
        }
        pid_list.push(process_id);

        // The lock file is valid, so a process is running: send it SIGTERM.
        match os::kill(process_id, os::SIGTERM) {
            Ok(()) => log_info(
                "command/control/stop",
                "cmdStop",
                &format!("sent term signal to process {process_id}"),
            )?,
            Err(_) => log_warn(
                "command/control/stop",
                "cmdStop",
                &format!("unable to send term signal to process {process_id}"),
            )?,
        }
    }

    Ok(())
}

/// Create the lock path if it does not exist (`storagePathCreateP`, mode `0770`).
fn create_path(path: &str) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    builder.mode(0o770);

    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(Error::throw_sys(
            error_type("path-create"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to create path '{path}'"),
        )),
    }
}

/// Create the stop file without truncating it (`storageWriteIo`, no-atomic, no-truncate, mode `0640`).
fn create_stop_file(path: &str) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o640)
        .open(path)
        .map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open file '{path}'"),
            )
        })?;

    Ok(())
}

/// List the entries of a path (`storageListP(..., .errorOnMissing = true)`).
fn list_path(path: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();

    match fs::read_dir(path) {
        Ok(entries) => {
            for entry in entries.flatten() {
                result.push(entry.file_name().to_string_lossy().into_owned());
            }
            Ok(result)
        }
        Err(error) => Err(Error::throw_sys(
            error_type("path-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to list file info for path '{path}'"),
        )),
    }
}

// ---------------------------------------------------------------------------
// common/lock.c — the read half
// ---------------------------------------------------------------------------

/// Status of a lock-file read (`LockReadStatus`, `common/lock.h:67-73`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReadStatus {
    /// The file is missing.
    Missing,
    /// The file is not locked (the owning process died without removing it).
    Unlocked,
    /// The file contents are invalid.
    Invalid,
    /// The file is locked and its contents are valid.
    Valid,
}

/// Data read from a lock file (`LockData`, `common/lock.h:15-25`); the subset `stop` needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockData {
    /// Process holding the lock.
    pub process_id: i32,
    /// Exec id of the process holding the lock.
    pub exec_id: String,
}

/// Result of a lock-file read (`LockReadResult`, `common/lock.h:75-80`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReadResult {
    /// Status of the read.
    pub status: LockReadStatus,
    /// Lock data, present only when [`status`](Self::status) is [`LockReadStatus::Valid`].
    pub data: Option<LockData>,
}

/// Read a lock file held by another process (`lockRead()`, `common/lock.c:281-360`).
///
/// The file is opened read-only and an exclusive, non-blocking `flock(2)` is attempted: success
/// means no live process holds it ([`LockReadStatus::Unlocked`]). Otherwise the JSON contents are
/// parsed; a successful parse is [`LockReadStatus::Valid`], a failed one
/// [`LockReadStatus::Invalid`]. A missing file is [`LockReadStatus::Missing`]. When `remove` is
/// set the file is unlinked regardless of the status, and removed *before* the descriptor is
/// closed so another process cannot create it in the gap.
///
/// # Errors
/// The `lock-path` option must be set; file-level failures are reported as a status, never an
/// error, matching upstream.
pub fn lock_read(lock_file_name: &str, remove: bool) -> Result<LockReadResult> {
    let lock_file_path = format!(
        "{}/{lock_file_name}",
        cfg_option_str(ConfigOption::LockPath)
    );

    let file = match fs::File::open(&lock_file_path) {
        Ok(file) => file,
        Err(_) => {
            return Ok(LockReadResult {
                status: LockReadStatus::Missing,
                data: None,
            });
        }
    };

    // Attempt a lock on the file: if a lock can be acquired the original process died without
    // removing the lock.
    let result = if os::flock_exclusive_nonblock(file.as_raw_fd()).is_ok() {
        LockReadResult {
            status: LockReadStatus::Unlocked,
            data: None,
        }
    } else {
        // Else attempt to read the file. Any failure means the contents are invalid.
        let mut contents = String::new();
        match (&file).read_to_string(&mut contents) {
            Ok(_) => match lock_data_parse(&contents) {
                Some(data) => LockReadResult {
                    status: LockReadStatus::Valid,
                    data: Some(data),
                },
                None => LockReadResult {
                    status: LockReadStatus::Invalid,
                    data: None,
                },
            },
            Err(_) => LockReadResult {
                status: LockReadStatus::Invalid,
                data: None,
            },
        }
    };

    // Remove the lock file if requested but do not report failures.
    if remove {
        let _ = fs::remove_file(&lock_file_path);
    }

    // The descriptor closes when `file` drops, after the unlink above.
    Ok(result)
}

/// Check that a path exists and is a file (`storageExistsP`).
///
/// Follows links (upstream passes `.followLink = true`). A permission or other error while
/// stat-ing is surfaced as `FileOpenError` with upstream's `unable to get info for path/file`
/// message, exactly as `storageInfoP` does; only `ENOENT` yields `false`.
fn path_file_exists(path: &str) -> Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to get info for path/file '{path}'"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Flat JSON parse for the lock file
// ---------------------------------------------------------------------------

/// Parse the `execId` and `pid` keys from a lock file's flat JSON object, returning `None` when
/// the object is malformed or either key is missing.
///
/// This is a targeted parser rather than the full JSON reader: a malformed lock file must produce
/// [`LockReadStatus::Invalid`] instead of aborting the process, which is what upstream's
/// `CATCH_ANY` around `lockReadData()` does (`common/lock.c:322-329`). It accepts everything
/// `lockWrite()` emits (`common/lock.c:377-441`) and is deliberately lenient about key order and
/// unknown scalar keys so a newer writer is still readable.
fn lock_data_parse(content: &str) -> Option<LockData> {
    let mut parser = LockParser {
        bytes: content.as_bytes(),
        pos: 0,
    };

    parser.skip_whitespace();
    parser.expect(b'{')?;
    parser.skip_whitespace();

    // Empty object cannot contain the required keys.
    if parser.peek() == Some(b'}') {
        return None;
    }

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
            _ => parser.skip_value(0)?,
        }

        parser.skip_whitespace();
        match parser.peek() {
            Some(b',') => {
                parser.pos += 1;
            }
            Some(b'}') => {
                parser.pos += 1;
                break;
            }
            _ => return None,
        }
    }

    parser.skip_whitespace();

    Some(LockData {
        process_id: process_id?,
        exec_id: exec_id?,
    })
}

/// A minimal JSON scanner for [`lock_data_parse`].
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

    /// Parse a JSON string with the simple escapes `lockWrite()` can emit.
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

    /// Parse a JSON number that fits an `i32` (the `pid` key).
    fn parse_number(&mut self) -> Option<i32> {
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
        // Reject anything that is not a plain integer (fraction/exponent).
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse()
            .ok()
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
                self.parse_number()?;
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

    #[test]
    fn lock_data_parse_reads_exec_id_and_pid() {
        let data = lock_data_parse(r#"{"execId":"test-1","pid":1234}"#).expect("valid");
        assert_eq!(data.exec_id, "test-1");
        assert_eq!(data.process_id, 1234);
    }

    #[test]
    fn lock_data_parse_accepts_the_full_lock_write_shape() {
        // The key order and the optional progress keys lockWrite() emits.
        let data = lock_data_parse(
            r#"{"execId":"2-abc","pctCplt":5000,"pid":42,"sz":100,"szCplt":50,"timeProg":1,"timeStart":2}"#,
        )
        .expect("valid");
        assert_eq!(data.exec_id, "2-abc");
        assert_eq!(data.process_id, 42);
    }

    #[test]
    fn lock_data_parse_rejects_missing_or_malformed() {
        assert!(lock_data_parse("").is_none(), "empty file");
        assert!(lock_data_parse(" ").is_none(), "whitespace only");
        assert!(lock_data_parse("{}").is_none(), "no keys");
        assert!(
            lock_data_parse(r#"{"execId":"test-1"}"#).is_none(),
            "missing pid"
        );
        assert!(lock_data_parse(r#"{"pid":1}"#).is_none(), "missing execId");
        assert!(
            lock_data_parse(r#"{"execId":5,"pid":1}"#).is_none(),
            "execId not a string"
        );
        assert!(
            lock_data_parse(r#"{"execId":"x","pid":"1"}"#).is_none(),
            "pid not a number"
        );
        assert!(lock_data_parse(r#"{"execId":"x","pid":}"#).is_none());
    }

    #[test]
    fn lock_data_parse_handles_negative_pid_and_whitespace() {
        let data =
            lock_data_parse("{\n  \"execId\" : \"test-1\" , \"pid\" : -32768 \n}").expect("valid");
        assert_eq!(data.process_id, -32768);
    }
}
