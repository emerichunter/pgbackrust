//! PgBackRust port of pgBackRest `src/command/archive/` — the WAL push core.
//!
//! # Parity
//! - `archivePushFileChecksum` — `archive/push/file.c:127-158`.
//! - `archivePushFile` — `archive/push/file.c:161-444`.
//! - `cmdArchivePush` (synchronous and `--archive-async` branch) — `archive/push/push.c:341-479`.
//! - `cmdArchivePushAsync` — `archive/push/push.c:825-1100`, the parallel worker over the local
//!   protocol pair, plus its `archivePushProcessList`/`archivePushAsyncSkip` helpers.
//! - `archiveAsyncStatus`/`archiveAsyncStatusOkWrite`/`archiveAsyncStatusErrorWrite`/
//!   `archiveAsyncErrorClear` — `archive/common.c:53-235`, the spool queue status files.
//! - `walSegmentFind`/`walSegmentFindNew`/`walSegmentFindOne` — `archive/find.c`.
//! - `walIsSegment`/`walIsPartial`/`walPath`/`walSegmentNext` — `archive/common.c`.
//! - `cmdLockAcquire` — `command/lock.c:83-118`, including the `6ee76f8202ae` fix.
//!
//! The push *protocol* handler itself (`archivePushFileProtocol`) is out of scope here: the async
//! worker builds the job parameter pack and reads the result pack, which is the caller half.
//!
//! # Compatibility
//!
//! WAL segments are written as `<segment>-<sha1>[.<compress-ext>]` under
//! `archive/<stanza>/<version>-<timeline>/`, optionally encrypted with the repository's archive
//! cipher. The checksum is over the raw segment bytes, so the reference implementation accepts the
//! file with `info` and `archive-get` regardless of the compression or cipher filters applied.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

use crate_config::config::{
    LockType, cfg_bin, cfg_command, cfg_command_name, cfg_command_param, cfg_command_role,
    cfg_lock_type, cfg_option_bool, cfg_option_display, cfg_option_group_idx_to_key,
    cfg_option_group_idx_total, cfg_option_group_name, cfg_option_idx_name, cfg_option_idx_str,
    cfg_option_int, cfg_option_name, cfg_option_str, cfg_option_str_id, cfg_option_str_null,
    cfg_option_test, cfg_option_uint, cfg_option_uint64,
};
use crate_config::exec::cfg_exec_param;
use crate_config::load::cfg_load_log_file_name;
use crate_config::{ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup};
use crate_crypto::hash::HASH_TYPE_SHA1;
use crate_crypto::hash::hash_one;
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type, error_type_code, throw_code};
use crate_format::cipher_block_format::{
    cipher_block_format_filter_group_write_add, cipher_block_format_new,
};
use crate_format::cipher_spec_map::CipherSpecMap;
use crate_info::info::info_cipher_spec_from_map;
use crate_info::info_archive::info_archive_load_file;
use crate_info::info_pg::{info_pg_archive_id, pg_version_to_str};
use crate_io::compress::CompressType;
use crate_io::filter_group::FilterGroup;
use crate_log::{log_info, log_warn};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_postgres::control::{PgControl, pg_control_buffer_from_file, pg_control_from_file};
use crate_postgres::wal::pg_wal_from_file;
use crate_protocol::server::{ProtocolServerResult, protocol_server_result_data};
use crate_protocol::{
    ProtocolParallelJob, ProtocolParallelJobProvider, ProtocolStorageType, pack_new,
    protocol_keep_alive, protocol_local_get, protocol_parallel_client_add, protocol_parallel_done,
    protocol_parallel_new, protocol_parallel_process, protocol_parallel_result,
};
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{
    MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, write_options_default,
};
use crate_storage::write::STORAGE_FILE_TEMP_EXT;
use crate_types::variant::{var_new_str_z, var_str};
use crate_types::{EncodingType, encode_to_str};

use crate::async_exec::cmd_async_exec;

/// `ARCHIVE_PUSH_ERROR_MSG` (`archive/push/file.h:19`).
pub const ARCHIVE_PUSH_ERROR_MSG: &str = "archive-push command encountered error(s):\n{}";

/// `ARCHIVE_PUSH_DUPLICATE_MSG` (`archive/push/file.h:20-21`).
pub const ARCHIVE_PUSH_DUPLICATE_MSG: &str =
    "WAL file '{}' already exists in the {} archive with a different checksum";

/// `UNABLE_TO_FIND_VALID_REPO_MSG` (`archive/push/push.c:55`).
pub const UNABLE_TO_FIND_VALID_REPO_MSG: &str = "unable to find a valid repository";

/// `WAL_SEGMENT_PARTIAL_EXT` (`archive/common.h:33`).
pub const WAL_SEGMENT_PARTIAL_EXT: &str = ".partial";

/// `STATUS_EXT_READY` (`archive/push/push.c:60`).
const STATUS_EXT_READY: &str = ".ready";

/// `HASH_TYPE_SHA1_SIZE_HEX` = 40 characters.
const HASH_TYPE_SHA1_SIZE_HEX: usize = 40;

/// `STATUS_EXT_ERROR` (`archive/common.h:27`).
const STATUS_EXT_ERROR: &str = ".error";

/// `STATUS_EXT_OK` (`archive/common.h:30`).
const STATUS_EXT_OK: &str = ".ok";

/// `STATUS_FILE_GLOBAL` (`archive/common.c:34`).
const STATUS_FILE_GLOBAL: &str = "global";

/// `STATUS_FILE_GLOBAL_ERROR` (`archive/common.c:37`).
const STATUS_FILE_GLOBAL_ERROR: &str = "global.error";

/// `MSEC_PER_SEC` (`common/time.h`).
const MSEC_PER_SEC: u64 = 1000;

// ── Wait (`common/wait.c`) ──────────────────────────────────────────────────

/// The wait handler (`Wait`, `common/wait.c`): a Fibonacci backoff used by the archive status
/// loops. `wait_more` returns true while time or the two guaranteed retries remain.
struct Wait {
    /// Total time to wait, in milliseconds (`waitTime`).
    wait_time: u64,
    /// Next sleep time (`sleepTime`).
    sleep_time: u64,
    /// Previous sleep time, the other half of the Fibonacci step (`sleepPrevTime`).
    sleep_prev_time: u64,
    /// The time the wait began (`beginTime`).
    begin_time: std::time::Instant,
    /// Retries remaining (`retry`).
    retry: u32,
}

impl Wait {
    /// A new wait handler (`waitNew()`).
    ///
    /// # Panics
    /// If `wait_time` exceeds `999999000`, matching the upstream assert.
    #[must_use]
    fn new(wait_time: u64) -> Self {
        assert!(
            wait_time <= 999_999_000,
            "assertion 'waitTime <= 999999000' failed"
        );

        // First sleep is 1/10s for waits of a second or more, else a tenth of the wait.
        let sleep_time = if wait_time >= MSEC_PER_SEC {
            MSEC_PER_SEC / 10
        } else {
            wait_time / 10
        };

        Self {
            wait_time,
            sleep_time,
            sleep_prev_time: 0,
            begin_time: std::time::Instant::now(),
            retry: 2,
        }
    }

    /// Time left for the next wait (`waitRemains()`).
    fn remains(&mut self) -> u64 {
        let mut result = 0;

        if self.sleep_time > 0 {
            let elapsed = self.begin_time.elapsed().as_millis() as u64;

            if elapsed < self.wait_time {
                result = self.wait_time - elapsed;

                let mut sleep = self.sleep_time + self.sleep_prev_time;
                if sleep > result {
                    sleep = result;
                }
                self.sleep_prev_time = self.sleep_time;
                self.sleep_time = sleep;
            } else if self.retry != 0 {
                result = self.sleep_time;
            } else {
                self.sleep_time = 0;
            }

            if self.retry > 0 {
                self.retry -= 1;
            }
        }

        result
    }

    /// Wait and return true if the caller has more time or retries left (`waitMore()`).
    fn more(&mut self) -> bool {
        if self.remains() > 0 {
            std::thread::sleep(std::time::Duration::from_millis(self.sleep_time));
            true
        } else {
            false
        }
    }
}

// ── archive/common.c ────────────────────────────────────────────────────────

/// Archive mode, used by the functions common to archive-push and archive-get
/// (`ArchiveMode`, `archive/common.h:12-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveMode {
    /// `archiveModeGet`.
    Get,
    /// `archiveModePush`.
    Push,
}

/// The spool queue directory for `mode` (`archiveAsyncSpoolQueue()`).
fn archive_async_spool_queue(mode: ArchiveMode) -> String {
    let spool = cfg_option_str(ConfigOption::SpoolPath);
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let queue = if mode == ArchiveMode::Get {
        "in"
    } else {
        "out"
    };
    format!("{spool}/archive/{stanza}/{queue}")
}

/// Remove the error files for `archive_file` (`archiveAsyncErrorClear()`).
///
/// Upstream's `storageRemoveP` defaults to `errorOnMissing = false`, so a missing file is silently
/// ignored but any other removal failure still throws.
///
/// # Errors
/// `file-remove` when a file is present but cannot be removed.
pub fn archive_async_error_clear(mode: ArchiveMode, archive_file: &str) -> Result<()> {
    let queue = archive_async_spool_queue(mode);

    remove_ignore_missing(&format!("{queue}/{archive_file}{STATUS_EXT_ERROR}"))?;
    remove_ignore_missing(&format!("{queue}/{STATUS_FILE_GLOBAL_ERROR}"))?;

    Ok(())
}

/// Remove a file, ignoring a missing one (`storageRemove()` with `errorOnMissing = false`).
///
/// # Errors
/// `file-remove` when the file exists but the removal fails.
fn remove_ignore_missing(path: &str) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::throw_sys(
            error_type("file-remove"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to remove file '{path}'"),
        )),
    }
}

/// Check for ok/error status files in the spool in/out directory (`archiveAsyncStatus()`).
///
/// Returns true when an ok file exists (the segment has been pushed). `throw_on_error` decides
/// whether an error file throws; `warn_on_ok` whether a non-empty ok file logs its warning.
///
/// # Errors
/// `format` when a status file is malformed, and the code/message carried by an error file when
/// `throw_on_error` is set.
pub fn archive_async_status(
    mode: ArchiveMode,
    wal_segment: &str,
    throw_on_error: bool,
    warn_on_ok: bool,
) -> Result<bool> {
    let queue = archive_async_spool_queue(mode);

    let ok_file = format!("{wal_segment}{STATUS_EXT_OK}");
    let ok_path = format!("{queue}/{ok_file}");
    let ok_exists = Path::new(&ok_path).exists();

    let mut error_file = None;
    let mut error_exists = false;

    if !ok_exists {
        let file = format!("{wal_segment}{STATUS_EXT_ERROR}");
        if Path::new(&format!("{queue}/{file}")).exists() {
            error_file = Some(file);
            error_exists = true;
        } else if Path::new(&format!("{queue}/{STATUS_FILE_GLOBAL_ERROR}")).exists() {
            error_file = Some(STATUS_FILE_GLOBAL_ERROR.to_string());
            error_exists = true;
        }
    }

    if !ok_exists && !error_exists {
        return Ok(false);
    }

    let status_file = if ok_exists {
        ok_file
    } else {
        error_file.unwrap_or_default()
    };
    let content = std::fs::read(format!("{queue}/{status_file}")).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{queue}/{status_file}' for read"),
        )
    })?;

    let mut code = 0i32;
    let mut message = String::new();

    if !content.is_empty() {
        let Some(linefeed) = content.iter().position(|&b| b == b'\n') else {
            return Err(Error::throw(
                error_type("format"),
                format!("{status_file} content must have at least two lines"),
            ));
        };

        if content.len() == linefeed + 1 {
            return Err(Error::throw(
                error_type("format"),
                format!("{status_file} message must be > 0"),
            ));
        }

        let code_str = String::from_utf8_lossy(&content[..linefeed]);
        code = code_str.trim().parse::<i32>().map_err(|_| {
            Error::throw(
                error_type("format"),
                format!("{status_file} code '{}' is not an integer", code_str.trim()),
            )
        })?;
        message = String::from_utf8_lossy(&content[linefeed + 1..])
            .trim()
            .to_string();
    }

    if ok_exists {
        // If there is content it is a warning; a non-zero code means a renamed error file.
        if !content.is_empty() && warn_on_ok {
            if code != 0 {
                message = format!(
                    "WAL segment '{wal_segment}' was not pushed due to error [{code}] and was manually skipped: {message}"
                );
            }

            log_warn("command/archive/common", "archiveAsyncStatus", &message)?;
        }

        return Ok(true);
    }

    if throw_on_error {
        if content.is_empty() {
            return Err(Error::throw(
                error_type("assert"),
                format!("status file '{status_file}' has no content"),
            ));
        }

        return Err(throw_code(code, message));
    }

    Ok(false)
}

/// Write an ok status file (`archiveAsyncStatusOkWrite()`).
///
/// # Errors
/// A storage error when the file cannot be written.
pub fn archive_async_status_ok_write(
    mode: ArchiveMode,
    wal_segment: &str,
    warning: Option<&str>,
) -> Result<()> {
    let queue = archive_async_spool_queue(mode);
    let path = format!("{queue}/{wal_segment}{STATUS_EXT_OK}");
    let content = warning.map_or_else(Vec::new, |w| format!("0\n{w}").into_bytes());

    std::fs::write(&path, content).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for write"),
        )
    })
}

/// Write an error status file (`archiveAsyncStatusErrorWrite()`).
///
/// # Errors
/// A storage error when the file cannot be written.
///
/// # Panics
/// If `code == 0`, matching the upstream assert.
pub fn archive_async_status_error_write(
    mode: ArchiveMode,
    wal_segment: Option<&str>,
    code: i32,
    message: &str,
) -> Result<()> {
    assert!(code != 0, "assertion 'code != 0' failed");

    let queue = archive_async_spool_queue(mode);
    let error_file = wal_segment.unwrap_or(STATUS_FILE_GLOBAL);
    let path = format!("{queue}/{error_file}{STATUS_EXT_ERROR}");

    std::fs::write(&path, format!("{code}\n{message}")).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for write"),
        )
    })
}

// ── file.h types ────────────────────────────────────────────────────────────

/// Per-repository data the push needs (`ArchivePushFileRepoData`, `file.h:25-32`).
#[derive(Clone, Debug)]
pub struct ArchivePushFileRepoData {
    /// Repository index.
    pub repo_idx: u32,
    /// Archive id, e.g. `11-1`.
    pub archive_id: String,
    /// Repository format.
    pub format: u32,
    /// Archive cipher spec for dependent files.
    pub cipher_spec_archive: CipherSpec,
    /// Archive key id, `None` when there is no id.
    pub cipher_id_archive: Option<String>,
}

/// A repository that failed (`ArchivePushFileRepoError`, `file.h:38-42`).
#[derive(Clone, Debug)]
pub struct ArchivePushFileRepoError {
    /// Repository index.
    pub repo_idx: u32,
    /// Error message.
    pub message: String,
}

/// Result of [`archive_push_file`] (`ArchivePushFileResult`, `file.h:44-49`).
#[derive(Clone, Debug, Default)]
pub struct ArchivePushFileResult {
    /// Warnings from a successful operation.
    pub warn_list: Vec<String>,
    /// Prior errors and repo errors, `None` when there are none.
    pub error: Option<String>,
    /// Errors from repos that failed.
    pub repo_error_list: Vec<ArchivePushFileRepoError>,
}

// ── WAL name helpers (`archive/common.c`) ───────────────────────────────────

/// Is the file a WAL segment or partial segment? Mirrors `walIsSegment()`.
#[must_use]
pub fn wal_is_segment(wal_segment: &str) -> bool {
    let bytes = wal_segment.as_bytes();
    if bytes.len() < 24 {
        return false;
    }
    let hex = bytes[..24]
        .iter()
        .all(|&b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    if !hex {
        return false;
    }
    let rest = &wal_segment[24..];
    rest.is_empty() || rest == WAL_SEGMENT_PARTIAL_EXT
}

/// Is the segment partial? Mirrors `walIsPartial()`.
#[must_use]
pub fn wal_is_partial(wal_segment: &str) -> bool {
    debug_assert!(wal_is_segment(wal_segment));
    wal_segment.ends_with(WAL_SEGMENT_PARTIAL_EXT)
}

/// The next WAL segment, given a segment and the segment size (`walSegmentNext()`).
///
/// # Panics
/// When the segment is not exactly 24 characters.
#[must_use]
pub fn wal_segment_next(wal_segment: &str, wal_segment_size: u32) -> String {
    assert_eq!(
        wal_segment.len(),
        24,
        "assertion 'strSize(walSegment) == 24' failed"
    );

    let timeline = u32::from_str_radix(&wal_segment[0..8], 16).expect("timeline hex");
    let mut major = u32::from_str_radix(&wal_segment[8..16], 16).expect("major hex");
    let mut minor = u32::from_str_radix(&wal_segment[16..24], 16).expect("minor hex");

    minor += 1;
    if minor > u32::MAX / wal_segment_size {
        major += 1;
        minor = 0;
    }

    format!("{timeline:08X}{major:08X}{minor:08X}")
}

/// Resolve a possibly-relative WAL path against `pg-path` (`walPath()`, `common.c:236-296`).
///
/// # Errors
/// `OptionRequiredError` when the path is relative and no `pg-path` is set; `PathMissingError` when
/// the process cannot change into `pg-path`; `OptionInvalidValueError` when the PostgreSQL working
/// directory differs from `pg-path`.
pub fn wal_path(wal_file: &str, pg_path: Option<&str>, command: &str) -> Result<String> {
    if wal_file.starts_with('/') {
        return Ok(wal_file.to_string());
    }

    let Some(pg_path) = pg_path else {
        return Err(Error::throw(
            error_type("option-required"),
            format!(
                "option '{}' must be specified when relative wal paths are used\n\
                 HINT: is %f passed to {} instead of %p?\n\
                 HINT: PostgreSQL may pass relative paths even with %p depending on the environment.",
                crate_config::config::cfg_option_idx_name(ConfigOption::PgPath, 0),
                command
            ),
        ));
    };

    let current = std::env::current_dir().map_err(|e| {
        Error::throw_sys(
            error_type("format"),
            e.raw_os_error().unwrap_or(0),
            "unable to get cwd",
        )
    })?;
    let current = current.to_string_lossy().to_string();

    if current != pg_path {
        std::env::set_current_dir(pg_path).map_err(|_| {
            Error::throw(
                error_type("path-missing"),
                format!("unable to chdir() to '{pg_path}'"),
            )
        })?;

        let new = std::env::current_dir().map_err(|e| {
            Error::throw_sys(
                error_type("format"),
                e.raw_os_error().unwrap_or(0),
                "unable to get cwd",
            )
        })?;
        let new = new.to_string_lossy().to_string();

        if current != new {
            return Err(Error::throw(
                error_type("option-invalid-value"),
                format!(
                    "PostgreSQL working directory '{current}' is not the same as option {} '{pg_path}'\n\
                     HINT: is the PostgreSQL data_directory configured the same as the {} option?",
                    crate_config::config::cfg_option_idx_name(ConfigOption::PgPath, 0),
                    crate_config::config::cfg_option_idx_name(ConfigOption::PgPath, 0)
                ),
            ));
        }
    }

    Ok(format!("{pg_path}/{wal_file}"))
}

// ── find.c ──────────────────────────────────────────────────────────────────

/// Does `name` match `WAL_SEGMENT_FILE_REGEXP`
/// (`^[0-F]{24}-[0-f]{40}(\.gz|\.bz2|\.lz4|\.zst)?$`)?
fn wal_segment_file_regex_matches(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 24 + 1 + HASH_TYPE_SHA1_SIZE_HEX {
        return false;
    }
    if !bytes[..24]
        .iter()
        .all(|&b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return false;
    }
    if bytes[24] != b'-' {
        return false;
    }
    let hash = &name[25..25 + HASH_TYPE_SHA1_SIZE_HEX];
    if !hash
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    matches!(
        &name[25 + HASH_TYPE_SHA1_SIZE_HEX..],
        "" | ".gz" | ".bz2" | ".lz4" | ".zst"
    )
}

/// Build the repository path for an archive file, mirroring `storageRepoPathExpression()` for
/// `STORAGE_REPO_ARCHIVE` (`helper.c:299-336`).
///
/// A WAL segment or partial segment gets an extra directory named by its first 16 characters, so
/// the file lands at `archive/<stanza>/<archive-id>/<first-16>/<file>`. Any other file is stored
/// directly under the archive id.
fn archive_repo_path(stanza: &str, archive_id: &str, file: &str) -> String {
    if wal_segment_file_regex_matches(file) {
        format!("archive/{stanza}/{archive_id}/{}/{file}", &file[..16])
    } else {
        format!("archive/{stanza}/{archive_id}/{file}")
    }
}

/// Does `name` match the repository file for `wal_segment`? Mirrors the expression in
/// `walSegmentFind()` (`find.c:84-86`).
fn wal_segment_file_matches(name: &str, wal_segment: &str) -> bool {
    if wal_segment.len() < 24 || name.len() < 24 {
        return false;
    }
    if name.as_bytes()[..24] != wal_segment.as_bytes()[..24] {
        return false;
    }

    let mut rest = &name[24..];
    if wal_is_partial(wal_segment) {
        match rest.strip_prefix(WAL_SEGMENT_PARTIAL_EXT) {
            Some(r) => rest = r,
            None => return false,
        }
    }

    let Some(rest) = rest.strip_prefix('-') else {
        return false;
    };
    if rest.len() < HASH_TYPE_SHA1_SIZE_HEX {
        return false;
    }
    // Compare the hash bytes rather than a `&str` slice: a multi-byte character inside the hash
    // would make a string index panic, and upstream matches the regexp over bytes.
    if !rest.as_bytes()[..HASH_TYPE_SHA1_SIZE_HEX]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return false;
    }

    matches!(
        &rest[HASH_TYPE_SHA1_SIZE_HEX..],
        "" | ".gz" | ".bz2" | ".lz4" | ".zst"
    )
}

/// The stateful WAL segment finder (`WalSegmentFind`, `archive/find.h`).
///
/// Upstream keeps a cached directory listing keyed by the segment prefix so a run of segments that
/// share the first 16 characters is found from one list. The list is rebuilt when the prefix
/// changes, when it has been drained, or on every call when `single` is set (the single-segment
/// path filters the listing with the segment expression instead of filtering in Rust).
pub struct WalSegmentFind {
    /// Repository root the segment directory is read from.
    repo_root: String,
    /// Archive id the segments live under.
    archive_id: String,
    /// Optimise for a single segment: filter the listing and drop it after each find.
    single: bool,
    /// Timeout for each find, in milliseconds.
    timeout: u64,
    /// Prefix the cached list was built for, `None` when there is no list.
    prefix: Option<String>,
    /// Cached listing, `None` when it must be rebuilt.
    list: Option<Vec<String>>,
}

impl WalSegmentFind {
    /// A new finder (`walSegmentFindNew()`).
    #[must_use]
    pub fn new(repo_root: &str, archive_id: &str, single: bool, timeout: u64) -> Self {
        Self {
            repo_root: repo_root.to_string(),
            archive_id: archive_id.to_string(),
            single,
            timeout,
            prefix: None,
            list: None,
        }
    }

    /// Find one WAL segment (`walSegmentFind()`).
    ///
    /// # Errors
    /// `archive-duplicate` when more than one file matches, `archive-timeout` when the segment is
    /// not found before `timeout`, and storage errors from listing.
    pub fn find(&mut self, wal_segment: &str) -> Result<Option<String>> {
        assert!(wal_is_segment(wal_segment));

        let prefix = &wal_segment[0..16];
        let dir = format!(
            "{}/archive/{}/{}/{}",
            self.repo_root,
            cfg_option_str(ConfigOption::Stanza),
            self.archive_id,
            prefix
        );

        let mut wait = Wait::new(self.timeout);
        let mut result: Option<String> = None;

        loop {
            // Rebuild the list when it is missing or the prefix changed.
            if self.list.is_none() || self.prefix.as_deref() != Some(prefix) {
                let mut list = list_dir_names(&dir)?;
                if self.single {
                    list.retain(|name| wal_segment_file_matches(name, wal_segment));
                }
                self.prefix = Some(prefix.to_string());
                self.list = Some(list);
            }

            if let Some(list) = self.list.as_mut() {
                if !list.is_empty() {
                    // For `single` the listing was already filtered, so every entry matches. For
                    // the multi-segment path drop non-matching entries from the front and then
                    // count the matching run.
                    let mut matches: Vec<String> = Vec::new();

                    if self.single {
                        matches.clone_from(list);
                    } else {
                        while let Some(first) = list.first() {
                            if wal_segment_file_matches(first, wal_segment) {
                                break;
                            }
                            list.remove(0);
                        }

                        let mut match_idx = 0;
                        while match_idx < list.len()
                            && wal_segment_file_matches(&list[match_idx], wal_segment)
                        {
                            matches.push(list[match_idx].clone());
                            match_idx += 1;
                        }
                    }

                    if matches.len() > 1 {
                        let error = Error::throw(
                            error_type("archive-duplicate"),
                            format!(
                                "duplicates found in archive for WAL segment {}: {}\n\
                                 HINT: are multiple primaries archiving to this stanza?",
                                wal_segment,
                                matches.join(", ")
                            ),
                        );
                        self.list = None;
                        return Err(error);
                    }

                    if matches.len() == 1 {
                        result = Some(matches[0].clone());
                    }

                    // Drop the matching entries so a later find on the same list skips them.
                    if !self.single {
                        while let Some(first) = list.first() {
                            if !wal_segment_file_matches(first, wal_segment) {
                                break;
                            }
                            list.remove(0);
                        }
                    }
                }

                // Drop the list when it has been drained or when finding a single segment.
                if self.single || self.list.as_ref().is_some_and(Vec::is_empty) {
                    self.list = None;
                }
            }

            if result.is_some() || !wait.more() {
                break;
            }
        }

        if result.is_none() && self.timeout != 0 {
            return Err(Error::throw(
                error_type("archive-timeout"),
                format!(
                    "WAL segment {wal_segment} was not archived before the {}ms timeout\n\
                     HINT: check the archive_command to ensure that all options are correct (especially --stanza).\n\
                     HINT: check the PostgreSQL server log for errors.\n\
                     HINT: run the 'start' command if the stanza was previously stopped.",
                    self.timeout
                ),
            ));
        }

        Ok(result)
    }
}

/// Find a WAL segment in the repository (`walSegmentFind()`). See [`WalSegmentFind::find`].
///
/// # Errors
/// As [`WalSegmentFind::find`].
pub fn wal_segment_find(this: &mut WalSegmentFind, wal_segment: &str) -> Result<Option<String>> {
    this.find(wal_segment)
}

/// A new [`WalSegmentFind`] (`walSegmentFindNew()`).
#[must_use]
pub fn wal_segment_find_new(
    repo_root: &str,
    archive_id: &str,
    single: bool,
    timeout: u64,
) -> WalSegmentFind {
    WalSegmentFind::new(repo_root, archive_id, single, timeout)
}

/// Sorted names in a directory, or an empty list when the directory is missing
/// (`storageListP()` with `errorOnMissing = false`).
fn list_dir_names(dir: &str) -> Result<Vec<String>> {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            names.sort();
            Ok(names)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(Error::throw_sys(
            error_type("path-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to list file info for path '{dir}'"),
        )),
    }
}

/// Find a single WAL segment in a repository (`walSegmentFindOne()`, `find.c:204-230`).
///
/// Returns `None` when the segment is not present. A timeout of 0 means a single pass.
///
/// # Errors
/// `ArchiveDuplicateError` when more than one file matches, and any storage error from listing.
pub fn wal_segment_find_one(
    repo_idx: u32,
    archive_id: &str,
    wal_segment: &str,
    timeout_ms: u64,
) -> Result<Option<String>> {
    let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx as usize);
    let mut find = wal_segment_find_new(&repo_root, archive_id, true, timeout_ms);
    find.find(wal_segment)
}

// ── checksum ────────────────────────────────────────────────────────────────

/// Get the checksum of a WAL segment (`archivePushFileChecksum()`).
///
/// # Errors
/// `FileOpenError` when the segment cannot be read, and hash errors.
pub fn archive_push_file_checksum(wal_source: &str) -> Result<String> {
    let storage = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
    let bytes = storage.open_read(wal_source, 0, None)?;
    let digest = hash_one(HASH_TYPE_SHA1, &bytes)?;
    Ok(encode_to_str(EncodingType::Hex, &digest).log_text())
}

// ── archive/push/file.c ─────────────────────────────────────────────────────

/// Repository name for `repo_idx` (`cfgOptionGroupName(cfgOptGrpRepo, ...)`).
fn repo_name(repo_idx: u32) -> String {
    cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx as usize)
}

/// Add a repo error with upstream's `"%s: [%s] %s"` format (`archivePushErrorAdd()`,
/// `file.c:53-78`).
fn archive_push_error_add(list: &mut Vec<ArchivePushFileRepoError>, repo_idx: u32, error: &Error) {
    list.push(ArchivePushFileRepoError {
        repo_idx,
        message: format!(
            "{}: [{}] {}",
            repo_name(repo_idx),
            error.name(),
            error.message()
        ),
    });
}

/// Compress `data` through the codec filter chain (`compressFilterP`).
fn compress_wal(data: &[u8], compress_type: CompressType, level: i32) -> Result<Vec<u8>> {
    if compress_type == CompressType::None || data.is_empty() {
        return Ok(data.to_vec());
    }

    let mut filter = compress_type.compress_filter(level, false)?;
    let mut out = crate_types::Buffer::new(data.len().saturating_mul(2).saturating_add(64 * 1024));
    filter.process_in_out(Some(&crate_types::Buffer::from_bytes(data)), &mut out);
    while !filter.done() {
        let mut more = crate_types::Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        let _ = out.append(more.bytes());
    }
    Ok(out.bytes().to_vec())
}

/// Run `data` through the repository cipher write filters, producing the stored bytes.
fn apply_cipher(data: &[u8], repo: &ArchivePushFileRepoData) -> Result<Vec<u8>> {
    let mut group = FilterGroup::new();
    cipher_block_format_filter_group_write_add(
        &mut group,
        &repo.cipher_spec_archive,
        repo.format,
        repo.cipher_id_archive.as_deref(),
    );

    if group.is_empty() {
        return Ok(data.to_vec());
    }

    group.open();
    let mut out = crate_types::Buffer::new(data.len().saturating_mul(2).saturating_add(64 * 1024));
    if !data.is_empty() {
        group.process(Some(&crate_types::Buffer::from_bytes(data)), &mut out)?;
    }
    group.process(None, &mut out)?;
    if group.input_same() {
        return Err(Error::throw(
            error_type("assert"),
            "cipher filter output exceeded the write buffer",
        ));
    }
    group.close();
    Ok(out.bytes().to_vec())
}

/// Values `archivePushFile()` takes as flat arguments upstream, grouped so the signature stays
/// readable without silencing a lint. Upstream passes ten arguments here; the four references stay
/// positional because they are the data, not the call's shape.
pub struct ArchivePushFileParam {
    pub header_check: bool,
    pub mode_check: bool,
    pub pg_version: u32,
    pub pg_system_id: u64,
    pub compress_type: CompressType,
    pub compress_level: i32,
}

/// Copy a file from the source to the archive (`archivePushFile()`).
///
/// Returns a per-repository result rather than throwing per repository: a write error on one repo
/// is recorded in [`ArchivePushFileResult::repo_error_list`] and the push continues to the healthy
/// repos (`4b63d3a3f9e7`).
///
/// # Errors
/// Only for errors that are not per-repository: a header mismatch, an already-archived segment with
/// a different checksum, and a source that cannot be opened.
pub fn archive_push_file(
    param: ArchivePushFileParam,
    wal_source: &str,
    archive_file: &str,
    repo_list: &[ArchivePushFileRepoData],
    prior_error_list: &[String],
) -> Result<ArchivePushFileResult> {
    let ArchivePushFileParam {
        header_check,
        mode_check,
        pg_version,
        pg_system_id,
        compress_type,
        compress_level,
    } = param;

    assert!(
        !repo_list.is_empty(),
        "assertion 'lstSize(repoList) > 0' failed"
    );

    let mut result = ArchivePushFileResult::default();
    let is_segment = wal_is_segment(archive_file);

    // If this is a segment compare archive version and systemId to the WAL header.
    if header_check && is_segment {
        let storage = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
        let version_force = cfg_option_str_null(ConfigOption::PgVersionForce);
        let wal_info = pg_wal_from_file(wal_source, &storage, version_force.as_deref())?;

        if wal_info.version != pg_version || wal_info.system_id != pg_system_id {
            return Err(Error::throw(
                error_type("archive-mismatch"),
                format!(
                    "WAL file '{}' version {}, system-id {} do not match stanza version {}, system-id {}",
                    wal_source,
                    crate_info::info_pg::pg_version_to_str(wal_info.version).log_text(),
                    wal_info.system_id,
                    crate_info::info_pg::pg_version_to_str(pg_version).log_text(),
                    pg_system_id
                ),
            ));
        }
    }

    let mut archive_destination = archive_file.to_string();
    let mut destination_copy = vec![true; repo_list.len()];
    let mut destination_copy_any = true;

    // Get the WAL segment checksum and compare it to what exists in each repo, if any.
    if is_segment {
        destination_copy_any = false;
        let wal_segment_checksum = archive_push_file_checksum(wal_source)?;

        for (idx, repo_data) in repo_list.iter().enumerate() {
            let found = match wal_segment_find_one(
                repo_data.repo_idx,
                &repo_data.archive_id,
                archive_file,
                0,
            ) {
                Ok(found) => found,
                Err(error) => {
                    archive_push_error_add(&mut result.repo_error_list, repo_data.repo_idx, &error);
                    destination_copy[idx] = false;
                    continue;
                }
            };

            if let Some(wal_segment_file) = found {
                let start = archive_file.len() + 1;
                let repo_checksum = wal_segment_file
                    .get(start..start + HASH_TYPE_SHA1_SIZE_HEX)
                    .unwrap_or("");

                if repo_checksum == wal_segment_checksum {
                    if mode_check {
                        result.warn_list.push(format!(
                            "WAL file '{archive_file}' already exists in the {} archive with the same checksum\n\
                             HINT: this is valid in some recovery scenarios but may also indicate a problem.",
                            repo_name(repo_data.repo_idx)
                        ));
                    }
                    destination_copy[idx] = false;
                } else {
                    return Err(Error::throw(
                        error_type("archive-duplicate"),
                        format!(
                            "WAL file '{}' already exists in the {} archive with a different checksum",
                            archive_file,
                            repo_name(repo_data.repo_idx)
                        ),
                    ));
                }
            } else {
                destination_copy_any = true;
            }
        }

        archive_destination = format!("{archive_destination}-{wal_segment_checksum}");
    }

    // Copy the file if one or more repos require it.
    if destination_copy_any {
        let source_bytes = std::fs::read(wal_source).map_err(|e| {
            Error::throw_sys(
                error_type("file-open"),
                e.raw_os_error().unwrap_or(0),
                format!("unable to open file '{wal_source}' for read"),
            )
        })?;

        // Compress once; every repo gets the same compressed bytes, then its own cipher.
        // Only WAL segments are compressed, matching `archivePushFile`.
        let file_compress = if is_segment {
            compress_type
        } else {
            CompressType::None
        };
        if file_compress != CompressType::None {
            archive_destination.push_str(file_compress.extension());
        }
        let stored = compress_wal(&source_bytes, file_compress, compress_level)?;

        let stanza = cfg_option_str(ConfigOption::Stanza);

        for (idx, repo_data) in repo_list.iter().enumerate() {
            if !destination_copy[idx] {
                continue;
            }

            let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, repo_data.repo_idx as usize);
            let relative = archive_repo_path(&stanza, &repo_data.archive_id, &archive_destination);
            let storage = PosixStorage::new(&repo_root, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true);

            let encrypted = match apply_cipher(&stored, repo_data) {
                Ok(bytes) => bytes,
                Err(error) => {
                    archive_push_error_add(&mut result.repo_error_list, repo_data.repo_idx, &error);
                    destination_copy[idx] = false;
                    continue;
                }
            };

            let opts = write_options_default();
            let mut write = storage.new_write(&relative, &opts);
            write.set_compression(None);

            if let Err(error) = write.open() {
                archive_push_error_add(&mut result.repo_error_list, repo_data.repo_idx, &error);
                destination_copy[idx] = false;
                continue;
            }
            if let Err(error) = write.write(&encrypted) {
                archive_push_error_add(&mut result.repo_error_list, repo_data.repo_idx, &error);
                destination_copy[idx] = false;
                continue;
            }
            if let Err(error) = write.close() {
                archive_push_error_add(&mut result.repo_error_list, repo_data.repo_idx, &error);
                destination_copy[idx] = false;
            }
        }
    }

    // Return prior errors and repo errors, even if some pushes were successful.
    if !prior_error_list.is_empty() || !result.repo_error_list.is_empty() {
        let mut error_list: Vec<String> = prior_error_list.to_vec();
        for repo_error in &result.repo_error_list {
            error_list.push(repo_error.message.clone());
        }
        result.error = Some(format!(
            "archive-push command encountered error(s):\n{}",
            error_list.join("\n")
        ));
    }

    Ok(result)
}

// ── archive/push/push.c ─────────────────────────────────────────────────────

/// Drop warning (`archivePushDropWarning()`, `push.c:66-80`).
fn archive_push_drop_warning(wal_file: &str, queue_max: u64) -> String {
    format!(
        "dropped WAL file '{}' because archive queue exceeded {}",
        wal_file,
        size_format(queue_max)
    )
}

/// Render a byte count the way `strSizeFormat()` does (`common/type/string.c:1088`).
///
/// The suffix is capped at `GB` (a terabyte renders as `1024GB`), the quotient carries one decimal
/// digit, and the fractional part is trimmed. The arithmetic is integer-only to match
/// `cvtDivToZ()` exactly rather than approximate it with floating point.
pub(crate) fn size_format(size: u64) -> String {
    if size < 1024 {
        return format!("{size}B");
    }

    let (divisor, suffix) = if size < 1024 * 1024 {
        (1024u64, "KB")
    } else if size < 1024 * 1024 * 1024 {
        (1024 * 1024, "MB")
    } else {
        (1024 * 1024 * 1024, "GB")
    };

    // strSizeFormat() drops the precision when scaling would overflow uint64.
    let precision = if size > u64::MAX / 10 { 0u32 } else { 1 };
    let mut multiplier = 10u64.pow(precision);
    let round = size <= u64::MAX / (multiplier * 10);
    if round {
        multiplier *= 10;
    }

    let mut digits: Vec<u8> = (size * multiplier / divisor).to_string().into_bytes();

    // cvtRound(): drop the rightmost digit, carrying when it is >= 5.
    if round {
        if digits[digits.len() - 1] >= b'5' {
            let mut carry_idx = digits.len() - 1;
            while carry_idx > 0 {
                carry_idx -= 1;
                if digits[carry_idx] == b'9' {
                    digits[carry_idx] = b'0';
                } else {
                    digits[carry_idx] += 1;
                    break;
                }
            }
            // A carry past the leading digit gains a new leading 1.
            if digits[0] == b'0' {
                digits.insert(0, b'1');
            }
        }
        digits.pop();
    }

    let mut text = String::from_utf8(digits).unwrap_or_default();

    // cvtFraction(): insert the decimal point and trim trailing zeros.
    if precision > 0 {
        text.insert(text.len() - precision as usize, '.');
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.pop();
        }
    }

    format!("{text}{suffix}")
}

/// Get the list of WAL files ready to be pushed according to PostgreSQL
/// (`archivePushReadyList()`, `push.c:115-143`).
fn archive_push_ready_list(wal_path_dir: &str) -> Result<Vec<String>> {
    let dir = format!("{wal_path_dir}/archive_status");
    let entries = std::fs::read_dir(&dir).map_err(|e| {
        Error::throw_sys(
            error_type("path-open"),
            e.raw_os_error().unwrap_or(0),
            format!("unable to list file info for path '{dir}'"),
        )
    })?;

    let mut result: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|name| name.ends_with(STATUS_EXT_READY))
        .map(|name| name[..name.len() - STATUS_EXT_READY.len()].to_string())
        .collect();
    result.sort();
    Ok(result)
}

/// Items in `this` that are not in `anti`, both sorted (`strLstMergeAnti()`).
fn str_lst_merge_anti(this: &[String], anti: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    let mut anti_idx = 0;

    for item in this {
        let mut add = true;

        while anti_idx < anti.len() {
            match item.as_str().cmp(anti[anti_idx].as_str()) {
                std::cmp::Ordering::Less => break,
                std::cmp::Ordering::Equal => {
                    add = false;
                    anti_idx += 1;
                    break;
                }
                std::cmp::Ordering::Greater => anti_idx += 1,
            }
        }

        if add {
            result.push(item.clone());
        }
    }

    result
}

/// Does `name` match `WAL_TIMELINE_HISTORY_REGEXP` (`^[0-F]{8}.history$`)?
fn wal_timeline_history_matches(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 16 {
        return false;
    }
    if !bytes[..8]
        .iter()
        .all(|&b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return false;
    }
    // Byte 8 is the regex `.` (any single character); bytes 9.. are compared literally so a
    // non-ASCII byte at position 8 cannot make a string index panic.
    &bytes[9..] == b"history"
}

/// Determine which WAL files need to be pushed when in async mode
/// (`archivePushProcessList()`, `push.c:151-224`).
///
/// # Errors
/// A storage error when the spool out or archive_status directory is missing, or when a status
/// file cannot be removed.
fn archive_push_process_list(wal_path_dir: &str) -> Result<Vec<String>> {
    let queue = archive_async_spool_queue(ArchiveMode::Push);

    // The spool out path is created by the foreground before the worker is forked, and upstream
    // lists it with `errorOnMissing = true`.
    if !Path::new(&queue).exists() {
        return Err(Error::throw(
            error_type("path-missing"),
            format!("path '{queue}' does not exist"),
        ));
    }

    let status_list = list_dir_names(&queue)?;

    let mut ok_list = Vec::new();

    for status_file in &status_list {
        if let Some(stripped) = status_file.strip_suffix(STATUS_EXT_OK) {
            ok_list.push(stripped.to_string());
        } else {
            let path = format!("{queue}/{status_file}");
            std::fs::remove_file(&path).map_err(|error| {
                Error::throw_sys(
                    error_type("file-remove"),
                    error.raw_os_error().unwrap_or(0),
                    format!("unable to remove file '{path}'"),
                )
            })?;
        }
    }

    ok_list.sort();

    // Read the ready files from the archive_status directory.
    let ready_list = archive_push_ready_list(wal_path_dir)?;

    // Remove ok files that are not in the ready list.
    for ok_remove in str_lst_merge_anti(&ok_list, &ready_list) {
        let path = format!("{queue}/{ok_remove}{STATUS_EXT_OK}");
        std::fs::remove_file(&path).map_err(|error| {
            Error::throw_sys(
                error_type("file-remove"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to remove file '{path}'"),
            )
        })?;
    }

    // Return all ready files that are not in the ok list, timeline history files first.
    let mut process_list = str_lst_merge_anti(&ready_list, &ok_list);
    let mut history_total = 0;

    for process_idx in 0..process_list.len() {
        if wal_timeline_history_matches(&process_list[process_idx]) {
            let wal_file = process_list.remove(process_idx);
            process_list.insert(history_total, wal_file);
            history_total += 1;
        }
    }

    Ok(process_list)
}

/// Has the WAL process list grown large enough to drop? (`archivePushDrop()`, `push.c:85-110`).
fn archive_push_drop(wal_path_dir: &str, process_list: &[String]) -> Result<bool> {
    let queue_max = cfg_option_uint64(ConfigOption::ArchivePushQueueMax);
    let mut queue_size = 0u64;

    if let Some(first) = process_list.first() {
        let path = format!("{wal_path_dir}/{first}");
        let metadata = std::fs::metadata(&path).map_err(|e| {
            Error::throw_sys(
                error_type("file-open"),
                e.raw_os_error().unwrap_or(0),
                format!("unable to get info for path/file '{path}'"),
            )
        })?;
        queue_size = metadata.len() * process_list.len() as u64;
    }

    Ok(queue_size > queue_max)
}

/// Map the config layer's `compress-type` sequence to the codec.
///
/// `crate-config` stores string-id options as their position in the allow list
/// `[none, bz2, gz, lz4, zst]`, matching the mapping in `backup.rs`.
fn compress_type_from_seq(seq: u64) -> CompressType {
    match seq {
        0 => CompressType::None,
        1 => CompressType::Bz2,
        2 => CompressType::Gz,
        3 => CompressType::Lz4,
        _ => CompressType::Zst,
    }
}

/// The repository cipher spec for `repo_idx`.
///
/// `crate-config` stores string-id options as their position in the option's allow list rather
/// than as the real StringId, so the display string is used here to stay correct for both the
/// unset default and an explicit value.
fn repo_cipher_spec(repo_idx: usize) -> CipherSpec {
    let display =
        if crate_config::config::cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
            crate_config::config::cfg_option_idx_display(ConfigOption::RepoCipherType, repo_idx)
        } else {
            String::new()
        };

    match display.as_str() {
        "aes-256-cbc" => {
            let pass = crate_config::config::cfg_option_idx_str_null(
                ConfigOption::RepoCipherPass,
                repo_idx,
            )
            .unwrap_or_default();
            CipherSpec::new(
                crate_crypto::spec::CIPHER_TYPE_AES_256_CBC,
                0,
                pass.as_bytes(),
            )
            .unwrap_or_else(|_| CipherSpec::none())
        }
        _ => CipherSpec::none(),
    }
}

/// Archive check result (`ArchivePushCheckResult`, `push.c:234-240`).
#[derive(Clone, Debug)]
struct ArchivePushCheckResult {
    pg_version: u32,
    pg_system_id: u64,
    repo_list: Vec<ArchivePushFileRepoData>,
    error_list: Vec<String>,
}

/// Check that `pg_control` and `archive.info` match, and build the per-repo push data
/// (`archivePushCheck()`, `push.c:242-338`).
fn archive_push_check(pg_path_set: bool) -> Result<ArchivePushCheckResult> {
    let mut result = ArchivePushCheckResult {
        pg_version: 0,
        pg_system_id: 0,
        repo_list: Vec::new(),
        error_list: Vec::new(),
    };

    if pg_path_set {
        let pg_path = cfg_option_str(ConfigOption::PgPath);
        let storage = PosixStorage::new(&pg_path, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
        let version_force = cfg_option_str_null(ConfigOption::PgVersionForce);
        let control = pg_control_from_file(&storage, version_force.as_deref())?;
        result.pg_version = control.version;
        result.pg_system_id = control.system_id;
    }

    for repo_idx in 0..cfg_option_group_idx_total(ConfigOptionGroup::Repo) {
        let repo_idx = repo_idx as u32;
        let loaded = || -> Result<(String, crate_info::info_pg::InfoPgData, u32, crate_format::cipher_spec_map::CipherSpecMap)> {
            let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx as usize);
            let stanza = cfg_option_str(ConfigOption::Stanza);
            let path = format!("{repo_root}/archive/{stanza}/archive.info");

            let repo_cipher = repo_cipher_spec(repo_idx as usize);
            let pass = repo_cipher.pass();
            let cipher_pass = if repo_cipher.cipher_type() == CIPHER_TYPE_NONE {
                None
            } else {
                Some(pass)
            };

            let info = info_archive_load_file(&path, cipher_pass)?;
            let data = info.current_data().clone();
            let archive_id = info.archive_id().log_text();
            Ok((archive_id, data, info.format, info.cipher_spec_map))
        };

        match loaded() {
            Ok((archive_id, archive_info, format, cipher_map)) => {
                // Ensure stanza version and system id match when either is known.
                if (pg_path_set || repo_idx > 0)
                    && (result.pg_version != archive_info.version
                        || result.pg_system_id != archive_info.system_id)
                {
                    let first_name = if pg_path_set {
                        "PostgreSQL".to_string()
                    } else {
                        format!("{} stanza", repo_name(0))
                    };
                    let error = Error::throw(
                        error_type("archive-mismatch"),
                        format!(
                            "{} version {}, system-id {} do not match {} stanza version {}, system-id {}\n\
                                 HINT: are you archiving to the correct stanza?",
                            first_name,
                            crate_info::info_pg::pg_version_to_str(result.pg_version).log_text(),
                            result.pg_system_id,
                            repo_name(repo_idx),
                            crate_info::info_pg::pg_version_to_str(archive_info.version).log_text(),
                            archive_info.system_id
                        ),
                    );
                    result.error_list.push(format!(
                        "{}: [{}] {}",
                        repo_name(repo_idx),
                        error.name(),
                        error.message()
                    ));
                    continue;
                }

                // The cipher spec for dependent files, and the current key id.
                let cipher_id =
                    crate_format::cipher_spec_map::cipher_spec_map_id_current(&cipher_map)
                        .map(str::to_string);
                let cipher_spec = info_cipher_spec_from_map(&cipher_map)
                    .unwrap_or_else(|| repo_cipher_spec(repo_idx as usize));

                result.pg_version = archive_info.version;
                result.pg_system_id = archive_info.system_id;
                result.repo_list.push(ArchivePushFileRepoData {
                    repo_idx,
                    archive_id,
                    format,
                    cipher_spec_archive: cipher_spec,
                    cipher_id_archive: cipher_id,
                });
            }
            Err(error) => {
                result.error_list.push(format!(
                    "{}: [{}] {}",
                    repo_name(repo_idx),
                    error.name(),
                    error.message()
                ));
            }
        }
    }

    if result.repo_list.is_empty() {
        assert!(!result.error_list.is_empty());
        return Err(Error::throw(
            error_type("repo-invalid"),
            format!(
                "{UNABLE_TO_FIND_VALID_REPO_MSG}:\n{}",
                result.error_list.join("\n")
            ),
        ));
    }

    Ok(result)
}

/// Verify PostgreSQL is local (`pgIsLocalVerify()`, `protocol/helper.c:131-141`).
fn pg_is_local_verify() -> Result<()> {
    if crate_config::config::cfg_option_idx_test(ConfigOption::PgHost, 0) {
        return Err(Error::throw(
            error_type("host-invalid"),
            format!(
                "{} command must be run on the PostgreSQL host",
                cfg_command_name()
            ),
        ));
    }
    Ok(())
}

/// Test for a stop file (`lockStopTest()`, `command/control/common.c:31-54`).
pub(crate) fn lock_stop_test() -> Result<()> {
    let lock_path = cfg_option_str(ConfigOption::LockPath);

    if cfg_option_test(ConfigOption::Stanza) {
        let path = format!("{lock_path}/{}.stop", cfg_option_str(ConfigOption::Stanza));
        if Path::new(&path).exists() {
            return Err(Error::throw(
                error_type("stop"),
                format!(
                    "stop file exists for stanza {}",
                    cfg_option_display(ConfigOption::Stanza)
                ),
            ));
        }
    }

    let path = format!("{lock_path}/all.stop");
    if Path::new(&path).exists() {
        return Err(Error::throw(
            error_type("stop"),
            "stop file exists for all stanzas",
        ));
    }

    Ok(())
}

/// Push a WAL segment to the repository (`cmdArchivePush()`).
///
/// The synchronous branch pushes inline. With `--archive-async` it spools and waits for the forked
/// worker: [`cmd_archive_push_async_branch`].
///
/// # Errors
/// Propagates the WAL path/parameter errors, a stop file, the archive check and any push error.
pub fn cmd_archive_push() -> Result<()> {
    pg_is_local_verify()?;

    let command_param = cfg_command_param();
    if command_param.len() != 1 {
        return Err(Error::throw(
            error_type("param-required"),
            "WAL segment to push required",
        ));
    }

    lock_stop_test()?;

    let wal_file = wal_path(
        &command_param[0],
        cfg_option_str_null(ConfigOption::PgPath).as_deref(),
        &cfg_command_name(),
    )?;
    let archive_file = Path::new(&wal_file)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| wal_file.clone());

    if cfg_option_bool(ConfigOption::ArchiveAsync) {
        return cmd_archive_push_async_branch(&wal_file, &archive_file);
    }

    let wal_dir = Path::new(&wal_file)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    // Check if the push queue has been exceeded.
    if cfg_option_test(ConfigOption::ArchivePushQueueMax) {
        let ready = archive_push_ready_list(&wal_dir)?;
        if archive_push_drop(&wal_dir, &ready)? {
            log_warn(
                "command/archive/push/push",
                "cmdArchivePush",
                &archive_push_drop_warning(
                    &archive_file,
                    cfg_option_uint64(ConfigOption::ArchivePushQueueMax),
                ),
            )?;
            return Ok(());
        }
    }

    // Check archive info for each repo.
    let archive_info = archive_push_check(cfg_option_test(ConfigOption::PgPath))?;

    let compress_type = compress_type_from_seq(cfg_option_str_id(ConfigOption::CompressType));

    // `compress-level` has a per-type default (`{gz: 6, ...}`) that the config layer does not
    // materialize for this command, so fall back to the type's default when it is unset.
    let compress_level = if cfg_option_test(ConfigOption::CompressLevel) {
        cfg_option_int(ConfigOption::CompressLevel)
    } else {
        compress_type.level_default()
    };

    let file_result = archive_push_file(
        ArchivePushFileParam {
            header_check: cfg_option_bool(ConfigOption::ArchiveHeaderCheck),
            mode_check: cfg_option_bool(ConfigOption::ArchiveModeCheck),
            pg_version: archive_info.pg_version,
            pg_system_id: archive_info.pg_system_id,
            compress_type,
            compress_level,
        },
        &wal_file,
        &archive_file,
        &archive_info.repo_list,
        &archive_info.error_list,
    )?;

    // Throw any errors, even if some pushes were successful. PostgreSQL must receive an error so
    // it does not remove the file.
    if let Some(error) = &file_result.error {
        return Err(Error::throw(error_type("command"), error.clone()));
    }

    for warning in &file_result.warn_list {
        log_warn("command/archive/push/file", "cmdArchivePush", warning)?;
    }

    log_info(
        "command/archive/push/push",
        "cmdArchivePush",
        &format!("pushed WAL file '{archive_file}' to the archive"),
    )?;

    Ok(())
}

// ── archive/push/push.c: async half ─────────────────────────────────────────

/// `LOCK_FILE_EXT` (`common/lock.h:31`).
const LOCK_FILE_EXT: &str = ".lock";

/// `PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE` = `STRID5("ap-f", 0x36e010)`
/// (`archive/push/protocol.h:15`).
const PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE: u64 = 0x36e010;

/// Lock primitives the async branch needs while it forks its worker (`cmdLockAcquireP`).
///
/// The real backend is `common/lock.c`'s `flock` on a persistent lock file, which lives in
/// `crate-system::os` and is not ported yet. This implementation takes an exclusive lock file
/// (`O_CREAT|O_EXCL`) for the brief window between acquiring and forking, so two foreground
/// processes still cannot both launch a worker. It is a documented stand-in; the flock semantics
/// (advisory, crash-safe, and shared with the rest of the command layer) arrive with the lock
/// primitive round.
struct ArchiveLockFileOps {
    /// Lock directory (`lock-path`).
    lock_path: String,
    /// Files this process created and must remove on release.
    files: Vec<String>,
}

impl ArchiveLockFileOps {
    /// A new lock set for the current config.
    fn new() -> Self {
        Self {
            lock_path: cfg_option_str(ConfigOption::LockPath),
            files: Vec::new(),
        }
    }
}

impl LockOps for ArchiveLockFileOps {
    fn acquire(&mut self, lock_name: &str, return_on_no_lock: bool) -> Result<bool> {
        let path = format!("{}/{lock_name}", self.lock_path);

        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => {
                self.files.push(path);
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if return_on_no_lock {
                    Ok(false)
                } else {
                    Err(Error::throw(
                        error_type("lock-acquire"),
                        format!("lock file '{path}' already exists"),
                    ))
                }
            }
            Err(error) => Err(Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open lock file '{path}'"),
            )),
        }
    }

    fn release(&mut self, _return_on_no_lock: bool) -> Result<bool> {
        for file in self.files.drain(..) {
            let _ = std::fs::remove_file(file);
        }
        Ok(true)
    }
}

/// The archive lock file names (`cmdLockList()`, `command/lock.c:44-74`).
fn archive_lock_list() -> Vec<String> {
    if cfg_lock_type() == LockType::None {
        return Vec::new();
    }

    let stanza = cfg_option_str(ConfigOption::Stanza);
    let mut result = Vec::new();

    for repo_idx in 0..cfg_option_group_idx_total(ConfigOptionGroup::Repo) {
        let key = cfg_option_group_idx_to_key(ConfigOptionGroup::Repo, repo_idx);
        result.push(format!("{stanza}-archive-{key}{LOCK_FILE_EXT}"));
    }

    result
}

/// The async branch of `cmdArchivePush()` (`push.c:382-478`): spool and wait for the async worker.
///
/// # Errors
/// `option-required` when `pg-path` is unset, the archive timeout when the segment is not pushed,
/// and any spool error.
fn cmd_archive_push_async_branch(wal_file: &str, archive_file: &str) -> Result<()> {
    if !cfg_option_test(ConfigOption::PgPath) {
        return Err(Error::throw(
            error_type("option-required"),
            format!(
                "'{}' command in async mode requires option '{}'",
                cfg_command_name(),
                cfg_option_idx_name(ConfigOption::PgPath, 0)
            ),
        ));
    }

    let mut forked = false;
    let mut throw_on_error = false;
    let mut wait = Wait::new(cfg_option_uint64(ConfigOption::ArchiveTimeout));

    let pushed = loop {
        let pushed = archive_async_status(ArchiveMode::Push, archive_file, throw_on_error, true)?;

        // Start the async worker the first time the segment is not already pushed.
        if !pushed && !forked {
            let mut lock_ops = ArchiveLockFileOps::new();
            let lock_list = archive_lock_list();

            if cmd_lock_acquire(&mut lock_ops, &lock_list, true, false)? {
                // The worker must not output on the console.
                let mut option_replace = HashMap::new();
                option_replace.insert(
                    cfg_option_name(ConfigOption::LogLevelConsole),
                    "off".to_string(),
                );
                option_replace.insert(
                    cfg_option_name(ConfigOption::LogLevelStderr),
                    "off".to_string(),
                );

                let mut command_exec = cfg_exec_param(
                    ConfigCommand::ArchivePush,
                    ConfigCommandRole::Async,
                    Some(&option_replace),
                    true,
                    false,
                );
                command_exec.insert(0, cfg_bin());
                command_exec.push(
                    Path::new(wal_file)
                        .parent()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_default(),
                );

                // Create the spool out path in the foreground so a permission error reaches the
                // PostgreSQL log immediately instead of only the async log.
                let queue = archive_async_spool_queue(ArchiveMode::Push);
                if let Err(error) = std::fs::create_dir_all(&queue) {
                    lock_ops.release(true)?;
                    return Err(Error::throw_sys(
                        error_type("path-create"),
                        error.raw_os_error().unwrap_or(0),
                        format!("unable to create path '{queue}'"),
                    ));
                }

                archive_async_error_clear(ArchiveMode::Push, archive_file)?;

                // Release the lock so the worker can acquire it.
                lock_ops.release(true)?;

                cmd_async_exec("archive-push", &command_exec);
                forked = true;
            }
        }

        throw_on_error = true;

        if pushed || !wait.more() {
            break pushed;
        }
    };

    if !pushed {
        return Err(Error::throw(
            error_type("archive-timeout"),
            format!(
                "unable to push WAL file '{archive_file}' to the archive asynchronously after {} second(s)\n\
                 HINT: check '{}' for errors.",
                cfg_option_display(ConfigOption::ArchiveTimeout),
                cfg_load_log_file_name(ConfigCommandRole::Async)
            ),
        ));
    }

    log_info(
        "command/archive/push/push",
        "cmdArchivePush",
        &format!("pushed WAL file '{archive_file}' to the archive asynchronously"),
    )?;

    Ok(())
}

/// The async push worker's job state (`ArchivePushAsyncData`, `push.c:487-500`).
struct ArchivePushAsyncData {
    /// Path to `pg_wal`.
    wal_path: String,
    /// WAL files to process.
    wal_file_list: Vec<String>,
    /// Current index in the list to be processed.
    wal_file_idx: usize,
    /// Maximum WAL files in a batch.
    batch_max: usize,
    /// Total WAL files scheduled in the current batch.
    batch_total: usize,
    /// Compression for WAL segments.
    compress_type: CompressType,
    /// Compression level for WAL files.
    compress_level: i32,
    /// Archive info.
    archive_info: ArchivePushCheckResult,
    /// Was a repo removed since WAL files were last skipped?
    repo_removed: bool,
    /// Stop scheduling jobs when a job errored or no repos remain.
    error_found: bool,
    /// A skip that could not complete (e.g. a duplicate checksum), held until the caller re-raises
    /// it because [`ProtocolParallelJobProvider`] cannot return an error.
    skip_error: Option<Error>,
}

/// Find the WAL file in all remaining repos (`archivePushAsyncFind()`).
///
/// Returns the WAL segment file found in each repo, an empty list when the WAL file is not a
/// segment, or `None` when the WAL file is missing from a repo.
fn archive_push_async_find(
    repo_list: &[ArchivePushFileRepoData],
    wal_find_list: &mut [WalSegmentFind],
    wal_file: &str,
) -> Result<Option<Vec<String>>> {
    assert!(!repo_list.is_empty());

    let mut file_list = Vec::new();
    let mut found = true;

    for (repo_list_idx, repo_data) in repo_list.iter().enumerate() {
        let outcome: Result<bool> = (|| {
            if wal_is_segment(wal_file) {
                match wal_find_list[repo_list_idx].find(wal_file)? {
                    Some(wal_segment_file) => {
                        file_list.push(wal_segment_file);
                        Ok(true)
                    }
                    None => Ok(false),
                }
            } else {
                let repo_root =
                    cfg_option_idx_str(ConfigOption::RepoPath, repo_data.repo_idx as usize);
                let path = format!(
                    "{repo_root}/archive/{}/{}/{wal_file}",
                    cfg_option_str(ConfigOption::Stanza),
                    repo_data.archive_id
                );
                Ok(Path::new(&path).exists())
            }
        })();

        // Treat an error as missing (upstream `CATCH_ANY`).
        match outcome {
            Ok(true) => {}
            _ => {
                found = false;
                break;
            }
        }
    }

    if found { Ok(Some(file_list)) } else { Ok(None) }
}

/// Skip WAL files that are already in all remaining repos (`archivePushAsyncSkip()`).
///
/// # Errors
/// `archive-duplicate` when the newest skipped segment has a different checksum in a repo.
fn archive_push_async_skip(data: &mut ArchivePushAsyncData) -> Result<()> {
    let repo_list = data.archive_info.repo_list.clone();
    let skip_idx = data.wal_file_idx;

    let mut wal_find_list: Vec<WalSegmentFind> = repo_list
        .iter()
        .map(|repo_data| {
            let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, repo_data.repo_idx as usize);
            wal_segment_find_new(&repo_root, &repo_data.archive_id, false, 0)
        })
        .collect();

    // Skip to the first WAL file that is missing from a remaining repo.
    let mut wal_segment: Option<String> = None;
    let mut wal_segment_file_list: Vec<String> = Vec::new();

    while data.wal_file_idx < data.wal_file_list.len() {
        let wal_file = data.wal_file_list[data.wal_file_idx].clone();
        let Some(file_list) = archive_push_async_find(&repo_list, &mut wal_find_list, &wal_file)?
        else {
            break;
        };

        if wal_is_segment(&wal_file) {
            wal_segment = Some(wal_file);
            wal_segment_file_list = file_list;
        }

        data.wal_file_idx += 1;
    }

    // Error when the newest skipped WAL segment has a different checksum in a repo.
    if let Some(wal_segment) = &wal_segment {
        let checksum = archive_push_file_checksum(&format!("{}/{}", data.wal_path, wal_segment))?;

        for (repo_list_idx, repo_data) in repo_list.iter().enumerate() {
            let wal_segment_file = wal_segment_file_list
                .get(repo_list_idx)
                .map(String::as_str)
                .unwrap_or("");
            let start = wal_segment.len() + 1;
            let repo_checksum = wal_segment_file
                .get(start..start + HASH_TYPE_SHA1_SIZE_HEX)
                .unwrap_or("");

            if checksum != repo_checksum {
                return Err(Error::throw(
                    error_type("archive-duplicate"),
                    format!(
                        "WAL file '{wal_segment}' already exists in the {} archive with a different checksum",
                        repo_name(repo_data.repo_idx)
                    ),
                ));
            }
        }
    }

    let skip_total = data.wal_file_idx - skip_idx;

    if skip_total > 0 {
        let error_code = error_type_code(error_type("command"));
        let error_message = format!(
            "archive-push command encountered error(s):\n{}",
            data.archive_info.error_list.join("\n")
        );

        let first = &data.wal_file_list[skip_idx];
        let last = &data.wal_file_list[data.wal_file_idx - 1];
        let ellipsis = if skip_total == 1 {
            String::new()
        } else {
            format!("...{last}")
        };

        log_warn(
            "command/archive/push/push",
            "archivePushAsyncSkip",
            &format!(
                "skipped {skip_total} WAL file(s) already in all remaining repos (will be retried): \
                 {first}{ellipsis}: [{error_code}] {error_message}"
            ),
        )?;

        // Write the global error only when no job has been scheduled.
        if skip_idx == 0 {
            archive_async_status_error_write(ArchiveMode::Push, None, error_code, &error_message)?;
        }
    }

    Ok(())
}

/// Remove repos that errored from the repo list (`archivePushAsyncRepoRemove()`).
fn archive_push_async_repo_remove(
    data: &mut ArchivePushAsyncData,
    job_result: &mut PackRead<'_>,
    wal_file: &str,
) -> Result<()> {
    job_result.read_array_begin(IdParam::Default)?;

    while !job_result.read_null(IdParam::Default)? {
        let repo_idx = job_result.read_u32(ReadParam::Default)?;

        if let Some(pos) = data
            .archive_info
            .repo_list
            .iter()
            .position(|repo| repo.repo_idx == repo_idx)
        {
            data.archive_info.repo_list.remove(pos);
            data.archive_info.error_list.push(format!(
                "{}: skipped after error pushing WAL file '{wal_file}'",
                repo_name(repo_idx)
            ));
            data.repo_removed = true;
            break;
        }
    }

    job_result.read_array_end()?;
    Ok(())
}

/// The parallel job provider over the async data (`archivePushAsyncCallback()`).
struct ArchivePushAsyncProvider {
    /// Shared job state, read and mutated by the provider and the result loop.
    data: Rc<RefCell<ArchivePushAsyncData>>,
}

impl ProtocolParallelJobProvider for ArchivePushAsyncProvider {
    fn job(&mut self, client_idx: u32) -> Option<ProtocolParallelJob> {
        archive_push_async_callback(&mut self.data.borrow_mut(), client_idx)
    }
}

/// Build the next job for `client_idx` (`archivePushAsyncCallback()`).
///
/// The skip for a removed repo runs here rather than before the batch: upstream calls it from this
/// callback once a job has removed a repo, which is mid-batch once the in-flight results are
/// processed. A skip that throws is stashed on `skip_error` (this trait cannot return a `Result`)
/// and re-raised by the caller before the next round of results.
fn archive_push_async_callback(
    data: &mut ArchivePushAsyncData,
    client_idx: u32,
) -> Option<ProtocolParallelJob> {
    // No special logic based on the client; just take the next job.
    let _ = client_idx;

    // A skip from an earlier callback already failed; stop handing out work.
    if data.skip_error.is_some() {
        return None;
    }

    let schedule = !data.error_found && data.batch_total < data.batch_max;

    // Skip WAL files once when a repo has been removed.
    if schedule && data.repo_removed {
        if let Err(error) = archive_push_async_skip(data) {
            data.skip_error = Some(error);
            return None;
        }
        data.repo_removed = false;
    }

    if !schedule || data.wal_file_idx >= data.wal_file_list.len() {
        return None;
    }

    let wal_file = data.wal_file_list[data.wal_file_idx].clone();
    data.wal_file_idx += 1;
    data.batch_total += 1;

    let param = archive_push_async_param(data, &wal_file);
    let key = var_new_str_z(wal_file.as_bytes());

    Some(crate_protocol::protocol_parallel_job_new(
        &key,
        PROTOCOL_COMMAND_ARCHIVE_PUSH_FILE,
        Some(param),
    ))
}

/// Pack the parameters for one archive-push-file job (`archivePushAsyncCallback()`).
fn archive_push_async_param(data: &ArchivePushAsyncData, wal_file: &str) -> PackWrite<'static> {
    let mut param = pack_new();

    param
        .write_str(
            Some(format!("{}/{}", data.wal_path, wal_file).as_bytes()),
            WriteParam::Default,
        )
        .expect("archive-push-file wal source pack");
    param
        .write_bool(
            cfg_option_bool(ConfigOption::ArchiveHeaderCheck),
            WriteParam::Default,
        )
        .expect("archive-push-file header check pack");
    param
        .write_bool(
            cfg_option_bool(ConfigOption::ArchiveModeCheck),
            WriteParam::Default,
        )
        .expect("archive-push-file mode check pack");
    param
        .write_u32(data.archive_info.pg_version, WriteParam::Default)
        .expect("archive-push-file pg version pack");
    param
        .write_u64(data.archive_info.pg_system_id, WriteParam::Default)
        .expect("archive-push-file pg system id pack");
    param
        .write_str(Some(wal_file.as_bytes()), WriteParam::Default)
        .expect("archive-push-file archive file pack");
    param
        .write_u32(data.compress_type.id() as u32, WriteParam::Default)
        .expect("archive-push-file compress type pack");
    param
        .write_i32(data.compress_level, WriteParam::Default)
        .expect("archive-push-file compress level pack");

    let error_list: Vec<Vec<u8>> = data
        .archive_info
        .error_list
        .iter()
        .map(|item| item.as_bytes().to_vec())
        .collect();
    param
        .write_str_lst(Some(error_list.as_slice()), IdParam::Default)
        .expect("archive-push-file prior error list pack");

    param
        .write_array_begin(IdParam::Default)
        .expect("archive-push-file repo array begin");

    for repo in &data.archive_info.repo_list {
        param
            .write_obj_begin(IdParam::Default)
            .expect("archive-push-file repo object begin");
        param
            .write_u32(repo.repo_idx, WriteParam::Default)
            .expect("archive-push-file repo index");
        param
            .write_str(Some(repo.archive_id.as_bytes()), WriteParam::Default)
            .expect("archive-push-file archive id");
        param
            .write_u32(repo.format, WriteParam::Default)
            .expect("archive-push-file repo format");
        repo.cipher_spec_archive
            .pack(&mut param)
            .expect("archive-push-file repo cipher spec pack");
        param
            .write_str(
                repo.cipher_id_archive.as_deref().map(str::as_bytes),
                WriteParam::Default,
            )
            .expect("archive-push-file archive cipher id");
        param
            .write_obj_end()
            .expect("archive-push-file repo object end");
    }

    param
        .write_array_end()
        .expect("archive-push-file repo array end");

    param
}

/// Read a string list (`pckReadStrLstP()`): `None` for a null field, else the strings.
fn read_str_lst(pack: &mut PackRead<'_>) -> Result<Option<Vec<String>>> {
    if pack.read_null(IdParam::Default)? {
        return Ok(None);
    }

    pack.read_array_begin(IdParam::Default)?;
    let mut result = Vec::new();

    while !pack.read_null(IdParam::Default)? {
        let value = pack.read_str(IdParam::Default)?.unwrap_or_default();
        result.push(String::from_utf8_lossy(&value).into_owned());
    }

    pack.read_array_end()?;
    Ok(Some(result))
}

/// Process an archive-push-file request (`archivePushFileProtocol()`, `archive/push/protocol.c:30`).
///
/// Unpacks the job the async archive-push worker writes, pushes the WAL segment through the same
/// [`archive_push_file`] core the synchronous path uses, and packs the warnings, the prior/repo
/// error summary and the failed repository indexes the worker reads back.
///
/// # Errors
/// Any pack error while unpacking, and any non-per-repository push error.
pub fn archive_push_file_protocol(
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param
        .ok_or_else(|| Error::throw(error_type("assert"), "assertion 'param != NULL' failed"))?;

    let wal_source = param
        .read_str(IdParam::Default)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let header_check = param.read_bool(ReadParam::Default)?;
    let mode_check = param.read_bool(ReadParam::Default)?;
    let pg_version = param.read_u32(ReadParam::Default)?;
    let pg_system_id = param.read_u64(ReadParam::Default)?;
    let archive_file = param
        .read_str(IdParam::Default)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let compress_type = param.read_u32(ReadParam::Default)?;
    let compress_level = param.read_i32(ReadParam::Default)?;
    let prior_error_list = read_str_lst(&mut param)?.unwrap_or_default();

    let mut repo_list = Vec::new();
    param.read_array_begin(IdParam::Default)?;

    while !param.read_null(IdParam::Default)? {
        param.read_obj_begin(IdParam::Default)?;

        let repo_idx = param.read_u32(ReadParam::Default)?;
        let archive_id = param
            .read_str(IdParam::Default)?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
        let format = param.read_u32(ReadParam::Default)?;
        let cipher_spec_archive = CipherSpec::from_pack(&mut param)?;
        let cipher_id_archive = param
            .read_str(IdParam::Default)?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        param.read_obj_end()?;

        repo_list.push(ArchivePushFileRepoData {
            repo_idx,
            archive_id,
            format,
            cipher_spec_archive,
            cipher_id_archive,
        });
    }

    param.read_array_end()?;

    let compress_type =
        CompressType::from_id(u64::from(compress_type)).expect("known compress type");

    let file_result = archive_push_file(
        ArchivePushFileParam {
            header_check,
            mode_check,
            pg_version,
            pg_system_id,
            compress_type,
            compress_level,
        },
        &wal_source,
        &archive_file,
        &repo_list,
        &prior_error_list,
    )?;

    let mut result = ProtocolServerResult::new(0);
    {
        let pack = protocol_server_result_data(&mut result);
        let warns: Vec<Vec<u8>> = file_result
            .warn_list
            .iter()
            .map(|warning| warning.as_bytes().to_vec())
            .collect();
        pack.write_str_lst(Some(warns.as_slice()), IdParam::Default)?;
        pack.write_str(
            file_result.error.as_deref().map(str::as_bytes),
            WriteParam::Default,
        )?;
        pack.write_array_begin(IdParam::Default)?;
        for repo_error in &file_result.repo_error_list {
            pack.write_u32(repo_error.repo_idx, WriteParam::DefaultWrite)?;
        }
        pack.write_array_end()?;
    }

    Ok(Some(result))
}

/// Log a warning with a process id (`LOG_WARN_PID`).
fn log_warn_pid(process_id: u32, message: &str) -> Result<()> {
    crate_log::handler::process().log(
        crate_log::LogLevel::Warn,
        process_id,
        0,
        "command/archive/push/push",
        "cmdArchivePushAsync",
        message,
    )
}

/// Log a detail line with a process id (`LOG_DETAIL_PID_FMT`).
fn log_detail_pid(process_id: u32, message: &str) -> Result<()> {
    crate_log::handler::process().log(
        crate_log::LogLevel::Detail,
        process_id,
        0,
        "command/archive/push/push",
        "cmdArchivePushAsync",
        message,
    )
}

/// The async version of archive push (`cmdArchivePushAsync()`, `push.c:825-1100`).
///
/// # Errors
/// Any error from the queue scan, the archive check, the executor, or a repo write; a global error
/// file is written before the error is re-thrown, exactly as the upstream `CATCH_FATAL` does.
///
/// # Panics
/// If the command/role assert fails.
pub fn cmd_archive_push_async() -> Result<()> {
    assert!(
        cfg_command() == ConfigCommand::ArchivePush
            && cfg_command_role() == ConfigCommandRole::Async,
        "assertion 'cfgCommand() == cfgCmdArchivePush && cfgCommandRole() == cfgCmdRoleAsync' failed"
    );

    pg_is_local_verify()?;

    let command_param = cfg_command_param();
    if command_param.len() != 1 {
        return Err(Error::throw(
            error_type("param-required"),
            "WAL path to push required",
        ));
    }

    let data = Rc::new(RefCell::new(ArchivePushAsyncData {
        wal_path: command_param[0].clone(),
        wal_file_list: Vec::new(),
        wal_file_idx: 0,
        batch_max: 0,
        batch_total: 0,
        compress_type: compress_type_from_seq(cfg_option_str_id(ConfigOption::CompressType)),
        compress_level: compress_level(),
        archive_info: ArchivePushCheckResult {
            pg_version: 0,
            pg_system_id: 0,
            repo_list: Vec::new(),
            error_list: Vec::new(),
        },
        repo_removed: false,
        error_found: false,
        skip_error: None,
    }));

    match cmd_archive_push_async_inner(Rc::clone(&data)) {
        Ok(()) => Ok(()),
        Err(error) => {
            // On any global error write a single error file to cover all unprocessed files.
            let _ = archive_async_status_error_write(
                ArchiveMode::Push,
                None,
                error.code(),
                error.message(),
            );
            Err(error)
        }
    }
}

/// The body of [`cmd_archive_push_async`], factored so the global-error catch covers every path.
fn cmd_archive_push_async_inner(data: Rc<RefCell<ArchivePushAsyncData>>) -> Result<()> {
    lock_stop_test()?;

    let wal_path = data.borrow().wal_path.clone();

    // Get the list of WAL files ready for processing.
    let wal_file_list = archive_push_process_list(&wal_path)?;

    if wal_file_list.is_empty() {
        return Err(Error::throw(
            error_type("assert"),
            "no WAL files to process",
        ));
    }

    // Determine if the queue has grown large enough that all WAL should be dropped. The queue is
    // measured against the ready list rather than the process list.
    let drop = cfg_option_test(ConfigOption::ArchivePushQueueMax)
        && archive_push_drop(&wal_path, &archive_push_ready_list(&wal_path)?)?;

    {
        let mut data = data.borrow_mut();
        data.wal_file_list = wal_file_list;
        data.batch_max = data.wal_file_list.len();
    }

    // If not dropping, limit the batch to archive-push-batch-size, measured in segments.
    if !drop {
        let wal_segment = data
            .borrow()
            .wal_file_list
            .iter()
            .find(|wal_file| wal_is_segment(wal_file))
            .cloned();

        if let Some(wal_segment) = wal_segment {
            let path = format!("{wal_path}/{wal_segment}");
            let segment_size = std::fs::metadata(&path)
                .map_err(|error| {
                    Error::throw_sys(
                        error_type("file-open"),
                        error.raw_os_error().unwrap_or(0),
                        format!("unable to get info for path/file '{path}'"),
                    )
                })?
                .len();

            if segment_size == 0 {
                return Err(Error::throw(
                    error_type("format"),
                    format!("size of WAL segment '{wal_segment}' is 0"),
                ));
            }

            let mut data = data.borrow_mut();
            let batch_max = cfg_option_uint64(ConfigOption::ArchivePushBatchSize) / segment_size;
            if batch_max < data.batch_max as u64 {
                data.batch_max = if batch_max == 0 {
                    1
                } else {
                    batch_max as usize
                };
            }
        }
    }

    {
        let data = data.borrow();
        let first = &data.wal_file_list[0];
        let last = &data.wal_file_list[data.batch_max - 1];
        log_info(
            "command/archive/push/push",
            "cmdArchivePushAsync",
            &format!(
                "push {} WAL file(s) to archive: {first}{}",
                data.batch_max,
                if data.batch_max == 1 {
                    String::new()
                } else {
                    format!("...{last}")
                }
            ),
        )?;
    }

    if drop {
        // Drop files if queue max has been exceeded.
        let wal_file_list = data.borrow().wal_file_list.clone();
        for wal_file in &wal_file_list {
            let warning = archive_push_drop_warning(
                wal_file,
                cfg_option_uint64(ConfigOption::ArchivePushQueueMax),
            );
            archive_async_status_ok_write(ArchiveMode::Push, wal_file, Some(&warning))?;
            log_warn("command/archive/push/push", "cmdArchivePushAsync", &warning)?;
        }

        return Ok(());
    }

    // Check archive info for each repo. Repos that fail the check are not in the repo list.
    {
        let mut data = data.borrow_mut();
        data.archive_info = archive_push_check(true)?;
        data.repo_removed = !data.archive_info.error_list.is_empty();
    }

    // Process a batch, repeating when a repo was removed after the last job in the batch.
    loop {
        data.borrow_mut().batch_total = 0;

        let provider = ArchivePushAsyncProvider {
            data: Rc::clone(&data),
        };
        let mut parallel = protocol_parallel_new(
            cfg_option_uint64(ConfigOption::ProtocolTimeout) / 2,
            Box::new(provider),
        );

        for process_idx in 1..=cfg_option_uint(ConfigOption::ProcessMax) {
            let client = protocol_local_get(ProtocolStorageType::Repo, 0, process_idx)?;
            protocol_parallel_client_add(&mut parallel, &client)?;
        }

        loop {
            let completed = protocol_parallel_process(&mut parallel)?;

            // A skip that threw in the callback aborts the batch before any result is processed,
            // matching the upstream throw out of `protocolParallelProcess`.
            if let Some(error) = data.borrow_mut().skip_error.take() {
                return Err(error);
            }

            for _ in 0..completed {
                protocol_keep_alive();

                let job = protocol_parallel_result(&mut parallel)
                    .expect("a completed job must be returned");
                let process_id = job.process_id();
                let wal_file = var_str(job.key()).log_text();
                let mut error_code = job.error_code();
                let mut error_message = job.error_message().unwrap_or_default().to_string();

                if error_code == 0 {
                    let mut pack = job.result();
                    let (file_warn_list, file_error) = {
                        let pack = pack.as_mut().expect("a successful job has a result pack");
                        let file_warn_list = read_str_lst(pack)?.unwrap_or_default();
                        let file_error = pack
                            .read_str(IdParam::Default)?
                            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
                        (file_warn_list, file_error)
                    };

                    if file_error.is_none() {
                        // Output file warnings and log success.
                        for warning in &file_warn_list {
                            log_warn_pid(process_id, warning)?;
                        }
                        log_detail_pid(
                            process_id,
                            &format!("pushed WAL file '{wal_file}' to the archive"),
                        )?;

                        let warning = if file_warn_list.is_empty() {
                            None
                        } else {
                            Some(file_warn_list.join("\n"))
                        };
                        archive_async_status_ok_write(
                            ArchiveMode::Push,
                            &wal_file,
                            warning.as_deref(),
                        )?;
                    } else {
                        // One or more repos errored; remove them and record the error.
                        {
                            let mut data = data.borrow_mut();
                            let pack = pack.as_mut().expect("job result pack");
                            archive_push_async_repo_remove(&mut data, pack, &wal_file)?;

                            if data.archive_info.repo_list.is_empty() {
                                data.error_found = true;
                            }
                        }

                        error_code = error_type_code(error_type("command"));
                        error_message = file_error.unwrap_or_default();
                    }
                } else {
                    data.borrow_mut().error_found = true;
                }

                if error_code != 0 {
                    log_warn_pid(
                        process_id,
                        &format!(
                            "could not push WAL file '{wal_file}' to the archive (will be retried): \
                             [{error_code}] {error_message}"
                        ),
                    )?;
                    archive_async_status_error_write(
                        ArchiveMode::Push,
                        Some(&wal_file),
                        error_code,
                        &error_message,
                    )?;
                }
            }

            if protocol_parallel_done(&mut parallel) {
                break;
            }
        }

        let (repo_removed, error_found, wal_file_idx, total) = {
            let data = data.borrow();
            (
                data.repo_removed,
                data.error_found,
                data.wal_file_idx,
                data.wal_file_list.len(),
            )
        };

        if !(repo_removed && !error_found && wal_file_idx < total) {
            break;
        }
    }

    if data.borrow().error_found {
        log_warn(
            "command/archive/push/push",
            "cmdArchivePushAsync",
            "stopped archive-push after an error, remaining WAL will be processed on the next run",
        )?;
    }

    Ok(())
}

/// `compress-level` for the async worker, falling back to the type default when unset.
fn compress_level() -> i32 {
    if cfg_option_test(ConfigOption::CompressLevel) {
        cfg_option_int(ConfigOption::CompressLevel)
    } else {
        compress_type_from_seq(cfg_option_str_id(ConfigOption::CompressType)).level_default()
    }
}

// ── command/lock.c ──────────────────────────────────────────────────────────
/// Per-lock primitive used by [`cmd_lock_acquire`].
///
/// The real backend lives in `crate-common` (not ported yet); this seam keeps the acquire loop
/// itself faithful and testable. Upstream calls `lockAcquire()` / `lockRelease()`.
pub trait LockOps {
    /// Acquire one lock. Returns false when it is already held and `return_on_no_lock` is set.
    ///
    /// # Errors
    /// `AssertError` when the lock is already held by this process and `return_on_no_lock` is not
    /// set.
    fn acquire(&mut self, lock_name: &str, return_on_no_lock: bool) -> Result<bool>;
    /// Release every lock this process holds.
    fn release(&mut self, return_on_no_lock: bool) -> Result<bool>;
}

/// Acquire one lock per repository (`cmdLockAcquire()`, `command/lock.c:83-118`).
///
/// Includes the `6ee76f8202ae` fix: when a lock cannot be acquired the ones already held are
/// released and the function returns false, rather than keeping them and reporting only the last
/// result.
///
/// # Errors
/// `AssertError` when a lock is already held by this process.
pub fn cmd_lock_acquire(
    ops: &mut dyn LockOps,
    lock_list: &[String],
    return_on_no_lock: bool,
    already_held: bool,
) -> Result<bool> {
    if already_held {
        return Err(Error::throw(
            error_type("assert"),
            "lock is already held by this process",
        ));
    }

    let mut result = true;
    for lock_name in lock_list {
        if !ops.acquire(lock_name, return_on_no_lock)? {
            ops.release(true)?;
            result = false;
            break;
        }
    }

    Ok(result)
}

// ── archive/get/get.c ───────────────────────────────────────────────────────

/// `FOUND_IN_ARCHIVE_MSG` (`archive/get/get.c:36`).
pub const FOUND_IN_ARCHIVE_MSG: &str = "found {} in the archive";

/// `FOUND_IN_REPO_ARCHIVE_MSG` (`archive/get/get.c:37`).
pub const FOUND_IN_REPO_ARCHIVE_MSG: &str = "found {} in the {}: {} archive";

/// `UNABLE_TO_FIND_IN_ARCHIVE_MSG` (`archive/get/get.c:38`).
pub const UNABLE_TO_FIND_IN_ARCHIVE_MSG: &str = "unable to find {} in the archive";

/// `REPO_INVALID_OR_ERR_MSG` (`archive/get/get.c:40`).
pub const REPO_INVALID_OR_ERR_MSG: &str = "some repositories were invalid or encountered errors";

/// `PG_CONTROL_CHECKPOINT_INVALID` (`postgres/interface.h`).
const PG_CONTROL_CHECKPOINT_INVALID: u64 = 0xDEAD;

/// `PG_FILE_BACKUPLABEL` (`postgres/interface.h`).
const PG_FILE_BACKUPLABEL: &str = "backup_label";

/// A file in the repository to get (`ArchiveGetFile`, `get/file.h:16-22`).
#[derive(Clone, Debug)]
pub struct ArchiveGetFile {
    /// File in the repo (with path, checksum, ext, etc.).
    pub file: String,
    /// Repository index.
    pub repo_idx: u32,
    /// Repository archive id.
    pub archive_id: String,
    /// Repository archive cipher keys.
    pub cipher_spec_archive: CipherSpecMap,
}

/// Result of [`archive_get_file`] (`ArchiveGetFileResult`, `get/file.h:24-28`).
#[derive(Clone, Debug, Default)]
pub struct ArchiveGetFileResult {
    /// Index of the file from the actual list that was retrieved.
    pub actual_idx: u32,
    /// Warnings from a successful operation.
    pub warn_list: Vec<String>,
}

/// A requested archive file mapped to the actual files found (`ArchiveFileMap`, `get.c:45-50`).
#[derive(Clone, Debug)]
pub struct ArchiveFileMap {
    /// Archive file requested by archive_command.
    pub request: String,
    /// Actual files in various repos/archiveIds.
    pub actual_list: Vec<ArchiveGetFile>,
    /// Warnings that need to be reported by the async process.
    pub warn_list: Vec<String>,
}

/// Result of [`archive_get_check`] (`ArchiveGetCheckResult`, `get.c:52-61`).
#[derive(Clone, Debug, Default)]
pub struct ArchiveGetCheckResult {
    /// List of mapped archive files, i.e. found in the repo.
    pub archive_file_map_list: Vec<ArchiveFileMap>,
    /// Global error type name if there was an error.
    pub error_type: Option<String>,
    /// Error file if there was an error.
    pub error_file: Option<String>,
    /// Error message if there was an error.
    pub error_message: String,
    /// Warnings that need to be reported by the async process.
    pub warn_list: Vec<String>,
}

/// Cached path within an archiveId (`ArchiveGetFindCachePath`, `get.c:82-86`).
struct ArchiveGetFindCachePath {
    path: String,
    file_list: Vec<String>,
}

/// Cached archiveId (`ArchiveGetFindCacheArchive`, `get.c:88-92`).
struct ArchiveGetFindCacheArchive {
    archive_id: String,
    path_list: Vec<ArchiveGetFindCachePath>,
}

/// Cached repo (`ArchiveGetFindCacheRepo`, `get.c:94-100`).
struct ArchiveGetFindCacheRepo {
    repo_idx: u32,
    cipher_spec_archive: CipherSpecMap,
    archive_list: Vec<ArchiveGetFindCacheArchive>,
    warn_list: Vec<String>,
}

/// Add an error to an error list and warn if the error is not already in the list
/// (`archiveGetErrorAdd()`, `get.c:64-79`).
fn archive_get_error_add(
    warn_list: &mut Vec<String>,
    log: bool,
    repo_idx: u32,
    error_type_name: &str,
    message: &str,
) -> Result<()> {
    let warn = format!("{}: [{}] {}", repo_name(repo_idx), error_type_name, message);

    if !warn_list.contains(&warn) {
        if log {
            log_warn("command/archive/get/get", "archiveGetErrorAdd", &warn)?;
        }
        warn_list.push(warn);
    }

    Ok(())
}

/// The base name of a path, mirroring `strBaseZ()` (`common/type/string.c:341-355`).
fn base_name(path: &str) -> String {
    match path.rfind('/') {
        Some(idx) => path[idx + 1..].to_string(),
        None => path.to_string(),
    }
}

/// The compression type a file name implies, mirroring `compressTypeFromName()`
/// (`common/compress/helper.c:156-174`).
fn compress_type_from_name(name: &str) -> CompressType {
    if name.ends_with(".gz") {
        CompressType::Gz
    } else if name.ends_with(".bz2") {
        CompressType::Bz2
    } else if name.ends_with(".lz4") {
        CompressType::Lz4
    } else if name.ends_with(".zst") {
        CompressType::Zst
    } else {
        CompressType::None
    }
}

/// Read `pg_control` from a PostgreSQL data directory. The parse error already carries upstream's
/// class (`VersionNotSupportedError`, `ChecksumError`, or `FormatError`), so it propagates as-is.
fn pg_control_from_pg_path(pg_path: &str) -> Result<PgControl> {
    let storage = PosixStorage::new(pg_path, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
    let version_force = cfg_option_str_null(ConfigOption::PgVersionForce);

    let buffer = pg_control_buffer_from_file(&storage, version_force.as_deref())?;

    PgControl::from_bytes(&buffer[..512])
}

/// List a directory that must exist (`storageListP()` with `errorOnMissing = true`).
///
/// # Errors
/// `path-missing` when the directory does not exist, and `path-open` on any other listing failure.
fn list_dir_names_required(dir: &str) -> Result<Vec<String>> {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            names.sort();
            Ok(names)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::throw(
            error_type("path-missing"),
            format!("unable to list file info for missing path '{dir}'"),
        )),
        Err(error) => Err(Error::throw_sys(
            error_type("path-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to list file info for path '{dir}'"),
        )),
    }
}

/// Find a single archive file in one repository (`archiveGetFind()` body, `get.c:143-253`).
///
/// # Errors
/// Any storage error from listing the segment directory or testing a file's existence.
fn archive_get_find_repo(
    archive_file_request: &str,
    is_segment: bool,
    path: &str,
    single: bool,
    cache_repo: &mut ArchiveGetFindCacheRepo,
    match_list: &mut Vec<ArchiveGetFile>,
) -> Result<()> {
    let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, cache_repo.repo_idx as usize);
    let stanza = cfg_option_str(ConfigOption::Stanza);

    for cache_archive in cache_repo.archive_list.iter_mut() {
        let archive_id = cache_archive.archive_id.clone();

        if is_segment {
            let dir = format!("{repo_root}/archive/{stanza}/{archive_id}/{path}");
            let all_files = list_dir_names(&dir)?;

            let segment_list: Vec<String> = if single {
                all_files
                    .into_iter()
                    .filter(|file| wal_segment_file_matches(file, archive_file_request))
                    .collect()
            } else {
                let file_list = match cache_archive
                    .path_list
                    .iter()
                    .find(|entry| entry.path == path)
                {
                    Some(entry) => entry.file_list.clone(),
                    None => {
                        cache_archive.path_list.push(ArchiveGetFindCachePath {
                            path: path.to_string(),
                            file_list: all_files.clone(),
                        });
                        all_files
                    }
                };

                file_list
                    .into_iter()
                    .filter(|file| wal_segment_file_matches(file, archive_file_request))
                    .collect()
            };

            for segment in segment_list {
                match_list.push(ArchiveGetFile {
                    file: format!("{archive_id}/{path}/{segment}"),
                    repo_idx: cache_repo.repo_idx,
                    archive_id: archive_id.clone(),
                    cipher_spec_archive: cache_repo.cipher_spec_archive.clone(),
                });
            }
        } else {
            let file_path =
                format!("{repo_root}/archive/{stanza}/{archive_id}/{archive_file_request}");
            if Path::new(&file_path).exists() {
                match_list.push(ArchiveGetFile {
                    file: format!("{archive_id}/{archive_file_request}"),
                    repo_idx: cache_repo.repo_idx,
                    archive_id: archive_id.clone(),
                    cipher_spec_archive: cache_repo.cipher_spec_archive.clone(),
                });
            }
        }
    }

    Ok(())
}

/// Find a single archive file in the repository (`archiveGetFind()`, `get.c:102-359`).
///
/// # Errors
/// Only for errors that cannot be attributed to a repository: the log write of a warning.
fn archive_get_find(
    archive_file_request: &str,
    get_check_result: &mut ArchiveGetCheckResult,
    cache_repo_list: &mut [ArchiveGetFindCacheRepo],
    warn_list: &[String],
    single: bool,
) -> Result<bool> {
    let is_segment = wal_is_segment(archive_file_request);
    let path = if is_segment {
        archive_file_request[..16].to_string()
    } else {
        String::new()
    };

    let mut match_list: Vec<ArchiveGetFile> = Vec::new();
    let mut file_warn_list: Vec<String> = warn_list.to_vec();
    let mut repo_error_total = 0usize;

    for cache_repo in cache_repo_list.iter_mut() {
        if let Err(error) = archive_get_find_repo(
            archive_file_request,
            is_segment,
            &path,
            single,
            cache_repo,
            &mut match_list,
        ) {
            repo_error_total += 1;
            let repo_idx = cache_repo.repo_idx;
            archive_get_error_add(
                &mut cache_repo.warn_list,
                true,
                repo_idx,
                error.name(),
                error.message(),
            )?;
            archive_get_error_add(
                &mut file_warn_list,
                false,
                repo_idx,
                error.name(),
                error.message(),
            )?;
        }
    }

    assert!(repo_error_total <= cache_repo_list.len());

    if repo_error_total == cache_repo_list.len() {
        assert!(!file_warn_list.is_empty());

        get_check_result.error_type = Some("repo-invalid".to_string());
        get_check_result.error_file = Some(archive_file_request.to_string());
        get_check_result.error_message = UNABLE_TO_FIND_VALID_REPO_MSG.to_string();
        get_check_result.warn_list = file_warn_list;
    } else if !match_list.is_empty() {
        let mut error = false;

        if is_segment && match_list.len() > 1 {
            // Count the number of unique hashes. Upstream extracts `strSubN(file, 25, 40)`; the
            // offset is reproduced as-is because it is the specification, even though the file
            // also carries the archive id before the segment.
            let mut hash_list: Vec<String> = Vec::new();
            for file in &match_list {
                let hash = file.file.get(25..65).unwrap_or("").to_string();
                if !hash_list.contains(&hash) {
                    hash_list.push(hash);
                }
            }

            if hash_list.len() > 1 {
                let mut repo_key_last = 0usize;
                let mut message = String::new();
                let mut first = true;

                match_list.sort_by(|a, b| a.file.cmp(&b.file));

                for file in &match_list {
                    let repo_key = cfg_option_group_idx_to_key(
                        ConfigOptionGroup::Repo,
                        file.repo_idx as usize,
                    );

                    if repo_key != repo_key_last {
                        message.push_str(&format!("\n{}:", repo_name(file.repo_idx)));
                        repo_key_last = repo_key;
                        first = true;
                    }

                    if first {
                        first = false;
                    } else {
                        message.push(',');
                    }

                    message.push_str(&format!(" {}", file.file));
                }

                get_check_result.error_type = Some("archive-duplicate".to_string());
                get_check_result.error_file = Some(archive_file_request.to_string());
                get_check_result.error_message = format!(
                    "duplicates found for WAL segment {}:{}\n\
                     HINT: are multiple primaries archiving to this stanza?",
                    archive_file_request, message
                );
                get_check_result.warn_list = file_warn_list.clone();

                error = true;
            }
        }

        if !error {
            get_check_result.archive_file_map_list.push(ArchiveFileMap {
                request: archive_file_request.to_string(),
                actual_list: match_list,
                warn_list: file_warn_list,
            });

            return Ok(true);
        }
    }

    Ok(false)
}

/// Check for a list of archive files in the repository (`archiveGetCheck()`, `get.c:361-525`).
///
/// # Errors
/// `format` when the restored `pg_control` is invalid without `backup_label`, and the
/// `pg_control` read/parse errors.
fn archive_get_check(archive_request_list: &[String]) -> Result<ArchiveGetCheckResult> {
    assert!(!archive_request_list.is_empty());

    let mut result = ArchiveGetCheckResult::default();
    let mut warn_list: Vec<String> = Vec::new();

    let pg_path = cfg_option_str(ConfigOption::PgPath);
    let control = pg_control_from_pg_path(&pg_path)?;

    if control.checkpoint == PG_CONTROL_CHECKPOINT_INVALID
        && !Path::new(&format!("{pg_path}/{PG_FILE_BACKUPLABEL}")).exists()
    {
        return Err(Error::throw(
            error_type("format"),
            "pg_control from backup is not valid without backup_label\n\
             HINT: was the backup_label file removed?",
        ));
    }

    let mut cache_repo_list: Vec<ArchiveGetFindCacheRepo> = Vec::new();

    for repo_idx in 0..cfg_option_group_idx_total(ConfigOptionGroup::Repo) {
        let repo_idx = repo_idx as u32;

        // If a repo was specified then skip all other repos.
        if cfg_option_test(ConfigOption::Repo)
            && cfg_option_uint(ConfigOption::Repo)
                != cfg_option_group_idx_to_key(ConfigOptionGroup::Repo, repo_idx as usize) as u32
        {
            continue;
        }

        let outcome: Result<ArchiveGetFindCacheRepo> = (|| {
            let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx as usize);
            let stanza = cfg_option_str(ConfigOption::Stanza);
            let info_path = format!("{repo_root}/archive/{stanza}/archive.info");

            let repo_cipher = repo_cipher_spec(repo_idx as usize);
            let cipher_pass = if repo_cipher.cipher_type() == CIPHER_TYPE_NONE {
                None
            } else {
                Some(repo_cipher.pass())
            };
            let info = info_archive_load_file(&info_path, cipher_pass)?;

            let mut cache_repo = ArchiveGetFindCacheRepo {
                repo_idx,
                cipher_spec_archive: info.cipher_spec_map.clone(),
                archive_list: Vec::new(),
                warn_list: Vec::new(),
            };

            let mut archive_path_list: Option<Vec<String>> = None;

            for pg_idx in 0..info.data_total() {
                let pg_data = info.data(pg_idx as u32);

                // Only use the archive id if it matches the current cluster.
                if pg_data.system_id == control.system_id && pg_data.version == control.version {
                    let archive_id = info_pg_archive_id(pg_data).log_text();
                    let mut found = true;

                    // If the archiveId is in the past make sure the path exists.
                    if pg_idx != 0 {
                        if archive_path_list.is_none() {
                            archive_path_list =
                                Some(list_dir_names(&format!("{repo_root}/archive/{stanza}"))?);
                        }
                        if !archive_path_list
                            .as_ref()
                            .is_some_and(|list| list.contains(&archive_id))
                        {
                            found = false;
                        }
                    }

                    if found {
                        cache_repo.archive_list.push(ArchiveGetFindCacheArchive {
                            archive_id,
                            path_list: Vec::new(),
                        });
                    }
                }
            }

            if cache_repo.archive_list.is_empty() {
                archive_get_error_add(
                    &mut warn_list,
                    true,
                    repo_idx,
                    "archive-mismatch",
                    &format!(
                        "unable to retrieve the archive id for database version '{}' and system-id '{}'",
                        pg_version_to_str(control.version).log_text(),
                        control.system_id
                    ),
                )?;
            }

            Ok(cache_repo)
        })();

        match outcome {
            Ok(cache_repo) => {
                if !cache_repo.archive_list.is_empty() {
                    cache_repo_list.push(cache_repo);
                }
            }
            Err(error) => {
                archive_get_error_add(
                    &mut warn_list,
                    true,
                    repo_idx,
                    error.name(),
                    error.message(),
                )?;
            }
        }
    }

    if cache_repo_list.is_empty() {
        assert!(!warn_list.is_empty());

        result.error_type = Some("repo-invalid".to_string());
        result.error_message = UNABLE_TO_FIND_VALID_REPO_MSG.to_string();
        result.warn_list = warn_list;
    } else {
        result.warn_list = warn_list.clone();

        for request in archive_request_list {
            if !archive_get_find(
                request,
                &mut result,
                &mut cache_repo_list,
                &warn_list,
                archive_request_list.len() == 1,
            )? {
                break;
            }
        }

        result
            .archive_file_map_list
            .sort_by(|a, b| a.request.cmp(&b.request));
    }

    Ok(result)
}

/// Build a list of WAL segments based on a beginning WAL and number of WAL in the range
/// (`walSegmentRange()`, `archive/common.c:391-421`).
///
/// # Panics
/// When `range` is zero or a segment is not exactly 24 characters.
#[must_use]
pub fn wal_segment_range(
    wal_segment_begin: &str,
    wal_segment_size: u32,
    range: u32,
) -> Vec<String> {
    assert!(range > 0, "assertion 'range > 0' failed");

    let mut result = vec![wal_segment_begin.to_string()];
    let mut current = wal_segment_begin.to_string();

    for _ in 0..range.saturating_sub(1) {
        let next = wal_segment_next(&current, wal_segment_size);
        result.push(next.clone());
        current = next;
    }

    result
}

/// Clean the queue and prepare a list of WAL segments that the async process should get
/// (`queueNeed()`, `get.c:530-601`).
///
/// # Errors
/// `path-missing` when the spool in directory does not exist, and storage errors from listing or
/// removing queue files.
pub fn queue_need(
    wal_segment: &str,
    found: bool,
    queue_size: u64,
    wal_segment_size: u64,
) -> Result<Vec<String>> {
    let wal_segment_first = if found {
        wal_segment_next(wal_segment, wal_segment_size as u32)
    } else {
        wal_segment.to_string()
    };

    // The queue total must be at least 2 or it doesn't make sense to have async turned on at all.
    let mut wal_segment_queue_total = (queue_size / wal_segment_size) as u32;
    if wal_segment_queue_total < 2 {
        wal_segment_queue_total = 2;
    }

    let mut ideal_queue = wal_segment_range(
        &wal_segment_first,
        wal_segment_size as u32,
        wal_segment_queue_total,
    );
    ideal_queue.sort();

    let queue = archive_async_spool_queue(ArchiveMode::Get);
    let mut actual_queue = list_dir_names_required(&queue)?;
    actual_queue.sort();

    let mut keep_queue: Vec<String> = Vec::new();

    for file in &actual_queue {
        if ideal_queue.contains(file) {
            keep_queue.push(file.clone());
        } else if !file.ends_with(STATUS_EXT_OK)
            || !actual_queue
                .iter()
                .any(|entry| entry.as_str() == &file[..file.len() - STATUS_EXT_OK.len()])
        {
            let path = format!("{queue}/{file}");
            std::fs::remove_file(&path).map_err(|error| {
                Error::throw_sys(
                    error_type("file-remove"),
                    error.raw_os_error().unwrap_or(0),
                    format!("unable to remove file '{path}'"),
                )
            })?;
        }
    }

    keep_queue.sort();

    let mut result = Vec::new();
    for segment in &ideal_queue {
        if !keep_queue.contains(segment) {
            result.push(segment.clone());
        }
    }

    Ok(result)
}

/// Run one filter over `input`, collecting every byte it produces.
///
/// `output_capacity` must be large enough to hold one call's output for filters that do not
/// report pending data (the cipher format filter appends what fits and drops the rest), while
/// filters that do report `input_same` (the decompressors) are drained in a loop.
fn run_filter(
    filter: &mut Box<dyn crate_io::filter::Filter>,
    input: &[u8],
    output_capacity: usize,
) -> Vec<u8> {
    let mut result: Vec<u8> = Vec::new();
    let mut out = crate_types::Buffer::new(output_capacity);
    filter.process_in_out(Some(&crate_types::Buffer::from_bytes(input)), &mut out);
    result.extend_from_slice(out.bytes());

    while filter.input_same() {
        let mut more = crate_types::Buffer::new(output_capacity);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        result.extend_from_slice(more.bytes());
    }

    while !filter.done() {
        let mut more = crate_types::Buffer::new(output_capacity);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        result.extend_from_slice(more.bytes());
    }

    result
}

/// Decrypt and decompress a stored repository file (`archiveGetFile()` filter setup, `file.c:62-78`).
fn decrypt_decompress_repo_file(actual: &ArchiveGetFile, stored: &[u8]) -> Result<Vec<u8>> {
    let mut data = stored.to_vec();

    // Add decrypt filter to read the format header.
    if !actual.cipher_spec_archive.is_empty() {
        let mut filter = cipher_block_format_new(&actual.cipher_spec_archive, 0);
        data = run_filter(&mut filter, &data, data.len().saturating_add(1024));
    }

    // If file is compressed then add the decompression filter.
    let compress_type = compress_type_from_name(&actual.file);
    if compress_type != CompressType::None {
        let mut filter = compress_type.decompress_filter(false)?;
        data = run_filter(&mut filter, &data, 64 * 1024);
    }

    Ok(data)
}

/// Write the plaintext to the destination with a temp-then-rename (`storageNewWriteP` +
/// `storageCopyP`, `file.c:60-88`).
///
/// The destination write is atomic so a failed get never leaves a partial file under the final
/// name; the temporary file is removed when the write fails.
fn write_destination(storage: &PosixStorage, wal_destination: &str, data: &[u8]) -> Result<()> {
    let mut opts = write_options_default();
    opts.create_path = false;
    opts.sync_file = false;
    opts.sync_path = false;
    opts.atomic = true;

    let tmp = format!("{wal_destination}.{STORAGE_FILE_TEMP_EXT}");
    let mut write = storage.new_write(wal_destination, &opts);

    write.open()?;

    if let Err(error) = write.write(data) {
        drop(write);
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }

    if let Err(error) = write.close() {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }

    Ok(())
}

/// Copy one actual repository file to the destination (`archiveGetFile()` body, `file.c:56-89`).
fn archive_get_file_copy(
    storage: &PosixStorage,
    actual: &ArchiveGetFile,
    wal_destination: &str,
) -> Result<()> {
    let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, actual.repo_idx as usize);
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let source_path = format!("{repo_root}/archive/{stanza}/{}", actual.file);

    let stored = std::fs::read(&source_path).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{source_path}' for read"),
        )
    })?;

    let plain = decrypt_decompress_repo_file(actual, &stored)?;

    write_destination(storage, wal_destination, &plain)
}

/// Copy a file from the archive to the specified destination (`archiveGetFile()`, `file.c:36-105`).
///
/// # Errors
/// `file-read` when no file in `actual_list` could be copied.
pub fn archive_get_file(
    storage: &PosixStorage,
    request: &str,
    actual_list: &[ArchiveGetFile],
    wal_destination: &str,
) -> Result<ArchiveGetFileResult> {
    assert!(!actual_list.is_empty());

    let mut result = ArchiveGetFileResult::default();
    let mut copied = false;

    // Check all files in the actual list and return as soon as one is copied.
    for (actual_idx, actual) in actual_list.iter().enumerate() {
        match archive_get_file_copy(storage, actual, wal_destination) {
            Ok(()) => {
                result.actual_idx = actual_idx as u32;
                copied = true;
            }
            Err(error) => {
                result.warn_list.push(format!(
                    "{}: {} [{}] {}",
                    repo_name(actual.repo_idx),
                    actual.file,
                    error.name(),
                    error.message()
                ));
            }
        }

        if copied {
            break;
        }
    }

    if !copied {
        assert!(!result.warn_list.is_empty());
        return Err(Error::throw(
            error_type("file-read"),
            format!(
                "unable to get {}:\n{}",
                request,
                result.warn_list.join("\n")
            ),
        ));
    }

    Ok(result)
}

/// Get a single WAL segment synchronously (`archiveGetSingle()`, `get.c:607-664`).
///
/// Returns 0 if the segment was found and copied, else 1.
///
/// # Errors
/// The global check error (e.g. `repo-invalid`) and any `archive_get_file` error.
fn archive_get_single(wal_segment: &str, wal_destination: &str) -> Result<i32> {
    let mut result = 1;

    let archive_request_list = vec![wal_segment.to_string()];
    let check_result = archive_get_check(&archive_request_list)?;

    // If there was an error then throw it.
    if let Some(error_type_name) = &check_result.error_type {
        return Err(throw_code(
            error_type_code(error_type(error_type_name)),
            check_result.error_message.clone(),
        ));
    }

    if !check_result.archive_file_map_list.is_empty() {
        // There can only be one file mapping since only one file was requested.
        assert_eq!(check_result.archive_file_map_list.len(), 1);
        let file_map = &check_result.archive_file_map_list[0];

        let storage = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true);
        let file_result = archive_get_file(
            &storage,
            &file_map.request,
            &file_map.actual_list,
            wal_destination,
        )?;

        // Output file warnings.
        for warn in &file_result.warn_list {
            log_warn("command/archive/get/get", "archiveGetSingle", warn)?;
        }

        let file = &file_map.actual_list[file_result.actual_idx as usize];

        log_info(
            "command/archive/get/get",
            "archiveGetSingle",
            &format!(
                "found {} in the {}: {} archive",
                wal_segment,
                repo_name(file.repo_idx),
                file.archive_id
            ),
        )?;

        result = 0;
    } else {
        log_info(
            "command/archive/get/get",
            "archiveGetSingle",
            &format!("unable to find {wal_segment} in the archive"),
        )?;
    }

    Ok(result)
}

/// Get a WAL segment from the archive (`cmdArchiveGet()`, `get.c:667-879`).
///
/// This is the synchronous entry point: the segment is always fetched in this process. The
/// `--archive-async` branch (spool queue, `cmdArchiveGetAsync`, timeout) is delivered by the
/// archive-async slice for this command.
/// Returns 0 when the segment was found, 1 when it was not.
///
/// # Errors
/// `param-required`/`param-invalid` for the argument count, the `wal_path` errors, and any
/// `archive_get_single` error.
pub fn cmd_archive_get() -> Result<i32> {
    // PostgreSQL must be local.
    pg_is_local_verify()?;

    let command_param = cfg_command_param();

    if command_param.len() != 2 {
        if command_param.is_empty() {
            return Err(Error::throw(
                error_type("param-required"),
                "WAL segment to get required",
            ));
        }

        if command_param.len() == 1 {
            return Err(Error::throw(
                error_type("param-required"),
                "path to copy WAL segment required",
            ));
        }

        return Err(Error::throw(
            error_type("param-invalid"),
            "extra parameters found",
        ));
    }

    // Get the segment name.
    let wal_segment = base_name(&command_param[0]);

    // Destination is wherever we were told to move the WAL segment.
    let wal_destination = wal_path(
        &command_param[1],
        cfg_option_str_null(ConfigOption::PgPath).as_deref(),
        &cfg_command_name(),
    )?;

    archive_get_single(&wal_segment, &wal_destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp(name: &str, bytes: &[u8]) -> String {
        let unique = format!(
            "pgbr-archive-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::write(&path, bytes).expect("write temp file");
        path.to_string_lossy().to_string()
    }

    #[test]
    fn checksum_is_sha1_of_the_segment_bytes() {
        // The SHA-1 of "abc" is a fixed vector, independent of our hashing code.
        let path = write_temp("abc", b"abc");
        assert_eq!(
            archive_push_file_checksum(&path).expect("checksum"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn checksum_missing_file_is_a_file_open_error() {
        let error = archive_push_file_checksum("/no/such/wal/segment").expect_err("must fail");
        assert_eq!(error.name(), "file-open");
    }

    #[test]
    fn size_format_matches_str_size_format() {
        // Vectors from upstream test/src/module/common/type/stringTest.c:361-370. The suffix is
        // capped at GB, so a huge value stays in GB rather than rolling up to TB.
        assert_eq!(size_format(0), "0B");
        assert_eq!(size_format(1023), "1023B");
        assert_eq!(size_format(1024), "1KB");
        assert_eq!(size_format(2200), "2.1KB");
        assert_eq!(size_format(1048576), "1MB");
        assert_eq!(size_format(20162900), "19.2MB");
        assert_eq!(size_format(1073741824), "1GB");
        assert_eq!(size_format(1073741824 + 107374183), "1.1GB");
        assert_eq!(size_format(u64::MAX / 10), "1717986918.3GB");
        assert_eq!(size_format(u64::MAX), "17179869183GB");
    }

    #[test]
    fn wal_timeline_history_matches_only_the_history_regexp() {
        assert!(wal_timeline_history_matches("00000002.history"));
        assert!(wal_timeline_history_matches("000000FF.history"));
        // `.` matches any single byte in position 8.
        assert!(wal_timeline_history_matches("00000002Xhistory"));
        assert!(!wal_timeline_history_matches("00000002.histor"));
        assert!(!wal_timeline_history_matches("0000000G.history"));
        assert!(!wal_timeline_history_matches("00000002.history.bak"));
    }

    #[test]
    fn wal_is_segment_accepts_segments_and_partials_only() {
        assert!(wal_is_segment("000000010000000100000001"));
        assert!(wal_is_segment("000000010000000100000001.partial"));
        assert!(!wal_is_segment("000000010000000100000001.gz"));
        assert!(!wal_is_segment("00000001000000010000000G"));
        assert!(!wal_is_segment("00000001000000010000001"));
        assert!(!wal_is_segment("00000001.history"));
    }

    #[test]
    fn wal_segment_file_matches_repository_names() {
        let segment = "000000010000000100000001";
        assert!(wal_segment_file_matches(
            "000000010000000100000001-044ec0576dc4e59d460aa3a8ac796ba4874ddff3",
            segment
        ));
        assert!(wal_segment_file_matches(
            "000000010000000100000001-044ec0576dc4e59d460aa3a8ac796ba4874ddff3.gz",
            segment
        ));
        // Uppercase hex hash does not match the `[0-f]` expression.
        assert!(!wal_segment_file_matches(
            "000000010000000100000001-044EC0576DC4E59D460AA3A8AC796BA4874DDFF3",
            segment
        ));
        // Wrong segment.
        assert!(!wal_segment_file_matches(
            "000000010000000100000002-044ec0576dc4e59d460aa3a8ac796ba4874ddff3",
            segment
        ));
        // Partial segment only matches a `.partial` repository file.
        assert!(wal_segment_file_matches(
            "000000010000000100000001.partial-044ec0576dc4e59d460aa3a8ac796ba4874ddff3.gz",
            "000000010000000100000001.partial"
        ));
        assert!(!wal_segment_file_matches(
            "000000010000000100000001-044ec0576dc4e59d460aa3a8ac796ba4874ddff3.gz",
            "000000010000000100000001.partial"
        ));
    }

    #[test]
    fn wal_segment_next_increments_minor_and_major_on_overflow() {
        // 16 MiB segments: 0x1_0000_0000 / 16_777_216 == 256 per log.
        assert_eq!(
            wal_segment_next("0000000100000001000000FE", 16 * 1024 * 1024),
            "0000000100000001000000FF"
        );
        assert_eq!(
            wal_segment_next("000000010000000100000100", 16 * 1024 * 1024),
            "000000010000000200000000"
        );
    }
}
