//! PgBackRust port of pgBackRest `src/command/archive/` — the WAL push core.
//!
//! # Parity
//! - `archivePushFileChecksum` — `archive/push/file.c:127-158`.
//! - `archivePushFile` — `archive/push/file.c:161-444`.
//! - `cmdArchivePush` (synchronous) — `archive/push/push.c:341-479`.
//! - `walSegmentFind`/`walSegmentFindOne` — `archive/find.c`.
//! - `walIsSegment`/`walIsPartial`/`walPath`/`walSegmentNext` — `archive/common.c`.
//! - `cmdLockAcquire` — `command/lock.c:83-118`, including the `6ee76f8202ae` fix.
//!
//! The async half (`cmdArchivePushAsync`, the spool queue and the push protocol) is deliberately
//! not here: it lands in round 27. `cmdArchivePush` refuses `--archive-async` rather than pretend.
//!
//! # Compatibility
//!
//! WAL segments are written as `<segment>-<sha1>[.<compress-ext>]` under
//! `archive/<stanza>/<version>-<timeline>/`, optionally encrypted with the repository's archive
//! cipher. The checksum is over the raw segment bytes, so the reference implementation accepts the
//! file with `info` and `archive-get` regardless of the compression or cipher filters applied.

use std::path::Path;

use crate_config::config::{
    cfg_command_name, cfg_command_param, cfg_option_bool, cfg_option_display,
    cfg_option_group_idx_total, cfg_option_group_name, cfg_option_idx_str, cfg_option_int,
    cfg_option_str, cfg_option_str_id, cfg_option_str_null, cfg_option_test, cfg_option_uint64,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::hash::HASH_TYPE_SHA1;
use crate_crypto::hash::hash_one;
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_format::cipher_block_format::cipher_block_format_filter_group_write_add;
use crate_info::info::info_cipher_spec_from_map;
use crate_info::info_archive::info_archive_load_file;
use crate_io::compress::CompressType;
use crate_io::filter_group::FilterGroup;
use crate_log::{log_info, log_warn};
use crate_postgres::control::pg_control_from_file;
use crate_postgres::wal::pg_wal_from_file;
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{
    MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, write_options_default,
};
use crate_types::{EncodingType, encode_to_str};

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
                crate_config::config::cfg_option_name(ConfigOption::PgPath),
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
                    crate_config::config::cfg_option_name(ConfigOption::PgPath),
                    crate_config::config::cfg_option_name(ConfigOption::PgPath)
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

/// The directory that holds a segment's repository files.
fn wal_segment_dir(repo_idx: u32, archive_id: &str, prefix: &str) -> String {
    let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx as usize);
    let stanza = cfg_option_str(ConfigOption::Stanza);
    format!("{repo_root}/archive/{stanza}/{archive_id}/{prefix}")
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
    let hash = &rest[..HASH_TYPE_SHA1_SIZE_HEX];
    if !hash
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }

    matches!(
        &rest[HASH_TYPE_SHA1_SIZE_HEX..],
        "" | ".gz" | ".bz2" | ".lz4" | ".zst"
    )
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
    assert!(wal_is_segment(wal_segment));

    let prefix = &wal_segment[0..16];
    let dir = wal_segment_dir(repo_idx, archive_id, prefix);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);

    loop {
        match std::fs::read_dir(&dir) {
            Ok(entries) => {
                let mut matches: Vec<String> = entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .filter(|name| wal_segment_file_matches(name, wal_segment))
                    .collect();
                matches.sort();

                if matches.len() > 1 {
                    return Err(Error::throw(
                        error_type("archive-duplicate"),
                        format!(
                            "duplicates found in archive for WAL segment {}: {}\n\
                             HINT: are multiple primaries archiving to this stanza?",
                            wal_segment,
                            matches.join(", ")
                        ),
                    ));
                }
                if let Some(found) = matches.into_iter().next() {
                    return Ok(Some(found));
                }
            }
            // A missing directory means the segment is simply not archived yet.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::throw_sys(
                    error_type("path-open"),
                    error.raw_os_error().unwrap_or(0),
                    format!("unable to list file info for path '{dir}'"),
                ));
            }
        }

        if timeout_ms == 0 || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    if timeout_ms != 0 {
        return Err(Error::throw(
            error_type("archive-timeout"),
            format!(
                "WAL segment {wal_segment} was not archived before the {timeout_ms}ms timeout\n\
                 HINT: check the archive_command to ensure that all options are correct (especially --stanza).\n\
                 HINT: check the PostgreSQL server log for errors.\n\
                 HINT: run the 'start' command if the stanza was previously stopped."
            ),
        ));
    }

    Ok(None)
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

/// Render a byte count the way `strSizeFormat()` does (base 1024, no space).
fn size_format(size: u64) -> String {
    const UNIT: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    if size == 0 {
        return "0B".to_string();
    }
    let mut value = size as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNIT.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{size}{}", UNIT[unit])
    } else if (value.fract() - 0.0).abs() < f64::EPSILON {
        format!("{}{}", value as u64, UNIT[unit])
    } else {
        format!("{value:.1}{}", UNIT[unit])
    }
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
        let control = pg_control_from_file(&storage, version_force.as_deref())
            .map_err(|m| Error::throw(error_type("format"), m))?;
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
fn lock_stop_test() -> Result<()> {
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

/// Push a WAL segment to the repository, synchronously (`cmdArchivePush()`, sync branch).
///
/// The `--archive-async` branch belongs to round 27 with the async push; this entry point refuses
/// the option rather than silently misbehaving.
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
        return Err(Error::throw(
            error_type("feature-not-supported"),
            "archive-push async mode is implemented in the async push (round 27)",
        ));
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
