//! The verify command — port of `src/command/verify/verify.c`.
//!
//! [`cmd_verify`] loads the repository's `backup.info`/`archive.info`, walks every backup set and
//! every archive id, checks each referenced file through the [`crate::file::verify_file`] worker,
//! checks the cross-references between a differential/incremental backup and the backups it
//! references, and reports the findings with upstream's messages, counts and status.
//!
//! # Execution model
//!
//! Upstream dispatches one job at a time from `verifyJobCallback` (archive first, then backup) and
//! processes results as they complete. This port keeps the same job shape and the same `vf-f`
//! protocol, but drains each archive id and each backup set as a batch: a backup set's files are
//! all generated, run through the parallel executor, and folded into that set's result before the
//! next set is started. Since `backupList` is sorted ascending, a referencing backup's prior
//! backups are complete by the time it is processed, which is the deterministic case upstream's
//! one-worker path produces.

use std::collections::VecDeque;
use std::sync::Arc;

use crate_config::config::{
    cfg_option_bool, cfg_option_group_idx_default, cfg_option_idx_name, cfg_option_seq,
    cfg_option_str, cfg_option_str_null, cfg_option_test, cfg_option_uint, cfg_option_uint64,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::hash::HASH_TYPE_SHA1_SIZE;
use crate_format::cipher_spec_map::CipherSpecMap;
use crate_info::info_archive::{InfoArchive, info_archive_load_file};
use crate_info::info_backup::{
    InfoBackup, info_backup_cipher_spec_manifest, info_backup_load_file,
};
use crate_info::info_pg::{InfoPg, info_pg_archive_id, pg_version_to_str};
use crate_info::manifest::{
    CompressType as ManifestCompressType, Manifest, ManifestFile, manifest_load_file_cipher,
};
use crate_io::compress::CompressType;
use crate_io::fd_write::io_fd_write_one_str;
use crate_log::{log_detail, log_info, log_warn};
use crate_pack::{IdParam, PackWrite, ReadParam, WriteParam};
use crate_postgres::wal::pg_wal_from_buffer;
use crate_protocol::server::{
    ProtocolServerCommandProcessHandler, ProtocolServerHandler, protocol_server_process,
};
use crate_protocol::{
    ProtocolParallelJob, ProtocolParallelJobProvider, ProtocolSocketSession, ProtocolStorageType,
    pack_new, protocol_free, protocol_keep_alive, protocol_local_get, protocol_local_worker_set,
    protocol_parallel_client_add, protocol_parallel_done, protocol_parallel_new,
    protocol_parallel_process, protocol_parallel_result, protocol_server,
};
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{FileType, InfoLevel, Storage};
use crate_types::string::String as PgString;
use crate_types::variant::{var_new_str_z, var_str};

use crate::file::{VerifyResult, read_plaintext};
use crate::protocol::{PROTOCOL_COMMAND_VERIFY_FILE, verify_file_protocol};
use crate::repo::repo_storage;

// ── Constants (`verify.c:35-39`) ─────────────────────────────────────────────

const VERIFY_STATUS_OK: &str = "ok";
const VERIFY_STATUS_ERROR: &str = "error";

/// `CFGOPTVAL_VERIFY_OUTPUT_TEXT` for the verify command (`config.auto.h:268`): the sequence index
/// of `text` in verify's `[none, text]` allow-list.
const VERIFY_OUTPUT_TEXT: u32 = 1;

/// `INFO_COPY_EXT`.
const INFO_COPY_EXT: &str = ".copy";

/// `STORAGE_REPO_BACKUP` resolved relative to the repository root.
const STORAGE_REPO_BACKUP: &str = "backup";
/// `STORAGE_REPO_ARCHIVE` resolved relative to the repository root.
const STORAGE_REPO_ARCHIVE: &str = "archive";

/// `BACKUP_MANIFEST_FILE`.
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";

/// `WAL_SEGMENT_NAME_SIZE`.
const WAL_SEGMENT_NAME_SIZE: usize = 24;

/// `PG_WAL_HEADER_SIZE` — bytes read for the WAL header.
const PG_WAL_HEADER_SIZE: usize = 512;

/// `HASH_TYPE_SHA1_SIZE_HEX` — hex length of a SHA-1 digest.
const HASH_TYPE_SHA1_SIZE_HEX: usize = HASH_TYPE_SHA1_SIZE * 2;

// ── Result types (`verify.c:54-135`) ─────────────────────────────────────────

/// One invalid file (missing or failing verification) — `VerifyInvalidFile`.
#[derive(Clone, Debug)]
struct InvalidFile {
    /// Name of the file (path within the stanza).
    file_name: String,
    /// Reason the file is invalid.
    reason: VerifyResult,
}

/// A range of sequential WAL — `VerifyWalRange`.
#[derive(Clone, Debug)]
struct WalRange {
    /// First WAL segment in this range.
    start: String,
    /// Last WAL segment in this range.
    stop: String,
    /// Files in this range that failed verification.
    invalid_file_list: Vec<InvalidFile>,
}

/// The result of verifying one archive id — `VerifyArchiveResult`.
#[derive(Clone, Debug)]
struct ArchiveResult {
    /// Archive id (e.g. `11-2`).
    archive_id: String,
    /// Total WAL files listed on first read.
    total_wal_file: u32,
    /// Total WAL files verified and valid.
    total_valid_wal: u32,
    /// WAL segment size from the first WAL header.
    pg_wal_size: u32,
    /// WAL ranges, a new item when WAL is missing.
    wal_range_list: Vec<WalRange>,
}

impl ArchiveResult {
    fn new(archive_id: &str) -> Self {
        Self {
            archive_id: archive_id.to_string(),
            total_wal_file: 0,
            total_valid_wal: 0,
            pg_wal_size: 0,
            wal_range_list: Vec::new(),
        }
    }
}

/// Status of a backup — `VerifyBackupResultStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackupStatus {
    Valid,
    Invalid,
    MissingManifest,
    InProgress,
}

/// The result of verifying one backup — `VerifyBackupResult`.
#[derive(Clone, Debug)]
struct BackupResult {
    backup_label: String,
    status: BackupStatus,
    file_verify_complete: bool,
    total_file_manifest: u32,
    total_file_verify: u32,
    total_file_valid: u32,
    backup_prior: Option<String>,
    pg_id: u32,
    pg_version: u32,
    archive_start: Option<String>,
    archive_stop: Option<String>,
    invalid_file_list: Vec<InvalidFile>,
}

impl BackupResult {
    fn new(backup_label: &str) -> Self {
        Self {
            backup_label: backup_label.to_string(),
            status: BackupStatus::Valid,
            file_verify_complete: false,
            total_file_manifest: 0,
            total_file_verify: 0,
            total_file_valid: 0,
            backup_prior: None,
            pg_id: 0,
            pg_version: 0,
            archive_start: None,
            archive_stop: None,
            invalid_file_list: Vec::new(),
        }
    }
}

// ── Command entry (`cmdVerify`, verify.c:1937-1962) ──────────────────────────

/// Verify the contents of the repository (`cmdVerify()`).
///
/// # Errors
/// Any error from the repository walk or the worker executor. A repository that fails verification
/// is reported in the returned string and is not itself an error here; the process exit code is
/// selected by the caller from the command layer.
pub fn cmd_verify() -> crate_error::Result<()> {
    let verbose = cfg_option_bool(ConfigOption::Verbose);
    let result = verify_process(verbose)?;

    // Output results if any.
    if !result.is_empty() {
        log_info("command/verify/verify", "cmdVerify", &result)?;

        // Output to console when requested.
        if cfg_option_seq(ConfigOption::Output) == VERIFY_OUTPUT_TEXT {
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            io_fd_write_one_str(&mut out, &result)?;
            io_fd_write_one_str(&mut out, "\n")?;
        }
    }

    Ok(())
}

// ── Process (`verifyProcess`, verify.c:1620-1934) ────────────────────────────

/// Run the verify process and return its rendered result (`verifyProcess()`).
///
/// # Errors
/// Any repository listing, manifest load or worker error that upstream lets escape.
pub fn verify_process(verbose: bool) -> crate_error::Result<String> {
    let storage = repo_storage();
    let stanza = cfg_option_str(ConfigOption::Stanza);

    let mut error_total: u32 = 0;
    let mut result_str = String::new();

    // Get a usable backup info file.
    let backup_info = verify_backup_info_file(&storage, &stanza);
    if backup_info.is_none() {
        result_str.push_str("\n  No usable backup.info file");
        error_total += 1;
    }

    // Get a usable archive info file.
    let archive_info = verify_archive_info_file(&storage, &stanza);
    if archive_info.is_none() {
        result_str.push_str("\n  No usable archive.info file");
        error_total += 1;
    }

    // If both info files loaded, verify that their current database info and history lists match.
    if let (Some(archive), Some(backup)) = (&archive_info, &backup_info)
        && let Err(error) = verify_pg_history(archive, backup)
    {
        result_str.push('\n');
        result_str.push_str(error.message());
        error_total += 1;
    }

    let mut job_error_total: u32 = 0;

    // If valid info files, begin checking backups and archives in the repo.
    if error_total == 0 {
        let archive = archive_info.expect("checked present");
        let backup = backup_info.expect("checked present");
        let pg_history = archive.info_pg.clone();
        let archive_cipher = archive.cipher_spec_map.clone();

        let backup_dir = format!("{STORAGE_REPO_BACKUP}/{stanza}");
        let mut backup_list = list_backup_labels(&storage, &backup_dir)?;

        // Use backup label if specified via --set.
        let backup_label = if cfg_option_test(ConfigOption::Set) {
            Some(cfg_option_str(ConfigOption::Set))
        } else {
            None
        };
        let mut backup_label_invalid = false;
        let mut archive_start: Option<String> = None;
        let mut archive_stop: Option<String> = None;

        if let Some(label) = &backup_label {
            if !is_backup_label(label) {
                result_str.push_str(&format!("\n  '{label}' is not a valid backup label format"));
                backup_label_invalid = true;
                error_total += 1;
            } else {
                backup_list.retain(|l| l == label);
            }
        }

        // Warn about backups in the repository that are not described in backup.info.
        for label in &backup_list {
            if !backup.label_exists(&PgString::from_str(label)) {
                log_warn(
                    "command/verify/verify",
                    "verifyProcess",
                    &format!("backup '{label}' found in the repository but not in backup.info"),
                )?;
            }
        }

        if !backup_label_invalid && backup_label.is_some() && backup_list.is_empty() {
            result_str.push_str(&format!(
                "\n  backup set {} is not valid",
                backup_label.as_deref().unwrap_or_default()
            ));
            backup_label_invalid = true;
            error_total += 1;
        }

        let archive_dir = format!("{STORAGE_REPO_ARCHIVE}/{stanza}");
        let archive_id_list = list_archive_ids(&storage, &archive_dir)?;

        // Check for block map dependencies if --set is specified.
        if !backup_label_invalid && let Some(label) = &backup_label {
            let range = verify_backup_set(&storage, &stanza, &backup, label, &mut backup_list)?;
            archive_start = range.start;
            archive_stop = range.stop;
        }

        // Add backups in backup.info that are not on disk for processing.
        if backup_label.is_none() {
            for entry in &backup.backups {
                let label = entry.backup_label.log_text();
                if !backup_list.contains(&label) {
                    log_warn(
                        "command/verify/verify",
                        "verifyProcess",
                        &format!("backup '{label}' found in backup.info but not in the repository"),
                    )?;
                    backup_list.push(label);
                }
            }
            backup_list.sort();
        }

        if !backup_label_invalid && (!archive_id_list.is_empty() || !backup_list.is_empty()) {
            if archive_id_list.is_empty() || backup_list.is_empty() {
                log_detail(
                    "command/verify/verify",
                    "verifyProcess",
                    &format!(
                        "no {} exist in the repo",
                        if archive_id_list.is_empty() {
                            "archives"
                        } else {
                            "backups"
                        }
                    ),
                )?;
            }

            // Current backup: the newest label on disk not in backup.info.
            let current_backup = current_backup_label(&backup, &backup_list);

            // Check archive ids on disk against the archive.info history list.
            verify_set_backup_check_archive(&archive_id_list, &pg_history, &mut job_error_total)?;

            let mut archive_results: Vec<ArchiveResult> = Vec::new();
            let mut backup_results: Vec<BackupResult> = Vec::new();

            let archive_ctx = ArchiveContext {
                storage: &storage,
                archive_dir: &archive_dir,
                cipher: &archive_cipher,
                enable_filter: backup_label.is_some(),
                archive_start: archive_start.as_deref(),
                archive_stop: archive_stop.as_deref(),
            };
            process_archives(
                &archive_ctx,
                &archive_id_list,
                &mut archive_results,
                &mut job_error_total,
            )?;

            let backup_ctx = BackupContext {
                storage: &storage,
                backup_dir: &backup_dir,
                info_backup: &backup,
                pg_history: &pg_history,
            };
            process_backups(
                &backup_ctx,
                &backup_list,
                current_backup.as_deref(),
                &mut backup_results,
                &mut error_total,
                &mut job_error_total,
            )?;

            result_str = verify_render(&archive_results, &backup_results, verbose);
        } else if !backup_label_invalid {
            result_str.push_str("\n    no archives or backups exist in the repo");
        }

        error_total += job_error_total;
    }

    // If verbose output or errors then output results.
    let mut result = String::new();
    if verbose || error_total > 0 {
        result = format!(
            "stanza: {stanza}\nstatus: {}{result_str}",
            if error_total > 0 {
                VERIFY_STATUS_ERROR
            } else {
                VERIFY_STATUS_OK
            }
        );
    }

    Ok(result)
}

// ── Info file load (`verifyInfoFile`, verify.c:170-273) ──────────────────────

/// Get a usable `archive.info` (`verifyArchiveInfoFile()`).
fn verify_archive_info_file(storage: &PosixStorage, stanza: &str) -> Option<InfoArchive> {
    let path = absolute(
        storage,
        &format!("{STORAGE_REPO_ARCHIVE}/{stanza}/archive.info"),
    );
    match info_archive_load_file(&path, repo_pass().as_deref()) {
        Ok(archive) => Some(archive),
        Err(error) => {
            log_detail(
                "command/verify/verify",
                "verifyArchiveInfoFile",
                error.message(),
            )
            .ok();
            None
        }
    }
}

/// Get a usable `backup.info` (`verifyBackupInfoFile()`).
fn verify_backup_info_file(storage: &PosixStorage, stanza: &str) -> Option<InfoBackup> {
    let path = absolute(
        storage,
        &format!("{STORAGE_REPO_BACKUP}/{stanza}/backup.info"),
    );
    match info_backup_load_file(&path, repo_pass().as_deref()) {
        Ok(backup) => Some(backup),
        Err(error) => {
            log_detail(
                "command/verify/verify",
                "verifyBackupInfoFile",
                error.message(),
            )
            .ok();
            None
        }
    }
}

/// The repository passphrase from the configuration, or `None` when unencrypted.
fn repo_pass() -> Option<Vec<u8>> {
    crate::repo::repo_cipher()
        .1
        .map(std::string::String::into_bytes)
}

/// Absolute path for the info/manifest loaders, which take a filesystem path rather than a
/// `Storage` handle.
fn absolute(storage: &PosixStorage, relative: &str) -> String {
    format!("{}/{}", storage.base_path().trim_end_matches('/'), relative)
}

// ── History (`verifyPgHistory`, verify.c:536-575) ────────────────────────────

/// Check the history in the info files (`verifyPgHistory()`).
fn verify_pg_history(archive: &InfoArchive, backup: &InfoBackup) -> crate_error::Result<()> {
    let archive_info_pg = &archive.info_pg;
    let backup_info_pg = &backup.info_pg;

    check_stanza_info(archive_info_pg, backup_info_pg)?;
    check_stanza_info_format(archive.format, backup.format)?;

    let archive_total = archive_info_pg.data_total();
    let backup_total = backup_info_pg.data_total();

    let err_msg = "archive and backup history lists do not match";

    if archive_total != backup_total {
        return Err(crate_error::Error::throw(
            crate_error::error_type("format"),
            err_msg,
        ));
    }

    for idx in 0..archive_total {
        let a = archive_info_pg.data(idx as u32);
        let b = backup_info_pg.data(idx as u32);

        if a.id != b.id || a.system_id != b.system_id || a.version != b.version {
            return Err(crate_error::Error::throw(
                crate_error::error_type("format"),
                err_msg,
            ));
        }
    }

    Ok(())
}

/// The two info files must be at the same repository format (`checkStanzaInfoFormat()`,
/// common.c:97-126).
fn check_stanza_info_format(format_archive: u32, format_backup: u32) -> crate_error::Result<()> {
    if format_archive != format_backup {
        let repo_idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
        let option_name = cfg_option_idx_name(ConfigOption::RepoFormat, repo_idx);
        return Err(crate_error::Error::throw(
            crate_error::error_type("file-invalid"),
            format!(
                "backup info file and archive info file are at different repository formats\n\
archive: format = {format_archive}\n\
backup : format = {format_backup}\n\
HINT: run stanza-upgrade with --{option_name}={} to complete an interrupted upgrade.",
                format_archive.max(format_backup)
            ),
        ));
    }

    Ok(())
}

/// `checkStanzaInfo()` for the two info files (common.c:130-160).
fn check_stanza_info(archive_info_pg: &InfoPg, backup_info_pg: &InfoPg) -> crate_error::Result<()> {
    let archive = archive_info_pg.data_current();
    let backup = backup_info_pg.data_current();

    if archive.id != backup.id
        || archive.system_id != backup.system_id
        || archive.version != backup.version
    {
        return Err(crate_error::Error::throw(
            crate_error::error_type("file-invalid"),
            format!(
                "backup info file and archive info file do not match\n\
archive: id = {}, version = {}, system-id = {}\n\
backup : id = {}, version = {}, system-id = {}\n\
HINT: this may be a symptom of repository corruption!",
                archive.id,
                pg_version_to_str(archive.version).log_text(),
                archive.system_id,
                backup.id,
                pg_version_to_str(backup.version).log_text(),
                backup.system_id,
            ),
        ));
    }

    Ok(())
}

// ── --set handling (`verifyBackupSet`, verify.c:683-753) ─────────────────────

/// The WAL range a `--set` backup requires to be consistent.
#[derive(Debug, Default)]
struct ArchiveRange {
    start: Option<String>,
    stop: Option<String>,
}

/// Check a `--set` backup for block-incremental dependencies and return its WAL range.
///
/// Block-incremental backups can depend on any referenced backup through block maps, so every
/// referenced backup is added to the list. The backup's `archive-start`/`archive-stop` become the
/// archive filter range. A manifest that cannot be read yields an empty range so the archive scan
/// reports the error immediately, matching the upstream `CATCH_ANY`.
fn verify_backup_set(
    storage: &PosixStorage,
    stanza: &str,
    info_backup: &InfoBackup,
    backup_label: &str,
    backup_list: &mut Vec<String>,
) -> crate_error::Result<ArchiveRange> {
    let manifest_file =
        format!("{STORAGE_REPO_BACKUP}/{stanza}/{backup_label}/{BACKUP_MANIFEST_FILE}");

    let spec = match info_backup_cipher_spec_manifest(info_backup, backup_label) {
        Ok(spec) => spec,
        Err(_) => return Ok(ArchiveRange::default()),
    };

    let manifest = match manifest_load_file_cipher(&absolute(storage, &manifest_file), &spec) {
        Ok(manifest) => manifest,
        Err(_) => return Ok(ArchiveRange::default()),
    };

    if manifest
        .file_list
        .iter()
        .any(|f| f.block_incr_map_size != 0)
    {
        for reference_idx in 0..manifest.reference_list.size() {
            let reference = manifest.reference_list.get(reference_idx).log_text();
            if !backup_list.iter().any(|l| l == &reference) {
                backup_list.push(reference);
            }
        }
        backup_list.sort();
    }

    Ok(ArchiveRange {
        start: manifest.data.archive_start.as_ref().map(PgString::log_text),
        stop: manifest.data.archive_stop.as_ref().map(PgString::log_text),
    })
}

// ── Archive scan (`verifyArchive` + `verifyCreateArchiveIdRange`) ────────────

/// The archive scan's fixed inputs.
struct ArchiveContext<'a> {
    storage: &'a PosixStorage,
    archive_dir: &'a str,
    cipher: &'a CipherSpecMap,
    enable_filter: bool,
    archive_start: Option<&'a str>,
    archive_stop: Option<&'a str>,
}

/// Scan the archive of every archive id and run the WAL file checks.
fn process_archives(
    ctx: &ArchiveContext<'_>,
    archive_id_list: &[String],
    archive_results: &mut Vec<ArchiveResult>,
    job_error_total: &mut u32,
) -> crate_error::Result<()> {
    let ArchiveContext {
        storage,
        archive_dir,
        cipher,
        enable_filter,
        archive_start,
        archive_stop,
    } = *ctx;

    let mut jobs: Vec<BatchJob> = Vec::new();

    for archive_id in archive_id_list {
        let archive_id_path = format!("{archive_dir}/{archive_id}");
        let mut wal_paths = list_dirs(storage, &archive_id_path)?;
        wal_paths.retain(|name| is_wal_segment_dir(name));
        wal_paths.sort();

        if wal_paths.is_empty() {
            log_detail(
                "command/verify/verify",
                "verifyArchive",
                &format!("archive path '{archive_id}' is empty"),
            )?;
        }

        let result_idx = archive_results.len();
        archive_results.push(ArchiveResult::new(archive_id));

        for wal_path in &wal_paths {
            let wal_path_path = format!("{archive_id_path}/{wal_path}");
            let mut wal_files = list_files(storage, &wal_path_path)?;
            wal_files.retain(|name| is_wal_segment_file(name));
            wal_files.sort();

            // Filter WAL files if needed.
            if enable_filter {
                if archive_start.is_none() {
                    wal_files.clear();
                } else {
                    let start = archive_start.unwrap_or_default();
                    let stop = archive_stop.unwrap_or_default();
                    wal_files.retain(|f| {
                        let segment = &f[..WAL_SEGMENT_NAME_SIZE];
                        segment >= start && segment <= stop
                    });
                }
            }

            if wal_files.is_empty() {
                log_detail(
                    "command/verify/verify",
                    "verifyArchive",
                    &format!(
                        "path '{archive_id}/{wal_path}' does not contain any valid WAL to be processed"
                    ),
                )?;
                continue;
            }

            // Initialize the WAL segment size from the first WAL.
            if archive_results[result_idx].pg_wal_size == 0 {
                let first = &wal_files[0];
                let wal_file = format!("{archive_id_path}/{wal_path}/{first}");
                let compress = compress_type_from_name(first);
                let plain = read_plaintext(storage, &wal_file, 0, None, compress, cipher, true)?;
                if let Some(plain) = plain {
                    let head = &plain[..plain.len().min(PG_WAL_HEADER_SIZE)];
                    let pg_wal = pg_wal_from_buffer(head, force_version().as_deref())?;
                    archive_results[result_idx].pg_wal_size = pg_wal.size;
                }
            }

            // Total WAL is counted before duplicates are removed, matching upstream.
            archive_results[result_idx].total_wal_file += wal_files.len() as u32;

            verify_create_archive_id_range(
                &mut archive_results[result_idx],
                &mut wal_files,
                job_error_total,
            )?;

            for file in &wal_files {
                let checksum =
                    hex_decode(&file[WAL_SEGMENT_NAME_SIZE + 1..][..HASH_TYPE_SHA1_SIZE_HEX]);
                let file_path_name = format!("{archive_id_path}/{wal_path}/{file}");
                let key = format!("{archive_id}/{file_path_name}");

                let mut param = pack_new();
                param.write_str(Some(file_path_name.as_bytes()), WriteParam::Default)?;
                param.write_bool(false, WriteParam::Default)?;
                param.write_u32(
                    compress_type_from_name(file).id() as u32,
                    WriteParam::DefaultWrite,
                )?;
                param.write_bin(
                    Some(&crate_types::Buffer::from_bytes(&checksum)),
                    IdParam::Default,
                )?;
                param.write_u64(
                    u64::from(archive_results[result_idx].pg_wal_size),
                    WriteParam::DefaultWrite,
                )?;
                crate_format::cipher_spec_map::cipher_spec_map_pack(&mut param, cipher)?;
                param.write_bool(true, WriteParam::Default)?;

                jobs.push(BatchJob { key, param });
            }
        }
    }

    let outcomes = run_jobs(jobs)?;
    for outcome in outcomes {
        let (result_id, file_type, file_path_name) = split_key(&outcome.key);
        if file_type != STORAGE_REPO_ARCHIVE {
            continue;
        }
        let Some(idx) = archive_results
            .iter()
            .position(|r| r.archive_id == result_id)
        else {
            continue;
        };

        match outcome.outcome {
            JobOutcomeKind::Result(VerifyResult::Ok) => {
                archive_results[idx].total_valid_wal += 1;
            }
            JobOutcomeKind::Result(result) => {
                *job_error_total +=
                    log_invalid_result(&file_type, result, outcome.process_id, &file_path_name)?;
                let wal_segment = last_wal_segment(&file_path_name);
                verify_add_invalid_wal_file(
                    &mut archive_results[idx].wal_range_list,
                    result,
                    &file_path_name,
                    &wal_segment,
                );
            }
            JobOutcomeKind::Error { code, message } => {
                log_info_pid(
                    outcome.process_id,
                    &format!(
                        "{} {}: [{code}] {message}",
                        verify_error_msg(VerifyResult::OtherError),
                        file_path_name
                    ),
                )?;
                *job_error_total += 1;
                let wal_segment = last_wal_segment(&file_path_name);
                verify_add_invalid_wal_file(
                    &mut archive_results[idx].wal_range_list,
                    VerifyResult::OtherError,
                    &file_path_name,
                    &wal_segment,
                );
            }
        }
    }

    Ok(())
}

/// Populate the WAL ranges from a sorted WAL file list (`verifyCreateArchiveIdRange()`).
fn verify_create_archive_id_range(
    archive_result: &mut ArchiveResult,
    wal_file_list: &mut Vec<String>,
    job_error_total: &mut u32,
) -> crate_error::Result<()> {
    // If the last range is on the same timeline, continue it.
    let mut wal_range_idx: Option<usize> = if !wal_file_list.is_empty() {
        archive_result.wal_range_list.last().and_then(|last| {
            if last.stop[..8] == wal_file_list[0][..8] {
                Some(archive_result.wal_range_list.len() - 1)
            } else {
                None
            }
        })
    } else {
        None
    };

    let mut wal_file_idx = 0;
    while wal_file_idx < wal_file_list.len() {
        let wal_segment = wal_file_list[wal_file_idx][..WAL_SEGMENT_NAME_SIZE].to_string();

        // Duplicate of the next file: log, count an error and remove all copies.
        if wal_file_idx + 1 < wal_file_list.len()
            && wal_file_list[wal_file_idx + 1][..WAL_SEGMENT_NAME_SIZE] == wal_segment
        {
            log_info(
                "command/verify/verify",
                "verifyCreateArchiveIdRange",
                &format!(
                    "duplicate WAL '{wal_segment}' for '{}' exists, skipping",
                    archive_result.archive_id
                ),
            )?;
            *job_error_total += 1;

            let mut found_dup = true;
            while wal_file_idx < wal_file_list.len() && found_dup {
                if wal_file_list[wal_file_idx][..WAL_SEGMENT_NAME_SIZE] == wal_segment {
                    wal_file_list.remove(wal_file_idx);
                } else {
                    found_dup = false;
                }
            }
            continue;
        }

        let continues = wal_range_idx.is_some_and(|idx| {
            wal_segment_next(
                &archive_result.wal_range_list[idx].stop,
                archive_result.pg_wal_size,
            ) == wal_segment
        });

        if !continues {
            archive_result.wal_range_list.push(WalRange {
                start: wal_segment.clone(),
                stop: wal_segment,
                invalid_file_list: Vec::new(),
            });
            wal_range_idx = Some(archive_result.wal_range_list.len() - 1);
        } else if let Some(idx) = wal_range_idx {
            archive_result.wal_range_list[idx].stop = wal_segment;
        }

        wal_file_idx += 1;
    }

    Ok(())
}

/// Add a file to the invalid list of the range it falls in (`verifyAddInvalidWalFile()`).
fn verify_add_invalid_wal_file(
    wal_range_list: &mut [WalRange],
    file_result: VerifyResult,
    file_name: &str,
    wal_segment: &str,
) {
    for wal_range in wal_range_list.iter_mut() {
        if wal_range.stop.as_str() >= wal_segment {
            wal_range.invalid_file_list.push(InvalidFile {
                file_name: file_name.to_string(),
                reason: file_result,
            });
            break;
        }
    }
}

// ── Backup scan (`verifyManifestFile` + `verifyBackup`) ──────────────────────

/// The backup scan's fixed inputs.
struct BackupContext<'a> {
    storage: &'a PosixStorage,
    backup_dir: &'a str,
    info_backup: &'a InfoBackup,
    pg_history: &'a InfoPg,
}

/// Generate and run the jobs for every backup in the list (`verifyBackup()`).
///
/// Each backup set is fully processed — its files generated, run through the executor, and folded
/// into its result — before the next set starts. The list is sorted ascending, so a referencing
/// backup's prior backups are complete when its files are generated.
fn process_backups(
    ctx: &BackupContext<'_>,
    backup_list: &[String],
    current_backup: Option<&str>,
    backup_results: &mut Vec<BackupResult>,
    error_total: &mut u32,
    job_error_total: &mut u32,
) -> crate_error::Result<()> {
    let BackupContext {
        storage,
        backup_dir,
        info_backup,
        pg_history,
    } = *ctx;

    for label in backup_list {
        let in_progress = current_backup == Some(label.as_str());

        backup_results.push(BackupResult::new(label));
        let result_idx = backup_results.len() - 1;

        let manifest_ctx = ManifestContext {
            storage,
            backup_dir,
            info_backup,
            pg_history,
        };
        let manifest = verify_manifest_file(
            &manifest_ctx,
            &mut backup_results[result_idx],
            in_progress,
            label,
            error_total,
        )?;

        let Some(manifest) = manifest else {
            continue;
        };

        if manifest.file_total() == 0 {
            log_info(
                "command/verify/verify",
                "verifyBackup",
                &format!("backup '{label}' manifest does not contain any target files to verify"),
            )?;
            *job_error_total += 1;
            backup_results[result_idx].status = BackupStatus::Invalid;
            continue;
        }

        // Snapshot the completed prior results for the reference decision.
        let priors: Vec<PriorResult> = backup_results
            .iter()
            .map(|r| PriorResult {
                label: r.backup_label.clone(),
                complete: r.file_verify_complete,
                invalid_file_list: r.invalid_file_list.clone(),
            })
            .collect();

        let man_data = manifest.data.clone();
        {
            let result = &mut backup_results[result_idx];
            result.total_file_manifest = manifest.file_total() as u32;
            result.backup_prior = man_data.backup_label_prior.as_ref().map(PgString::log_text);
            result.pg_id = man_data.pg_id;
            result.pg_version = man_data.pg_version;
            result.archive_start = man_data.archive_start.as_ref().map(PgString::log_text);
            result.archive_stop = man_data.archive_stop.as_ref().map(PgString::log_text);
        }

        let compress_type = man_data.backup_option_compress_type;
        let manifest_cipher = manifest.cipher_spec().ok();
        let bundle = man_data.bundle;

        let mut jobs: Vec<BatchJob> = Vec::new();
        for file_idx in 0..manifest.file_total() {
            let file = manifest.file(file_idx as u32);
            backup_results[result_idx].total_file_verify += 1;

            if file.size != 0 || !bundle {
                let file_backup_label = resolve_file_backup_label(
                    file,
                    label,
                    compress_type,
                    &priors,
                    &mut backup_results[result_idx],
                );

                if let Some(file_backup_label) = file_backup_label {
                    let file_path_name =
                        backup_file_repo_path(backup_dir, &file_backup_label, file, compress_type);
                    let key = format!("{label}/{file_path_name}");

                    let mut param = pack_new();
                    param.write_str(Some(file_path_name.as_bytes()), WriteParam::Default)?;

                    if file.bundle_id != 0 {
                        param.write_bool(true, WriteParam::Default)?;
                        param.write_u64(file.bundle_offset, WriteParam::DefaultWrite)?;
                        param.write_u64(file.size_repo, WriteParam::DefaultWrite)?;
                    } else {
                        param.write_bool(false, WriteParam::Default)?;
                    }

                    if let Some(repo_checksum) = &file.checksum_repo_sha1 {
                        param
                            .write_u32(CompressType::None.id() as u32, WriteParam::DefaultWrite)?;
                        param.write_bin(
                            Some(&crate_types::Buffer::from_bytes(repo_checksum)),
                            IdParam::Default,
                        )?;
                        param.write_u64(file.size_repo, WriteParam::DefaultWrite)?;
                        let map = crate_format::cipher_spec_map::cipher_spec_map_new();
                        crate_format::cipher_spec_map::cipher_spec_map_pack(&mut param, &map)?;
                        param.write_bool(false, WriteParam::Default)?;
                    } else {
                        param.write_u32(
                            manifest_compress_to_io(compress_type).id() as u32,
                            WriteParam::DefaultWrite,
                        )?;
                        param.write_bin(
                            Some(&crate_types::Buffer::from_bytes(
                                file.checksum_sha1.as_deref().unwrap_or(&[]),
                            )),
                            IdParam::Default,
                        )?;
                        param.write_u64(file.size, WriteParam::DefaultWrite)?;
                        let mut map = crate_format::cipher_spec_map::cipher_spec_map_new();
                        // An unencrypted backup's manifest has no key; its spec is `none` and
                        // must not put a decryption filter in the chain.
                        if let Some(spec) = &manifest_cipher
                            && spec.cipher_type() != crate_crypto::spec::CIPHER_TYPE_NONE
                        {
                            crate_format::cipher_spec_map::cipher_spec_map_add(
                                &mut map,
                                crate_format::cipher_spec_map::CIPHER_SPEC_MAP_ID_DEFAULT,
                                spec,
                            );
                        }
                        crate_format::cipher_spec_map::cipher_spec_map_pack(&mut param, &map)?;
                        param.write_bool(false, WriteParam::Default)?;
                    }

                    jobs.push(BatchJob { key, param });
                }
            } else {
                backup_results[result_idx].total_file_valid += 1;
            }
        }

        // Run this backup's jobs and fold the results in.
        let outcomes = run_jobs(jobs)?;
        fold_backup_outcomes(outcomes, &mut backup_results[result_idx], job_error_total)?;

        if backup_results[result_idx].total_file_verify
            == backup_results[result_idx].total_file_manifest
        {
            backup_results[result_idx].file_verify_complete = true;
        }
    }

    Ok(())
}

/// A completed prior backup's state, snapshotted for the reference decision.
struct PriorResult {
    label: String,
    complete: bool,
    invalid_file_list: Vec<InvalidFile>,
}

/// Fold a backup's finished jobs into its result.
fn fold_backup_outcomes(
    outcomes: Vec<JobOutcome>,
    result: &mut BackupResult,
    job_error_total: &mut u32,
) -> crate_error::Result<()> {
    for outcome in outcomes {
        let (_result_id, file_type, file_path_name) = split_key(&outcome.key);
        if file_type != STORAGE_REPO_BACKUP {
            continue;
        }

        match outcome.outcome {
            JobOutcomeKind::Result(VerifyResult::Ok) => {
                result.total_file_valid += 1;
            }
            JobOutcomeKind::Result(verify_result) => {
                *job_error_total += log_invalid_result(
                    &file_type,
                    verify_result,
                    outcome.process_id,
                    &file_path_name,
                )?;
                result.status = BackupStatus::Invalid;
                result.invalid_file_list.push(InvalidFile {
                    file_name: file_path_name,
                    reason: verify_result,
                });
            }
            JobOutcomeKind::Error { code, message } => {
                log_info_pid(
                    outcome.process_id,
                    &format!(
                        "{} {}: [{code}] {message}",
                        verify_error_msg(VerifyResult::OtherError),
                        file_path_name
                    ),
                )?;
                *job_error_total += 1;
                result.status = BackupStatus::Invalid;
                result.invalid_file_list.push(InvalidFile {
                    file_name: file_path_name,
                    reason: VerifyResult::OtherError,
                });
            }
        }
    }

    Ok(())
}

/// Decide whether a manifest file must be verified and under which backup label
/// (`verifyBackup()`'s reference branch).
fn resolve_file_backup_label(
    file: &ManifestFile,
    backup_label: &str,
    compress_type: ManifestCompressType,
    priors: &[PriorResult],
    result: &mut BackupResult,
) -> Option<String> {
    let Some(reference) = file.reference.as_ref().map(PgString::log_text) else {
        return Some(backup_label.to_string());
    };

    let Some(prior) = priors.iter().find(|p| p.label == reference) else {
        // Prior backup was never processed (likely due to --set), so verify the file.
        return Some(reference);
    };

    if !prior.complete {
        return Some(reference);
    }

    // The file is referenced by an already-verified prior backup.
    let prior_file = format!(
        "{reference}/{}{}",
        file.name.log_text(),
        compress_ext(manifest_compress_to_io(compress_type))
    );

    if let Some(invalid) = prior
        .invalid_file_list
        .iter()
        .find(|f| f.file_name == prior_file)
    {
        result.invalid_file_list.push(invalid.clone());
        result.status = BackupStatus::Invalid;
        None
    } else {
        result.total_file_valid += 1;
        None
    }
}

/// The manifest load's repository inputs.
struct ManifestContext<'a> {
    storage: &'a PosixStorage,
    backup_dir: &'a str,
    info_backup: &'a InfoBackup,
    pg_history: &'a InfoPg,
}

/// Load one backup's manifest, mirroring `verifyManifestFile()`.
fn verify_manifest_file(
    ctx: &ManifestContext<'_>,
    backup_result: &mut BackupResult,
    current_backup: bool,
    label: &str,
    error_total: &mut u32,
) -> crate_error::Result<Option<Manifest>> {
    let ManifestContext {
        storage,
        backup_dir,
        info_backup,
        pg_history,
    } = *ctx;

    let manifest_file = format!("{backup_dir}/{label}/{BACKUP_MANIFEST_FILE}");

    // Key for the manifest: NULL/err when backup.info has no key for the backup.
    let spec = match info_backup_cipher_spec_manifest(info_backup, label) {
        Ok(spec) => Some(spec),
        Err(error) => {
            log_detail(
                "command/verify/verify",
                "verifyManifestFile",
                error.message(),
            )?;
            None
        }
    };

    let mut result: Option<Manifest> = None;

    match spec {
        None => {
            if current_backup {
                backup_result.status = BackupStatus::InProgress;
                log_info(
                    "command/verify/verify",
                    "verifyManifestFile",
                    &format!("backup '{label}' appears to be in progress, skipping"),
                )?;
            }
        }
        Some(spec) => match manifest_load_file_cipher(&absolute(storage, &manifest_file), &spec) {
            Ok(manifest) => {
                result = Some(manifest);
            }
            Err(error) => {
                let main_missing = !storage.exists(&manifest_file)?;
                let copy_missing = !storage.exists(&format!("{manifest_file}{INFO_COPY_EXT}"))?;

                if current_backup && main_missing {
                    backup_result.status = BackupStatus::InProgress;
                    log_info(
                        "command/verify/verify",
                        "verifyManifestFile",
                        &format!("backup '{label}' appears to be in progress, skipping"),
                    )?;
                } else if main_missing && copy_missing {
                    backup_result.status = BackupStatus::MissingManifest;
                    log_detail(
                        "command/verify/verify",
                        "verifyManifestFile",
                        &format!("manifest missing for '{label}' - backup may have expired"),
                    )?;
                } else {
                    log_detail(
                        "command/verify/verify",
                        "verifyManifestFile",
                        error.message(),
                    )?;
                }
            }
        },
    }

    // If found a usable manifest then check that the database it was based on is in the history.
    let mut manifest_found_in_history = false;
    if let Some(manifest) = &result {
        let mut found = false;
        let man_data = &manifest.data;

        for info_pg_idx in 0..pg_history.data_total() {
            let history = pg_history.data(info_pg_idx as u32);
            if history.id == man_data.pg_id
                && history.system_id == man_data.pg_system_id
                && history.version == man_data.pg_version
            {
                found = true;
                break;
            }
        }

        if !found {
            log_info(
                "command/verify/verify",
                "verifyManifestFile",
                &format!(
                    "'{label}' may not be recoverable - PG data (id {}, version {}, system-id {}) is not in the backup.info history, skipping",
                    man_data.pg_id,
                    pg_version_to_str(man_data.pg_version).log_text(),
                    man_data.pg_system_id,
                ),
            )?;
        }

        manifest_found_in_history = found;
    }

    if result.is_some() && !manifest_found_in_history {
        result = None;
    }

    if result.is_none() && backup_result.status == BackupStatus::Valid {
        backup_result.status = BackupStatus::Invalid;
        *error_total += 1;
    }

    Ok(result)
}

// ── Parallel executor (`verifyJobCallback`) ──────────────────────────────────

/// A job waiting to be run through the verify worker.
struct BatchJob {
    key: String,
    param: PackWrite<'static>,
}

/// The kind of result a finished job produced.
enum JobOutcomeKind {
    /// The worker verified the file with this result (`protocolParallelJobResult`).
    Result(VerifyResult),
    /// The worker errored (`protocolParallelJobErrorCode`).
    Error { code: i32, message: String },
}

/// A finished job's outcome.
struct JobOutcome {
    key: String,
    process_id: u32,
    outcome: JobOutcomeKind,
}

/// The job provider for one batch (`verifyJobCallback`'s data + callback).
struct BatchProvider {
    jobs: VecDeque<ProtocolParallelJob>,
}

impl ProtocolParallelJobProvider for BatchProvider {
    fn job(&mut self, _client_idx: u32) -> Option<ProtocolParallelJob> {
        self.jobs.pop_front()
    }
}

/// Run a batch of file checks through the parallel executor.
fn run_jobs(jobs: Vec<BatchJob>) -> crate_error::Result<Vec<JobOutcome>> {
    if jobs.is_empty() {
        return Ok(Vec::new());
    }

    // The worker serves `vf-f` over the local protocol pair. Upstream's `protocolLocalExec` forks
    // and runs `cmdLocal`, whose handler list carries `vf-f` once the command is wired into the
    // binary; this supplies the same handler list for the slice.
    protocol_free();
    protocol_local_worker_set(Arc::new(verify_worker));

    let mut queue = VecDeque::new();
    for job in jobs {
        let key = var_new_str_z(job.key.as_bytes());
        queue.push_back(crate_protocol::protocol_parallel_job_new(
            &key,
            PROTOCOL_COMMAND_VERIFY_FILE,
            Some(job.param),
        ));
    }

    let mut parallel = protocol_parallel_new(
        cfg_option_uint64(ConfigOption::ProtocolTimeout) / 2,
        Box::new(BatchProvider { jobs: queue }),
    );

    for process_idx in 1..=cfg_option_uint(ConfigOption::ProcessMax) {
        let client = protocol_local_get(ProtocolStorageType::Repo, 0, process_idx)?;
        protocol_parallel_client_add(&mut parallel, &client)?;
    }

    let mut outcomes = Vec::new();
    loop {
        let completed = protocol_parallel_process(&mut parallel)?;

        for _ in 0..completed {
            protocol_keep_alive();

            let job =
                protocol_parallel_result(&mut parallel).expect("a completed job must be returned");
            let key = var_str(job.key()).log_text();
            let process_id = job.process_id();

            if job.error_code() == 0 {
                let mut result = job.result().expect("a successful job has a result pack");
                let code = result.read_u32(ReadParam::Default)?;
                let verify_result =
                    VerifyResult::from_u32(code).unwrap_or(VerifyResult::OtherError);
                outcomes.push(JobOutcome {
                    key,
                    process_id,
                    outcome: JobOutcomeKind::Result(verify_result),
                });
            } else {
                outcomes.push(JobOutcome {
                    key,
                    process_id,
                    outcome: JobOutcomeKind::Error {
                        code: job.error_code(),
                        message: job.error_message().unwrap_or_default().to_string(),
                    },
                });
            }
        }

        if protocol_parallel_done(&mut parallel) {
            break;
        }
    }

    protocol_free();
    Ok(outcomes)
}

/// The verify worker's server half, serving `vf-f` over the local protocol pair.
fn verify_worker(
    read: Box<dyn crate_io::IoRead + Send>,
    write: Box<dyn crate_io::IoWrite + Send>,
) -> crate_error::Result<()> {
    let mut server = protocol_server(None, ProtocolSocketSession::new(read, write))?;

    let process: ProtocolServerCommandProcessHandler = Box::new(verify_file_protocol);
    let handlers = vec![ProtocolServerHandler {
        command: PROTOCOL_COMMAND_VERIFY_FILE,
        open: None,
        process: Some(process),
        process_session: None,
        close: None,
    }];

    protocol_server_process(&mut server, None, &handlers)
}

// ── Rendering (`verifyRender`, verify.c:1473-1615) ───────────────────────────

/// Render the results of the verify command (`verifyRender()`).
fn verify_render(
    archive_id_result_list: &[ArchiveResult],
    backup_result_list: &[BackupResult],
    verbose_text: bool,
) -> String {
    let mut result = String::new();

    // Render archive results.
    if verbose_text && archive_id_result_list.is_empty() {
        result.push_str("\n  archiveId: none found");
    } else {
        for archive in archive_id_result_list {
            if verbose_text || archive.total_wal_file - archive.total_valid_wal != 0 {
                result.push_str(&format!(
                    "\n  archiveId: {}, total WAL checked: {}, total valid WAL: {}",
                    archive.archive_id, archive.total_wal_file, archive.total_valid_wal
                ));
            }

            if archive.total_wal_file > 0 {
                let mut errors = ErrorCounts::default();

                for range in &archive.wal_range_list {
                    log_detail(
                        "command/verify/verify",
                        "verifyRender",
                        &format!(
                            "archiveId: {}, wal start: {}, wal stop: {}",
                            archive.archive_id, range.start, range.stop
                        ),
                    )
                    .ok();

                    for invalid in &range.invalid_file_list {
                        errors.count(invalid.reason);
                    }
                }

                if verbose_text || errors.total() > 0 {
                    result.push_str(&errors.render(verbose_text));
                }
            }
        }
    }

    // Render backup results.
    if verbose_text && backup_result_list.is_empty() {
        result.push_str("\n  backup: none found");
    } else {
        for backup in backup_result_list {
            let status = match backup.status {
                BackupStatus::Invalid => "invalid",
                BackupStatus::MissingManifest => "manifest missing",
                BackupStatus::InProgress => "in-progress",
                BackupStatus::Valid => "valid",
            };

            if verbose_text || (status != "valid" && status != "in-progress") {
                result.push_str(&format!(
                    "\n  backup: {}, status: {}, total files checked: {}, total valid files: {}",
                    backup.backup_label, status, backup.total_file_verify, backup.total_file_valid
                ));
            }

            if backup.total_file_verify > 0 {
                let mut errors = ErrorCounts::default();

                for invalid in &backup.invalid_file_list {
                    errors.count(invalid.reason);
                }

                if verbose_text || errors.total() > 0 {
                    result.push_str(&errors.render(verbose_text));
                }
            }
        }
    }

    result
}

/// Failure counts per class (`verifyRender()`'s per-reason counters).
#[derive(Default)]
struct ErrorCounts {
    missing: u32,
    checksum: u32,
    size: u32,
    other: u32,
}

impl ErrorCounts {
    /// Count one invalid file into its failure class.
    fn count(&mut self, reason: VerifyResult) {
        match reason {
            VerifyResult::Missing => self.missing += 1,
            VerifyResult::ChecksumMismatch => self.checksum += 1,
            VerifyResult::SizeInvalid => self.size += 1,
            _ => self.other += 1,
        }
    }

    /// Total invalid files.
    fn total(&self) -> u32 {
        self.missing + self.checksum + self.size + self.other
    }

    /// Render the file errors string (`verifyCreateFileErrorsStr()`).
    fn render(&self, verbose_text: bool) -> String {
        let mut parts: Vec<String> = Vec::new();
        if verbose_text || self.missing > 0 {
            parts.push(format!("missing: {}", self.missing));
        }
        if verbose_text || self.checksum > 0 {
            parts.push(format!("checksum invalid: {}", self.checksum));
        }
        if verbose_text || self.size > 0 {
            parts.push(format!("size invalid: {}", self.size));
        }
        if verbose_text || self.other > 0 {
            parts.push(format!("other: {}", self.other));
        }

        format!("\n    {}", parts.join(", "))
    }
}

// ── Logging helpers (`verifyErrorMsg` / `verifyLogInvalidResult`) ────────────

/// The message for a non-OK result (`verifyErrorMsg()`).
fn verify_error_msg(verify_result: VerifyResult) -> &'static str {
    match verify_result {
        VerifyResult::Ok => "",
        VerifyResult::Missing => "file missing",
        VerifyResult::ChecksumMismatch => "invalid checksum",
        VerifyResult::SizeInvalid => "invalid size",
        VerifyResult::OtherError => "invalid result",
    }
}

/// Log a non-OK result and return its contribution to the error count
/// (`verifyLogInvalidResult()`).
fn log_invalid_result(
    file_type: &str,
    verify_result: VerifyResult,
    process_id: u32,
    file_path_name: &str,
) -> crate_error::Result<u32> {
    // A missing WAL segment may have been expired legitimately, so it is a warning, not an error.
    if file_type == STORAGE_REPO_ARCHIVE && verify_result == VerifyResult::Missing {
        log_warn_pid(
            process_id,
            &format!("{} '{file_path_name}'", verify_error_msg(verify_result)),
        )?;
        return Ok(0);
    }

    log_info_pid(
        process_id,
        &format!("{} '{file_path_name}'", verify_error_msg(verify_result)),
    )?;
    Ok(1)
}

/// `LOG_WARN_PID_FMT`.
fn log_warn_pid(process_id: u32, message: &str) -> crate_error::Result<()> {
    crate_log::handler::process().log(
        crate_log::LogLevel::Warn,
        process_id,
        0,
        "command/verify/verify",
        "verifyLogInvalidResult",
        message,
    )
}

/// `LOG_INFO_PID_FMT`.
fn log_info_pid(process_id: u32, message: &str) -> crate_error::Result<()> {
    crate_log::handler::process().log(
        crate_log::LogLevel::Info,
        process_id,
        0,
        "command/verify/verify",
        "verifyLogInvalidResult",
        message,
    )
}

// ── Archive/backup listing helpers ───────────────────────────────────────────

/// List the backup labels on disk.
fn list_backup_labels(
    storage: &PosixStorage,
    backup_dir: &str,
) -> crate_error::Result<Vec<String>> {
    let mut labels = list_dirs(storage, backup_dir)?;
    labels.retain(|name| is_backup_label(name));
    labels.sort();
    Ok(labels)
}

/// List the archive ids on disk.
fn list_archive_ids(storage: &PosixStorage, archive_dir: &str) -> crate_error::Result<Vec<String>> {
    let mut ids = list_dirs(storage, archive_dir)?;
    ids.retain(|name| is_archive_id(name));
    ids.sort_by(|a, b| archive_id_compare(a, b));
    Ok(ids)
}

/// The newest backup label on disk not in `backup.info` (`verifySetBackupCheckArchive`).
fn current_backup_label(info_backup: &InfoBackup, backup_list: &[String]) -> Option<String> {
    let label = backup_list.last()?;
    if !info_backup.label_exists(&PgString::from_str(label)) {
        Some(label.clone())
    } else {
        None
    }
}

/// Check archive ids on disk are in the archive.info history (`verifySetBackupCheckArchive`).
fn verify_set_backup_check_archive(
    archive_id_list: &[String],
    pg_history: &InfoPg,
    job_error_total: &mut u32,
) -> crate_error::Result<()> {
    if archive_id_list.is_empty() {
        return Ok(());
    }

    let history: Vec<String> = (0..pg_history.data_total())
        .map(|idx| info_pg_archive_id(pg_history.data(idx as u32)).log_text())
        .collect();

    let missing: Vec<String> = archive_id_list
        .iter()
        .filter(|id| !history.contains(id))
        .cloned()
        .collect();

    if !missing.is_empty() {
        log_info(
            "command/verify/verify",
            "verifySetBackupCheckArchive",
            &format!(
                "archiveIds '{}' are not in the archive.info history list",
                missing.join(", ")
            ),
        )?;
        *job_error_total += 1;
    }

    Ok(())
}

/// List directory entry names under a repository-relative path.
fn list_dirs(storage: &PosixStorage, relative: &str) -> crate_error::Result<Vec<String>> {
    Ok(storage
        .info_list(relative, InfoLevel::Basic)?
        .into_iter()
        .filter(|entry| entry.file_type == FileType::Path)
        .filter_map(|entry| entry.name)
        .collect())
}

/// List regular file entry names under a repository-relative path.
fn list_files(storage: &PosixStorage, relative: &str) -> crate_error::Result<Vec<String>> {
    Ok(storage
        .info_list(relative, InfoLevel::Basic)?
        .into_iter()
        .filter(|entry| entry.file_type == FileType::File)
        .filter_map(|entry| entry.name)
        .collect())
}

/// The repository-relative path of a manifest file (`backupFileRepoPath()`).
fn backup_file_repo_path(
    backup_dir: &str,
    label: &str,
    file: &ManifestFile,
    compress_type: ManifestCompressType,
) -> String {
    if file.bundle_id != 0 {
        format!("{backup_dir}/{label}/bundle/{}", file.bundle_id)
    } else if file.block_incr_map_size != 0 {
        format!("{backup_dir}/{label}/{}.pgbi", file.name.log_text())
    } else {
        format!(
            "{backup_dir}/{label}/{}{}",
            file.name.log_text(),
            compress_ext(manifest_compress_to_io(compress_type))
        )
    }
}

// ── Label / WAL helpers ──────────────────────────────────────────────────────

/// Split a job key into `(resultId, fileType, filePathName)` (`verifyProcess()`).
///
/// The key is `<resultId>/<filePathName>` where `filePathName` is the repository-relative path
/// `backup/<stanza>/…` or `archive/<stanza>/…`. After removing the result id and the file type,
/// the stanza component is dropped so the rendered name is the path within the stanza — exactly
/// the name upstream builds from its `<REPO:BACKUP>`/`<REPO:ARCHIVE>` placeholders.
fn split_key(key: &str) -> (String, String, String) {
    let parts: Vec<&str> = key.split('/').collect();
    let result_id = parts.first().copied().unwrap_or_default().to_string();
    let file_type = parts.get(1).copied().unwrap_or_default().to_string();
    let file_path_name = parts
        .get(3..)
        .map(|rest| rest.join("/"))
        .unwrap_or_default();
    (result_id, file_type, file_path_name)
}

/// The WAL segment of an invalid file's path (its last component, first 24 chars).
fn last_wal_segment(file_path_name: &str) -> String {
    file_path_name
        .rsplit('/')
        .next()
        .map(|name| name[..WAL_SEGMENT_NAME_SIZE.min(name.len())].to_string())
        .unwrap_or_default()
}

/// A valid full/diff/incr backup label (`is_backup_label`).
fn is_backup_label(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() == 16 {
        return bytes[15] == b'F' && valid_label_datetime(&bytes[..15]);
    }

    bytes.len() == 33
        && bytes[16] == b'_'
        && matches!(bytes[32], b'D' | b'I')
        && valid_label_datetime(&bytes[..15])
        && valid_label_datetime(&bytes[17..32])
}

/// `YYYYMMDD-HHMMSS`.
fn valid_label_datetime(bytes: &[u8]) -> bool {
    bytes.len() == 15
        && bytes[8] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(idx, byte)| idx == 8 || byte.is_ascii_digit())
}

/// Is `name` an archive id like `11-2` (`REGEX_ARCHIVE_DIR_DB_VERSION`)?
fn is_archive_id(name: &str) -> bool {
    let Some((version, id)) = name.rsplit_once('-') else {
        return false;
    };

    if version.is_empty() || id.is_empty() {
        return false;
    }

    version.split('.').count() <= 2
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && id.bytes().all(|b| b.is_ascii_digit())
}

/// Compare two archive ids by version then id (`archiveIdComparator`).
fn archive_id_compare(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> (u64, u64) {
        let (version, id) = s.split_once('-').unwrap_or(("0", "0"));
        let mut version_parts = version.split('.');
        let major = version_parts
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        let minor = version_parts
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        (major * 10000 + minor, id.parse().unwrap_or(0))
    };
    parse(a).cmp(&parse(b))
}

/// Is `name` a WAL timeline directory (`^[0-F]{16}$`)?
fn is_wal_segment_dir(name: &str) -> bool {
    name.len() == 16
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Is `name` a WAL segment file (`^[0-F]{24}-[0-f]{40}(\.gz|\.bz2|\.lz4|\.zst)?$`)?
fn is_wal_segment_file(name: &str) -> bool {
    let base = strip_compress_ext(name);
    if base.len() != WAL_SEGMENT_NAME_SIZE + 1 + HASH_TYPE_SHA1_SIZE_HEX {
        return false;
    }

    let (segment, rest) = base.split_at(WAL_SEGMENT_NAME_SIZE);
    segment
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        && rest.starts_with('-')
        && rest[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The compression type of a file name from its extension.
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

/// Strip a compression extension from a file name.
fn strip_compress_ext(name: &str) -> &str {
    for ext in [".gz", ".bz2", ".lz4", ".zst"] {
        if let Some(stripped) = name.strip_suffix(ext) {
            return stripped;
        }
    }
    name
}

/// Compression extension including the dot (`compressExtStr`).
fn compress_ext(compress_type: CompressType) -> &'static str {
    compress_type.extension()
}

/// Convert a manifest compression type to the IO type.
fn manifest_compress_to_io(compress: ManifestCompressType) -> CompressType {
    match compress {
        ManifestCompressType::None => CompressType::None,
        ManifestCompressType::Gz => CompressType::Gz,
        ManifestCompressType::Bz2 => CompressType::Bz2,
        ManifestCompressType::Lz4 => CompressType::Lz4,
        ManifestCompressType::Zst => CompressType::Zst,
    }
}

/// Increment a WAL segment (`walSegmentNext()`).
fn wal_segment_next(wal_segment: &str, wal_segment_size: u32) -> String {
    let timeline = &wal_segment[..8];
    let mut major = u32::from_str_radix(&wal_segment[8..16], 16).expect("major hex");
    let mut minor = u32::from_str_radix(&wal_segment[16..24], 16).expect("minor hex");

    minor += 1;
    if wal_segment_size != 0 && minor > u32::MAX / wal_segment_size {
        major += 1;
        minor = 0;
    }

    format!("{timeline}{major:08X}{minor:08X}")
}

/// Decode a hex string into bytes.
fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|idx| u8::from_str_radix(&hex[idx * 2..idx * 2 + 2], 16).expect("hex"))
        .collect()
}

/// `cfgOptionStrNull(cfgOptPgVersionForce)`.
fn force_version() -> Option<String> {
    cfg_option_str_null(ConfigOption::PgVersionForce)
}
