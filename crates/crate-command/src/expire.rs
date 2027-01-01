//! PgBackRust port of pgBackRest `src/command/expire/expire.c`.
//!
//! # Scope
//! Expires a repository's backups against `--repo-retention-full`/`--repo-retention-diff` (count)
//! or `--repo-retention-full-type=time`, with `--oldest` to expire exactly the oldest full backup
//! and `--set` to expire one backup set and its dependents regardless of retention. Backup rows
//! are removed from `backup.info` (and their manifests from disk) from newest to oldest so an
//! aborted run leaves a usable repository, then the non-current backup directories are removed.
//! `--dry-run` reports what would be removed and `--repo` limits the run to one repository.
//!
//! The command runs per repository: an error in one repository is logged with its error code and
//! the run continues, ending in a `command` error naming the number of repositories that failed.
//!
//! # Parity
//! - `cmdExpire` — `expire.c:1404`: stop-file test, repository loop, `--set`/`--oldest`, per-repo
//!   try/catch and the final error count.
//! - `expireBackup` / `expireAdhocBackup` / `expireFullBackup` / `expireDiffBackup` /
//!   `expireTimeBasedBackup` — `expire.c:47-422`.
//! - `expireChecksumErrorCheck` — `expire.c:101-137`: the oldest retained backup must not carry
//!   invalid page checksums (`--checksum-page-error`).
//! - `removeExpiredBackup` — `expire.c:938`: remove the backup directories that are no longer in
//!   `backup.info`, protecting a resumable/in-progress latest backup unless it is an adhoc
//!   dependent whose ancestor is gone from `backup.info`.
//! - `removeExpiredArchive` / `expireArchiveId` — `expire.c:444-933`: remove the WAL segments and
//!   whole archive ids no retained backup references, honouring `--repo-retention-archive`,
//!   `--repo-retention-archive-type` and `--archive-expire-before`, and remove the timeline history
//!   files at or before the oldest retained backup.
//! - `removeExpiredHistory` — `expire.c:1024`: trim the backup-history manifests and year
//!   directories that `--repo-retention-history` no longer keeps.
//! - `expireBackupCipher` / `expireArchiveCipher` — `expire.c:1139-1401`: drop the backup-set and
//!   archive keys no retained backup, history manifest or WAL history file needs, and rotate the
//!   archive key when `--repo-cipher-rotate` has elapsed.

use std::time::{SystemTime, UNIX_EPOCH};

use crate_config::config::{
    CfgValue, ConfigSource, cfg_option_bool, cfg_option_group_idx_default,
    cfg_option_group_idx_total, cfg_option_group_name, cfg_option_idx_name, cfg_option_idx_seq,
    cfg_option_idx_set, cfg_option_idx_source, cfg_option_idx_str, cfg_option_idx_str_id,
    cfg_option_idx_test, cfg_option_idx_uint, cfg_option_idx_uint64, cfg_option_str,
    cfg_option_test,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_format::{
    CIPHER_BLOCK_FORMAT_HEADER_SIZE_MAX, CIPHER_SPEC_MAP_ID_DEFAULT, REPOSITORY_FORMAT_6,
    cipher_block_format_key_id, cipher_spec_map_find,
};
use crate_info::info_archive::{
    InfoArchive, info_archive_cipher_rotate, info_archive_load_file, info_archive_save_file,
};
use crate_info::info_backup::{
    InfoBackup, InfoBackupData, info_backup_cipher_spec_manifest, info_backup_load_file,
    info_backup_save_file,
};
use crate_info::info_pg::info_pg_archive_id;
use crate_info::manifest::manifest_load_file_cipher;
use crate_log::{log_detail, log_error, log_info, log_warn};
use crate_types::String as PgString;

use crate::check::common::{check_stanza_info_format, repo_cipher};
use crate::stanza::cipher_spec_gen;

/// `[repo-retention-full-type]` value `time` (`config.yaml` allow-list order; `count` is 0).
const RETENTION_FULL_TYPE_TIME: u32 = 1;

/// `[repo-retention-archive-type]` value `full` (string-id 0; `diff` is 1, `incr` is 2).
const BACKUP_TYPE_FULL_ID: u64 = 0;

/// `[repo-retention-incr-type]` value `diff` (string-id 1; `full` is 0).
const REPO_RETENTION_INCR_TYPE_DIFF_ID: u64 = 1;

/// Seconds in a day, matching `SEC_PER_DAY`.
const SEC_PER_DAY: u64 = 86_400;

/// The `backup` repository directory, matching `STORAGE_REPO_BACKUP`.
const BACKUP_PATH: &str = "backup";
/// The manifest file name, matching `BACKUP_MANIFEST_FILE`.
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";
/// The informational `latest` link, matching `BACKUP_LINK_LATEST`.
const BACKUP_LINK_LATEST: &str = "latest";
/// The backup-history directory under `backup/<stanza>`, matching `BACKUP_PATH_HISTORY`.
const BACKUP_HISTORY_PATH: &str = "backup.history";
/// The archive directory, matching `STORAGE_REPO_ARCHIVE`.
const ARCHIVE_PATH: &str = "archive";
/// Length of a `[0-9]{8}-[0-9]{6}` date/time, matching `DATE_TIME_LEN`.
const DATE_TIME_LEN: usize = 15;
/// A newer archive key must exist for this long before older keys are removed
/// (`EXPIRE_ARCHIVE_KEY_GRACE`, `expire.c:1253`).
const EXPIRE_ARCHIVE_KEY_GRACE: i64 = 30 * SEC_PER_DAY as i64;
/// Milliseconds per second, matching `MSEC_PER_SEC`.
const MSEC_PER_SEC: u64 = 1000;

fn s(value: &str) -> PgString {
    PgString::from_bytes(value.as_bytes())
}

// ── Backup label matching (`backupRegExpP`, `src/command/backup/common.c:78-135`) ────────────────

/// Is `[0-9]{8}-[0-9]{6}` present at `pos`? `DATE_TIME_REGEX`.
fn date_time_at(bytes: &[u8], pos: usize) -> bool {
    if bytes.len() < pos + 15 {
        return false;
    }
    bytes[pos..pos + 8].iter().all(u8::is_ascii_digit)
        && bytes[pos + 8] == b'-'
        && bytes[pos + 9..pos + 15].iter().all(u8::is_ascii_digit)
}

/// Match a backup label against `backupRegExpP()` with the requested types.
///
/// The expression is always `^<datetime>F` optionally followed by `_<datetime>(D|I)`, so the
/// label is matched structurally instead of through the project's regular-expression engine, which
/// does not implement grouping or alternation.
fn backup_label_matches(label: &str, full: bool, diff: bool, incr: bool) -> bool {
    let b = label.as_bytes();
    if !date_time_at(b, 0) || b.get(15) != Some(&b'F') {
        return false;
    }

    // No diff/incr requested: the full label ends here.
    if !diff && !incr {
        return full && b.len() == 16;
    }

    // A bare full label is valid only when full is requested.
    if b.len() == 16 {
        return full;
    }

    if b.get(16) != Some(&b'_') || !date_time_at(b, 17) {
        return false;
    }
    let type_byte = match b.get(32) {
        Some(c) => *c,
        None => return false,
    };
    let type_ok = (diff && type_byte == b'D') || (incr && type_byte == b'I');
    type_ok && b.len() == 33
}

/// Format a full backup label at `timestamp`, mirroring `backupLabelFormat(backupTypeFull, NULL, ts)`.
fn backup_label_full(timestamp: i64) -> std::string::String {
    // `backupLabelFormat()` (`common.c:62`) formats the UTC `time_t` through `localtime_r()`, so the
    // label is local wall-clock time. The log layer's zone provider supplies the offset, DST included.
    let dt = crate_log::time::local_date_time(timestamp * 1000);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}F",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

/// Is `byte` in the `[0-F]` class pgBackRest uses for WAL segment names?
fn is_wal_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)
}

/// `^[0-F]{16}$` (`WAL_SEGMENT_DIR_REGEXP`).
fn matches_wal_major(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 16 && bytes.iter().all(|byte| is_wal_hex(*byte))
}

/// `^[0-F]{24}.*$`, the per-segment file pattern under a major WAL path.
fn matches_wal_file(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 24 && bytes[..24].iter().all(|byte| is_wal_hex(*byte))
}

/// `^[0-F]{24}$` (`WAL_SEGMENT_REGEXP`), an exact WAL segment name.
fn matches_wal_segment(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 24 && bytes.iter().all(|byte| is_wal_hex(*byte))
}

/// `^[0-F]{8}.history$` (`WAL_TIMELINE_HISTORY_REGEXP`), a timeline history file.
fn matches_timeline_history(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 16
        && bytes[..8].iter().all(|byte| is_wal_hex(*byte))
        && &bytes[9..] == b"history"
}

/// `^2[0-9]{3}$`, a backup-history year directory.
fn matches_history_year(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 4 && bytes[0] == b'2' && bytes[1..].iter().all(u8::is_ascii_digit)
}

/// `<backupRegExp>\.manifest\.gz$`, a backup-history manifest file.
fn matches_history_manifest(name: &str) -> bool {
    name.strip_suffix(".manifest.gz")
        .is_some_and(|base| backup_label_matches(base, true, true, true))
}

/// `^[0-9]+(\.[0-9]+)*-[0-9]+$` (`REGEX_ARCHIVE_DIR_DB_VERSION`), an archive id directory.
fn matches_archive_dir(name: &str) -> bool {
    let Some((version, id)) = name.rsplit_once('-') else {
        return false;
    };
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    !version.is_empty()
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The database id encoded after the dash in an archive id (`archiveIdComparator`).
fn archive_id_number(name: &str) -> i64 {
    name.rsplit_once('-')
        .and_then(|(_version, id)| id.parse::<i64>().ok())
        .unwrap_or(0)
}

/// The names in `dir` whose file name satisfies `predicate`, optionally sorted descending.
fn list_names(dir: &str, predicate: fn(&str) -> bool, desc: bool) -> Vec<std::string::String> {
    let mut names: Vec<std::string::String> = std::fs::read_dir(dir)
        .map(|iter| {
            iter.flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| predicate(name))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    if desc {
        names.reverse();
    }
    names
}

// ── Repository paths and info file ───────────────────────────────────────────────────────────────

fn backup_dir(repo_idx: usize) -> String {
    format!(
        "{}/{BACKUP_PATH}/{}",
        cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        cfg_option_str(ConfigOption::Stanza)
    )
}

fn info_backup_file(repo_idx: usize) -> String {
    format!("{}/backup.info", backup_dir(repo_idx))
}

/// The repository archive directory for the stanza (`STORAGE_REPO_ARCHIVE`).
fn archive_dir(repo_idx: usize) -> String {
    format!(
        "{}/{ARCHIVE_PATH}/{}",
        cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        cfg_option_str(ConfigOption::Stanza)
    )
}

fn info_archive_file(repo_idx: usize) -> String {
    format!("{}/archive.info", archive_dir(repo_idx))
}

/// The backup-history directory: `backup/<stanza>/backup.history`.
fn backup_history_dir(repo_idx: usize) -> String {
    format!("{}/{BACKUP_HISTORY_PATH}", backup_dir(repo_idx))
}

/// The archive path relative to the repository root, used as a key in the removal lists:
/// `archive/<stanza>/<id>`.
fn archive_rel_path(archive_id: &str) -> String {
    format!(
        "{ARCHIVE_PATH}/{}/{archive_id}",
        cfg_option_str(ConfigOption::Stanza)
    )
}

/// The backup-history path relative to the repository root: `backup/<stanza>/backup.history/...`.
fn history_rel_path(rest: &str) -> String {
    format!(
        "{BACKUP_PATH}/{}/{BACKUP_HISTORY_PATH}/{rest}",
        cfg_option_str(ConfigOption::Stanza)
    )
}

/// Load `archive.info` for a repository (`infoArchiveRepoIdx`).
///
/// # Errors
/// The `file-missing`/crypto errors the info reader raises.
fn info_archive_repo_idx(repo_idx: usize) -> Result<InfoArchive> {
    let (_cipher_type, pass) = repo_cipher(repo_idx);
    let cipher_pass: Option<Vec<u8>> = pass.map(std::string::String::into_bytes);
    info_archive_load_file(&info_archive_file(repo_idx), cipher_pass.as_deref())
}

/// The repository cipher spec, using the display string because `crate-config` stores a string-id
/// option as its allow-list position rather than the real StringId.
fn repo_cipher_spec(repo_idx: usize) -> CipherSpec {
    let display = if cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
        crate_config::config::cfg_option_idx_display(ConfigOption::RepoCipherType, repo_idx)
    } else {
        std::string::String::new()
    };

    match display.as_str() {
        "aes-256-cbc" => {
            let pass = crate_config::config::cfg_option_idx_str_null(
                ConfigOption::RepoCipherPass,
                repo_idx,
            )
            .unwrap_or_default();
            CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, pass.as_bytes())
                .unwrap_or_else(|_| CipherSpec::none())
        }
        _ => CipherSpec::none(),
    }
}

/// Load `backup.info` for a repository and reconstruct it, dropping any backup whose manifest is
/// missing and its dependents (`infoBackupRepoIdxP(..., .reconstruct = true)`).
///
/// # Errors
/// The `file-missing`/crypto errors the info reader raises.
fn info_backup_repo_idx(repo_idx: usize) -> Result<InfoBackup> {
    let (_cipher_type, pass) = repo_cipher(repo_idx);
    let cipher_pass: Option<Vec<u8>> = pass.map(std::string::String::into_bytes);
    let mut info = info_backup_load_file(&info_backup_file(repo_idx), cipher_pass.as_deref())?;

    info_backup_reconstruct(&mut info, repo_idx);
    Ok(info)
}

/// Drop the backups whose manifests are missing, together with their dependents.
fn info_backup_reconstruct(info: &mut InfoBackup, repo_idx: usize) {
    let dir = backup_dir(repo_idx);
    loop {
        let mut removed = false;

        for idx in 0..info.backup_data_total() {
            let label = info.backup_data(idx as u32).backup_label.dup();
            let manifest = format!("{dir}/{}/{BACKUP_MANIFEST_FILE}", label.log_text());
            if std::path::Path::new(&manifest).exists() {
                continue;
            }

            let deps = info.data_dependent_list(&label);
            let dep_labels: Vec<PgString> = (0..deps.size()).map(|i| deps.get(i).dup()).collect();
            for dep in &dep_labels {
                info.delete_backup(dep);
            }
            removed = true;
            break;
        }

        if !removed {
            break;
        }
    }
}

/// Save `backup.info` for a repository through the standard info writer
/// (`infoBackupRepoIdxSave`).
///
/// # Errors
/// Any crypto or file-write error from the info writer.
fn info_backup_repo_idx_save(info: &mut InfoBackup, repo_idx: usize) -> Result<()> {
    let cipher = repo_cipher_spec(repo_idx);
    info_backup_save_file(info, &info_backup_file(repo_idx), &cipher)
}

/// Point the `latest` link at `label`, removing any existing entry (`backupLinkLatest`).
fn backup_link_latest(label: &str, repo_idx: usize) {
    let latest = format!("{}/{BACKUP_LINK_LATEST}", backup_dir(repo_idx));
    let _ = std::fs::remove_file(&latest);
    let _ = std::fs::remove_dir_all(&latest);
    let _ = std::os::unix::fs::symlink(label, &latest);
}

// ── Label selection helpers ──────────────────────────────────────────────────────────────────────

/// The labels in `backup.info` that match the requested types, sorted ascending or descending.
fn label_list(
    info: &InfoBackup,
    full: bool,
    diff: bool,
    incr: bool,
    desc: bool,
) -> Vec<std::string::String> {
    let mut labels: Vec<std::string::String> = (0..info.backup_data_total())
        .map(|idx| info.backup_data(idx as u32).backup_label.log_text())
        .filter(|label| backup_label_matches(label, full, diff, incr))
        .collect();
    labels.sort();
    if desc {
        labels.reverse();
    }
    labels
}

fn backup_data_by_label<'a>(
    info: &'a InfoBackup,
    label: &str,
) -> Option<&'a crate_info::info_backup::InfoBackupData> {
    info.backups
        .iter()
        .find(|data| data.backup_label.log_text() == label)
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn repo_name(repo_idx: usize) -> std::string::String {
    cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx)
}

// ── Expiration core ──────────────────────────────────────────────────────────────────────────────

/// Expire a backup and all its dependents from `backup.info` and from disk, newest to oldest.
///
/// Returns the labels that were expired, sorted oldest to newest. The manifests are removed first
/// so an aborted run leaves a repository whose remaining backups are still usable
/// (`expireBackup`, `expire.c:48-83`).
fn expire_backup(
    info: &mut InfoBackup,
    label: &str,
    repo_idx: usize,
    dry_run: bool,
) -> Vec<std::string::String> {
    let deps = info.data_dependent_list(&s(label));
    let mut list: Vec<std::string::String> =
        (0..deps.size()).map(|i| deps.get(i).log_text()).collect();
    list.sort();
    list.reverse();

    let dir = backup_dir(repo_idx);
    let mut result = Vec::with_capacity(list.len());

    for remove_label in &list {
        if !dry_run {
            let _ = std::fs::remove_file(format!("{dir}/{remove_label}/{BACKUP_MANIFEST_FILE}"));
            let _ =
                std::fs::remove_file(format!("{dir}/{remove_label}/{BACKUP_MANIFEST_FILE}.copy"));
        }

        info.delete_backup(&s(remove_label));
        result.push(remove_label.clone());
    }

    result.sort();
    result
}

/// Check the backup for page checksum errors, throwing or warning per `error`
/// (`expireChecksumErrorCheck`, `expire.c:85-110`).
fn expire_checksum_error_check(
    info: &InfoBackup,
    label: &str,
    repo_idx: usize,
    error: bool,
) -> Result<()> {
    if info.backup_data_total() == 0 {
        return Ok(());
    }
    let Some(data) = backup_data_by_label(info, label) else {
        return Ok(());
    };
    if data.backup_error != Some(true) {
        return Ok(());
    }

    let message = format!(
        "oldest retained backup {label} contains invalid page checksum(s)\n\
HINT: use info --set command to get details about errors in the backup."
    );

    if error {
        Err(Error::throw(error_type("checksum"), message))
    } else {
        let _ = log_warn(
            "command/expire",
            "expireChecksumErrorCheck",
            &format!("{}: {message}", repo_name(repo_idx)),
        );
        Ok(())
    }
}

/// Log the expired backup set, prepending `set ` when dependents were removed too.
fn log_expired(kind: &str, repo_idx: usize, expired: &[std::string::String]) {
    let _ = log_info(
        "command/expire",
        "cmdExpire",
        &format!(
            "{}: expire {kind} backup {}{}",
            repo_name(repo_idx),
            if expired.len() > 1 { "set " } else { "" },
            expired.join(", ")
        ),
    );
}

/// Expire a selected backup and its dependents regardless of retention (`expireAdhocBackup`).
fn expire_adhoc_backup(
    info: &mut InfoBackup,
    label: &str,
    repo_idx: usize,
    dry_run: bool,
) -> Result<u32> {
    let full_list = label_list(info, true, false, false, true);

    if full_list.first().map(std::string::String::as_str) == Some(label) {
        let same_pg_id = full_list.len() > 1
            && backup_data_by_label(info, label).map(|d| d.backup_pg_id)
                == backup_data_by_label(info, &full_list[1]).map(|d| d.backup_pg_id);
        if full_list.len() == 1 || !same_pg_id {
            return Err(Error::throw(
                error_type("backup-set-invalid"),
                format!(
                    "full backup {label} cannot be expired until another full backup has been created on this repo"
                ),
            ));
        }
    }

    let latest_backup = info
        .backup_data(info.backup_data_total() as u32 - 1)
        .backup_label
        .log_text();

    let expired = expire_backup(info, label, repo_idx, dry_run);
    let result = expired.len() as u32;

    if !info.label_exists(&s(&latest_backup)) {
        let _ = log_warn(
            "command/expire",
            "expireAdhocBackup",
            &format!(
                "{}: expiring latest backup {latest_backup} - the ability to perform point-in-time-recovery (PITR) may be affected\n\
HINT: non-default settings for '{}'/'{}' (even in prior expires) can cause gaps in the WAL.",
                repo_name(repo_idx),
                cfg_option_idx_name(ConfigOption::RepoRetentionArchive, repo_idx),
                cfg_option_idx_name(ConfigOption::RepoRetentionArchiveType, repo_idx),
            ),
        );

        if !dry_run {
            if info.backup_data_total() > 0 {
                let newest = info
                    .backup_data(info.backup_data_total() as u32 - 1)
                    .backup_label
                    .log_text();
                backup_link_latest(&newest, repo_idx);
            } else {
                let _ =
                    std::fs::remove_file(format!("{}/{BACKUP_LINK_LATEST}", backup_dir(repo_idx)));
            }
        }
    }

    log_expired("adhoc", repo_idx, &expired);
    Ok(result)
}

/// Expire full backups beyond `--repo-retention-full` (`expireFullBackup`).
fn expire_full_backup(info: &mut InfoBackup, repo_idx: usize, dry_run: bool) -> Result<u32> {
    let retention = if cfg_option_idx_test(ConfigOption::RepoRetentionFull, repo_idx) {
        cfg_option_idx_uint(ConfigOption::RepoRetentionFull, repo_idx)
    } else {
        0
    };
    if retention == 0 {
        return Ok(0);
    }

    let current = label_list(info, true, false, false, false);
    if current.len() <= retention as usize {
        return Ok(0);
    }

    if cfg_option_bool(ConfigOption::ChecksumPageError) {
        let oldest_retained = &current[current.len() - retention as usize];
        expire_checksum_error_check(info, oldest_retained, repo_idx, true)?;
    }

    let expire_count = current.len() - retention as usize;
    let mut result = 0;
    for label in current.iter().take(expire_count) {
        let expired = expire_backup(info, label, repo_idx, dry_run);
        result += expired.len() as u32;
        log_expired("full", repo_idx, &expired);
    }
    Ok(result)
}

/// Expire differential backups beyond `--repo-retention-diff` (`expireDiffBackup`).
///
/// Full backups count as differential for this decision, so they are skipped rather than expired.
fn expire_diff_backup(info: &mut InfoBackup, repo_idx: usize, dry_run: bool) -> Result<u32> {
    let retention = if cfg_option_idx_test(ConfigOption::RepoRetentionDiff, repo_idx) {
        cfg_option_idx_uint(ConfigOption::RepoRetentionDiff, repo_idx)
    } else {
        0
    };
    if retention == 0 {
        return Ok(0);
    }

    let current = label_list(info, true, true, false, false);
    if current.len() <= retention as usize {
        return Ok(0);
    }

    let expire_count = current.len() - retention as usize;
    let mut result = 0;
    for label in current.iter().take(expire_count) {
        // A full backup only counts toward differential retention; it is not expired by it.
        if backup_label_matches(label, true, false, false) {
            continue;
        }
        let expired = expire_backup(info, label, repo_idx, dry_run);
        result += expired.len() as u32;
        log_expired("diff", repo_idx, &expired);
    }
    Ok(result)
}

/// Expire incremental backups beyond `--repo-retention-incr` (`expireIncrBackup`).
///
/// Counts the retained full backups (plus differentials when `--repo-retention-incr-type=diff`,
/// where fulls count as differentials) and expires every incremental older than the cutoff label,
/// leaving the full or differential they depend on in place. It runs after full and differential
/// retention so already-expired backups are not counted, and is skipped under `--set` by the
/// caller.
fn expire_incr_backup(info: &mut InfoBackup, repo_idx: usize, dry_run: bool) -> Result<u32> {
    let retention = if cfg_option_idx_test(ConfigOption::RepoRetentionIncr, repo_idx) {
        cfg_option_idx_uint(ConfigOption::RepoRetentionIncr, repo_idx)
    } else {
        0
    };
    if retention == 0 {
        return Ok(0);
    }

    // Full backups count for retention; differentials too when -incr-type=diff.
    let retention_list = label_list(
        info,
        true,
        cfg_option_idx_str_id(ConfigOption::RepoRetentionIncrType, repo_idx)
            == REPO_RETENTION_INCR_TYPE_DIFF_ID,
        false,
        false,
    );
    if retention_list.len() <= retention as usize {
        return Ok(0);
    }

    // The oldest backup retained; incrementals older than it are expired.
    let retention_label = &retention_list[retention_list.len() - retention as usize];
    let current_list = label_list(info, false, false, true, false);

    let mut result = 0;
    for label in &current_list {
        // Skip if retained or already expired as a dependent of a prior incremental.
        if label.as_str() > retention_label.as_str() || !info.label_exists(&s(label)) {
            continue;
        }

        let expired = expire_backup(info, label, repo_idx, dry_run);
        result += expired.len() as u32;
        log_expired("incr", repo_idx, &expired);
    }
    Ok(result)
}

/// Expire backups older than `min_timestamp` (`expireTimeBasedBackup`).
fn expire_time_based_backup(
    info: &mut InfoBackup,
    min_timestamp: i64,
    repo_idx: usize,
    dry_run: bool,
) -> Result<u32> {
    let current = label_list(info, true, false, false, false);
    if current.is_empty() {
        return Ok(0);
    }

    // Walk from the newest full backup down to the first one older than the retention period; that
    // backup and everything newer is kept.
    let mut retention_met: Option<std::string::String> = None;
    for label in current.iter().rev() {
        if let Some(data) = backup_data_by_label(info, label)
            && data.backup_timestamp_stop < min_timestamp
        {
            retention_met = Some(label.clone());
            break;
        }
    }

    let Some(retention_met) = retention_met else {
        return Ok(0);
    };

    if cfg_option_bool(ConfigOption::ChecksumPageError) {
        expire_checksum_error_check(info, &retention_met, repo_idx, true)?;
    }

    let mut result = 0;
    let mut num_full_expired = 0usize;
    while info.backup_data(0).backup_label.log_text() != retention_met {
        let oldest = info.backup_data(0).backup_label.log_text();
        let expired = expire_backup(info, &oldest, repo_idx, dry_run);
        result += expired.len() as u32;
        num_full_expired += 1;
        log_expired("time-based", repo_idx, &expired);
    }

    // Default archive retention from the number of full backups retained when the type is full and
    // the option is not set (`expire.c:408-415`).
    if cfg_option_idx_str_id(ConfigOption::RepoRetentionArchiveType, repo_idx) == 0
        && !cfg_option_idx_test(ConfigOption::RepoRetentionArchive, repo_idx)
    {
        cfg_option_idx_set(
            ConfigOption::RepoRetentionArchive,
            repo_idx,
            ConfigSource::Default,
            Some(CfgValue::Int((current.len() - num_full_expired) as i64)),
        );
    }

    Ok(result)
}

/// Remove the backup directories on disk that are no longer in `backup.info`
/// (`removeExpiredBackup`, `expire.c:938-1018`).
///
/// # Errors
/// Any error from loading the resumable backup's manifest during the adhoc-dependent refinement.
fn remove_expired_backup(
    info: &InfoBackup,
    adhoc_label: Option<&str>,
    repo_idx: usize,
    dry_run: bool,
) -> Result<()> {
    // Current backups, newest to oldest; these are never removed.
    let current: Vec<std::string::String> = {
        let mut labels: Vec<std::string::String> = (0..info.backup_data_total())
            .map(|idx| info.backup_data(idx as u32).backup_label.log_text())
            .collect();
        labels.sort();
        labels.reverse();
        labels
    };

    // Backups on disk, newest to oldest.
    let mut backup_list: Vec<std::string::String> = std::fs::read_dir(backup_dir(repo_idx))
        .map(|iter| {
            iter.flatten()
                .filter(|entry| {
                    entry
                        .file_type()
                        .map(|file_type| file_type.is_dir())
                        .unwrap_or(false)
                })
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| backup_label_matches(name, true, true, true))
                .collect()
        })
        .unwrap_or_default();
    backup_list.sort();
    backup_list.reverse();

    // Protect the latest backup when it is resumable or in progress (has a `backup.manifest.copy`
    // but no `backup.manifest`): removing it could corrupt an in-progress backup on another host.
    let mut backup_idx = 0usize;
    if let Some(latest) = backup_list.first() {
        let dir = backup_dir(repo_idx);
        let manifest = format!("{dir}/{latest}/{BACKUP_MANIFEST_FILE}");
        let manifest_copy = format!("{manifest}.copy");
        if !std::path::Path::new(&manifest).exists()
            && std::path::Path::new(&manifest_copy).exists()
        {
            // Protect the resumable/in-progress backup by default.
            backup_idx = 1;

            // During adhoc expiration the resumable backup may be a dependent of the label being
            // expired, in which case it should be removed along with it -- but only when its
            // ancestor no longer exists in `backup.info` (`expire.c:981-992`).
            if let Some(adhoc) = adhoc_label
                && latest.starts_with(&adhoc[..adhoc.len().min(16)])
            {
                let cipher = info_backup_cipher_spec_manifest(info, latest)?;
                let manifest_resume = manifest_load_file_cipher(&manifest, &cipher)?;
                let prior = manifest_resume
                    .data
                    .backup_label_prior
                    .as_ref()
                    .map(crate_types::String::log_text);

                // If the ancestor of the resumable backup no longer exists in `backup.info` then it
                // can be removed.
                if prior.is_none_or(|prior| !info.label_exists(&s(&prior))) {
                    backup_idx = 0;
                }
            }
        }
    }

    let dir = backup_dir(repo_idx);
    for label in backup_list.iter().skip(backup_idx) {
        if current.iter().any(|current_label| current_label == label) {
            continue;
        }

        let _ = log_info(
            "command/expire",
            "removeExpiredBackup",
            &format!("{}: remove expired backup {label}", repo_name(repo_idx)),
        );

        if !dry_run {
            let _ = std::fs::remove_dir_all(format!("{dir}/{label}"));
        }
    }

    Ok(())
}

// ── Archive retention ────────────────────────────────────────────────────────────────────────────

/// A single open or closed archive range to preserve (`ArchiveRange`).
#[derive(Clone)]
struct ArchiveRange {
    start: std::string::String,
    stop: Option<std::string::String>,
}

/// Accumulator for the archive paths removed in one call (`ArchiveExpired`).
struct ArchiveExpired {
    total: u64,
    start: Option<std::string::String>,
    stop: Option<std::string::String>,
}

/// Log and reset the accumulated archive range (`logExpire`, `expire.c:427`).
fn log_expire(archive_expire: &mut ArchiveExpired, archive_id: &str, repo_idx: usize) {
    if archive_expire.start.is_some() {
        let _ = log_info(
            "command/expire",
            "expireArchiveId",
            &format!(
                "{}: {} remove archive, start = {}, stop = {}",
                repo_name(repo_idx),
                archive_id,
                archive_expire.start.as_deref().unwrap_or_default(),
                archive_expire.stop.as_deref().unwrap_or_default(),
            ),
        );
        archive_expire.start = None;
    }
}

/// Expire WAL for one archive id, removing everything not covered by `archive_range_list`
/// (`expireArchiveId`, `expire.c:444`).
///
/// `archive_expire_max` is the archive start of the retained backup; a major path at or below it is
/// scanned for individual files. It is `None` only for `--archive-expire-before` with no backup, in
/// which case every kept major path is scanned.
fn expire_archive_id(
    archive_id: &str,
    archive_range_list: &[ArchiveRange],
    archive_expire_max: Option<&str>,
    repo_idx: usize,
    dry_run: bool,
) {
    let mut archive_expire = ArchiveExpired {
        total: 0,
        start: None,
        stop: None,
    };

    let archive_path = format!("{}/{}", archive_dir(repo_idx), archive_id);
    let wal_path_list = list_names(&archive_path, matches_wal_major, false);

    for wal_path in &wal_path_list {
        let mut remove_archive = true;

        for archive_range in archive_range_list {
            let start = &archive_range.start[..16];
            let stop = archive_range.stop.as_deref().map(|stop| &stop[..16]);
            if wal_path.as_str() >= start && stop.is_none_or(|stop| wal_path.as_str() <= stop) {
                remove_archive = false;
                break;
            }
        }

        if remove_archive {
            if !dry_run {
                let _ = std::fs::remove_dir_all(format!("{archive_path}/{wal_path}"));
            }

            let _ = log_detail(
                "command/expire",
                "expireArchiveId",
                &format!(
                    "{}: {} remove archive path {}",
                    repo_name(repo_idx),
                    archive_id,
                    wal_path
                ),
            );

            archive_expire.total += 1;
            archive_expire.stop = Some(wal_path.clone());
            if archive_expire.start.is_none() {
                archive_expire.start = Some(wal_path.clone());
            }
        } else if archive_expire_max.is_none_or(|max| wal_path.as_str() <= &max[..16]) {
            let major_path = format!("{archive_path}/{wal_path}");
            let wal_sub_path_list = list_names(&major_path, matches_wal_file, false);

            for wal_sub_path in &wal_sub_path_list {
                let sub = &wal_sub_path[..24];
                let mut remove_sub = true;

                for archive_range in archive_range_list {
                    if sub >= archive_range.start.as_str()
                        && archive_range.stop.as_deref().is_none_or(|stop| sub <= stop)
                    {
                        remove_sub = false;
                        break;
                    }
                }

                if remove_sub {
                    if !dry_run {
                        let _ = std::fs::remove_file(format!("{major_path}/{wal_sub_path}"));
                    }

                    archive_expire.total += 1;
                    archive_expire.stop = Some(sub.to_string());
                    if archive_expire.start.is_none() {
                        archive_expire.start = Some(sub.to_string());
                    }
                } else {
                    log_expire(&mut archive_expire, archive_id, repo_idx);
                }
            }
        }
    }

    if archive_expire.total == 0 {
        let _ = log_info(
            "command/expire",
            "expireArchiveId",
            &format!(
                "{}: {} no archive to remove",
                repo_name(repo_idx),
                archive_id
            ),
        );
    } else {
        log_expire(&mut archive_expire, archive_id, repo_idx);
    }
}

/// Process archive retention; returns `true` when all retained WAL is newer than the oldest retained
/// backup (`removeExpiredArchive`, `expire.c:581`).
///
/// The removed archive paths (or that would be removed in a dry run) are appended to
/// `archive_remove_list` so the cipher expiration can skip them.
///
/// # Errors
/// `format` when `archive.info` and `backup.info` history lists disagree, plus any info load error.
fn remove_expired_archive(
    info: &InfoBackup,
    time_based_full: bool,
    archive_remove_list: &mut Vec<std::string::String>,
    repo_idx: usize,
    dry_run: bool,
) -> Result<bool> {
    // `repo-retention-archive-type` defaults to `full` (id 0).
    let archive_retention_type =
        cfg_option_idx_str_id(ConfigOption::RepoRetentionArchiveType, repo_idx);
    let archive_retention = if cfg_option_idx_test(ConfigOption::RepoRetentionArchive, repo_idx) {
        cfg_option_idx_uint(ConfigOption::RepoRetentionArchive, repo_idx) as usize
    } else {
        0
    };

    if archive_retention == 0 {
        if !time_based_full {
            let _ = log_info(
                "command/expire",
                "removeExpiredArchive",
                &format!(
                    "option '{}' is not set - archive logs will not be expired",
                    cfg_option_idx_name(ConfigOption::RepoRetentionArchive, repo_idx)
                ),
            );
        } else {
            let _ = log_info(
                "command/expire",
                "removeExpiredArchive",
                &format!(
                    "{}: time-based archive retention not met - archive logs will not be expired",
                    repo_name(repo_idx)
                ),
            );
        }
        return Ok(false);
    }

    let global = match archive_retention_type {
        0 => label_list(info, true, false, false, true),
        1 => label_list(info, true, true, false, true),
        _ => label_list(info, true, true, true, true),
    };

    let wal_expire_before = if cfg_option_test(ConfigOption::ArchiveExpireBefore) {
        Some(cfg_option_str(ConfigOption::ArchiveExpireBefore))
    } else {
        None
    };

    let mut result = false;
    if wal_expire_before.is_some() || (!global.is_empty() && archive_retention <= global.len()) {
        result = wal_expire_before.is_none();

        let info_archive = info_archive_repo_idx(repo_idx)?;

        // Cross-check the archive history against the backup history, oldest entry first.
        for (info_pg_idx, archive) in info_archive.info_pg.history.iter().enumerate() {
            let Some(backup) = info.info_pg.history.get(info_pg_idx) else {
                return Err(Error::throw(
                    error_type("format"),
                    "archive expiration cannot continue - archive and backup history lists do not match",
                ));
            };
            if archive.id != backup.id
                || archive.system_id != backup.system_id
                || archive.version != backup.version
            {
                return Err(Error::throw(
                    error_type("format"),
                    "archive expiration cannot continue - archive and backup history lists do not match",
                ));
            }
        }

        // The newest backups whose archives are retained.
        let retention_size = archive_retention.min(global.len());
        let global_archive_retention: Vec<std::string::String> = global[..retention_size].to_vec();

        let archive_root = archive_dir(repo_idx);
        let mut list_archive_disk = list_names(&archive_root, matches_archive_dir, false);
        list_archive_disk.sort_by_key(|name| archive_id_number(name));

        // Archive info history from oldest to newest.
        for archive_pg in info_archive.info_pg.history.iter().rev() {
            let archive_id = info_pg_archive_id(archive_pg).log_text();
            let archive_pg_id = archive_pg.id;
            let mut local_backup_retention: Vec<std::string::String> = Vec::new();

            for archive_dir_name in &list_archive_disk {
                if archive_id != *archive_dir_name {
                    continue;
                }

                // Backups to retain that belong to this archive id, oldest to newest.
                for retention_label in global.iter().rev() {
                    for backup in &info.backups {
                        if backup.backup_label.log_text() == *retention_label
                            && backup.backup_pg_id == archive_pg_id
                        {
                            local_backup_retention.push(backup.backup_label.log_text());
                        }
                    }
                }

                if local_backup_retention.is_empty() {
                    let current_pg_id = info_archive.info_pg.data_current().id;

                    if let Some(expire_before) = &wal_expire_before {
                        if current_pg_id == archive_pg_id {
                            let range_list = vec![ArchiveRange {
                                start: expire_before.clone(),
                                stop: None,
                            }];
                            expire_archive_id(&archive_id, &range_list, None, repo_idx, dry_run);
                        } else {
                            remove_archive_dir(
                                &archive_id,
                                &archive_root,
                                archive_remove_list,
                                repo_idx,
                                dry_run,
                            );
                        }
                    } else if current_pg_id != archive_pg_id {
                        remove_archive_dir(
                            &archive_id,
                            &archive_root,
                            archive_remove_list,
                            repo_idx,
                            dry_run,
                        );
                    }

                    break;
                }

                // The intersection of the global retention and this archive id's backups, oldest first.
                let mut local_archive_retention: Vec<std::string::String> = Vec::new();
                for global_label in global_archive_retention.iter().rev() {
                    for local_label in &local_backup_retention {
                        if global_label == local_label {
                            local_archive_retention.push(local_label.clone());
                        }
                    }
                }

                // Keep the newest backup for the archive id so the database stays recoverable.
                if local_archive_retention.is_empty() {
                    local_archive_retention.push(
                        local_backup_retention
                            .last()
                            .expect("local backup retention is non-empty")
                            .clone(),
                    );
                }

                let retention_label = &local_archive_retention[0];
                let mut archive_retention_backup: Option<InfoBackupData> = None;
                let mut archive_id_backup_list: Vec<InfoBackupData> = Vec::new();

                for backup in &info.backups {
                    if backup.backup_label.log_text() == *retention_label {
                        archive_retention_backup = Some(backup.dup());
                    }
                    if backup.backup_pg_id == archive_pg_id {
                        archive_id_backup_list.push(backup.dup());
                    }
                }

                let Some(retention_backup) = archive_retention_backup else {
                    result = false;
                    continue;
                };

                // Backups performed with --no-online have no archive data and cannot drive expiration.
                if retention_backup.backup_archive_start.is_none() {
                    result = false;
                    continue;
                }

                let mut archive_expire_max: Option<std::string::String> = None;
                let mut history_expire_timeline: Option<std::string::String> = None;
                let mut archive_range_list: Vec<ArchiveRange> = Vec::new();

                for backup in &archive_id_backup_list {
                    let at_or_before =
                        backup.backup_label.log_text() <= retention_backup.backup_label.log_text();
                    if at_or_before && let Some(archive_start) = &backup.backup_archive_start {
                        let start = archive_start.log_text();
                        let mut range = ArchiveRange { start, stop: None };

                        if backup.backup_label.log_text()
                            != retention_backup.backup_label.log_text()
                        {
                            range.stop = backup.backup_archive_stop.as_ref().map(|s| s.log_text());
                        } else {
                            archive_expire_max = Some(range.start.clone());
                        }

                        let _ = log_detail(
                            "command/expire",
                            "removeExpiredArchive",
                            &format!(
                                "{}: {} archive retention on backup {}, start = {}{}",
                                repo_name(repo_idx),
                                archive_id,
                                backup.backup_label.log_text(),
                                range.start,
                                range
                                    .stop
                                    .as_deref()
                                    .map(|stop| format!(", stop = {stop}"))
                                    .unwrap_or_default(),
                            ),
                        );

                        archive_range_list.push(range.clone());

                        if history_expire_timeline.is_none() {
                            history_expire_timeline = Some(range.start[..8].to_string());
                        }
                    }
                }

                // Preserve everything from the requested segment up to the retention backup start.
                if let Some(expire_before) = &wal_expire_before {
                    if let Some(expire_max) = &archive_expire_max {
                        if expire_before < expire_max {
                            archive_range_list.push(ArchiveRange {
                                start: expire_before.clone(),
                                stop: Some(expire_max.clone()),
                            });

                            let timeline = &expire_before[..8];
                            if history_expire_timeline
                                .as_deref()
                                .is_none_or(|current| timeline < current)
                            {
                                history_expire_timeline = Some(timeline.to_string());
                            }
                        }
                    }
                }

                expire_archive_id(
                    &archive_id,
                    &archive_range_list,
                    archive_expire_max.as_deref(),
                    repo_idx,
                    dry_run,
                );

                // History files at or before the timeline of the oldest retained backup.
                let history_timeline = history_expire_timeline.unwrap_or_default();
                let history_files = list_names(
                    &format!("{archive_root}/{archive_id}"),
                    matches_timeline_history,
                    false,
                );

                for history_file in &history_files {
                    if history_file[..8] <= history_timeline[..8] {
                        if !dry_run {
                            let _ = std::fs::remove_file(format!(
                                "{archive_root}/{archive_id}/{history_file}"
                            ));
                        }

                        let _ = log_info(
                            "command/expire",
                            "removeExpiredArchive",
                            &format!(
                                "{}: {} remove history file {}",
                                repo_name(repo_idx),
                                archive_id,
                                history_file
                            ),
                        );

                        archive_remove_list.push(format!(
                            "{}/{}",
                            archive_rel_path(&archive_id),
                            history_file
                        ));
                    }
                }
            }
        }
    }

    Ok(result)
}

/// Remove one archive id's whole directory and record the path in `archive_remove_list`.
fn remove_archive_dir(
    archive_id: &str,
    archive_root: &str,
    archive_remove_list: &mut Vec<std::string::String>,
    repo_idx: usize,
    dry_run: bool,
) {
    let full_path = format!("{archive_root}/{archive_id}");

    let _ = log_info(
        "command/expire",
        "removeExpiredArchive",
        &format!("{}: remove archive path {}", repo_name(repo_idx), full_path),
    );

    if !dry_run {
        let _ = std::fs::remove_dir_all(&full_path);
    }

    archive_remove_list.push(archive_rel_path(archive_id));
}

// ── Backup-history retention ─────────────────────────────────────────────────────────────────────

/// Trim backup-history manifests and year directories per `--repo-retention-history`
/// (`removeExpiredHistory`, `expire.c:1024`).
///
/// Returns the history paths and manifests removed, or that would be removed in a dry run.
///
/// # Errors
/// Never from this function itself; the `Result` mirrors the caller's flow.
fn remove_expired_history(
    info: &InfoBackup,
    repo_idx: usize,
    dry_run: bool,
) -> Result<Vec<std::string::String>> {
    let mut result: Vec<std::string::String> = Vec::new();

    let time_now = now_seconds();

    // Retention >= days since the epoch retains all history. Without this guard a retention that
    // reaches back before 1970 computes a negative timestamp (an assertion in debug builds, an
    // overflow in release), and a retention at the option maximum (9999999) overflows outright.
    if !cfg_option_idx_test(ConfigOption::RepoRetentionHistory, repo_idx)
        || cfg_option_idx_uint(ConfigOption::RepoRetentionHistory, repo_idx) as i64
            >= time_now / SEC_PER_DAY as i64
    {
        return Ok(result);
    }

    // Current backups (newest to oldest) are never expired.
    let current_backup_list = label_list(info, true, true, true, true);

    let retention_days = cfg_option_idx_uint(ConfigOption::RepoRetentionHistory, repo_idx) as i64;
    let min_timestamp = time_now - retention_days * SEC_PER_DAY as i64;
    let min_backup_label = backup_label_full(min_timestamp);

    // The years that still have a current backup.
    let mut current_year_list: Vec<std::string::String> = Vec::new();
    for label in &current_backup_list {
        let year = &label[..4];
        if !current_year_list.iter().any(|current| current == year) {
            current_year_list.push(year.to_string());
        }
    }

    let history_root = backup_history_dir(repo_idx);
    let history_year_list = list_names(&history_root, matches_history_year, false);
    let min_year = &min_backup_label[..4];

    for history_year in &history_year_list {
        if history_year.as_str() < min_year
            && !current_year_list
                .iter()
                .any(|current| current == history_year)
        {
            let _ = log_info(
                "command/expire",
                "removeExpiredHistory",
                &format!(
                    "{}: remove expired backup history path {}",
                    repo_name(repo_idx),
                    history_year
                ),
            );

            if !dry_run {
                let _ = std::fs::remove_dir_all(format!("{history_root}/{history_year}"));
            }

            result.push(history_rel_path(history_year));
        } else if history_year.as_str() <= min_year {
            let history_list = list_names(
                &format!("{history_root}/{history_year}"),
                matches_history_manifest,
                true,
            );

            for history_file in &history_list {
                let history_backup_label = history_file.split('.').next().unwrap_or_default();

                if !current_backup_list
                    .iter()
                    .any(|current| current == history_backup_label)
                    && history_backup_label < min_backup_label.as_str()
                {
                    let _ = log_info(
                        "command/expire",
                        "removeExpiredHistory",
                        &format!(
                            "{}: remove expired backup history manifest {}",
                            repo_name(repo_idx),
                            history_file
                        ),
                    );

                    if !dry_run {
                        let _ = std::fs::remove_file(format!(
                            "{history_root}/{history_year}/{history_file}"
                        ));
                    }

                    result.push(history_rel_path(&format!("{history_year}/{history_file}")));
                }
            }
        } else {
            break;
        }
    }

    Ok(result)
}

// ── Cipher key expiration ────────────────────────────────────────────────────────────────────────

/// Drop backup-set keys not used by a retained backup or history manifest
/// (`expireBackupCipher`, `expire.c:1139`).
///
/// The key id of a backup set is the label of its full backup; a backup set with no key of its own
/// uses the shared key. The current key is never removed.
///
/// # Errors
/// Any crypto or file-write error from the info writer.
pub fn expire_backup_cipher(
    info: &mut InfoBackup,
    history_remove_list: &[std::string::String],
    repo_idx: usize,
    dry_run: bool,
) -> Result<()> {
    let key_id_current: Option<std::string::String> =
        info.cipher_spec_map.id_current().map(str::to_string);

    // The key ids of current backup sets.
    let mut key_id_used: Vec<std::string::String> = label_list(info, true, false, false, false);
    let mut key_remove_candidate = false;

    if key_id_current.is_some() {
        for key_idx in 0..info.cipher_spec_map.len() {
            let key_id = info.cipher_spec_map.get_idx(key_idx).id.clone();
            if Some(&key_id) != key_id_current.as_ref()
                && !key_id_used.iter().any(|used| used == &key_id)
            {
                key_remove_candidate = true;
                break;
            }
        }
    }

    if !key_remove_candidate {
        return Ok(());
    }

    // Add the key ids of the backup history manifests that survive.
    let history_root = backup_history_dir(repo_idx);
    let history_year_list = list_names(&history_root, matches_history_year, false);

    for history_year in &history_year_list {
        let history_path = history_rel_path(history_year);
        if history_remove_list
            .iter()
            .any(|removed| removed == &history_path)
        {
            continue;
        }

        let history_list = list_names(
            &format!("{history_root}/{history_year}"),
            matches_history_manifest,
            false,
        );

        for history_file in &history_list {
            let full = format!("{history_path}/{history_file}");
            if !history_remove_list.iter().any(|removed| removed == &full) {
                let key = &history_file[..DATE_TIME_LEN + 1];
                if !key_id_used.iter().any(|used| used == key) {
                    key_id_used.push(key.to_string());
                }
            }
        }
    }

    // A backup set with no key of its own uses the shared key.
    for used in &key_id_used {
        if cipher_spec_map_find(&info.cipher_spec_map, used).is_none() {
            key_id_used.push(CIPHER_SPEC_MAP_ID_DEFAULT.to_string());
            break;
        }
    }

    // Remove the keys that are neither current nor used.
    let mut key_id_remove: Vec<std::string::String> = Vec::new();
    for key_idx in 0..info.cipher_spec_map.len() {
        let key_id = info.cipher_spec_map.get_idx(key_idx).id.clone();
        if Some(&key_id) != key_id_current.as_ref()
            && !key_id_used.iter().any(|used| used == &key_id)
        {
            key_id_remove.push(key_id);
        }
    }

    for key_id in &key_id_remove {
        info.cipher_spec_map.remove(key_id);
        info.updated = true;

        let _ = log_info(
            "command/expire",
            "expireBackupCipher",
            &format!("{}: remove backup key id {}", repo_name(repo_idx), key_id),
        );
    }

    if !dry_run {
        info_backup_repo_idx_save(info, repo_idx)?;
    }

    Ok(())
}

/// The rotation time for a new archive key: now, or the newest backup start when later
/// (`cipherRotateTime`, `src/command/stanza/common.c:68`).
fn cipher_rotate_time(info: &InfoBackup) -> i64 {
    let mut result = now_seconds();

    if info.backup_data_total() > 0 {
        let backup_start = info
            .backup_data(info.backup_data_total() as u32 - 1)
            .backup_timestamp_start;
        if backup_start > result {
            result = backup_start;
        }
    }

    result
}

/// Read the key id from the first bytes of an encrypted history file
/// (`cipherBlockFormatKeyId(storageGetP(...))`, `expire.c:1328`).
fn read_history_key_id(path: &str) -> Result<u32> {
    let bytes = std::fs::read(path).map_err(|_| {
        Error::throw(
            error_type("file-open"),
            format!("unable to open file '{path}' for read"),
        )
    })?;

    let limit = bytes.len().min(CIPHER_BLOCK_FORMAT_HEADER_SIZE_MAX);
    let key_id = cipher_block_format_key_id(&bytes[..limit])?;

    key_id
        .parse::<u32>()
        .map_err(|_| Error::throw(error_type("format"), format!("invalid key id '{key_id}'")))
}

/// Remove archive keys not used by retained files and rotate the archive key when it is older than
/// the rotation period (`expireArchiveCipher`, `expire.c:1255`).
///
/// A key is removed when a newer key was added at least `EXPIRE_ARCHIVE_KEY_GRACE` before the
/// oldest retained backup started and the key is older than every key that encrypts a retained
/// history file. Keys are only removed when `key_remove` is true.
///
/// # Errors
/// Any info load/save or crypto error.
fn expire_archive_cipher(
    info: &InfoBackup,
    key_remove: bool,
    archive_remove_list: &[std::string::String],
    repo_idx: usize,
    dry_run: bool,
) -> Result<()> {
    assert!(
        !key_remove || info.backup_data_total() > 0,
        "assertion '!keyRemove || infoBackupDataTotal(infoBackup) > 0' failed"
    );

    let mut info_archive = info_archive_repo_idx(repo_idx)?;
    let time_now = now_seconds();
    let mut save = false;

    if key_remove {
        let time_limit = info.backup_data(0).backup_timestamp_start - EXPIRE_ARCHIVE_KEY_GRACE;
        let mut key_id_limit: u32 = 0;
        let mut key_id_min: u32 = u32::MAX;

        // The newest key added before the time limit and the oldest key.
        for key_idx in 0..info_archive.cipher_spec_map.len() {
            let key = info_archive.cipher_spec_map.get_idx(key_idx);
            let key_id: u32 = key.id.parse().unwrap_or(0);

            if key.time < time_limit && key_id > key_id_limit {
                key_id_limit = key_id;
            }
            if key_id < key_id_min {
                key_id_min = key_id;
            }
        }

        // Keep the oldest key that encrypts a retained history file and every newer key.
        if key_id_min < key_id_limit {
            let archive_root = archive_dir(repo_idx);
            let archive_id_list = list_names(&archive_root, matches_archive_dir, false);

            for archive_id in &archive_id_list {
                let archive_path = archive_rel_path(archive_id);
                if archive_remove_list
                    .iter()
                    .any(|removed| removed == &archive_path)
                {
                    continue;
                }

                let history_list = list_names(
                    &format!("{archive_root}/{archive_id}"),
                    matches_timeline_history,
                    false,
                );

                for history_file in &history_list {
                    let history_path = format!("{archive_path}/{history_file}");
                    if archive_remove_list
                        .iter()
                        .any(|removed| removed == &history_path)
                    {
                        continue;
                    }

                    let full_path = format!("{archive_root}/{archive_id}/{history_file}");
                    match read_history_key_id(&full_path) {
                        Ok(key_id) => {
                            if key_id < key_id_limit {
                                key_id_limit = key_id;
                            }
                        }
                        Err(error) => {
                            let _ = log_warn(
                                "command/expire",
                                "expireArchiveCipher",
                                &format!(
                                    "{}: unable to read archive key id from '{}': {}\n\
HINT: archive keys are not removed while a history file cannot be read.",
                                    repo_name(repo_idx),
                                    full_path,
                                    error.message(),
                                ),
                            );
                            key_id_limit = 0;
                        }
                    }
                }
            }
        }

        // Remove the keys older than the limit.
        let mut key_id_list: Vec<std::string::String> = Vec::new();
        for key_idx in 0..info_archive.cipher_spec_map.len() {
            let key = info_archive.cipher_spec_map.get_idx(key_idx);
            if key.id.parse::<u32>().unwrap_or(0) < key_id_limit {
                key_id_list.push(key.id.clone());
            }
        }

        for key_id in &key_id_list {
            info_archive.cipher_spec_map.remove(key_id);

            let _ = log_info(
                "command/expire",
                "expireArchiveCipher",
                &format!("{}: remove archive key id {}", repo_name(repo_idx), key_id),
            );

            save = true;
        }
    }

    // Rotate the archive key when it is older than the rotation period. `repo-cipher-rotate`
    // carries a default but only applies when `repo-cipher-type=aes-256-cbc` (config.yaml
    // `depend`); the config loader does not enforce that dependency here, so it is checked.
    if repo_cipher(repo_idx).0 != CIPHER_TYPE_NONE
        && cfg_option_idx_test(ConfigOption::RepoCipherRotate, repo_idx)
    {
        // Format < 6 has a single archive key that cannot be rotated, exactly as upstream
        // `expireArchiveCipherRotate()` (src/command/expire/expire.c:1103-1112). Warn only when
        // the option is not at its default source; never call the rotate helper, whose own
        // REPOSITORY_FORMAT_6 assertion must be the last line of defense, not a path we take.
        if info_archive.format < REPOSITORY_FORMAT_6 {
            if cfg_option_idx_source(ConfigOption::RepoCipherRotate, repo_idx)
                != ConfigSource::Default
            {
                let _ = log_warn(
                    "command/expire",
                    "expireArchiveCipher",
                    &format!(
                        "option '{}' requires repository format {} or higher",
                        cfg_option_idx_name(ConfigOption::RepoCipherRotate, repo_idx),
                        REPOSITORY_FORMAT_6,
                    ),
                );
            }
            return Ok(());
        }

        let rotate_period =
            cfg_option_idx_uint64(ConfigOption::RepoCipherRotate, repo_idx) / MSEC_PER_SEC;
        if info_archive.cipher_rotate_time() < time_now - rotate_period as i64 {
            let cipher_spec = cipher_spec_gen(
                cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx),
                info_archive.format,
            )?;
            info_archive_cipher_rotate(&mut info_archive, &cipher_spec, cipher_rotate_time(info));

            let _ = log_info(
                "command/expire",
                "expireArchiveCipher",
                &format!(
                    "{}: rotate archive key to id {}",
                    repo_name(repo_idx),
                    info_archive
                        .cipher_spec_map
                        .id_current()
                        .unwrap_or_default()
                ),
            );

            save = true;
        }
    }

    if save && !dry_run {
        let cipher = repo_cipher_spec(repo_idx);
        info_archive_save_file(&info_archive, &info_archive_file(repo_idx), &cipher)?;
    }

    Ok(())
}

// ── cmdExpire ────────────────────────────────────────────────────────────────────────────────────

/// The inputs the per-repository body needs, grouped so the call site reads as what it carries.
struct ExpireContext<'a> {
    repo_idx: usize,
    repo_max: usize,
    adhoc_label: Option<&'a str>,
    adhoc_found: &'a mut bool,
    expire_oldest: bool,
    dry_run: bool,
}

/// Expire one repository (`cmdExpire`'s per-repo body).
///
/// # Errors
/// Any info-file, retention or checksum error for this repository; the caller logs it and continues.
fn expire_repo(ctx: &mut ExpireContext<'_>, info: &mut InfoBackup) -> Result<()> {
    let repo_idx = ctx.repo_idx;

    // Check that archive.info is at the same format as backup.info.
    let info_archive = info_archive_repo_idx(repo_idx)?;
    check_stanza_info_format(repo_idx, info_archive.format, info.format)?;

    // Is full retention time-based?
    let mut time_based_full = cfg_option_idx_seq(ConfigOption::RepoRetentionFullType, repo_idx)
        == RETENTION_FULL_TYPE_TIME;

    // When --oldest is requested, temporarily keep one fewer full backup for this execution.
    if ctx.expire_oldest {
        let full_len = label_list(info, true, false, false, false).len();
        if full_len > 1 {
            if time_based_full {
                let _ = log_info(
                    "command/expire",
                    "cmdExpire",
                    &format!(
                        "repo{}: expire oldest overrides configured time-based retention with count-based retention for this execution",
                        repo_idx + 1
                    ),
                );
                time_based_full = false;
            }

            cfg_option_idx_set(
                ConfigOption::RepoRetentionFull,
                repo_idx,
                ConfigSource::Param,
                Some(CfgValue::Int((full_len - 1) as i64)),
            );
            cfg_option_idx_set(
                ConfigOption::RepoRetentionArchiveType,
                repo_idx,
                ConfigSource::Param,
                Some(CfgValue::StringId(BACKUP_TYPE_FULL_ID)),
            );
            cfg_option_idx_set(
                ConfigOption::RepoRetentionArchive,
                repo_idx,
                ConfigSource::Param,
                Some(CfgValue::Int((full_len - 1) as i64)),
            );

            let _ = log_detail(
                "command/expire",
                "cmdExpire",
                &format!(
                    "repo{}: expire oldest enforcing {}=count, {}={}, {}=full, and {}={} for this execution",
                    repo_idx + 1,
                    cfg_option_idx_name(ConfigOption::RepoRetentionFullType, repo_idx),
                    cfg_option_idx_name(ConfigOption::RepoRetentionFull, repo_idx),
                    full_len - 1,
                    cfg_option_idx_name(ConfigOption::RepoRetentionArchiveType, repo_idx),
                    cfg_option_idx_name(ConfigOption::RepoRetentionArchive, repo_idx),
                    full_len - 1,
                ),
            );
        } else {
            let _ = log_warn(
                "command/expire",
                "cmdExpire",
                &format!(
                    "repo{}: expire oldest requested but no eligible full backup to expire",
                    repo_idx + 1
                ),
            );
        }
    }

    // A backup label was requested: expire it and its dependents regardless of retention.
    if let Some(adhoc_label) = ctx.adhoc_label {
        if info.label_exists(&s(adhoc_label)) {
            *ctx.adhoc_found = true;
            expire_adhoc_backup(info, adhoc_label, repo_idx, ctx.dry_run)?;
        }

        if !*ctx.adhoc_found && repo_idx == ctx.repo_max {
            let _ = log_warn(
                "command/expire",
                "cmdExpire",
                &format!(
                    "backup {adhoc_label} does not exist\n\
HINT: run the info command and confirm the backup is listed"
                ),
            );
        }
    } else if time_based_full {
        if cfg_option_idx_test(ConfigOption::RepoRetentionFull, repo_idx) {
            let retention_days =
                cfg_option_idx_uint(ConfigOption::RepoRetentionFull, repo_idx) as i64;
            expire_time_based_backup(
                info,
                now_seconds() - retention_days * SEC_PER_DAY as i64,
                repo_idx,
                ctx.dry_run,
            )?;
        }
    } else {
        expire_full_backup(info, repo_idx, ctx.dry_run)?;
    }

    if !ctx.adhoc_label.is_some() {
        expire_diff_backup(info, repo_idx, ctx.dry_run)?;

        // Expire incrementals after full and differential backups.
        expire_incr_backup(info, repo_idx, ctx.dry_run)?;
    }

    if !ctx.dry_run {
        info_backup_repo_idx_save(info, repo_idx)?;
    }

    remove_expired_backup(info, ctx.adhoc_label, repo_idx, ctx.dry_run)?;

    // Remove WAL, history and cipher keys that no retained backup references.
    let mut archive_remove_list: Vec<std::string::String> = Vec::new();
    let archive_newer = remove_expired_archive(
        info,
        time_based_full,
        &mut archive_remove_list,
        repo_idx,
        ctx.dry_run,
    )?;
    let history_remove_list = remove_expired_history(info, repo_idx, ctx.dry_run)?;

    expire_backup_cipher(info, &history_remove_list, repo_idx, ctx.dry_run)?;
    expire_archive_cipher(
        info,
        archive_newer,
        &archive_remove_list,
        repo_idx,
        ctx.dry_run,
    )?;

    if info.backup_data_total() > 0 {
        expire_checksum_error_check(
            info,
            info.backup_data(0).backup_label.log_text().as_str(),
            repo_idx,
            false,
        )?;
    }

    Ok(())
}

/// Expire backups and archives (`cmdExpire`, `expire.c:1471`).
///
/// # Errors
/// `option-invalid`/`option-invalid-value` for an invalid option combination or backup label, and a
/// `command` error naming the number of repositories that failed.
pub fn cmd_expire() -> Result<()> {
    // Test for a stop file (`lockStopTest()`, `expire.c:1410`).
    crate::control::lock_stop_test()?;

    let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
    let (repo_min, repo_max) = if cfg_option_test(ConfigOption::Repo) {
        let idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
        (idx, idx)
    } else {
        (0, repo_total.saturating_sub(1))
    };

    let expire_oldest =
        cfg_option_test(ConfigOption::Oldest) && cfg_option_bool(ConfigOption::Oldest);

    let adhoc_label = if cfg_option_test(ConfigOption::Set) {
        let label = cfg_option_str(ConfigOption::Set);

        if expire_oldest {
            return Err(Error::throw(
                error_type("option-invalid"),
                "--oldest and --set cannot be used together",
            ));
        }

        if !backup_label_matches(&label, true, true, true) {
            return Err(Error::throw(
                error_type("option-invalid-value"),
                format!("'{label}' is not a valid backup label format"),
            ));
        }

        Some(label)
    } else {
        None
    };

    let dry_run = cfg_option_test(ConfigOption::DryRun) && cfg_option_bool(ConfigOption::DryRun);

    // `--archive-expire-before`, when set, must be an exact WAL segment name.
    if cfg_option_test(ConfigOption::ArchiveExpireBefore) {
        let segment = cfg_option_str(ConfigOption::ArchiveExpireBefore);
        if !matches_wal_segment(&segment) {
            return Err(Error::throw(
                error_type("option-invalid-value"),
                format!(
                    "'{segment}' is not a valid WAL segment name for option '--archive-expire-before'"
                ),
            ));
        }
    }

    let mut error_total = 0u32;
    let mut adhoc_found = false;

    for repo_idx in repo_min..=repo_max {
        let result = (|| -> Result<()> {
            let mut info = info_backup_repo_idx(repo_idx)?;
            let mut ctx = ExpireContext {
                repo_idx,
                repo_max,
                adhoc_label: adhoc_label.as_deref(),
                adhoc_found: &mut adhoc_found,
                expire_oldest,
                dry_run,
            };
            expire_repo(&mut ctx, &mut info)
        })();

        if let Err(error) = result {
            let _ = log_error(
                error.code().max(0) as u32,
                "command/expire",
                "cmdExpire",
                &format!("{}: {}", repo_name(repo_idx), error.message()),
            );
            error_total += 1;
        }
    }

    if error_total > 0 {
        return Err(Error::throw(
            error_type("command"),
            format!(
                "expire command encountered {error_total} error(s), check the log file for details"
            ),
        ));
    }

    Ok(())
}
