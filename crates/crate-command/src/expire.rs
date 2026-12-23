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
//! - `cmdExpire` — `expire.c:1471`: repository loop, `--set`/`--oldest`, per-repo try/catch and the
//!   final error count.
//! - `expireBackup` / `expireAdhocBackup` / `expireFullBackup` / `expireDiffBackup` /
//!   `expireTimeBasedBackup` — `expire.c:48-470`.
//! - `expireChecksumErrorCheck` — `expire.c:85-110`: the oldest retained backup must not carry
//!   invalid page checksums (`--checksum-page-error`).
//! - `removeExpiredBackup` — `expire.c:957`: remove the backup directories that are no longer in
//!   `backup.info`, protecting a resumable/in-progress latest backup.
//!
//! # Follow-ups
//! Archive retention (`removeExpiredArchive`/`expireArchiveId`), backup-history retention
//! (`removeExpiredHistory`) and cipher key expiration/rotation (`expireBackupCipher`/
//! `expireArchiveCipher`) read and rewrite the archive side of the repository; they are named
//! follow-ups rather than half-implemented here.

use std::time::{SystemTime, UNIX_EPOCH};

use crate_config::config::{
    CfgValue, ConfigSource, cfg_option_bool, cfg_option_group_idx_default,
    cfg_option_group_idx_total, cfg_option_group_name, cfg_option_idx_name, cfg_option_idx_seq,
    cfg_option_idx_set, cfg_option_idx_str, cfg_option_idx_test, cfg_option_idx_uint,
    cfg_option_str, cfg_option_test,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_info::info_backup::{InfoBackup, info_backup_load_file, info_backup_save_file};
use crate_log::{log_detail, log_error, log_info, log_warn};
use crate_types::String as PgString;

use crate::check::common::repo_cipher;

/// `[repo-retention-full-type]` value `time` (`config.yaml` allow-list order; `count` is 0).
const RETENTION_FULL_TYPE_TIME: u32 = 1;

/// Seconds in a day, matching `SEC_PER_DAY`.
const SEC_PER_DAY: u64 = 86_400;

/// The `backup` repository directory, matching `STORAGE_REPO_BACKUP`.
const BACKUP_PATH: &str = "backup";
/// The manifest file name, matching `BACKUP_MANIFEST_FILE`.
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";
/// The informational `latest` link, matching `BACKUP_LINK_LATEST`.
const BACKUP_LINK_LATEST: &str = "latest";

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
    while info.backup_data(0).backup_label.log_text() != retention_met {
        let oldest = info.backup_data(0).backup_label.log_text();
        let expired = expire_backup(info, &oldest, repo_idx, dry_run);
        result += expired.len() as u32;
        log_expired("time-based", repo_idx, &expired);
    }
    Ok(result)
}

/// Remove the backup directories on disk that are no longer in `backup.info`
/// (`removeExpiredBackup`, `expire.c:957-1010`).
fn remove_expired_backup(
    info: &InfoBackup,
    adhoc_label: Option<&str>,
    repo_idx: usize,
    dry_run: bool,
) {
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

    let _ = &adhoc_label;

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
            backup_idx = 1;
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
                Some(CfgValue::Str("full".to_string())),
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
    }

    if !ctx.dry_run {
        info_backup_repo_idx_save(info, repo_idx)?;
    }

    remove_expired_backup(info, ctx.adhoc_label, repo_idx, ctx.dry_run);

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
