//! PgBackRust port of pgBackRest `src/command/annotate/annotate.c` and `annotate.h`.
//!
//! # Parity
//! - `cmdAnnotate` — selects the backup set (`--set`, `--repo`, default of every repository) and
//!   writes the `--annotation` key/value pairs into that set's `backup.info` row. An empty value
//!   removes the key; a repeated key overwrites. The repository list, the backup-label check, the
//!   per-repository try/catch and the final error count are upstream's.
//!
//! The annotation itself lives in `backup.info` (`infoBackupDataAnnotationSet`), not in the
//! manifest; the manifest is only consulted to reconstruct the set list, exactly as
//! `infoBackupRepoIdxP(..., .reconstruct = true)` does. Writing the info file recomputes its own
//! checksum through the standard info writer, so nothing the backup data files depend on changes
//! and the repository stays restorable.

use crate_config::config::{
    cfg_option_group_idx_default, cfg_option_group_idx_total, cfg_option_group_name,
    cfg_option_str, cfg_option_test, cfg_option_valid,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_info::info_backup::{InfoBackup, info_backup_load_file, info_backup_save_file};
use crate_log::{log_error, log_info};
use crate_types::String as PgString;
use crate_types::key_value::KeyValue;

use crate::check::common::repo_cipher;

/// The `backup` repository directory, matching `STORAGE_REPO_BACKUP`.
const BACKUP_PATH: &str = "backup";
/// The manifest file name, matching `BACKUP_MANIFEST_FILE`.
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";

/// Add or modify backup annotations (`cmdAnnotate`, `annotate.c:44-92`).
///
/// # Errors
/// `option-invalid-value` when `--set` is not a backup label, `option-invalid` when an
/// `--annotation` value has no `=`, a `command` error naming the repositories that failed, and
/// `backup-set-invalid` when no repository holds the set.
pub fn cmd_annotate() -> Result<()> {
    // Initialize the repo index.
    let (repo_idx_min, repo_idx_max) = if cfg_option_test(ConfigOption::Repo) {
        let idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
        (idx, idx)
    } else {
        (
            0,
            cfg_option_group_idx_total(ConfigOptionGroup::Repo).saturating_sub(1),
        )
    };

    // Check the backup label format.
    let backup_label = cfg_option_str(ConfigOption::Set);

    if !backup_label_matches(&backup_label, true, true, true) {
        return Err(Error::throw(
            error_type("option-invalid-value"),
            format!("'{backup_label}' is not a valid backup label format"),
        ));
    }

    // Parse the annotation pairs once, so a malformed value errors before any repository is touched.
    let annotation = annotation_kv()?;
    let backup_label = PgString::from_bytes(backup_label.as_bytes());

    let mut backup_total_processed: u32 = 0;
    let mut error_total: u32 = 0;

    for repo_idx in repo_idx_min..=repo_idx_max {
        match annotate_repo(repo_idx, &backup_label, &annotation) {
            Ok(true) => backup_total_processed += 1,
            Ok(false) => {}
            Err(error) => {
                let _ = log_error(
                    error.code().max(0) as u32,
                    "command/annotate",
                    "cmdAnnotate",
                    &format!("{}: {}", repo_name(repo_idx), error.message()),
                );
                error_total += 1;
            }
        }
    }

    // Error if any errors were encountered on one or more repos.
    if error_total > 0 {
        return Err(Error::throw(
            error_type("command"),
            format!(
                "annotate command encountered {error_total} error(s), check the log file for details"
            ),
        ));
    }

    if backup_total_processed == 0 {
        return Err(Error::throw(
            error_type("backup-set-invalid"),
            "no backup set to annotate found",
        ));
    }

    Ok(())
}

/// Annotate one repository. Returns whether the set was found and updated.
///
/// The load is reconstructing (a backup whose manifest is missing is dropped with its dependents),
/// matching `infoBackupRepoIdxP(repoIdx, .reconstruct = true)`.
fn annotate_repo(repo_idx: usize, backup_label: &PgString, annotation: &KeyValue) -> Result<bool> {
    let mut info = info_backup_repo_idx(repo_idx)?;

    if !info.label_exists(backup_label) {
        return Ok(false);
    }

    let _ = log_info(
        "command/annotate",
        "cmdAnnotate",
        &format!(
            "backup set '{}' to annotate found in {}",
            backup_label.log_text(),
            repo_name(repo_idx)
        ),
    );

    info.data_annotation_set(backup_label, annotation);
    info_backup_repo_idx_save(&mut info, repo_idx)?;

    Ok(true)
}

/// The repository directory that holds the stanza's backups (`backup/<stanza>`).
fn backup_dir(repo_idx: usize) -> String {
    format!(
        "{}/{BACKUP_PATH}/{}",
        crate_config::config::cfg_option_idx_str(ConfigOption::RepoPath, repo_idx),
        cfg_option_str(ConfigOption::Stanza)
    )
}

fn info_backup_file(repo_idx: usize) -> String {
    format!("{}/backup.info", backup_dir(repo_idx))
}

/// Load `backup.info` for one repository and reconstruct it, dropping any set whose manifest is
/// absent and the sets that depend on it (`infoBackupRepoIdxP(..., .reconstruct = true)`).
fn info_backup_repo_idx(repo_idx: usize) -> Result<InfoBackup> {
    let (_cipher_type, pass) = repo_cipher(repo_idx);
    let cipher_pass: Option<Vec<u8>> = pass.map(std::string::String::into_bytes);
    let mut info = info_backup_load_file(&info_backup_file(repo_idx), cipher_pass.as_deref())?;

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

    Ok(info)
}

/// Write `backup.info` through the standard info writer (`infoBackupRepoIdxSave`).
fn info_backup_repo_idx_save(info: &mut InfoBackup, repo_idx: usize) -> Result<()> {
    let cipher = repo_cipher_spec(repo_idx);
    info_backup_save_file(info, &info_backup_file(repo_idx), &cipher)
}

/// The repository cipher as a spec, used by the info-file writer (`cfgCipherSpecMainIdx()`).
fn repo_cipher_spec(repo_idx: usize) -> CipherSpec {
    let (cipher_type, pass) = repo_cipher(repo_idx);
    if cipher_type == CIPHER_TYPE_NONE || cipher_type == 0 {
        return CipherSpec::none();
    }

    let pass = pass.unwrap_or_default();
    CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, pass.as_bytes())
        .unwrap_or_else(|_| CipherSpec::none())
}

fn repo_name(repo_idx: usize) -> String {
    cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx)
}

/// Parse the `--annotation` hash from its stored raw value.
///
/// Each value is a `key=value` pair; a pair with no `=` is rejected with upstream's exact message
/// (`parse.c:2628-2635`). The value is everything after the first `=`, so it may itself contain `=`.
///
/// # Errors
/// `option-invalid` `key/value '<pair>' not valid for 'annotation' option`.
fn annotation_kv() -> Result<KeyValue> {
    let mut result = KeyValue::new();

    if !cfg_option_valid(ConfigOption::Annotation) || !cfg_option_test(ConfigOption::Annotation) {
        return Ok(result);
    }

    let raw = crate_config::config::cfg_option_display(ConfigOption::Annotation);
    let pair = raw.as_bytes();
    let equal = pair.iter().position(|byte| *byte == b'=').ok_or_else(|| {
        Error::throw(
            error_type("option-invalid"),
            format!("key/value '{raw}' not valid for 'annotation' option"),
        )
    })?;

    let key = PgString::from_bytes(&pair[..equal]);
    let value = PgString::from_bytes(&pair[equal + 1..]);
    result.put(&key, &Some(value));

    Ok(result)
}

// ── Backup-label matching (`backupRegExpP`, `src/command/backup/common.c:78-135`) ────────────────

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
fn backup_label_matches(label: &str, full: bool, diff: bool, incr: bool) -> bool {
    let b = label.as_bytes();
    if !date_time_at(b, 0) || b.get(15) != Some(&b'F') {
        return false;
    }

    if !diff && !incr {
        return full && b.len() == 16;
    }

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
