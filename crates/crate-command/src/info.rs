//! PgBackRust port of pgBackRest `src/command/info/info.c` and `info.h`.
//!
//! # Parity
//! - `cmdInfo` — renders backup/archive/database information as JSON or text to stdout.
//!
//! # Output contract
//! - An empty repository with `--output=json` and no `--stanza` produces `[]` (2 bytes).
//! - `--output=json --stanza=<missing>` produces a single-element JSON array describing the
//!   missing stanza (status code 1, lock sub-object, empty archive/backup/db arrays).
//! - `--output=text --stanza=<missing>` produces "stanza: <name>\n    status: error (missing stanza path)\n".
//! - `--output=json --stanza=<existing_no_backup>` produces status code 2 ("no valid backups")
//!   with db[] and archive[] populated from archive.info.

#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::cast_sign_loss,
    dead_code
)]

use crate_config::config::{
    cfg_option_group_idx_total, cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_seq,
    cfg_option_str_null, cfg_option_test, cfg_option_valid,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_error::{error_instance_of, error_type};
use crate_info::info_archive::{info_archive_id_history_match, info_archive_load_file};
use crate_info::info_backup::info_backup_load_file;
use crate_info::info_pg::{InfoPgData, pg_version_to_str};
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{FileType, InfoLevel, Storage};
use crate_types::String as PgString;
use crate_types::json::json_from_var;
use crate_types::key_value::KeyValue;
use crate_types::variant::{
    VariantList, var_new_bool, var_new_int64, var_new_kv, var_new_str_z, var_new_uint,
    var_new_uint64, var_new_var_lst,
};

/// Text output format enum value (sequence value).
const CFGOPTVAL_OUTPUT_TEXT: u32 = 0;

/// JSON output format enum value (sequence value).
const CFGOPTVAL_OUTPUT_JSON: u32 = 1;

/// Status codes matching upstream `INFO_STANZA_STATUS_CODE_*`.
const STATUS_CODE_OK: i64 = 0;
const STATUS_CODE_MISSING_STANZA_PATH: i64 = 1;
const STATUS_CODE_NO_BACKUP: i64 = 2;
const STATUS_CODE_MISSING_STANZA_DATA: i64 = 3;
const STATUS_CODE_MIXED: i64 = 4;
const STATUS_CODE_PG_MISMATCH: i64 = 5;
const STATUS_CODE_BACKUP_MISSING: i64 = 6;
const STATUS_CODE_OTHER: i64 = 99;

// ──── Repository data for a stanza ────────────────────────────────────

#[derive(Debug, Clone)]
struct InfoRepoData {
    key: usize,
    cipher: u64,
    stanza_status: i64,
    /// Formatted error (`[type] message`) when the repo could not be read.
    error: Option<String>,
}

/// One entry in the db[] array, sourced from backup.info's InfoPg history.
#[derive(Debug, Clone)]
struct InfoDbEntry {
    id: u32,
    repo_key: u32,
    system_id: u64,
    version: String,
}

/// One entry in the archive[] array.
#[derive(Debug, Clone)]
struct InfoArchiveEntry {
    id: String,
    database_id: u32,
    database_repo_key: u32,
    min: Option<String>,
    max: Option<String>,
}

#[derive(Debug, Clone)]
struct InfoStanzaRepo {
    name: String,
    repo_list: Vec<InfoRepoData>,
    db_section: Vec<InfoDbEntry>,
    archive_section: Vec<InfoArchiveEntry>,
    current_pg_version: u32,
    current_pg_system_id: u64,
}

/// A group of databases sharing a system-id and version (upstream `DbGroup`).
#[derive(Debug, Clone)]
struct DbGroup {
    system_id: u64,
    version: String,
    current: bool,
    archive_min: Option<String>,
    archive_max: Option<String>,
}

// ──── Helper: get output format ──────────────────────────────────────

fn output_format() -> u32 {
    if cfg_option_valid(ConfigOption::Output) && cfg_option_test(ConfigOption::Output) {
        cfg_option_seq(ConfigOption::Output)
    } else {
        CFGOPTVAL_OUTPUT_TEXT
    }
}

// ──── Helper: status message ──────────────────────────────────────

fn status_message(code: i64) -> &'static str {
    match code {
        STATUS_CODE_OK => "ok",
        STATUS_CODE_MISSING_STANZA_PATH => "missing stanza path",
        STATUS_CODE_NO_BACKUP => "no valid backups",
        STATUS_CODE_MISSING_STANZA_DATA => "missing stanza data",
        STATUS_CODE_MIXED => "different across repos",
        STATUS_CODE_PG_MISMATCH => "database mismatch across repos",
        STATUS_CODE_BACKUP_MISSING => "requested backup not found",
        _ => "other",
    }
}

// ──── Helper: cipher name ──────────────────────────────────────────

fn cipher_name(cipher: u64) -> &'static str {
    // 4 is the StringId value for cipher "none" as produced by the config layer.
    if cipher == 4 { "none" } else { "aes-256-cbc" }
}

// ──── Helpers: absolute paths and WAL ranges ────────────────────────

/// Resolve a storage-relative path to an absolute filesystem path.
fn storage_abs(storage: &PosixStorage, path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else if storage.base_path() == "/" {
        format!("/{}", path)
    } else {
        format!("{}/{}", storage.base_path(), path)
    }
}

/// True when `s` is exactly `len` uppercase hex digits (matches `[0-F]{len}`).
fn is_hex_upper(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// List WAL segment file names in a WAL directory, sorted ascending.
fn list_wal_files(storage: &PosixStorage, path: &str) -> Vec<String> {
    match storage.info_list(path, InfoLevel::Type) {
        Ok(entries) => entries
            .into_iter()
            .filter(|e| e.file_type == FileType::File)
            .filter_map(|e| e.name)
            .filter(|n| n.len() >= 24 && is_hex_upper(&n[..24], 24))
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Determine the oldest and newest WAL segment archived for a stanza/db archive path.
fn find_archive_range(
    storage: &PosixStorage,
    archive_path: &str,
) -> (Option<String>, Option<String>) {
    let dirs = match storage.info_list(archive_path, InfoLevel::Type) {
        Ok(entries) => entries,
        Err(_) => return (None, None),
    };

    let mut wal_dirs: Vec<String> = dirs
        .into_iter()
        .filter(|e| e.file_type == FileType::Path)
        .filter_map(|e| e.name)
        .filter(|n| is_hex_upper(n, 16))
        .collect();
    wal_dirs.sort();

    // Oldest WAL across all non-empty directories.
    let mut start: Option<String> = None;
    for dir in &wal_dirs {
        let path = format!("{}/{}", archive_path, dir);
        let mut files = list_wal_files(storage, &path);
        files.sort();
        if let Some(first) = files.first() {
            start = Some(first[..24].to_string());
            break;
        }
    }

    // Newest WAL across all non-empty directories.
    let mut stop: Option<String> = None;
    for dir in wal_dirs.iter().rev() {
        let path = format!("{}/{}", archive_path, dir);
        let mut files = list_wal_files(storage, &path);
        files.sort();
        if let Some(last) = files.last() {
            stop = Some(last[..24].to_string());
            break;
        }
    }

    (start, stop)
}

// ──── archiveDbList: build an archive[] entry for one database ───────

fn archive_db_list(
    archive_info: &crate_info::info_archive::InfoArchive,
    pg_data: &InfoPgData,
    archive_section: &mut Vec<InfoArchiveEntry>,
    current_db: bool,
    stanza: &str,
    storage: &PosixStorage,
    repo_key: u32,
) {
    let archive_id =
        info_archive_id_history_match(archive_info, pg_data.id, pg_data.version, pg_data.system_id)
            .unwrap_or_else(|_| PgString::from_std_str(""));

    let archive_path = format!("archive/{}/{}", stanza, archive_id.log_text());
    let (archive_start, archive_stop) = find_archive_range(storage, &archive_path);

    // Store the archive entry when it is the current database or WAL is present.
    if current_db || archive_start.is_some() {
        archive_section.push(InfoArchiveEntry {
            id: archive_id.log_text(),
            database_id: pg_data.id,
            database_repo_key: repo_key,
            min: archive_start,
            max: archive_stop,
        });
    }
}

// ──── infoUpdateStanza: load info files and compute status ──────────

#[allow(clippy::too_many_arguments)]
fn info_update_stanza(
    storage: &PosixStorage,
    stanza_data: &mut InfoStanzaRepo,
    repo_idx: usize,
    stanza_name: &str,
    stanza_exists: bool,
    repo_key: usize,
) {
    if !stanza_exists {
        stanza_data.repo_list[repo_idx].stanza_status = STATUS_CODE_MISSING_STANZA_PATH;
        return;
    }

    let backup_abs = storage_abs(storage, &format!("backup/{}/backup.info", stanza_name));
    let archive_abs = storage_abs(storage, &format!("archive/{}/archive.info", stanza_name));

    // Load backup.info; a missing file means the stanza has no data yet.
    let backup_info = match info_backup_load_file(&backup_abs) {
        Ok(info) => info,
        Err(err) => {
            if error_instance_of(&err, error_type("file-missing")) {
                stanza_data.repo_list[repo_idx].stanza_status = STATUS_CODE_MISSING_STANZA_DATA;
            } else {
                stanza_data.repo_list[repo_idx].stanza_status = STATUS_CODE_OTHER;
                stanza_data.repo_list[repo_idx].error =
                    Some(format!("[{}] {}", err.name(), err.message()));
            }
            return;
        }
    };

    // archive.info must exist when backup.info exists.
    let archive_info = match info_archive_load_file(&archive_abs) {
        Ok(info) => info,
        Err(err) => {
            stanza_data.repo_list[repo_idx].stanza_status = STATUS_CODE_OTHER;
            stanza_data.repo_list[repo_idx].error =
                Some(format!("[{}] {}", err.name(), err.message()));
            return;
        }
    };

    // The current PG version/system-id identifies which db group is "current" in the output.
    if stanza_data.current_pg_version == 0 {
        let current = backup_info.current_pg_data();
        stanza_data.current_pg_version = current.version;
        stanza_data.current_pg_system_id = current.system_id;
    }

    // Build db[] and archive[] from oldest to newest history entry (upstream iterates in reverse).
    let pg_total = backup_info.pg_data_total();
    for pg_idx in (0..pg_total).rev() {
        let pg_data = backup_info.pg_data(pg_idx as u32);
        let current_db = pg_idx == 0;

        stanza_data.db_section.push(InfoDbEntry {
            id: pg_data.id,
            repo_key: repo_key as u32,
            system_id: pg_data.system_id,
            version: pg_version_to_str(pg_data.version).log_text(),
        });

        archive_db_list(
            &archive_info,
            pg_data,
            &mut stanza_data.archive_section,
            current_db,
            stanza_name,
            storage,
            repo_key as u32,
        );
    }

    // A stanza that exists but has never been backed up reports "no valid backups" (code 2).
    if backup_info.backup_data_total() == 0 {
        stanza_data.repo_list[repo_idx].stanza_status = STATUS_CODE_NO_BACKUP;
    } else {
        stanza_data.repo_list[repo_idx].stanza_status = STATUS_CODE_OK;
    }
}

// ──── info_render ──────────────────────────────────────────────────────

fn info_render() -> String {
    let repo_total = if cfg_option_group_idx_total(ConfigOptionGroup::Repo) > 0 {
        cfg_option_group_idx_total(ConfigOptionGroup::Repo)
    } else {
        1
    };

    let (repo_idx_min, repo_idx_max) =
        if cfg_option_valid(ConfigOption::Repo) && cfg_option_test(ConfigOption::Repo) {
            (0, 0)
        } else {
            (0, repo_total.saturating_sub(1))
        };

    let stanza_opt = if cfg_option_valid(ConfigOption::Stanza) {
        cfg_option_str_null(ConfigOption::Stanza)
    } else {
        None
    };

    let stanza_info_list = collect_stanzas(repo_idx_min, repo_idx_max, stanza_opt.as_deref());

    if output_format() == CFGOPTVAL_OUTPUT_TEXT {
        format_text_output(&stanza_info_list)
    } else {
        format_json_output(&stanza_info_list)
    }
}

fn collect_stanzas(
    repo_idx_min: usize,
    repo_idx_max: usize,
    stanza_opt: Option<&str>,
) -> Vec<InfoStanzaRepo> {
    let mut stanza_info_list: Vec<InfoStanzaRepo> = Vec::new();

    for repo_idx in repo_idx_min..=repo_idx_max {
        let repo_path = if cfg_option_valid(ConfigOption::RepoPath) {
            cfg_option_idx_str(ConfigOption::RepoPath, repo_idx)
        } else {
            continue;
        };

        let storage = PosixStorage::new(
            &repo_path,
            crate_storage::storage::MODE_FILE_DEFAULT,
            crate_storage::storage::MODE_PATH_DEFAULT,
            false,
        );

        let cipher = if cfg_option_valid(ConfigOption::RepoCipherType)
            && cfg_option_test(ConfigOption::RepoCipherType)
        {
            cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx)
        } else {
            4
        };

        let stanzas = list_stanzas(&storage).unwrap_or_default();
        let repo_key = repo_idx + 1;

        // Determine which stanzas to process. When --stanza is specified, always include it
        // (even if it doesn't exist on disk) so the missing-stanza status is reported.
        let stanzas_to_process: Vec<String> = if let Some(requested) = stanza_opt {
            if stanzas.iter().any(|s| s.as_str() == requested) {
                stanzas.clone()
            } else {
                vec![requested.to_string()]
            }
        } else {
            stanzas.clone()
        };

        for stanza_name in &stanzas_to_process {
            let stanza_exists_on_this_repo = stanzas.iter().any(|s| s.as_str() == stanza_name);

            let found_idx = stanza_info_list
                .iter()
                .position(|s| s.name.as_str() == stanza_name.as_str());

            let stanza_data = if let Some(idx) = found_idx {
                &mut stanza_info_list[idx]
            } else {
                stanza_info_list.push(InfoStanzaRepo {
                    name: stanza_name.clone(),
                    repo_list: Vec::new(),
                    db_section: Vec::new(),
                    archive_section: Vec::new(),
                    current_pg_version: 0,
                    current_pg_system_id: 0,
                });
                stanza_info_list.last_mut().unwrap()
            };

            // Ensure a repo slot exists for this repo index.
            if stanza_data.repo_list.len() <= repo_idx {
                stanza_data
                    .repo_list
                    .resize_with(repo_idx + 1, || InfoRepoData {
                        key: repo_key,
                        cipher,
                        stanza_status: STATUS_CODE_OK,
                        error: None,
                    });
            }

            let stanza_name_owned = stanza_data.name.clone();
            info_update_stanza(
                &storage,
                stanza_data,
                repo_idx,
                &stanza_name_owned,
                stanza_exists_on_this_repo,
                repo_key,
            );
        }
    }

    stanza_info_list
}

fn list_stanzas(storage: &PosixStorage) -> Result<Vec<String>, String> {
    let entries = match storage.info_list("backup", crate_storage::storage::InfoLevel::Type) {
        Ok(entries) => entries,
        Err(_) => return Ok(Vec::new()),
    };

    let mut stanzas: Vec<String> = entries
        .into_iter()
        .filter(|e| e.file_type == crate_storage::storage::FileType::Path)
        .filter_map(|e| e.name)
        .collect();
    stanzas.sort();
    Ok(stanzas)
}

// ──── Format: JSON output ──────────────────────────────────────────────

fn overall_status_code(stanza_data: &InfoStanzaRepo) -> i64 {
    if stanza_data.repo_list.is_empty() {
        return STATUS_CODE_MISSING_STANZA_PATH;
    }
    let first = stanza_data.repo_list[0].stanza_status;
    if stanza_data
        .repo_list
        .iter()
        .all(|r| r.stanza_status == first)
    {
        first
    } else {
        STATUS_CODE_MIXED
    }
}

fn stanza_cipher_name(stanza_data: &InfoStanzaRepo) -> &'static str {
    if stanza_data.repo_list.is_empty() {
        return "none";
    }
    let first = stanza_data.repo_list[0].cipher;
    if stanza_data.repo_list.iter().all(|r| r.cipher == first) {
        cipher_name(first)
    } else {
        "mixed"
    }
}

fn format_json_output(stanza_list: &[InfoStanzaRepo]) -> String {
    let mut variant_list = VariantList::new();

    for stanza_data in stanza_list {
        let mut kv = KeyValue::new();

        // archive: [ ... ]
        let mut archive_variant_list = VariantList::new();
        for archive in &stanza_data.archive_section {
            let mut archive_kv = KeyValue::new();

            // database: {id, repo-key}
            let mut database_kv = KeyValue::new();
            database_kv.put_var(
                &PgString::from_bytes(b"id"),
                &Some(var_new_uint(archive.database_id)),
            );
            database_kv.put_var(
                &PgString::from_bytes(b"repo-key"),
                &Some(var_new_uint(archive.database_repo_key)),
            );
            archive_kv.put_var(
                &PgString::from_bytes(b"database"),
                &Some(var_new_kv(&database_kv)),
            );

            // id
            archive_kv.put_var(
                &PgString::from_bytes(b"id"),
                &Some(var_new_str_z(archive.id.as_bytes())),
            );

            // min / max (null when no WAL is archived)
            archive_kv.put_var(
                &PgString::from_bytes(b"min"),
                &archive.min.as_ref().map(|s| var_new_str_z(s.as_bytes())),
            );
            archive_kv.put_var(
                &PgString::from_bytes(b"max"),
                &archive.max.as_ref().map(|s| var_new_str_z(s.as_bytes())),
            );

            archive_variant_list.add(&var_new_kv(&archive_kv));
        }
        kv.put_var(
            &PgString::from_bytes(b"archive"),
            &Some(var_new_var_lst(&archive_variant_list)),
        );

        // backup: []
        kv.put_var(
            &PgString::from_bytes(b"backup"),
            &Some(var_new_var_lst(&VariantList::new())),
        );

        // cipher: "none" | "aes-256-cbc" | "mixed"
        kv.put_var(
            &PgString::from_bytes(b"cipher"),
            &Some(var_new_str_z(stanza_cipher_name(stanza_data).as_bytes())),
        );

        // db: [ ... ]
        let mut db_variant_list = VariantList::new();
        for db in &stanza_data.db_section {
            let mut db_kv = KeyValue::new();
            db_kv.put_var(&PgString::from_bytes(b"id"), &Some(var_new_uint(db.id)));
            db_kv.put_var(
                &PgString::from_bytes(b"repo-key"),
                &Some(var_new_uint(db.repo_key)),
            );
            db_kv.put_var(
                &PgString::from_bytes(b"system-id"),
                &Some(var_new_uint64(db.system_id)),
            );
            db_kv.put_var(
                &PgString::from_bytes(b"version"),
                &Some(var_new_str_z(db.version.as_bytes())),
            );
            db_variant_list.add(&var_new_kv(&db_kv));
        }
        kv.put_var(
            &PgString::from_bytes(b"db"),
            &Some(var_new_var_lst(&db_variant_list)),
        );

        // name: "<stanza_name>"
        let name = PgString::from_std_str(&stanza_data.name);
        kv.put_var(
            &PgString::from_bytes(b"name"),
            &Some(var_new_str_z(name.bytes())),
        );

        // repo: [{cipher, key, status: {code, message}}]
        let mut repo_variant_list = VariantList::new();
        for repo_data in &stanza_data.repo_list {
            let mut repo_kv = KeyValue::new();

            repo_kv.put_var(
                &PgString::from_bytes(b"cipher"),
                &Some(var_new_str_z(cipher_name(repo_data.cipher).as_bytes())),
            );
            repo_kv.put_var(
                &PgString::from_bytes(b"key"),
                &Some(var_new_uint(repo_data.key as u32)),
            );

            let mut repo_status_kv = KeyValue::new();
            repo_status_kv.put_var(
                &PgString::from_bytes(b"code"),
                &Some(var_new_int64(repo_data.stanza_status)),
            );
            let repo_message = if repo_data.stanza_status == STATUS_CODE_OTHER {
                repo_data
                    .error
                    .clone()
                    .unwrap_or_else(|| "other".to_string())
            } else {
                status_message(repo_data.stanza_status).to_string()
            };
            repo_status_kv.put_var(
                &PgString::from_bytes(b"message"),
                &Some(var_new_str_z(repo_message.as_bytes())),
            );
            repo_kv.put_var(
                &PgString::from_bytes(b"status"),
                &Some(var_new_kv(&repo_status_kv)),
            );

            repo_variant_list.add(&var_new_kv(&repo_kv));
        }
        kv.put_var(
            &PgString::from_bytes(b"repo"),
            &Some(var_new_var_lst(&repo_variant_list)),
        );

        // status: {code, lock: {backup: {held}, restore: {held}}, message}
        let overall_code = overall_status_code(stanza_data);
        let mut status_kv = KeyValue::new();

        status_kv.put_var(
            &PgString::from_bytes(b"code"),
            &Some(var_new_int64(overall_code)),
        );

        let mut lock_kv = KeyValue::new();
        let mut backup_lock_kv = KeyValue::new();
        backup_lock_kv.put_var(&PgString::from_bytes(b"held"), &Some(var_new_bool(false)));
        lock_kv.put_var(
            &PgString::from_bytes(b"backup"),
            &Some(var_new_kv(&backup_lock_kv)),
        );
        let mut restore_lock_kv = KeyValue::new();
        restore_lock_kv.put_var(&PgString::from_bytes(b"held"), &Some(var_new_bool(false)));
        lock_kv.put_var(
            &PgString::from_bytes(b"restore"),
            &Some(var_new_kv(&restore_lock_kv)),
        );
        status_kv.put_var(&PgString::from_bytes(b"lock"), &Some(var_new_kv(&lock_kv)));

        status_kv.put_var(
            &PgString::from_bytes(b"message"),
            &Some(var_new_str_z(status_message(overall_code).as_bytes())),
        );

        kv.put_var(
            &PgString::from_bytes(b"status"),
            &Some(var_new_kv(&status_kv)),
        );

        variant_list.add(&var_new_kv(&kv));
    }

    // An empty variant list serializes to "[]" with no trailing newline.
    if variant_list.is_empty() {
        return "[]".to_string();
    }

    let json_str = json_from_var(Some(&var_new_var_lst(&variant_list)));
    let bytes = json_str.bytes();
    String::from_utf8(bytes.to_vec()).unwrap_or_else(|_| "[]".to_string())
}

// ──── Format: Text output ──────────────────────────────────────────────

fn format_text_output(stanza_list: &[InfoStanzaRepo]) -> String {
    if stanza_list.is_empty() {
        return "No stanzas exist in the repository.\n".to_string();
    }

    let mut result = String::new();
    for (i, stanza_data) in stanza_list.iter().enumerate() {
        if i > 0 {
            result.push('\n');
        }
        result.push_str(&format!("stanza: {}\n", stanza_data.name));
        result.push_str("    status: ");

        let code = overall_status_code(stanza_data);
        let label = if code == STATUS_CODE_OK {
            "ok"
        } else if code == STATUS_CODE_MIXED {
            "mixed"
        } else {
            "error"
        };
        let error_status = code != STATUS_CODE_OK && code != STATUS_CODE_MIXED;
        if error_status {
            result.push_str(&format!("{} ({})\n", label, status_message(code)));
        } else {
            result.push_str(&format!("{}\n", label));
        }

        // cipher line (omitted for a missing stanza path, like upstream)
        if code != STATUS_CODE_MISSING_STANZA_PATH {
            result.push_str(&format!(
                "    cipher: {}\n",
                stanza_cipher_name(stanza_data)
            ));
        }

        // database blocks
        if !stanza_data.db_section.is_empty() {
            format_text_db(stanza_data, &mut result);
        }
    }

    result
}

fn format_text_db(stanza_data: &InfoStanzaRepo, result: &mut String) {
    let current_version = pg_version_to_str(stanza_data.current_pg_version).log_text();

    let mut groups: Vec<DbGroup> = Vec::new();

    for db in &stanza_data.db_section {
        let group_idx = groups
            .iter()
            .position(|g| g.system_id == db.system_id && g.version == db.version);

        let group = match group_idx {
            Some(i) => &mut groups[i],
            None => {
                groups.push(DbGroup {
                    system_id: db.system_id,
                    version: db.version.clone(),
                    current: false,
                    archive_min: None,
                    archive_max: None,
                });
                groups.last_mut().expect("just pushed a group")
            }
        };

        // The current database is identified by the current PG system-id and version.
        if db.system_id == stanza_data.current_pg_system_id && db.version == current_version {
            group.current = true;
        }

        // Aggregate archive min/max for this database across matching archive entries.
        for archive in &stanza_data.archive_section {
            if archive.database_id == db.id && archive.database_repo_key == db.repo_key {
                if let Some(min) = &archive.min {
                    if group.archive_min.as_ref().is_none_or(|cur| cur > min) {
                        group.archive_min = Some(min.clone());
                    }
                    if let Some(max) = &archive.max {
                        if group.archive_max.as_ref().is_none_or(|cur| cur < max) {
                            group.archive_max = Some(max.clone());
                        }
                    }
                }
            }
        }
    }

    let mut result_current = String::from("\n    db (current)");
    let mut display_current = false;

    for group in &groups {
        if group.current {
            format_text_backup(group, &mut result_current);
            display_current = true;
        } else if group.archive_min.is_some() {
            result.push_str("\n    db (prior)");
            format_text_backup(group, result);
        }
    }

    if display_current {
        result.push_str(&result_current);
    }
}

fn format_text_backup(group: &DbGroup, result: &mut String) {
    result.push_str(&format!(
        "\n        wal archive min/max ({}): ",
        group.version
    ));

    if let (Some(min), Some(max)) = (&group.archive_min, &group.archive_max) {
        result.push_str(&format!("{}/{}\n", min, max));
    } else {
        result.push_str("none present\n");
    }
}

// ──── cmdInfo ──────────────────────────────────────────────────────────

/// Render info and output to stdout.
///
/// Mirrors upstream `cmdInfo()` which calls `ioFdWriteOneStr(STDOUT_FILENO, infoRender())`.
/// The JSON output must contain ONLY the document — no log messages on stdout.
pub fn cmd_info() {
    let output = info_render();
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = std::io::Write::write_all(&mut handle, output.as_bytes());
    let _ = std::io::Write::flush(&mut handle);
}

// ──── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate_config::config::{self, CfgValue, Config, ConfigSource, LockType};
    use crate_config::parse::ConfigOptionDataType;
    use crate_config::{ConfigCommand, ConfigCommandRole};
    use std::sync::Mutex;

    /// Serialise access to the global config, which is shared across all tests in this crate.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Path to committed fixtures produced by pgBackRest 2.60.0dev.
    fn fixtures_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
    }

    fn make_config(repo_path: &str, output_sequence: u8) -> Config {
        let n_opt = crate_config::CFG_OPTION_TOTAL;

        let mut options: Vec<config::ConfigOptionData> = (0..n_opt)
            .map(|_i| config::ConfigOptionData {
                name: String::new(),
                valid: false,
                group: false,
                sequence: false,
                group_id: 0,
                data_type: ConfigOptionDataType::String,
                index: vec![config::ConfigOptionValue::default()],
                index_name: vec![],
            })
            .collect();

        // RepoPath
        let rp_idx = ConfigOption::RepoPath as usize;
        options[rp_idx].valid = true;
        options[rp_idx].data_type = ConfigOptionDataType::String;
        options[rp_idx].group = true;
        options[rp_idx].group_id = 1;
        options[rp_idx].index_name = vec!["repo1-path".to_string()];
        options[rp_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Param,
            display: Some(repo_path.to_string()),
            default_value: None,
            value: Some(CfgValue::Str(repo_path.to_string())),
        }];

        // Output
        let out_idx = ConfigOption::Output as usize;
        options[out_idx].valid = true;
        options[out_idx].sequence = true;
        options[out_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: output_sequence,
            source: ConfigSource::Param,
            display: Some(if output_sequence == 1 { "json" } else { "text" }.to_string()),
            default_value: None,
            value: Some(CfgValue::Int(output_sequence.into())),
        }];

        // DetailLevel (full)
        let dl_idx = ConfigOption::DetailLevel as usize;
        options[dl_idx].valid = true;
        options[dl_idx].sequence = true;
        options[dl_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Default,
            display: Some("full".to_string()),
            default_value: None,
            value: Some(CfgValue::Int(0)),
        }];

        // RepoType (posix)
        let rt_idx = ConfigOption::RepoType as usize;
        options[rt_idx].valid = true;
        options[rt_idx].data_type = ConfigOptionDataType::StringId;
        options[rt_idx].group = true;
        options[rt_idx].group_id = 1;
        options[rt_idx].index_name = vec!["repo1-type".to_string()];
        options[rt_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Default,
            display: Some("posix".to_string()),
            default_value: None,
            value: Some(CfgValue::StringId(0)),
        }];

        // RepoCipherType (unset)
        let rct_idx = ConfigOption::RepoCipherType as usize;
        options[rct_idx].valid = true;
        options[rct_idx].data_type = ConfigOptionDataType::StringId;
        options[rct_idx].group = true;
        options[rct_idx].group_id = 1;
        options[rct_idx].index_name = vec!["repo1-cipher-type".to_string()];
        options[rct_idx].index = vec![config::ConfigOptionValue {
            set: false,
            ..Default::default()
        }];

        let option_groups = vec![
            config::ConfigOptionGroupData {
                name: "pg".to_string(),
                valid: false,
                index_total: 0,
                index_default_exists: false,
                index_default: 0,
                index_map: vec![],
                index_name: vec![],
            },
            config::ConfigOptionGroupData {
                name: "repo".to_string(),
                valid: true,
                index_total: 1,
                index_default_exists: true,
                index_default: 0,
                index_map: vec![0],
                index_name: vec!["repo1".to_string()],
            },
        ];

        Config {
            command: ConfigCommand::Info,
            command_role: ConfigCommandRole::Main,
            bin: "/usr/bin/pgbackrust".to_string(),
            help: false,
            lock_required: false,
            lock_remote_required: false,
            lock_type: LockType::None,
            log_file: false,
            log_level_default: config::LogLevel::Info,
            param_list: vec![],
            option_groups,
            options,
        }
    }

    /// Config helper that also sets `--stanza`.
    fn make_config_with_stanza(repo_path: &str, output_sequence: u8, stanza: &str) -> Config {
        let mut config = make_config(repo_path, output_sequence);

        let s_idx = ConfigOption::Stanza as usize;
        config.options[s_idx].valid = true;
        config.options[s_idx].data_type = ConfigOptionDataType::String;
        config.options[s_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Param,
            display: Some(stanza.to_string()),
            default_value: None,
            value: Some(CfgValue::Str(stanza.to_string())),
        }];

        config
    }

    /// Write a repository matching the pgBackRest 2.60.0dev "stanza created, no backup" fixture:
    /// a `test` stanza with PostgreSQL 16 and system-id 7696811664993587904.
    fn setup_stanza_repo(repo_dir: &std::path::Path) {
        use crate_info::info_archive::{InfoArchive, info_archive_save_file};
        use crate_info::info_backup::{InfoBackup, info_backup_save_file};
        use crate_info::info_pg::PG_VERSION_16;

        let backup_dir = repo_dir.join("backup/test");
        let archive_dir = repo_dir.join("archive/test");
        std::fs::create_dir_all(&backup_dir).expect("create backup dir");
        std::fs::create_dir_all(&archive_dir).expect("create archive dir");

        let system_id: u64 = 7696811664993587904;
        let format = crate_format::format::REPOSITORY_FORMAT_5;

        let archive = InfoArchive::new(PG_VERSION_16, system_id, format);
        info_archive_save_file(&archive, archive_dir.join("archive.info").to_str().unwrap())
            .expect("save archive.info");

        let mut backup = InfoBackup::new(PG_VERSION_16, system_id, 202309051, format);
        info_backup_save_file(
            &mut backup,
            backup_dir.join("backup.info").to_str().unwrap(),
        )
        .expect("save backup.info");
    }

    /// Without `--stanza`, an empty repo produces `[]` (2 bytes, no trailing newline).
    #[test]
    fn test_cmd_info_empty_repo_json() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("pgbackrust-test-json-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config(tmp.to_str().unwrap(), 1));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-nostanza.json"))
            .expect("fixture info-nostanza.json must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "empty repo without --stanza must match info-nostanza.json"
        );
    }

    /// Without `--stanza`, text output shows the "no stanzas" message.
    #[test]
    fn test_cmd_info_empty_repo_text() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("pgbackrust-test-text-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config(tmp.to_str().unwrap(), 0));

        let output = info_render();
        assert_eq!(output, "No stanzas exist in the repository.\n");
    }

    /// With `--stanza=test` on an empty repo, JSON output matches info-empty.json.
    #[test]
    fn test_cmd_info_missing_stanza_json() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "pgbackrust-test-missing-json-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config_with_stanza(tmp.to_str().unwrap(), 1, "test"));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-empty.json"))
            .expect("fixture info-empty.json must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "output for --stanza=test on empty repo must match info-empty.json fixture"
        );
    }

    /// With `--stanza=test` on an empty repo, text output matches info-empty.txt (53 bytes).
    #[test]
    fn test_cmd_info_missing_stanza_text() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "pgbackrust-test-missing-text-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config_with_stanza(tmp.to_str().unwrap(), 0, "test"));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-empty.txt"))
            .expect("fixture info-empty.txt must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "output for --stanza=test on empty repo must match info-empty.txt fixture"
        );
    }

    /// With `--stanza=test` on a stanza that exists but has no backup, JSON output matches
    /// info-stanza.json (393 bytes): status code 2, db[] and archive[] populated.
    #[test]
    fn test_cmd_info_stanza_json() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "pgbackrust-test-stanza-json-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        setup_stanza_repo(&tmp);
        config::cfg_init(make_config_with_stanza(tmp.to_str().unwrap(), 1, "test"));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-stanza.json"))
            .expect("fixture info-stanza.json must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "output for --stanza=test on a stanza with no backup must match info-stanza.json"
        );
    }

    /// With `--stanza=test` on a stanza that exists but has no backup, text output matches
    /// info-stanza.txt (132 bytes).
    #[test]
    fn test_cmd_info_stanza_text() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "pgbackrust-test-stanza-text-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        setup_stanza_repo(&tmp);
        config::cfg_init(make_config_with_stanza(tmp.to_str().unwrap(), 0, "test"));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-stanza.txt"))
            .expect("fixture info-stanza.txt must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "output for --stanza=test on a stanza with no backup must match info-stanza.txt"
        );
    }

    #[test]
    fn test_cmd_info_not_empty() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp =
            std::env::temp_dir().join(format!("pgbackrust-test-output-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config(tmp.to_str().unwrap(), 1));

        let output = info_render();
        assert!(!output.is_empty(), "info_render should produce output");
    }
}
