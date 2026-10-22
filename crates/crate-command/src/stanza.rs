//! PgBackRust port of pgBackRest `src/command/stanza/`.
//!
//! # Parity
//! - `cmdStanzaCreate` — create an empty stanza (`create.c`).
//! - `pgValidate` — read the cluster identifier from `pg_control` (`common.c`).
//!
//! This round covers local repositories only. Remote storage is deliberately not implied here:
//! the path expression is resolved locally exactly as `storageRepoPathExpression()` does for
//! `backup/<stanza>` and `archive/<stanza>`.

use std::path::Path;

use crate_config::config::{
    cfg_option_group_idx_total, cfg_option_group_name, cfg_option_idx_str, cfg_option_idx_uint,
    cfg_option_str,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_error::{Error, Result, error_type};
use crate_format::format::REPOSITORY_FORMAT_MIN;
use crate_info::info_archive::{InfoArchive, info_archive_load_file, info_archive_save_to_storage};
use crate_info::info_backup::{InfoBackup, info_backup_load_file, info_backup_save_to_storage};
use crate_info::info_pg::pg_version_to_str;
use crate_log::log_info;
use crate_postgres::control::PgControl;
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{
    InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, write_options_default,
};

const ARCHIVE_PATH: &str = "archive";
const BACKUP_PATH: &str = "backup";
const INFO_ARCHIVE_FILE: &str = "archive.info";
const INFO_BACKUP_FILE: &str = "backup.info";
const INFO_COPY_EXT: &str = "copy";

/// Execute `stanza-create` using the loaded configuration.
///
/// # Errors
/// Propagates `pg_control` read/parse failures and the stanza errors `cmdStanzaCreate()` raises:
/// a non-empty stanza directory, an incomplete info pair, or mismatched/invalid info files.
pub fn cmd_stanza_create() -> Result<()> {
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let pg_path = cfg_option_str(ConfigOption::PgPath);
    let pg_control = pg_control_from_path(&pg_path)?;

    let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
    for repo_idx in 0..repo_total {
        let repo_name = cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx);
        let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);
        let format = cfg_option_idx_uint(ConfigOption::RepoFormat, repo_idx);

        let _ = log_info(
            "command/stanza/create",
            "cmdStanzaCreate",
            &format!("stanza-create for stanza '{stanza}' on {repo_name}"),
        );

        stanza_create_repo(&stanza, &pg_control, &repo_name, &repo_path, format)?;
    }

    Ok(())
}

/// Read `pg_control` directly from the configured PostgreSQL data directory.
///
/// `pgValidate()` uses `pgControlFromFile(storagePg())` when `--no-online`, and a database
/// session when online. The system identifier lives in the file either way, so this port always
/// reads the file (see the round brief): no SQL session is needed for it.
///
/// # Errors
/// `file-open` when `global/pg_control` cannot be read, or the upstream `pg_control` errors when
/// the contents are not a supported control file.
pub fn pg_control_from_path(pg_path: &str) -> Result<PgControl> {
    let control_path = Path::new(pg_path).join("global").join("pg_control");
    let data = std::fs::read(&control_path).map_err(|error| {
        let err_no = error.raw_os_error().unwrap_or(0);
        let message = if err_no == 2 {
            format!(
                "unable to open missing file '{}' for read",
                control_path.display()
            )
        } else {
            format!("unable to open file '{}' for read", control_path.display())
        };
        Error::throw_sys(error_type("file-open"), err_no, message)
    })?;

    let control_len = data.len().min(512);
    PgControl::from_bytes(&data[..control_len]).map_err(|message| {
        if message.starts_with("unexpected control version") {
            Error::throw(error_type("version-not-supported"), message)
        } else if message.contains("checksum") {
            Error::throw(error_type("checksum"), message)
        } else {
            Error::throw(error_type("format"), message)
        }
    })
}

/// Create or validate one repository's stanza.
///
/// Mirrors the per-repository body of `cmdStanzaCreate()`:
///
/// 1. If none of the four info files exist and the stanza directories are empty, write
///    `archive.info` and `backup.info` (each with its `.copy`).
/// 2. If both info pairs are present, validate them against each other and the current cluster,
///    then restore a missing member of either pair.
/// 3. Anything else is repository corruption and is reported with upstream's message.
///
/// # Errors
/// `path-not-empty`, `file-missing`, `file-invalid`, or a storage/info writer error.
pub fn stanza_create_repo(
    stanza: &str,
    pg_control: &PgControl,
    repo_name: &str,
    repo_path: &str,
    format: u32,
) -> Result<()> {
    if format < REPOSITORY_FORMAT_MIN {
        return Err(Error::throw(
            error_type("option-invalid-value"),
            format!("invalid repository format {format}"),
        ));
    }

    let storage = PosixStorage::new(repo_path, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true);

    let archive_file = format!("{ARCHIVE_PATH}/{stanza}/{INFO_ARCHIVE_FILE}");
    let archive_copy = format!("{archive_file}.{INFO_COPY_EXT}");
    let backup_file = format!("{BACKUP_PATH}/{stanza}/{INFO_BACKUP_FILE}");
    let backup_copy = format!("{backup_file}.{INFO_COPY_EXT}");

    let archive_exists = storage.exists(&archive_file)?;
    let archive_copy_exists = storage.exists(&archive_copy)?;
    let backup_exists = storage.exists(&backup_file)?;
    let backup_copy_exists = storage.exists(&backup_copy)?;

    if !archive_exists && !archive_copy_exists && !backup_exists && !backup_copy_exists {
        let archive_dir = format!("{ARCHIVE_PATH}/{stanza}");
        let backup_dir = format!("{BACKUP_PATH}/{stanza}");
        let archive_not_empty = path_not_empty(&storage, &archive_dir)?;
        let backup_not_empty = path_not_empty(&storage, &backup_dir)?;

        if archive_not_empty || backup_not_empty {
            let message = format!(
                "{}{}{}not empty",
                if backup_not_empty {
                    "backup directory "
                } else {
                    ""
                },
                if backup_not_empty && archive_not_empty {
                    "and/or "
                } else {
                    ""
                },
                if archive_not_empty {
                    "archive directory "
                } else {
                    ""
                },
            );
            return Err(Error::throw(error_type("path-not-empty"), message));
        }

        let archive = InfoArchive::new(pg_control.version, pg_control.system_id, format);
        info_archive_save_to_storage(&archive, &storage, &archive_file)?;

        let backup = InfoBackup::new(
            pg_control.version,
            pg_control.system_id,
            pg_control.catalog_version,
            format,
        );
        info_backup_save_to_storage(&backup, &storage, &backup_file)?;

        return Ok(());
    }

    if (archive_exists || archive_copy_exists) && (backup_exists || backup_copy_exists) {
        let archive_path = Path::new(repo_path).join(&archive_file);
        let backup_path = Path::new(repo_path).join(&backup_file);
        let archive = info_archive_load_file(
            archive_path
                .to_str()
                .expect("repo path must be valid UTF-8"),
            None,
        )?;
        let backup = info_backup_load_file(
            backup_path.to_str().expect("repo path must be valid UTF-8"),
            None,
        )?;

        check_stanza_info(repo_name, &archive, &backup)?;
        check_stanza_info_pg(pg_control, &archive)?;

        let mut copied = false;

        if !archive_exists || !archive_copy_exists {
            let (source, destination) = if archive_exists {
                (&archive_file, &archive_copy)
            } else {
                (&archive_copy, &archive_file)
            };
            copy_storage_file(&storage, source, destination)?;
            copied = true;
        }

        if !backup_exists || !backup_copy_exists {
            let (source, destination) = if backup_exists {
                (&backup_file, &backup_copy)
            } else {
                (&backup_copy, &backup_file)
            };
            copy_storage_file(&storage, source, destination)?;
            copied = true;
        }

        if !copied {
            let _ = log_info(
                "command/stanza/create",
                "cmdStanzaCreate",
                &format!("stanza '{stanza}' already exists on {repo_name} and is valid"),
            );
        }

        return Ok(());
    }

    let detail = if archive_exists || archive_copy_exists {
        "archive.info exists but backup.info is missing"
    } else {
        "backup.info exists but archive.info is missing"
    };

    Err(Error::throw(
        error_type("file-missing"),
        format!("{detail} on {repo_name}\nHINT: this may be a symptom of repository corruption!"),
    ))
}

fn path_not_empty(storage: &PosixStorage, path: &str) -> Result<bool> {
    let info = storage.info(path, InfoLevel::Exists, true)?;
    if !info.exists {
        return Ok(false);
    }

    Ok(!storage.info_list(path, InfoLevel::Exists)?.is_empty())
}

fn copy_storage_file(storage: &PosixStorage, source: &str, destination: &str) -> Result<()> {
    let bytes = storage.open_read(source, 0, None)?;
    let options = write_options_default();
    let mut write = storage.new_write(destination, &options);
    write.set_compression(None);
    write.open()?;
    write.write(&bytes)?;
    write.close()
}

fn check_stanza_info(repo_name: &str, archive: &InfoArchive, backup: &InfoBackup) -> Result<()> {
    let archive_info = archive.current_data();
    let backup_info = backup.current_pg_data();

    if archive_info.id != backup_info.id
        || archive_info.system_id != backup_info.system_id
        || archive_info.version != backup_info.version
    {
        return Err(Error::throw(
            error_type("file-invalid"),
            format!(
                "backup info file and archive info file do not match\n\
archive: id = {}, version = {}, system-id = {}\n\
backup : id = {}, version = {}, system-id = {}\n\
HINT: this may be a symptom of repository corruption!",
                archive_info.id,
                pg_version_to_str(archive_info.version).log_text(),
                archive_info.system_id,
                backup_info.id,
                pg_version_to_str(backup_info.version).log_text(),
                backup_info.system_id,
            ),
        ));
    }

    if archive.format != backup.format {
        let max_format = archive.format.max(backup.format);
        return Err(Error::throw(
            error_type("file-invalid"),
            format!(
                "backup info file and archive info file are at different repository formats\n\
archive: format = {}\n\
backup : format = {}\n\
HINT: run stanza-upgrade with --{repo_name}-format={max_format} to complete an interrupted upgrade.",
                archive.format, backup.format,
            ),
        ));
    }

    Ok(())
}

fn check_stanza_info_pg(pg_control: &PgControl, archive: &InfoArchive) -> Result<()> {
    let archive_info = archive.current_data();

    if pg_control.version != archive_info.version || pg_control.system_id != archive_info.system_id
    {
        return Err(Error::throw(
            error_type("file-invalid"),
            "backup and archive info files exist but do not match the database\n\
HINT: is this the correct stanza?\n\
HINT: did an error occur during stanza-upgrade?",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn format_error_info_is_available() {
        // Guard against a deleted error-table entry used by the mismatch path.
        assert_eq!(super::error_type("file-invalid").code, 28);
        assert_eq!(super::error_type("path-not-empty").code, 40);
    }
}
