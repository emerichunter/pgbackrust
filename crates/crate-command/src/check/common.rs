//! PgBackRust port of pgBackRest `src/command/check/common.c`.
//!
//! # Parity
//! - `check_archive_command` — `archive_command` must name the project binary
//!   (`checkArchiveCommand()`).
//! - `check_db_config` — the configured `pg-path`/version must match the running cluster, and the
//!   archive configuration must be usable when the command checks it (`checkDbConfig()`).
//! - `check_stanza_info_format` — `archive.info` and `backup.info` must be at the same repository
//!   format (`checkStanzaInfoFormat()`).
//! - `check_stanza_info` — `archive.info` and `backup.info` must describe the same database
//!   (`checkStanzaInfo()`).
//! - `check_stanza_info_pg` — the loaded info files must agree with the current cluster
//!   (`checkStanzaInfoPg()`).
//!
//! The info-file reader here resolves the repository path from the loaded configuration and reads
//! through [`info_archive_load_file`]/[`info_backup_load_file`]. Those readers are the crate-info
//! entry points the rest of the command layer already uses; a remote or non-POSIX repository is a
//! property of that reader, not of this module.

use crate_config::config::{
    cfg_option_bool, cfg_option_group_name, cfg_option_idx_display, cfg_option_idx_name,
    cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_test, cfg_option_str,
    cfg_option_valid,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::spec::CIPHER_TYPE_NONE;
use crate_error::{Error, Result, error_type};
use crate_info::info_archive::{InfoArchive, info_archive_load_file};
use crate_info::info_backup::{InfoBackup, info_backup_load_file};
use crate_info::info_pg::{InfoPg, pg_version_to_str};
use crate_postgres::db::Db;

/// The project binary name `archive_command` must contain (`PROJECT_BIN`, build.h).
pub const PROJECT_BIN: &str = "pgbackrest";

/// Repository archive directory (`STORAGE_REPO_ARCHIVE`).
const ARCHIVE_PATH: &str = "archive";

/// Repository backup directory (`STORAGE_REPO_BACKUP`).
const BACKUP_PATH: &str = "backup";

/// The database properties `check_db_config` compares against the configured `pg-path`.
///
/// Mirrors the four `Db` accessors `checkDbConfig()` reads (`dbPgVersion`, `dbPgDataPath`,
/// `dbArchiveMode`, `dbArchiveCommand`) without requiring a live session at the call site. The
/// command layer fills it from whatever database object it has; a caller with no archive checks
/// leaves the archive fields `None`.
#[derive(Debug, Clone)]
pub struct DbConfig {
    /// `dbPgVersion()`.
    pub version: u32,
    /// `dbPgDataPath()`.
    pub data_path: String,
    /// `dbArchiveMode()`; `None` when the cluster was not asked.
    pub archive_mode: Option<String>,
    /// `dbArchiveCommand()`; `None` when unset.
    pub archive_command: Option<String>,
}

impl DbConfig {
    /// Build the context from the upstream `Db` accessors `checkDbConfig()` reads: `dbPgVersion()`,
    /// `dbPgDataPath()`, `dbArchiveMode()` and `dbArchiveCommand()` (common.c:60-73).
    ///
    /// The archive fields are always present for a live session: `dbOpen()` refuses to proceed
    /// when any of the `pg_settings` rows is null, so a session that exists has read all four.
    #[must_use]
    pub fn from_db(db: &Db) -> Self {
        Self {
            version: db.pg_version(),
            data_path: db.pg_data_path().to_string(),
            archive_mode: Some(db.archive_mode().to_string()),
            archive_command: Some(db.archive_command().to_string()),
        }
    }
}

/// Validate the `archive_command` setting, mirroring `checkArchiveCommand()` (common.c:21-45).
///
/// The command must be set and must contain the project binary name, otherwise an
/// `archive-command-invalid` error is raised with the upstream message. A missing command is
/// rendered as `[null]`.
///
/// # Errors
/// `archive-command-invalid` when the command is missing or does not name the project binary.
pub fn check_archive_command(archive_command: Option<&str>) -> Result<bool> {
    let result = matches!(archive_command, Some(command) if command.contains(PROJECT_BIN));

    if !result {
        return Err(Error::throw(
            error_type("archive-command-invalid"),
            format!(
                "archive_command '{}' must contain {}",
                archive_command.unwrap_or("[null]"),
                PROJECT_BIN
            ),
        ));
    }

    Ok(result)
}

/// Check the configured path and version against the database, mirroring `checkDbConfig()`
/// (common.c:51-105).
///
/// The version and data path from `pg_control` must match the configured `pg-path`; a mismatch is
/// a `db-mismatch` error naming both `pg-path` and `pg-port`. When the command checks the archive
/// configuration (not a standby, `archive-check` valid and enabled), `archive_mode` must not be
/// `off`, must not be `always` unless `archive-mode-check` is disabled, and `archive_command` must
/// name the project binary.
///
/// # Errors
/// `db-mismatch`, `archive-disabled`, `feature-not-supported`, or `archive-command-invalid`.
pub fn check_db_config(
    pg_version: u32,
    pg_idx: usize,
    db: &DbConfig,
    is_standby: bool,
) -> Result<()> {
    let db_version = db.version;
    let db_path = db.data_path.as_str();
    let configured_path = cfg_option_idx_str(ConfigOption::PgPath, pg_idx);

    if pg_version != db_version || configured_path.as_bytes() != db_path.as_bytes() {
        let display = cfg_option_idx_display(ConfigOption::PgPath, pg_idx);
        return Err(Error::throw(
            error_type("db-mismatch"),
            format!(
                "version '{}' and path '{}' queried from cluster do not match version '{}' and '{}' read from \
                 '{}/global/pg_control'\n\
                 HINT: the {} and {} settings likely reference different clusters.",
                pg_version_to_str(db_version).log_text(),
                db_path,
                pg_version_to_str(pg_version).log_text(),
                display,
                display,
                cfg_option_idx_name(ConfigOption::PgPath, pg_idx),
                cfg_option_idx_name(ConfigOption::PgPort, pg_idx),
            ),
        ));
    }

    // Check archive configuration if option is valid for the command and set
    if !is_standby
        && cfg_option_valid(ConfigOption::ArchiveCheck)
        && cfg_option_bool(ConfigOption::ArchiveCheck)
    {
        let archive_mode = db.archive_mode.as_deref().unwrap_or("");

        // Error if archive_mode = off since backup start will fail
        if archive_mode == "off" {
            return Err(Error::throw(
                error_type("archive-disabled"),
                "archive_mode must be enabled",
            ));
        }

        // Error if archive_mode = always unless check is disabled (support has not been added yet)
        if cfg_option_bool(ConfigOption::ArchiveModeCheck) && archive_mode == "always" {
            return Err(Error::throw(
                error_type("feature-not-supported"),
                "archive_mode=always not supported",
            ));
        }

        // Check if archive_command is set and is valid
        check_archive_command(db.archive_command.as_deref())?;
    }

    Ok(())
}

/// The `repoN-format` option name for a repository index.
///
/// `cfg_option_idx_name` renders the indexed name from the option's runtime group data, which is
/// empty for `repo-format` because the `check` command does not list it. The check still reports
/// the name the user must pass to `stanza-upgrade`, so it is composed from the repository group
/// index the same way `cfgOptionIdxName()` composes it from the static option table.
fn repo_format_option_name(repo_idx: usize) -> String {
    format!(
        "{}-format",
        cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx)
    )
}

/// Validate that the archive and backup info files are at the same repository format, mirroring
/// `checkStanzaInfoFormat()` (common.c:110-135).
///
/// A mismatch is the interrupted-`stanza-upgrade` case: the hint names the repository the mismatch
/// was found in and the newer format.
///
/// # Errors
/// `file-invalid` when the two formats differ.
pub fn check_stanza_info_format(
    repo_idx: usize,
    archive_format: u32,
    backup_format: u32,
) -> Result<()> {
    if archive_format != backup_format {
        let newer = archive_format.max(backup_format);
        return Err(Error::throw(
            error_type("file-invalid"),
            format!(
                "backup info file and archive info file are at different repository formats\n\
                 archive: format = {}\n\
                 backup : format = {}\n\
                 HINT: run stanza-upgrade with --{}={} to complete an interrupted upgrade.",
                archive_format,
                backup_format,
                repo_format_option_name(repo_idx),
                newer,
            ),
        ));
    }

    Ok(())
}

/// Validate the archive and backup info files against each other, mirroring `checkStanzaInfo()`
/// (common.c:141-177).
///
/// The current database entry of each info file must agree on id, version and system id; the
/// repository formats must agree as well.
///
/// # Errors
/// `file-invalid` when the two files disagree.
pub fn check_stanza_info(
    repo_idx: usize,
    archive: &InfoPg,
    archive_format: u32,
    backup: &InfoPg,
    backup_format: u32,
) -> Result<()> {
    let archive_info = archive.data_current();
    let backup_info = backup.data_current();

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

    check_stanza_info_format(repo_idx, archive_format, backup_format)
}

/// A repository's configured cipher: the `repo[N]-cipher-type` id and passphrase.
///
/// `repo-cipher-type` is deliberately left unset by the config loader when the user does not
/// choose one (parse_config.rs), so this reads the group only when the option is set and otherwise
/// returns `none`, exactly what `cfgCipherSpecMainIdx()` derives from the default.
pub fn repo_cipher(repo_idx: usize) -> (u64, Option<std::string::String>) {
    if cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
        let cipher_type = cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx);
        if cipher_type != CIPHER_TYPE_NONE {
            return (
                cipher_type,
                Some(cfg_option_idx_str(ConfigOption::RepoCipherPass, repo_idx)),
            );
        }
    }

    (CIPHER_TYPE_NONE, None)
}

/// Load one repository's `archive.info` and `backup.info`.
///
/// Mirrors `infoArchiveRepoIdx()` + `infoBackupRepoIdxP()`: the path is
/// `<repo>/<archive|backup>/<stanza>/<file>.info` and the passphrase is the configured repository
/// cipher, if any.
///
/// # Errors
/// The `file-missing`/`file-invalid`/crypto errors the info readers raise.
pub fn load_stanza_info_pair(repo_idx: usize) -> Result<(InfoArchive, InfoBackup)> {
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);

    let (_cipher_type, pass) = repo_cipher(repo_idx);
    let cipher_pass: Option<Vec<u8>> = pass.map(std::string::String::into_bytes);

    let archive_file = format!("{repo_path}/{ARCHIVE_PATH}/{stanza}/archive.info");
    let backup_file = format!("{repo_path}/{BACKUP_PATH}/{stanza}/backup.info");

    let archive = info_archive_load_file(&archive_file, cipher_pass.as_deref())?;
    let backup = info_backup_load_file(&backup_file, cipher_pass.as_deref())?;

    Ok((archive, backup))
}

/// Load and validate the database data of the info files against each other and the current
/// database, mirroring `checkStanzaInfoPg()` (common.c:183-213).
///
/// # Errors
/// `file-invalid` when the info files disagree with each other or with the current database, plus
/// any load error from [`load_stanza_info_pair`].
pub fn check_stanza_info_pg(repo_idx: usize, pg_version: u32, pg_system_id: u64) -> Result<()> {
    let (archive, backup) = load_stanza_info_pair(repo_idx)?;

    check_stanza_info(
        repo_idx,
        &archive.info_pg,
        archive.format,
        &backup.info_pg,
        backup.format,
    )?;

    let archive_pg = archive.info_pg.data_current();

    if pg_version != archive_pg.version || pg_system_id != archive_pg.system_id {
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
    use super::{PROJECT_BIN, check_archive_command};

    /// `checkArchiveCommand()` accepts the project binary and rejects everything else, with the
    /// upstream messages (checkTest.c, `checkArchiveCommand()` cases).
    #[test]
    fn archive_command_must_name_the_project_binary() {
        assert_eq!(
            check_archive_command(None)
                .expect_err("null command")
                .message(),
            format!("archive_command '[null]' must contain {PROJECT_BIN}")
        );
        assert_eq!(
            check_archive_command(Some(""))
                .expect_err("empty command")
                .message(),
            format!("archive_command '' must contain {PROJECT_BIN}")
        );
        assert_eq!(
            check_archive_command(Some("backrest"))
                .expect_err("no project name")
                .message(),
            format!("archive_command 'backrest' must contain {PROJECT_BIN}")
        );
        assert!(
            check_archive_command(Some("pgbackrest --stanza=demo archive-push %p"))
                .expect("valid command")
        );
    }
}
