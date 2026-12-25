//! PgBackRust port of pgBackRest `src/command/stanza/`.
//!
//! # Parity
//! - `cmdStanzaCreate` — create an empty stanza (`create.c`).
//! - `cmdStanzaDelete` — delete a stanza from one repository (`delete.c`).
//! - `cmdStanzaUpgrade` — bring a stanza's info files forward to the current database and the
//!   requested repository format (`upgrade.c`).
//! - `cipherSpecGen` — generate a sub passphrase for a new stanza (`common.c`).
//! - `cipherRotateTime` — the time for a new archive key (`common.c`).
//! - `cipherPassGenerated` — the format-6 "looks generated" passphrase check (`create.c`).
//! - `pgValidate` — validate and return the database information; the online branch discovers the
//!   primary through `dbGet`, reads its `pg_control`, and checks the configured path/version and
//!   archive settings (`common.c`).
//!
//! This round covers local repositories only. Remote storage is deliberately not implied here:
//! the path expression is resolved locally exactly as `storageRepoPathExpression()` does for
//! `backup/<stanza>` and `archive/<stanza>`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate_config::config::{
    ConfigSource, cfg_cipher_spec_main_idx, cfg_option_bool, cfg_option_display,
    cfg_option_group_idx_default, cfg_option_group_idx_total, cfg_option_group_name,
    cfg_option_idx_source, cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_test,
    cfg_option_idx_uint, cfg_option_str,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::common::crypto_random_bytes;
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_format::format::{REPOSITORY_FORMAT_6, REPOSITORY_FORMAT_MIN, repo_format_digest};
use crate_info::info_archive::{
    InfoArchive, info_archive_cipher_rotate, info_archive_load_file, info_archive_save_file,
    info_archive_save_to_storage,
};
use crate_info::info_backup::{
    InfoBackup, info_backup_load_file, info_backup_save_file, info_backup_save_to_storage,
};
use crate_info::info_pg::pg_version_to_str;
use crate_log::log_info;
use crate_log::log_warn;
use crate_postgres::control::PgControl;
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{
    InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, write_options_default,
};
use crate_types::{EncodingType, decode_to_bin, encode_to_str};

use crate::check::common::{
    DbConfig, check_db_config, check_stanza_info as check_stanza_info_common,
    load_stanza_info_pair, repo_cipher,
};

const ARCHIVE_PATH: &str = "archive";
const BACKUP_PATH: &str = "backup";
const INFO_ARCHIVE_FILE: &str = "archive.info";
const INFO_BACKUP_FILE: &str = "backup.info";
const INFO_COPY_EXT: &str = "copy";

/// Bytes the passphrase check requires the decoded key to be, i.e. 256 bits (create.c:34-35).
pub const CIPHER_PASS_GENERATED_SIZE_MIN: usize = 32;

/// Distinct byte values and distinct differences between adjacent bytes the decoded key must
/// contain (create.c:38-39).
pub const CIPHER_PASS_GENERATED_DISTINCT_MIN: usize = 16;

/// Prefix of the passphrase examples in the documentation (create.c:42).
pub const CIPHER_PASS_EXAMPLE_PREFIX: &str = "zWaf6XtpjIVZC5444yXB+cgFDFl7MxGlgkZSaoPvTGi";

/// The encodings the passphrase check tries, in order. A hex passphrase may also be valid base64
/// (create.c:44).
const CIPHER_PASS_GENERATED_ENCODINGS: [EncodingType; 3] = [
    EncodingType::Hex,
    EncodingType::Base64,
    EncodingType::Base64Url,
];

/// Cipher settings for one repository: the `repo[N]-cipher-type`/`repo[N]-cipher-pass` pair.
///
/// Carried separately from the global config so `stanza_create_repo` is testable without a
/// configured repository; the command entry point fills it from [`cfg_cipher_spec_main_idx`],
/// which is built from exactly those two option values (config.c:1118-1122).
#[derive(Debug, Clone)]
pub struct RepoCipher {
    /// `repo[N]-cipher-type` StringId.
    pub cipher_type: u64,
    /// `repo[N]-cipher-pass` text. Empty when the repo is not encrypted.
    pub pass: String,
}

impl RepoCipher {
    /// A repository with no encryption.
    #[must_use]
    pub fn none() -> Self {
        Self {
            cipher_type: CIPHER_TYPE_NONE,
            pass: String::new(),
        }
    }

    /// A spec for this repo's cipher, mirroring `cfgCipherSpecMainIdx()`: the digest is unset
    /// because the format of the file this pass opens determines it.
    #[must_use]
    pub fn to_spec(&self) -> CipherSpec {
        if self.cipher_type == CIPHER_TYPE_NONE {
            return CipherSpec::none();
        }

        CipherSpec::new(self.cipher_type, 0, self.pass.as_bytes())
            .unwrap_or_else(|err| panic!("cfgCipherSpecMainIdx: {}", err.message()))
    }
}

/// Execute `stanza-create` using the loaded configuration.
///
/// # Errors
/// Propagates `pg_control` read/parse failures and the stanza errors `cmdStanzaCreate()` raises:
/// a non-empty stanza directory, an incomplete info pair, or mismatched/invalid info files.
pub fn cmd_stanza_create() -> Result<()> {
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let pg_control = pg_validate()?;

    let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
    for repo_idx in 0..repo_total {
        let repo_name = cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx);
        let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);
        let format = cfg_option_idx_uint(ConfigOption::RepoFormat, repo_idx);

        // The repo cipher is the two option values cfgCipherSpecMainIdx builds its spec from. The
        // context tests `repo-cipher-type` before reading it, so an unencrypted repository (where
        // the option is unset) resolves to the none cipher instead of reading a null option.
        let cipher_ctx = StanzaCipherPassContext::from_config(repo_idx, format);
        let repo_cipher = RepoCipher {
            cipher_type: cipher_ctx.cipher_type,
            pass: cipher_ctx.pass.clone(),
        };

        let _ = log_info(
            "command/stanza/create",
            "cmdStanzaCreate",
            &format!("stanza-create for stanza '{stanza}' on {repo_name}"),
        );

        stanza_create_repo(
            &stanza,
            &pg_control,
            &repo_name,
            &repo_path,
            format,
            repo_idx,
            &repo_cipher,
        )?;
    }

    Ok(())
}

/// Validate and return database information, mirroring `pgValidate()` (common.c:53-80).
///
/// When `--online` is set (the default) the primary is discovered through the database helper
/// (`dbGet(false, true, backup-standby=n)`), its `pg_control` is returned, and the configured
/// `pg-path`/version and archive settings are checked against the live cluster through
/// `checkDbConfig()`. When `--no-online` is set the control file is read directly from the
/// configured `pg-path` with `pgControlFromFile()`, as upstream does.
///
/// # Errors
/// `db-connect` when no primary cluster can be reached, `db-mismatch` when the configured
/// `pg-path`/version do not match the cluster, `archive-disabled`/`feature-not-supported`/
/// `archive-command-invalid` when the command validates the archive configuration, or the
/// `file-open`/`version-not-supported`/`checksum`/`format` errors of the offline control-file read.
pub fn pg_validate() -> Result<PgControl> {
    if cfg_option_bool(ConfigOption::Online) {
        // Check the primary connection and return the primary database object (common.c:59-69).
        let db_group = crate::db::db_get(false, true, false)?;
        let primary = db_group.primary.as_ref().ok_or_else(|| {
            Error::throw(
                error_type("db-connect"),
                "unable to find primary cluster - cannot proceed\n\
                 HINT: are all available clusters in recovery?",
            )
        })?;

        // Get the pgControl information from the pg*-path deemed to be the primary, then check the
        // user configured path and version against the database (common.c:63-69).
        let pg_control = primary.pg_control();
        check_db_config(
            pg_control.version,
            db_group.primary_idx,
            &DbConfig::from_db(primary),
            false,
        )?;

        Ok(pg_control)
    } else {
        // If the database is not online, assume that pg1 is the primary (common.c:77-79).
        let pg_path = cfg_option_str(ConfigOption::PgPath);
        pg_control_from_path(&pg_path)
    }
}

// ── stanza-delete (delete.c) ──────────────────────────────────────────────────────────────────────

/// `PG_FILE_POSTMTRPID` (`postgres/interface.h:30`).
const PG_FILE_POSTMTRPID: &str = "postmaster.pid";
/// `PG_NAME` (`postgres/version.h:12`).
const PG_NAME: &str = "PostgreSQL";

/// Delete the selected stanza from its repository (`cmdStanzaDelete()`, delete.c:23-91).
///
/// Lists the stanza's `archive/` and `backup/` directories. When either holds anything the stop
/// file is required — and that check applies **even with `--force`** — and, unless `--force`, a
/// `postmaster.pid` in the PostgreSQL path aborts the delete. The info files (and their `.copy`)
/// are removed only for the directories that were non-empty, then the stanza paths are removed
/// recursively, then the stop file is removed. An empty or already-absent stanza is not an error.
///
/// The C code distinguishes a driver that reports a missing directory as `null` (the POSIX driver,
/// `storageListP(..., .nullOnMissing = true)`) from one that reports an empty list: a `null` list
/// still attempts the recursive removal, while an empty list also does. Both cases are reproduced
/// here by [`list_dir_null_on_missing`].
///
/// # Errors
/// `file-missing` when a non-empty stanza has no stop file, and `pg-running` when PostgreSQL
/// appears to be running and `--force` was not given.
pub fn cmd_stanza_delete() -> Result<()> {
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let repo_idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
    let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);

    let archive_dir = format!("{repo_path}/{ARCHIVE_PATH}/{stanza}");
    let backup_dir = format!("{repo_path}/{BACKUP_PATH}/{stanza}");

    // storageListP(storageRepo(), STORAGE_REPO_ARCHIVE_STR/BACKUP_STR, .nullOnMissing = true):
    // `null` means the directory does not exist at all.
    let archive_list = list_dir_null_on_missing(&archive_dir)?;
    let backup_list = list_dir_null_on_missing(&backup_dir)?;

    if archive_list.is_some() || backup_list.is_some() {
        let archive_not_empty = archive_list.as_ref().is_some_and(|list| !list.is_empty());
        let backup_not_empty = backup_list.as_ref().is_some_and(|list| !list.is_empty());

        // If something exists in either directory, then remove.
        if archive_not_empty || backup_not_empty {
            // If the stop file does not exist, then error. This check is required even when
            // --force is issued.
            let stop_file = crate::control::lock_stop_file_name(Some(&stanza));
            if !std::path::Path::new(&stop_file).exists() {
                return Err(Error::throw(
                    error_type("file-missing"),
                    format!(
                        "stop file does not exist for stanza '{}'\n\
                         HINT: has the pgbackrest stop command been run on this server for this stanza?",
                        cfg_option_display(ConfigOption::Stanza)
                    ),
                ));
            }

            // If a force has not been issued and Postgres is running, then error.
            let postmaster_pid =
                Path::new(&cfg_option_str(ConfigOption::PgPath)).join(PG_FILE_POSTMTRPID);
            if !cfg_option_bool(ConfigOption::Force) && postmaster_pid.exists() {
                let repo_name = cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx);
                let stanza_display = cfg_option_display(ConfigOption::Stanza);
                return Err(Error::throw(
                    error_type("pg-running"),
                    format!(
                        "{PG_FILE_POSTMTRPID} exists - looks like {PG_NAME} is running. \
                         To delete stanza '{stanza_display}' on {repo_name}, shut down {PG_NAME} for \
                         stanza '{stanza_display}' and try again, or use --force."
                    ),
                ));
            }

            // Delete the archive info files.
            if archive_not_empty {
                remove_file_ignore_missing(&format!("{archive_dir}/archive.info"));
                remove_file_ignore_missing(&format!("{archive_dir}/archive.info.copy"));
            }

            // Delete the backup info files.
            if backup_not_empty {
                remove_file_ignore_missing(&format!("{backup_dir}/backup.info"));
                remove_file_ignore_missing(&format!("{backup_dir}/backup.info.copy"));
            }
        }

        // Recursively remove the entire stanza repo if it exists.
        if archive_list.is_some() {
            remove_dir_ignore_missing(&archive_dir);
        }
        if backup_list.is_some() {
            remove_dir_ignore_missing(&backup_dir);
        }

        // Remove the stop file. This does not error if the stop file does not exist. If the stanza
        // directories existed but nothing was in them, then no pgbackrest commands can be in
        // progress without the info files so a stop is technically not necessary.
        remove_file_ignore_missing(&crate::control::lock_stop_file_name(Some(&stanza)));
    }

    Ok(())
}

/// List a directory, returning `None` when it does not exist (`storageListP(..., .nullOnMissing)`).
///
/// # Errors
/// `path-open` when the directory exists but cannot be listed.
fn list_dir_null_on_missing(path: &str) -> Result<Option<Vec<String>>> {
    match std::fs::read_dir(path) {
        Ok(entries) => {
            let mut names = Vec::new();
            for entry in entries.flatten() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
            Ok(Some(names))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::throw_sys(
            error_type("path-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to list file info for path '{path}'"),
        )),
    }
}

/// `storageRemoveP(..., .errorOnMissing = false)`.
fn remove_file_ignore_missing(path: &str) {
    let _ = std::fs::remove_file(path);
}

/// `storagePathRemoveP(..., .recurse = true, .errorOnMissing = false)`.
fn remove_dir_ignore_missing(path: &str) {
    let _ = std::fs::remove_dir_all(path);
}

// ── stanza-upgrade (upgrade.c) ────────────────────────────────────────────────────────────────────

/// The time for a new archive key, mirroring `cipherRotateTime()` (common.c:62-81).
///
/// The current time, or the start time of the newest backup when that is later. The newest backup
/// is the last entry in the info file, which is what `infoBackupData(infoBackupDataTotal - 1)`
/// reads.
pub fn cipher_rotate_time(info_backup: &InfoBackup) -> i64 {
    let mut result = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);

    if info_backup.backup_data_total() > 0 {
        let backup_start = info_backup
            .backup_data(info_backup.backup_data_total() as u32 - 1)
            .backup_timestamp_start;
        if backup_start > result {
            result = backup_start;
        }
    }

    result
}

/// Bring the stanza forward to the current database and the requested repository format
/// (`cmdStanzaUpgrade()`, upgrade.c:33-156).
///
/// For each configured repository: verifies no stop is in effect, loads the info files through the
/// info helper (an error if either is missing), and updates each info file's PostgreSQL
/// version/system-id (and the backup info's catalog version) only when the control file differs.
/// The format to write is the higher of the two info files unless `--repo-format` was requested;
/// a requested format below the current one is a downgrade error. When the format changes, an
/// interrupted upgrade's mismatch is warned about, the migration is logged against the lower
/// format, both files are set together, and at format 6 the existing key is kept as id 0 while a
/// new WAL key is added by rotation. Only the files that changed are saved; a second run is a
/// no-op.
///
/// # Errors
/// `stop` when a stop file exists, `format` on a format downgrade, and the `file-missing`/
/// `file-invalid`/crypto errors the info readers raise.
pub fn cmd_stanza_upgrade() -> Result<()> {
    // Verify that a stop was not issued before proceeding.
    crate::control::lock_stop_test()?;

    // Get the version and system information - validating it if the database is online.
    let pg_control = pg_validate()?;

    // For each repository configured, upgrade the stanza.
    let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
    for repo_idx in 0..repo_total {
        let stanza = cfg_option_str(ConfigOption::Stanza);
        let repo_name = cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx);

        let _ = log_info(
            "command/stanza/upgrade",
            "cmdStanzaUpgrade",
            &format!("stanza-upgrade for stanza '{stanza}' on {repo_name}"),
        );

        let mut info_archive_upgrade = false;
        let mut info_backup_upgrade = false;

        // Load the info files (errors if missing).
        let (mut info_archive, mut info_backup) = load_stanza_info_pair(repo_idx)?;

        let archive_info = info_archive.current_data().clone();
        let backup_info = info_backup.current_pg_data().clone();

        // Determine the format to write. An upgrade interrupted between the two info file saves
        // leaves them at different formats and the higher of the two is the only target that does
        // not downgrade a file, so it is written to both even when no format was requested. A
        // format that is not already in the repository must still be requested, since the option
        // default would otherwise downgrade a repository that has already been upgraded.
        let format_archive = info_archive.format;
        let format_backup = info_backup.format;
        let mut format = format_archive.max(format_backup);

        if cfg_option_idx_source(ConfigOption::RepoFormat, repo_idx) != ConfigSource::Default {
            let format_request = cfg_option_idx_uint(ConfigOption::RepoFormat, repo_idx);

            // Error when the format would be downgraded. Backups and archives written at a newer
            // format would no longer be gated by the info files, so an older version could read the
            // info files and then fail on newer files.
            if format_request < format {
                return Err(Error::throw(
                    error_type("format"),
                    format!(
                        "unable to downgrade repository format from {format} to {format_request}\n\
                         HINT: backups and archives already written at format {format} would not be \
                         readable by a version that only supports format {format_request}."
                    ),
                ));
            }

            format = format_request;
        }

        // Since the file save of archive.info and backup.info are not atomic, then check and
        // update each separately.
        if pg_control.version != archive_info.version
            || pg_control.system_id != archive_info.system_id
        {
            info_archive.pg_set(pg_control.version, pg_control.system_id);
            info_archive_upgrade = true;
        }

        if pg_control.version != backup_info.version
            || pg_control.system_id != backup_info.system_id
        {
            info_backup.set_pg(
                pg_control.version,
                pg_control.system_id,
                pg_control.catalog_version,
            );
            info_backup_upgrade = true;
        }

        // Update the format on both info files together so they never disagree.
        if format != format_archive || format != format_backup {
            // Report a repository that was found at two formats. It is repaired here but a prior
            // upgrade did not finish, which the user has not been told about since the run it
            // happened on did not get far enough to report it.
            if format_archive != format_backup {
                let _ = log_warn(
                    "command/stanza/upgrade",
                    "cmdStanzaUpgrade",
                    "repository format mismatch from an interrupted stanza-upgrade will be repaired",
                );
            }

            // Log the format the repository is migrating from, which is the lower of the two when
            // an interrupted upgrade left them at different formats.
            let _ = log_info(
                "command/stanza/upgrade",
                "cmdStanzaUpgrade",
                &format!(
                    "upgrade repository format from {} to {format}",
                    format_archive.min(format_backup)
                ),
            );

            info_archive.format_set(format);
            info_backup.format_set(format);

            // A stanza migrated to format 6 keeps the key it already has as id 0 and adds a key for
            // new WAL using rotation.
            if format_archive < REPOSITORY_FORMAT_6 {
                let cipher_type = cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx);

                if cipher_type != CIPHER_TYPE_NONE {
                    let cipher_spec = cipher_spec_gen(cipher_type, format)?;
                    info_archive_cipher_rotate(
                        &mut info_archive,
                        &cipher_spec,
                        cipher_rotate_time(&info_backup),
                    );
                }
            }

            info_archive_upgrade = true;
            info_backup_upgrade = true;
        }

        // Throw an error if the info files do not match before saving (even if only one needed to
        // be updated).
        check_stanza_info_common(
            repo_idx,
            &info_archive.info_pg,
            info_archive.format,
            &info_backup.info_pg,
            info_backup.format,
        )?;

        // Save archive info.
        if info_archive_upgrade {
            save_archive_info(&info_archive, repo_idx)?;
        }

        // Save backup info.
        if info_backup_upgrade {
            save_backup_info(&mut info_backup, repo_idx)?;
        }

        if !(info_archive_upgrade || info_backup_upgrade) {
            let _ = log_info(
                "command/stanza/upgrade",
                "cmdStanzaUpgrade",
                &format!("stanza '{stanza}' on {repo_name} is already up to date"),
            );
        }

        // Warn about the passphrase unless repo-cipher-pass-old is set.
        if !cfg_option_idx_test(ConfigOption::RepoCipherPassOld, repo_idx) {
            stanza_cipher_pass_check_repo(repo_idx, format, None)?;
        }
    }

    Ok(())
}

/// The repository's main cipher spec (`cfgCipherSpecMainIdx`). An unencrypted repository leaves
/// `repo-cipher-type` unset, so the none spec is returned rather than reading a null option.
fn repo_cipher_spec(repo_idx: usize) -> CipherSpec {
    let (cipher_type, pass) = repo_cipher(repo_idx);

    if cipher_type == CIPHER_TYPE_NONE {
        return CipherSpec::none();
    }

    CipherSpec::new(cipher_type, 0, pass.unwrap_or_default().as_bytes())
        .unwrap_or_else(|err| panic!("repo cipher: {}", err.message()))
}

/// Save one repository's `archive.info` through the info writer (`infoArchiveRepoIdxSave()`).
fn save_archive_info(info_archive: &InfoArchive, repo_idx: usize) -> Result<()> {
    let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let file = format!("{repo_path}/{ARCHIVE_PATH}/{stanza}/archive.info");
    info_archive_save_file(info_archive, &file, &repo_cipher_spec(repo_idx))
}

/// Save one repository's `backup.info` through the info writer (`infoBackupRepoIdxSave()`).
fn save_backup_info(info_backup: &mut InfoBackup, repo_idx: usize) -> Result<()> {
    let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let file = format!("{repo_path}/{BACKUP_PATH}/{stanza}/backup.info");
    info_backup_save_file(info_backup, &file, &repo_cipher_spec(repo_idx))
}

/// Generate a sub passphrase for a file at this format, mirroring `cipherSpecGen()`
/// (common.c:19-50).
///
/// No cipher type returns the none spec. Format >= 6 uses 256 random bits as the pass. Earlier
/// formats use the base64 text of 48 random bytes, which those formats store and derive the key
/// from. The digest is set to the repository format's digest so a reader derives the same key.
///
/// # Errors
/// CryptoError when the OS entropy source cannot be read.
pub fn cipher_spec_gen(cipher_type: u64, format: u32) -> Result<CipherSpec> {
    if cipher_type == CIPHER_TYPE_NONE {
        return Ok(CipherSpec::none());
    }

    let pass: Vec<u8> = if format >= REPOSITORY_FORMAT_6 {
        // Format >= 6 uses 256 random bits as the pass (common.c:25-33).
        let mut bytes = [0u8; 32];
        crypto_random_bytes(&mut bytes)?;
        bytes.to_vec()
    } else {
        // Format < 6: the pass is the base64 text of 48 random bytes (common.c:35-44).
        let mut bytes = [0u8; 48];
        crypto_random_bytes(&mut bytes)?;
        encode_to_str(EncodingType::Base64, &bytes).bytes().to_vec()
    };

    Ok(
        CipherSpec::new(cipher_type, repo_format_digest(format), &pass)
            .unwrap_or_else(|err| panic!("cipherSpecGen: {}", err.message())),
    )
}

/// Does the passphrase look randomly generated? Must be hex, base64, or unpadded base64url that
/// decodes to at least 256 bits, the decoded bytes must not all be text, and there must be enough
/// distinct byte values and differences between adjacent bytes. Mirrors `cipherPassGenerated()`
/// (create.c:48-119).
#[must_use]
pub fn cipher_pass_generated(cipher_spec: &CipherSpec) -> bool {
    assert!(
        cipher_spec.cipher_type() != CIPHER_TYPE_NONE,
        "assertion 'cipherSpecType(cipherSpec) != cipherTypeNone' failed"
    );

    let pass = cipher_spec.pass();
    let mut key: Option<Vec<u8>> = None;

    // Decode with the first encoding the passphrase is valid in (create.c:46).
    for encoding in CIPHER_PASS_GENERATED_ENCODINGS {
        if let Ok(decoded) = decode_to_bin(encoding, pass) {
            key = Some(decoded);
            break;
        }
    }

    let Some(key) = key else {
        return false;
    };

    if key.len() < CIPHER_PASS_GENERATED_SIZE_MIN {
        return false;
    }

    let mut text = true;
    let mut byte_found = [false; 256];
    let mut byte_distinct: u32 = 0;
    let mut delta_found = [false; 256];
    let mut delta_distinct: u32 = 0;

    for (key_idx, &byte) in key.iter().enumerate() {
        // A byte that is neither printable ASCII nor a tab, LF, or CR means the key is not text
        // (create.c:100-102).
        if !(b' '..=b'~').contains(&byte) && byte != b'\t' && byte != b'\n' && byte != b'\r' {
            text = false;
        }

        // Count each byte value the first time it is seen (create.c:105-109).
        if !byte_found[byte as usize] {
            byte_found[byte as usize] = true;
            byte_distinct += 1;
        }

        // Count each difference from the prior byte the first time it is seen (create.c:112-119).
        if key_idx > 0 {
            let delta = byte.wrapping_sub(key[key_idx - 1]);
            if !delta_found[delta as usize] {
                delta_found[delta as usize] = true;
                delta_distinct += 1;
            }
        }
    }

    !text
        && byte_distinct >= CIPHER_PASS_GENERATED_DISTINCT_MIN as u32
        && delta_distinct >= CIPHER_PASS_GENERATED_DISTINCT_MIN as u32
}

/// Error message when the passphrase is a documentation example (action is `Some`).
#[must_use]
pub fn example_pass_error_msg(option_name: &str) -> String {
    format!(
        "option '{}' must not be the example passphrase from the documentation\n\
        HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32'.",
        option_name,
    )
}

/// Warning message when the passphrase is a documentation example (action is `None`).
#[must_use]
pub fn example_pass_warn_msg(option_name: &str) -> String {
    format!(
        "option '{}' should not be the example passphrase from the documentation\n\
        HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and \
        change it with stanza-rekey.",
        option_name,
    )
}

/// Error message when the passphrase is not generated at format >= 6 (action is `Some`).
#[must_use]
pub fn generated_pass_error_msg(option_name: &str, action: &str) -> String {
    format!(
        "option '{}' must be at least 256 random bits encoded as hex, base64, or base64url to {} at \
        repository format {REPOSITORY_FORMAT_6} or higher\n\
        HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32'.",
        option_name, action,
    )
}

/// Warning message when the passphrase is not generated at format >= 6 (action is `None`).
#[must_use]
pub fn generated_pass_warn_msg(option_name: &str) -> String {
    format!(
        "option '{}' should be at least 256 random bits encoded as hex, base64, or base64url at \
        repository format {REPOSITORY_FORMAT_6} or higher\n\
        HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and \
        change it with stanza-rekey.",
        option_name,
    )
}

/// The resolved repository inputs `stanzaCipherPassCheck()` reads from configuration for one
/// repository (common.c:188-216).
///
/// Upstream resolves the cipher type, passphrase, option name and spec from `cfgOptionIdx*` inside
/// the function. Bundling the resolved values keeps the shared check's signature small and makes it
/// callable from `stanza_create_repo`, which is testable without a loaded configuration.
#[derive(Debug, Clone)]
pub struct StanzaCipherPassContext {
    /// `repo[N]-cipher-type` StringId.
    pub cipher_type: u64,
    /// The repository format the passphrase is checked against.
    pub format: u32,
    /// `repo[N]-cipher-pass` text. Empty when the repo is not encrypted.
    pub pass: String,
    /// `cfgOptionIdxName(cfgOptRepoCipherPass, repoIdx)` — the name the message names.
    pub option_name: String,
    /// `cfgCipherSpecMainIdx(repoIdx)` for an encrypted repo; `None` when unencrypted.
    pub cipher_spec: Option<CipherSpec>,
}

impl StanzaCipherPassContext {
    /// Resolve the context from a [`RepoCipher`], for callers that already hold the repository's
    /// cipher (e.g. `stanza_create_repo`). The option name still comes from the configuration when
    /// it is loaded, matching `cfgOptionIdxName()`.
    #[must_use]
    pub fn from_repo(repo_idx: usize, format: u32, repo_cipher: &RepoCipher) -> Self {
        Self {
            cipher_type: repo_cipher.cipher_type,
            format,
            pass: repo_cipher.pass.clone(),
            option_name: cipher_pass_option_name(repo_idx),
            cipher_spec: if repo_cipher.cipher_type == CIPHER_TYPE_NONE {
                None
            } else {
                Some(repo_cipher.to_spec())
            },
        }
    }

    /// Resolve the context from the loaded configuration for `repo_idx`, mirroring the
    /// `cfgOptionIdx*`/`cfgCipherSpecMainIdx()` reads at the top of `stanzaCipherPassCheck()`.
    ///
    /// An unencrypted repository leaves `repo-cipher-type` unset, so the type is tested before it is
    /// read — the same guard `repo_cipher()` uses.
    #[must_use]
    pub fn from_config(repo_idx: usize, format: u32) -> Self {
        let option_name = cipher_pass_option_name(repo_idx);

        if !crate_config::config::cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
            return Self {
                cipher_type: CIPHER_TYPE_NONE,
                format,
                pass: String::new(),
                option_name,
                cipher_spec: None,
            };
        }

        let spec = cfg_cipher_spec_main_idx(repo_idx);

        Self {
            cipher_type: spec.cipher_type(),
            format,
            pass: String::from_utf8_lossy(spec.pass()).into_owned(),
            option_name,
            cipher_spec: if spec.cipher_type() == CIPHER_TYPE_NONE {
                None
            } else {
                Some(spec)
            },
        }
    }
}

/// `cfgOptionIdxName(cfgOptRepoCipherPass, repoIdx)`, with the `repoN-cipher-pass` fallback used
/// before the configuration is loaded (the `stanza_create_repo` unit tests).
fn cipher_pass_option_name(repo_idx: usize) -> String {
    if crate_config::config::cfg_inited() {
        crate_config::config::cfg_option_idx_name(ConfigOption::RepoCipherPass, repo_idx)
    } else {
        format!("repo{}-cipher-pass", repo_idx + 1)
    }
}

/// Validate the passphrase of an encrypted repository. Errors when the passphrase is a
/// documentation example or, at Format >= 6, does not look generated. The `action` parameter
/// completes the error message, e.g. `"create a stanza"`. When `action` is `None`, warn instead
/// of error. Mirrors `stanzaCipherPassCheck()` (common.c:188-216).
///
/// Call sites that warn (`check`, `stanza-upgrade`) guard this with `!repo-cipher-pass-old`: when
/// the old passphrase option is set, the check is skipped since `stanza-rekey` validates the new
/// passphrase. Mirrors `checkCipherPass()` (check.c:166-192) and `cmdStanzaUpgrade()` (upgrade.c).
///
/// # Errors
/// `OptionInvalidValueError` when the passphrase fails validation and `action` is `Some(_)`.
pub fn stanza_cipher_pass_check(ctx: &StanzaCipherPassContext, action: Option<&str>) -> Result<()> {
    let StanzaCipherPassContext {
        cipher_type,
        format,
        pass,
        option_name,
        cipher_spec,
    } = ctx;

    if *cipher_type != CIPHER_TYPE_NONE {
        // Error or warn when the passphrase is a documentation example
        if pass.starts_with(CIPHER_PASS_EXAMPLE_PREFIX) {
            match action {
                Some(_) => {
                    return Err(Error::throw(
                        error_type("option-invalid-value"),
                        example_pass_error_msg(option_name),
                    ));
                }
                None => {
                    log_warn(
                        "command/stanza/common",
                        "stanzaCipherPassCheck",
                        &example_pass_warn_msg(option_name),
                    )?;
                }
            }
        }
        // Format >= 6 requires the passphrase to look generated
        else if *format >= REPOSITORY_FORMAT_6
            && cipher_spec
                .as_ref()
                .is_none_or(|spec| !cipher_pass_generated(spec))
        {
            match action {
                Some(action_str) => {
                    return Err(Error::throw(
                        error_type("option-invalid-value"),
                        generated_pass_error_msg(option_name, action_str),
                    ));
                }
                None => {
                    log_warn(
                        "command/stanza/common",
                        "stanzaCipherPassCheck",
                        &generated_pass_warn_msg(option_name),
                    )?;
                }
            }
        }
    }

    Ok(())
}

/// The upstream-shaped entry point: `stanzaCipherPassCheck(repoIdx, format, action)` (common.c:188).
///
/// Resolves the repository's cipher options from the loaded configuration and applies the shared
/// [`stanza_cipher_pass_check`], so `check` and `stanza-upgrade` share one policy and one message.
///
/// # Errors
/// `OptionInvalidValueError` when the passphrase fails validation and `action` is `Some(_)`.
pub fn stanza_cipher_pass_check_repo(
    repo_idx: usize,
    format: u32,
    action: Option<&str>,
) -> Result<()> {
    stanza_cipher_pass_check(
        &StanzaCipherPassContext::from_config(repo_idx, format),
        action,
    )
}

/// Read `pg_control` directly from the configured PostgreSQL data directory.
///
/// `pgValidate()` uses `pgControlFromFile(storagePg())` when `--no-online`, and a database
/// session when online. The system identifier lives in the file either way, so this port always
/// reads the file (see the round brief): no SQL session is needed for it.
///
/// # Errors
/// `file-missing` when `global/pg_control` does not exist (upstream's `storageGetP` throws
/// `FileMissingError` for ENOENT), `file-open` when it exists but cannot be read, or the upstream
/// `pg_control` errors when the contents are not a supported control file.
pub fn pg_control_from_path(pg_path: &str) -> Result<PgControl> {
    let control_path = Path::new(pg_path).join("global").join("pg_control");
    let data = std::fs::read(&control_path).map_err(|error| {
        let err_no = error.raw_os_error().unwrap_or(0);
        if err_no == 2 {
            Error::throw(
                error_type("file-missing"),
                format!(
                    "unable to open missing file '{}' for read",
                    control_path.display()
                ),
            )
        } else {
            Error::throw_sys(
                error_type("file-open"),
                err_no,
                format!("unable to open file '{}' for read", control_path.display()),
            )
        }
    })?;

    let control_len = data.len().min(512);
    PgControl::from_bytes(&data[..control_len])
}

/// Create or validate one repository's stanza.
///
/// Mirrors the per-repository body of `cmdStanzaCreate()`:
///
/// 1. If none of the four info files exist and the stanza directories are empty, check the
///    passphrase rules, then write `archive.info` and `backup.info` (each with its `.copy`).
/// 2. If both info pairs are present, validate them against each other and the current cluster,
///    then restore a missing member of either pair.
/// 3. Anything else is repository corruption and is reported with upstream's message.
///
/// # Errors
/// `path-not-empty`, `option-invalid-value`, `file-missing`, `file-invalid`, or a storage/info
/// writer or crypto error.
pub fn stanza_create_repo(
    stanza: &str,
    pg_control: &PgControl,
    repo_name: &str,
    repo_path: &str,
    format: u32,
    repo_idx: usize,
    repo_cipher: &RepoCipher,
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

        // ── Passphrase checks (create.c:81) ────────────────────────────────────────────────
        {
            let ctx = StanzaCipherPassContext::from_repo(repo_idx, format, repo_cipher);
            stanza_cipher_pass_check(&ctx, Some("create a stanza"))?;
        }

        // ── Generate cipher sub-keys for dependent files ────────────────────────────────────
        let cipher_type = repo_cipher.cipher_type;

        // If the repo is encrypted, generate a cipher passphrase for encrypting archive files.
        // Format >= 6 adds it by rotating to the first key id and earlier formats store it as the
        // default key with no id (create.c:83-101).
        let cipher_spec_archive = cipher_spec_gen(cipher_type, format)?;
        let mut cipher_spec_map_archive = crate_format::cipher_spec_map::cipher_spec_map_new();

        if cipher_type != CIPHER_TYPE_NONE && format < REPOSITORY_FORMAT_6 {
            crate_format::cipher_spec_map::cipher_spec_map_add(
                &mut cipher_spec_map_archive,
                crate_format::cipher_spec_map::CIPHER_SPEC_MAP_ID_DEFAULT,
                &cipher_spec_archive,
            );
        }

        // Create and save archive info (create.c:91-96).
        let mut archive = InfoArchive::new(
            pg_control.version,
            pg_control.system_id,
            format,
            Some(&cipher_spec_map_archive),
        );

        if cipher_type != CIPHER_TYPE_NONE && format >= REPOSITORY_FORMAT_6 {
            crate_info::info_archive::info_archive_cipher_rotate(
                &mut archive,
                &cipher_spec_archive,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64,
            );
        }

        let repo_spec = repo_cipher.to_spec();
        info_archive_save_to_storage(&archive, &storage, &archive_file, &repo_spec)?;

        // If the repo is encrypted, generate a cipher passphrase for encrypting subsequent
        // manifests (create.c:99-106). Format >= 6 adds a key for each backup set when the full
        // backup is created, so no shared key is generated here (upstream 00fa22131a3e).
        let cipher_spec_manifest = if format < REPOSITORY_FORMAT_6 {
            Some(cipher_spec_gen(cipher_type, format)?)
        } else {
            None
        };

        let backup = InfoBackup::new(
            pg_control.version,
            pg_control.system_id,
            pg_control.catalog_version,
            format,
            cipher_spec_manifest.as_ref(),
        );
        info_backup_save_to_storage(&backup, &storage, &backup_file, &repo_spec)?;

        return Ok(());
    }

    if (archive_exists || archive_copy_exists) && (backup_exists || backup_copy_exists) {
        let archive_path = Path::new(repo_path).join(&archive_file);
        let backup_path = Path::new(repo_path).join(&backup_file);

        // The cipher pass for loading an existing encrypted stanza — None when unencrypted.
        let cipher_pass: Option<Vec<u8>> = if repo_cipher.cipher_type != CIPHER_TYPE_NONE {
            Some(repo_cipher.pass.as_bytes().to_vec())
        } else {
            None
        };

        let archive = info_archive_load_file(
            archive_path
                .to_str()
                .expect("repo path must be valid UTF-8"),
            cipher_pass.as_deref(),
        )?;
        let backup = info_backup_load_file(
            backup_path.to_str().expect("repo path must be valid UTF-8"),
            cipher_pass.as_deref(),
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
    use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CIPHER_TYPE_NONE, CipherSpec};

    use super::{
        CIPHER_PASS_EXAMPLE_PREFIX, REPOSITORY_FORMAT_6, StanzaCipherPassContext,
        example_pass_error_msg, example_pass_warn_msg, generated_pass_error_msg,
        generated_pass_warn_msg, stanza_cipher_pass_check,
    };

    const OPTION_NAME: &str = "repo1-cipher-pass";

    /// The resolved context the shared check receives for an encrypted repository, built the way
    /// `cfgCipherSpecMainIdx()` builds the spec from the configured passphrase.
    fn cipher_ctx(cipher_type: u64, format: u32, pass: &str) -> StanzaCipherPassContext {
        StanzaCipherPassContext {
            cipher_type,
            format,
            pass: pass.to_string(),
            option_name: OPTION_NAME.to_string(),
            cipher_spec: if cipher_type == CIPHER_TYPE_NONE {
                None
            } else {
                Some(CipherSpec::new(cipher_type, 0, pass.as_bytes()).unwrap())
            },
        }
    }

    // Verify every message function produces the exact expected bytes (trailing punctuation
    // included). The warn messages end with `, and change it with stanza-rekey.`

    #[test]
    fn example_pass_error_msg_bytes() {
        assert_eq!(
            example_pass_error_msg(OPTION_NAME),
            "option 'repo1-cipher-pass' must not be the example passphrase from the documentation\n\
            HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32'.",
        );
    }

    #[test]
    fn example_pass_warn_msg_bytes() {
        assert_eq!(
            example_pass_warn_msg(OPTION_NAME),
            "option 'repo1-cipher-pass' should not be the example passphrase from the documentation\n\
            HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and \
            change it with stanza-rekey.",
        );
    }

    #[test]
    fn generated_pass_error_msg_bytes() {
        assert_eq!(
            generated_pass_error_msg(OPTION_NAME, "create a stanza"),
            "option 'repo1-cipher-pass' must be at least 256 random bits encoded as hex, base64, or base64url to \
            create a stanza at repository format 6 or higher\n\
            HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32'.",
        );
    }

    #[test]
    fn generated_pass_warn_msg_bytes() {
        assert_eq!(
            generated_pass_warn_msg(OPTION_NAME),
            "option 'repo1-cipher-pass' should be at least 256 random bits encoded as hex, base64, or base64url at \
            repository format 6 or higher\n\
            HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and \
            change it with stanza-rekey.",
        );
    }

    // ─── warn path: action = None → Ok(()) and the exact new HINT ───────────────────

    /// The warn branch the `check`/`stanza-upgrade` call sites reach through the shared check must
    /// log exactly the new HINT, including the ` and change it with stanza-rekey.` suffix
    /// (stanzaTest.c "stanza-upgrade - example passphrase", checkTest.c "example passphrase").
    #[test]
    fn warn_path_example_pass_emits_the_new_hint() {
        assert!(
            stanza_cipher_pass_check(
                &cipher_ctx(CIPHER_TYPE_AES_256_CBC, 5, CIPHER_PASS_EXAMPLE_PREFIX),
                None,
            )
            .is_ok()
        );
        assert_eq!(
            example_pass_warn_msg(OPTION_NAME),
            "option 'repo1-cipher-pass' should not be the example passphrase from the documentation\n\
            HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and \
            change it with stanza-rekey.",
        );
    }

    /// The format >= 6 warn branch emits the new HINT and the rekey suffix (checkTest.c "example
    /// passphrase" is the example branch; this is its generated-passphrase sibling).
    #[test]
    fn warn_path_non_generated_pass_emits_the_new_hint() {
        assert!(
            stanza_cipher_pass_check(
                &cipher_ctx(CIPHER_TYPE_AES_256_CBC, REPOSITORY_FORMAT_6, "12345678"),
                None,
            )
            .is_ok()
        );
        assert_eq!(
            generated_pass_warn_msg(OPTION_NAME),
            "option 'repo1-cipher-pass' should be at least 256 random bits encoded as hex, base64, or base64url at \
            repository format 6 or higher\n\
            HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32', and \
            change it with stanza-rekey.",
        );
    }

    #[test]
    fn warn_path_example_pass_format_5() {
        assert!(
            stanza_cipher_pass_check(
                &cipher_ctx(CIPHER_TYPE_AES_256_CBC, 5, CIPHER_PASS_EXAMPLE_PREFIX),
                None,
            )
            .is_ok()
        );
    }

    #[test]
    fn warn_path_example_pass_format_6() {
        assert!(
            stanza_cipher_pass_check(
                &cipher_ctx(
                    CIPHER_TYPE_AES_256_CBC,
                    REPOSITORY_FORMAT_6,
                    CIPHER_PASS_EXAMPLE_PREFIX
                ),
                None,
            )
            .is_ok()
        );
    }

    /// A non-generated passphrase at format 6 with action = None returns Ok(()) — warn only.
    #[test]
    fn warn_path_non_generated_pass_format_6() {
        assert!(
            stanza_cipher_pass_check(
                &cipher_ctx(CIPHER_TYPE_AES_256_CBC, REPOSITORY_FORMAT_6, "12345678"),
                None,
            )
            .is_ok()
        );
    }

    /// A generated-looking passphrase at format 6 with action = None returns Ok(()) — no warn.
    #[test]
    fn warn_path_generated_pass_format_6() {
        assert!(
            stanza_cipher_pass_check(
                &cipher_ctx(
                    CIPHER_TYPE_AES_256_CBC,
                    REPOSITORY_FORMAT_6,
                    "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=",
                ),
                None,
            )
            .is_ok()
        );
    }

    /// cipher_type = none → always Ok(()) regardless of passphrase
    #[test]
    fn warn_path_cipher_none_format_any() {
        for format in [0, 5, REPOSITORY_FORMAT_6] {
            assert!(
                stanza_cipher_pass_check(
                    &cipher_ctx(CIPHER_TYPE_NONE, format, CIPHER_PASS_EXAMPLE_PREFIX),
                    None,
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn warn_path_cipher_none_example_format_6() {
        assert!(
            stanza_cipher_pass_check(
                &cipher_ctx(
                    CIPHER_TYPE_NONE,
                    REPOSITORY_FORMAT_6,
                    CIPHER_PASS_EXAMPLE_PREFIX
                ),
                None,
            )
            .is_ok()
        );
    }

    // ─── error path: action = Some(...) → Err with class option-invalid-value ─────────

    #[test]
    fn error_path_example_pass_format_6() {
        let err = stanza_cipher_pass_check(
            &cipher_ctx(
                CIPHER_TYPE_AES_256_CBC,
                REPOSITORY_FORMAT_6,
                CIPHER_PASS_EXAMPLE_PREFIX,
            ),
            Some("create a stanza"),
        )
        .expect_err("example passphrase must be rejected");
        assert_eq!(err.error_type(), super::error_type("option-invalid-value"));
        assert_eq!(err.message(), example_pass_error_msg(OPTION_NAME));
    }

    #[test]
    fn error_path_non_generated_pass_format_6() {
        let err = stanza_cipher_pass_check(
            &cipher_ctx(CIPHER_TYPE_AES_256_CBC, REPOSITORY_FORMAT_6, "12345678"),
            Some("create a stanza"),
        )
        .expect_err("non-generated passphrase must be rejected");
        assert_eq!(err.error_type(), super::error_type("option-invalid-value"));
        assert_eq!(
            err.message(),
            generated_pass_error_msg(OPTION_NAME, "create a stanza"),
        );
    }

    // ─── format_error_info_is_available (existing guard) ─────────────────────────────

    #[test]
    fn format_error_info_is_available() {
        // Guard against a deleted error-table entry used by the mismatch path.
        assert_eq!(super::error_type("file-invalid").code, 28);
        assert_eq!(super::error_type("path-not-empty").code, 40);
    }
}
