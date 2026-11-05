//! PgBackRust port of pgBackRest `src/command/restore/` (round 18: file materialisation).
//!
//! # Scope
//! Restores a full, differential or incremental backup into an empty `pg1-path`. The manifest is
//! the contract: every path, link and file comes from it, and a file that exists in the repository
//! but not in the manifest is never written. Referenced files in a diff/incr chain are read from
//! the backup label named by `reference`.
//!
//! Deliberately out of scope this round: recovery *settings* in `postgresql.auto.conf` or
//! `recovery.signal`, `restore_command`, `--type` values other than `none`, `--target*`, `--delta`,
//! `--data-only`, `--link-all`/`--link-map`, tablespace remapping and block-incremental/block-delta
//! restores. A block-incremental or bundled manifest is rejected rather than restored incorrectly.
//!
//! # Parity
//! - `cmdRestore` — select a backup set, load and validate the manifest, build paths/links, then
//!   materialise files (`src/command/restore/restore.c`).
//! - `restoreBackupSet` — `select.c.inc`.
//! - `restorePathValidate` / `restoreManifestValidate` — `validate.c.inc`.
//! - `restoreManifestMap` (base path only) — `remap.c.inc`.
//! - `restoreFile` — `file.c.inc`: decompress, decrypt, verify SHA-1, restore mode/time.
//! - `manifestPathPg`/`manifestTargetPath` — `src/info/manifest`.
//!
//! # Timestamps
//! Manifest timestamps have one-second precision, which `std::fs::FileTimes` expresses exactly, so
//! no POSIX-only `utimensat` is needed here. Anything `std` can do uses `std`.

#![allow(
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::unnecessary_unwrap
)]

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use crate_config::config::{
    ConfigSource, cfg_option_group_idx_default, cfg_option_group_idx_total, cfg_option_idx_str,
    cfg_option_idx_str_id, cfg_option_idx_str_null, cfg_option_idx_test, cfg_option_source,
    cfg_option_str, cfg_option_test,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::cipher_block::{CipherBlock, CipherMode, decrypt_one_shot};
use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1};
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_instance_of, error_type};
use crate_info::info::info_cipher_spec_from_map;
use crate_info::info_backup::{InfoBackup, info_backup_load_file, info_cipher_spec_from_sections};
use crate_info::manifest::{
    Manifest, ManifestFile, ManifestLink, manifest_load, manifest_path_pg, manifest_validate,
};
use crate_io::compress::CompressType;
use crate_log::{log_info, log_warn};
use crate_postgres::control::pg_control_checkpoint_invalidate;
use crate_types::Buffer;
use crate_types::String as PgString;

const INFO_BACKUP: &str = "backup.info";
const BACKUP_MANIFEST: &str = "backup.manifest";
const PG_DATA: &[u8] = b"pg_data";
const PG_CONTROL: &str = "pg_data/global/pg_control";
const TABLESPACE_MAP: &str = "pg_data/tablespace_map";
const POSTGRESQL_AUTO_CONF: &str = "pg_data/postgresql.auto.conf";
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";
const READ_BUFFER_SIZE: usize = 64 * 1024;

/// Restore the selected backup using the loaded configuration.
///
/// # Errors
/// Propagates `backup set ... is not valid`, manifest/path validation failures, repository read
/// errors and checksum mismatches exactly as the restore command reports them.
pub fn cmd_restore() -> Result<()> {
    // Recovery configuration is the next round. `--type=none` is the one mode this round can
    // reproduce byte-for-byte: it writes no recovery settings. Refuse the rest instead of
    // producing a silently incomplete cluster.
    if crate_config::config::cfg_option_display(ConfigOption::Type) != "none" {
        return Err(Error::throw(
            error_type("feature-not-supported"),
            "restore recovery configuration is not implemented yet; use --type=none",
        ));
    }

    let stanza = cfg_option_str(ConfigOption::Stanza);
    let pg_path = cfg_option_str(ConfigOption::PgPath);

    // `--set` has a default of "latest". Only an explicit value selects a label; the default means
    // "pick the latest non-error backup".
    let requested = if cfg_option_source(ConfigOption::Set) == ConfigSource::Default {
        None
    } else {
        Some(cfg_option_str(ConfigOption::Set))
    };

    let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);
    let (repo_first, repo_last) = if cfg_option_test(ConfigOption::Repo) {
        let idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
        (idx, idx)
    } else {
        (0, repo_total.saturating_sub(1))
    };

    let mut selected: Option<(usize, String, CipherSpec, String)> = None;
    // The most recent backup.info load failure, so a wrong passphrase or a corrupt file is
    // reported with its real error type instead of being swallowed into "no backup set found
    // to restore" (round contract: a decryption failure must be loud).
    let mut load_error: Option<crate_error::Error> = None;

    for repo_idx in repo_first..=repo_last {
        let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);
        let cipher = repo_cipher_spec(repo_idx)?;
        let info_path = format!("{repo_path}/backup/{stanza}/{INFO_BACKUP}");
        let pass = cipher_pass(&cipher);

        // A repository with no readable backup.info is skipped just as select.c.inc does, leaving
        // the final "not valid"/"no backup set" error to the caller below. The failure is logged
        // with its real error type so a decryption error is never silent, mirroring the
        // LOG_WARN_FMT in select.c.inc:104-108.
        let info = match info_backup_load_file(&info_path, pass) {
            Ok(info) => info,
            Err(err) => {
                let _ = log_warn(
                    "command/restore",
                    "cmdRestore",
                    &format!("repo{}: [{}] {}", repo_idx + 1, err.name(), err.message()),
                );
                load_error = Some(err);
                continue;
            }
        };

        let Some(label) = select_backup_label(&info, requested.as_deref()) else {
            continue;
        };

        // The latest backup must still belong to the current PostgreSQL history. Only the
        // automatic path has this restriction; an explicitly named old backup is allowed.
        if requested.is_none() {
            let backup = info
                .backups
                .iter()
                .find(|backup| backup.backup_label.log_text() == label)
                .expect("selected label must exist in backup.info");
            let current = info.current_pg_data();
            if backup.backup_pg_id < current.id {
                return Err(Error::throw(
                    error_type("backup-set-invalid"),
                    format!(
                        "the latest backup set found '{label}' is from a prior version of pgBackRest\n\
HINT: was a backup created after the stanza-upgrade?\n\
HINT: specify --set or --type=time/lsn to restore from a prior version of pgBackRest."
                    ),
                ));
            }
        }

        // The info file is opened with the repository cipher pass, but dependent files use the
        // generated sub-passphrase recorded in `[cipher]` (or the repository pass when unencrypted).
        let manifest_cipher =
            info_cipher_spec_from_map(&info.cipher_spec_map).unwrap_or_else(|| cipher.clone());
        selected = Some((repo_idx, repo_path, manifest_cipher, label));
        break;
    }

    let Some((repo_idx, repo_path, cipher, label)) = selected else {
        // A load failure that is not a missing file is the real problem — a wrong passphrase
        // must surface as the crypto error it is, never as "no backup set found to restore".
        if let Some(err) = load_error {
            if !error_instance_of(&err, error_type("file-missing")) {
                return Err(err);
            }
        }

        return if let Some(requested) = requested {
            Err(Error::throw(
                error_type("backup-set-invalid"),
                format!("backup set {requested} is not valid"),
            ))
        } else {
            Err(Error::throw(
                error_type("backup-set-invalid"),
                "no backup set found to restore",
            ))
        };
    };

    let repo_name = crate_config::config::cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx);
    let _ = log_info(
        "command/restore",
        "cmdRestore",
        &format!("{repo_name}: restore backup set {label}"),
    );

    restore_from_repo(&repo_path, &stanza, &label, &pg_path, &cipher)
}

/// Pick the backup label to restore from `backup.info`.
///
/// An explicit `--set` is matched exactly. Otherwise the latest backup without `backup-error` is
/// chosen. Returns `None` when no matching set exists.
#[must_use]
pub fn select_backup_label(info: &InfoBackup, requested: Option<&str>) -> Option<String> {
    if let Some(label) = requested {
        return info
            .backups
            .iter()
            .find(|backup| backup.backup_label.log_text() == label)
            .map(|backup| backup.backup_label.log_text());
    }

    info.backups
        .iter()
        .rev()
        .find(|backup| backup.backup_error != Some(true))
        .map(|backup| backup.backup_label.log_text())
}

/// Restore one explicit backup set from a repository into `pg_path`.
///
/// This is the testable core of [`cmd_restore`]: it performs selection-independent work only.
///
/// # Errors
/// Path validation, manifest load/validation, repository reads, decompression/decryption and
/// checksum verification failures.
pub fn restore_from_repo(
    repo_path: &str,
    stanza: &str,
    backup_label: &str,
    pg_path: &str,
    cipher: &CipherSpec,
) -> Result<()> {
    validate_restore_path(pg_path)?;

    let (manifest, manifest_cipher) = load_manifest(repo_path, stanza, backup_label, cipher)?;
    let data_cipher = manifest_cipher.unwrap_or_else(|| cipher.clone());

    if manifest.file_total() == 0 {
        return Err(Error::throw(error_type("format"), "manifest missing files"));
    }

    if manifest
        .data
        .backup_label
        .as_ref()
        .map(|label| label.log_text())
        != Some(backup_label.to_string())
    {
        let manifest_label = manifest
            .data
            .backup_label
            .as_ref()
            .map_or("<none>".to_string(), |label| label.log_text());
        return Err(Error::throw(
            error_type("format"),
            format!(
                "requested backup '{backup_label}' and manifest label '{manifest_label}' do not match\n\
HINT: this indicates some sort of corruption (at the very least paths have been renamed)."
            ),
        ));
    }

    manifest_validate(&manifest, false)?;

    if manifest.data.block_incr
        || manifest
            .file_list
            .iter()
            .any(|file| file.block_incr_map_size != 0 || file.bundle_id != 0)
    {
        return Err(Error::throw(
            error_type("feature-not-supported"),
            "block-incremental and bundled restores are not implemented yet",
        ));
    }

    let compress = compress_type(manifest.data.backup_option_compress_type);

    create_manifest_paths(&manifest, pg_path)?;

    // Restore pg_control last, as upstream does, so an interrupted restore cannot start the
    // cluster. Its checkpoint is invalidated for online backups before it is published.
    let mut pg_control: Option<&ManifestFile> = None;

    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        if file.name.log_text() == PG_CONTROL {
            pg_control = Some(file);
            continue;
        }
        // Upstream recreates tablespace links from the manifest; the PostgreSQL tablespace_map
        // would rewrite them and is therefore never restored.
        if file.name.log_text() == TABLESPACE_MAP {
            continue;
        }
        restore_file(
            repo_path,
            stanza,
            backup_label,
            pg_path,
            file,
            compress,
            &data_cipher,
            false,
        )?;
    }

    // Upstream rewrites postgresql.auto.conf even for --type=none (with the same contents) so the
    // restored file's timestamp reflects the restore. Match that behaviour; recovery settings
    // themselves are out of scope this round.
    rewrite_auto_conf_none(pg_path, &manifest)?;

    if let Some(file) = pg_control {
        let invalidate = manifest.data.backup_option_online;
        restore_file(
            repo_path,
            stanza,
            backup_label,
            pg_path,
            file,
            compress,
            &data_cipher,
            invalidate,
        )?;
    } else {
        let _ = log_info(
            "command/restore",
            "cmdRestore",
            "backup does not contain 'global/pg_control' -- cluster will not start",
        );
    }

    Ok(())
}

fn repo_cipher_spec(repo_idx: usize) -> Result<CipherSpec> {
    let cipher_type = if cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
        cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx)
    } else {
        CIPHER_TYPE_NONE
    };
    if cipher_type == CIPHER_TYPE_NONE {
        return Ok(CipherSpec::none());
    }

    let pass =
        cfg_option_idx_str_null(ConfigOption::RepoCipherPass, repo_idx).ok_or_else(|| {
            Error::throw(
                error_type("option-required"),
                "repo-cipher-pass must be set when repo-cipher-type is not 'none'",
            )
        })?;

    CipherSpec::new(cipher_type, HASH_TYPE_SHA1, pass.as_bytes())
}

fn cipher_pass(cipher: &CipherSpec) -> Option<&[u8]> {
    if cipher.cipher_type() == CIPHER_TYPE_NONE {
        None
    } else {
        Some(cipher.pass())
    }
}

fn load_manifest(
    repo_path: &str,
    stanza: &str,
    backup_label: &str,
    cipher: &CipherSpec,
) -> Result<(Manifest, Option<CipherSpec>)> {
    let file_name = format!("{repo_path}/backup/{stanza}/{backup_label}/{BACKUP_MANIFEST}");
    let paths = [file_name.clone(), format!("{file_name}.copy")];
    let mut last_error: Option<Error> = None;

    for path in paths {
        let Ok(stored) = std::fs::read(&path) else {
            last_error = Some(Error::throw(
                error_type("file-open"),
                format!("unable to open file '{path}' for read"),
            ));
            continue;
        };

        let bytes = if cipher.cipher_type() == CIPHER_TYPE_NONE {
            stored
        } else {
            match decrypt_one_shot(cipher.pass(), cipher.digest(), &stored) {
                Ok(bytes) => bytes,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            }
        };

        match manifest_load(&bytes) {
            Ok(manifest) => {
                // The manifest's own `[cipher]` section names the passphrase that encrypted the
                // backup files. It is generated per backup and is not the info file's passphrase.
                // A format-6 key is base64-decoded before derivation and a decode failure is an
                // error, mirroring the upstream loader (528a84366a15).
                let data_cipher = match crate_info::parse_info_bytes(&bytes) {
                    Ok((sections, format, _)) => info_cipher_spec_from_sections(&sections, format)?,
                    Err(_) => None,
                };
                return Ok((manifest, data_cipher));
            }
            Err(error) => last_error = Some(error),
        }
    }

    let detail = last_error
        .map(|error| error.message().to_string())
        .unwrap_or_else(|| "unable to load backup manifest file".to_string());

    Err(Error::throw(
        error_type("file-missing"),
        format!(
            "unable to load backup manifest file '{file_name}' or '{file_name}.copy':\n{detail}\n\
HINT: backup.manifest cannot be opened and is required to perform a restore."
        ),
    ))
}

fn validate_restore_path(pg_path: &str) -> Result<()> {
    let path = Path::new(pg_path);

    if path.join("postmaster.pid").exists() {
        return Err(Error::throw(
            error_type("pg-running"),
            format!(
                "unable to restore while PostgreSQL is running\n\
HINT: presence of 'postmaster.pid' in '{pg_path}' indicates PostgreSQL is running.\n\
HINT: remove 'postmaster.pid' only if PostgreSQL is not running."
            ),
        ));
    }

    if path.exists() {
        if !path.is_dir() {
            return Err(Error::throw(
                error_type("path-not-empty"),
                format!(
                    "unable to restore to path '{pg_path}' because it contains files\n\
HINT: try using --delta if this is what you intended."
                ),
            ));
        }

        let entries = std::fs::read_dir(path).map_err(|error| {
            Error::throw_sys(
                error_type("path-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open path '{pg_path}'"),
            )
        })?;

        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy() == BACKUP_MANIFEST_FILE {
                continue;
            }
            return Err(Error::throw(
                error_type("path-not-empty"),
                format!(
                    "unable to restore to path '{pg_path}' because it contains files\n\
HINT: try using --delta if this is what you intended."
                ),
            ));
        }
    }

    Ok(())
}

fn create_manifest_paths(manifest: &Manifest, pg_path: &str) -> Result<()> {
    let base_name = PgString::from_bytes(PG_DATA);
    let base_path = manifest.path_find(&base_name).ok_or_else(|| {
        Error::throw(
            error_type("format"),
            "manifest does not contain the pg_data path",
        )
    })?;
    let base_mode = base_path.mode;

    match std::fs::metadata(pg_path) {
        Ok(metadata) => {
            if !metadata.is_dir() {
                return Err(Error::throw(
                    error_type("path-not-empty"),
                    format!("unable to restore to path '{pg_path}' because it is not a directory"),
                ));
            }
            // Upstream fixes the base directory mode to the manifest value.
            set_mode(pg_path, base_mode)?;
        }
        Err(error) if error.raw_os_error() == Some(2) => {
            create_dir(pg_path, base_mode)?;
        }
        Err(error) => {
            return Err(Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to get info for path/file '{pg_path}'"),
            ));
        }
    }

    // Paths are sorted in the manifest, so parents are created before children. Tablespace path
    // entries are relative to pg_data and traverse the link created for their target.
    for idx in 0..manifest.path_total() {
        let path = manifest.path(idx as u32);
        let relative = manifest_path_pg(&path.name).log_text();
        if relative.is_empty() {
            continue;
        }

        let absolute = format!("{pg_path}/{relative}");
        let link = path_link(manifest, &path.name);

        if let Some(link) = link {
            if !Path::new(&absolute).exists() {
                create_tablespace_link(&absolute, link)?;
            }
        } else if !Path::new(&absolute).exists() {
            create_dir(&absolute, path.mode)?;
        }
    }

    // File links do not always have a matching path entry (for example a linked configuration
    // file). Only tablespace links survive the default `--no-link-all`; generic links are restored
    // as ordinary files/paths, matching remap.c.inc.
    for idx in 0..manifest.link_total() {
        let link = manifest.link(idx as u32);
        if !is_tablespace_link(manifest, &link.name) {
            continue;
        }
        let relative = manifest_path_pg(&link.name).log_text();
        if relative.is_empty() {
            continue;
        }
        let absolute = format!("{pg_path}/{relative}");
        if !Path::new(&absolute).exists() {
            create_tablespace_link(&absolute, link)?;
        }
    }

    Ok(())
}

/// The link that belongs to a path entry, if it is a tablespace link.
fn path_link<'a>(manifest: &'a Manifest, path_name: &PgString) -> Option<&'a ManifestLink> {
    let name = path_name.log_text();
    let link_name = if name.starts_with("pg_tblspc/") {
        format!("pg_data/{name}")
    } else {
        name
    };
    let link_name = PgString::from_bytes(link_name.as_bytes());
    let link = manifest.link_find(&link_name)?;
    if is_tablespace_link(manifest, &link.name) {
        Some(link)
    } else {
        None
    }
}

fn is_tablespace_link(manifest: &Manifest, link_name: &PgString) -> bool {
    let target_name = manifest_path_pg(link_name);
    manifest
        .target_find(&target_name)
        .is_some_and(|target| target.tablespace_id != 0)
}

fn create_tablespace_link(absolute: &str, link: &ManifestLink) -> Result<()> {
    let destination = link.destination.log_text();
    std::os::unix::fs::symlink(&destination, absolute).map_err(|error| {
        Error::throw_sys(
            error_type("link-create"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to create symlink '{absolute}' to '{destination}'"),
        )
    })
}

fn create_dir(path: &str, mode: u32) -> Result<()> {
    std::fs::create_dir(path).map_err(|error| {
        Error::throw_sys(
            error_type("path-create"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to create path '{path}'"),
        )
    })?;
    set_mode(path, mode)
}

fn set_mode(path: &str, mode: u32) -> Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|error| {
        Error::throw_sys(
            error_type("file-mode"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to set mode for '{path}'"),
        )
    })
}

fn compress_type(compress: crate_info::manifest::CompressType) -> CompressType {
    match compress {
        crate_info::manifest::CompressType::None => CompressType::None,
        crate_info::manifest::CompressType::Gz => CompressType::Gz,
        crate_info::manifest::CompressType::Bz2 => CompressType::Bz2,
        crate_info::manifest::CompressType::Lz4 => CompressType::Lz4,
        crate_info::manifest::CompressType::Zst => CompressType::Zst,
    }
}

#[allow(clippy::too_many_arguments)]
fn restore_file(
    repo_path: &str,
    stanza: &str,
    current_label: &str,
    pg_path: &str,
    file: &ManifestFile,
    compress: CompressType,
    cipher: &CipherSpec,
    invalidate_pg_control: bool,
) -> Result<()> {
    let relative = manifest_path_pg(&file.name).log_text();
    if relative.is_empty() {
        return Err(Error::throw(
            error_type("format"),
            "manifest file has no PostgreSQL path",
        ));
    }
    let destination = format!("{pg_path}/{relative}");

    if file.size == 0 {
        write_empty_file(&destination, file)?;
        return Ok(());
    }

    let source_label = file.reference.as_ref().map_or_else(
        || current_label.to_string(),
        |reference| reference.log_text(),
    );
    let repo_file = format!(
        "{repo_path}/backup/{stanza}/{source_label}/{}{}",
        file.name.log_text(),
        compress.extension()
    );

    let cipher = if cipher.cipher_type() == CIPHER_TYPE_NONE {
        None
    } else {
        Some(cipher)
    };

    if invalidate_pg_control {
        // pg_control must be patched as a whole before it is published, so this one file is
        // buffered. Every other file streams.
        let mut data = read_plain(&repo_file, compress, cipher, file.size)?;
        verify_checksum(file, &data, &destination)?;
        pg_control_checkpoint_invalidate(&mut data)
            .map_err(|message| Error::throw(error_type("format"), message))?;
        return write_file(&destination, &data, file);
    }

    restore_stream(&repo_file, &destination, file, compress, cipher)
}

fn verify_checksum(file: &ManifestFile, data: &[u8], destination: &str) -> Result<()> {
    let actual = crate_crypto::hash::hash_one(HASH_TYPE_SHA1, data)?;
    let expected = file.checksum_sha1.as_ref().ok_or_else(|| {
        Error::throw(
            error_type("format"),
            format!("missing checksum for file '{}'", file.name.log_text()),
        )
    })?;

    if &actual != expected {
        // Do not leave corrupt bytes in the data directory, even though the restore will abort.
        let _ = std::fs::remove_file(destination);
        return Err(Error::throw(
            error_type("checksum"),
            format!(
                "error restoring '{}': actual checksum '{}' does not match expected checksum '{}'",
                file.name.log_text(),
                encode_hex(&actual),
                encode_hex(expected)
            ),
        ));
    }

    Ok(())
}

fn restore_stream(
    repo_file: &str,
    destination: &str,
    file: &ManifestFile,
    compress: CompressType,
    cipher: Option<&CipherSpec>,
) -> Result<()> {
    let mut input = std::fs::File::open(repo_file).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{repo_file}' for read"),
        )
    })?;

    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(file.mode)
        .open(destination)
        .map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open file '{destination}' for write"),
            )
        })?;

    let mut cipher_block = cipher.map(|cipher| {
        CipherBlock::new(
            CipherMode::Decrypt,
            cipher.pass(),
            cipher.digest(),
            crate_crypto::cipher_block::CipherBlockHeader::Magic,
        )
    });
    let mut filter = if compress == CompressType::None {
        None
    } else {
        Some(compress.decompress_filter(false)?)
    };
    let mut hash = CryptoHash::new(HASH_TYPE_SHA1)?;

    let mut chunk = vec![0u8; READ_BUFFER_SIZE];
    loop {
        let read = input.read(&mut chunk).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to read file '{repo_file}'"),
            )
        })?;
        if read == 0 {
            break;
        }

        let plain = match cipher_block.as_mut() {
            Some(cipher_block) => {
                let mut decrypted = Vec::with_capacity(read);
                cipher_block.process(&chunk[..read], &mut decrypted)?;
                decrypted
            }
            None => chunk[..read].to_vec(),
        };

        emit_plain(&mut filter, &plain, &mut hash, &mut output)?;
    }

    if let Some(cipher_block) = cipher_block.as_mut() {
        let mut tail = Vec::new();
        cipher_block.finish(&mut tail)?;
        emit_plain(&mut filter, &tail, &mut hash, &mut output)?;
    }

    if let Some(filter) = filter.as_mut() {
        while !filter.done() {
            let mut buffer = Buffer::new(READ_BUFFER_SIZE);
            filter.process_in_out(None, &mut buffer);
            if buffer.used() == 0 {
                break;
            }
            write_and_hash(&mut hash, &mut output, buffer.bytes())?;
        }
    }

    output.sync_all().map_err(|error| {
        Error::throw_sys(
            error_type("file-sync"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to sync file '{destination}' after write"),
        )
    })?;
    drop(output);

    let actual = hash.final_hash();
    let expected = file.checksum_sha1.as_ref().ok_or_else(|| {
        Error::throw(
            error_type("format"),
            format!("missing checksum for file '{}'", file.name.log_text()),
        )
    })?;
    if &actual != expected {
        let _ = std::fs::remove_file(destination);
        return Err(Error::throw(
            error_type("checksum"),
            format!(
                "error restoring '{}': actual checksum '{}' does not match expected checksum '{}'",
                file.name.log_text(),
                encode_hex(&actual),
                encode_hex(expected)
            ),
        ));
    }

    finish_file(destination, file)
}

fn emit_plain(
    filter: &mut Option<Box<dyn crate_io::filter::Filter>>,
    input: &[u8],
    hash: &mut CryptoHash,
    output: &mut std::fs::File,
) -> Result<()> {
    match filter.as_mut() {
        Some(filter) => {
            let mut buffer = Buffer::new(READ_BUFFER_SIZE);
            filter.process_in_out(Some(&Buffer::from_bytes(input)), &mut buffer);
            loop {
                if buffer.used() > 0 {
                    write_and_hash(hash, output, buffer.bytes())?;
                }
                if buffer.used() < READ_BUFFER_SIZE {
                    break;
                }
                buffer = Buffer::new(READ_BUFFER_SIZE);
                filter.process_in_out(Some(&Buffer::new(0)), &mut buffer);
            }
            Ok(())
        }
        None => write_and_hash(hash, output, input),
    }
}

fn write_and_hash(hash: &mut CryptoHash, output: &mut std::fs::File, bytes: &[u8]) -> Result<()> {
    hash.update(bytes);
    output.write_all(bytes).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            "unable to write restored file".to_string(),
        )
    })
}

fn rewrite_auto_conf_none(pg_path: &str, manifest: &Manifest) -> Result<()> {
    if manifest.data.pg_version < 120000 {
        return Ok(());
    }

    let name = PgString::from_bytes(POSTGRESQL_AUTO_CONF.as_bytes());
    if !manifest.file_exists(&name) {
        return Ok(());
    }

    let path = format!("{pg_path}/postgresql.auto.conf");
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(());
    };
    std::fs::write(&path, bytes).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to write file '{path}'"),
        )
    })?;

    let base_mode = manifest
        .path_find(&PgString::from_bytes(PG_DATA))
        .map_or(0o600, |path| path.mode & 0o644);
    set_mode(&path, base_mode)
}

/// Read, decrypt and decompress a repository file into memory.
fn read_plain(
    repo_file: &str,
    compress: CompressType,
    cipher: Option<&CipherSpec>,
    expected_size: u64,
) -> Result<Vec<u8>> {
    let mut input = std::fs::File::open(repo_file).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{repo_file}' for read"),
        )
    })?;

    let mut stored = Vec::new();
    input.read_to_end(&mut stored).map_err(|error| {
        Error::throw_sys(
            error_type("file-read"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to read file '{repo_file}'"),
        )
    })?;

    let decrypted = match cipher {
        Some(cipher) => decrypt_one_shot(cipher.pass(), cipher.digest(), &stored)?,
        None => stored,
    };

    if compress == CompressType::None {
        return Ok(decrypted);
    }

    let mut filter = compress.decompress_filter(false)?;
    let mut output = Vec::with_capacity(expected_size as usize);
    let mut buffer = Buffer::new(READ_BUFFER_SIZE);
    filter.process_in_out(Some(&Buffer::from_bytes(&decrypted)), &mut buffer);

    loop {
        output.extend_from_slice(buffer.bytes());
        if buffer.used() < READ_BUFFER_SIZE {
            break;
        }
        buffer = Buffer::new(READ_BUFFER_SIZE);
        filter.process_in_out(Some(&Buffer::new(0)), &mut buffer);
    }

    while !filter.done() {
        buffer = Buffer::new(READ_BUFFER_SIZE);
        filter.process_in_out(None, &mut buffer);
        if buffer.used() == 0 {
            break;
        }
        output.extend_from_slice(buffer.bytes());
    }

    Ok(output)
}

fn write_empty_file(destination: &str, file: &ManifestFile) -> Result<()> {
    let handle = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(file.mode)
        .open(destination)
        .map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open file '{destination}' for write"),
            )
        })?;

    handle.sync_all().map_err(|error| {
        Error::throw_sys(
            error_type("file-sync"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to sync file '{destination}' after write"),
        )
    })?;
    drop(handle);

    finish_file(destination, file)
}

fn write_file(destination: &str, data: &[u8], file: &ManifestFile) -> Result<()> {
    let mut handle = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(file.mode)
        .open(destination)
        .map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open file '{destination}' for write"),
            )
        })?;

    handle.write_all(data).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to write file '{destination}'"),
        )
    })?;
    handle.sync_all().map_err(|error| {
        Error::throw_sys(
            error_type("file-sync"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to sync file '{destination}' after write"),
        )
    })?;
    drop(handle);

    finish_file(destination, file)
}

fn finish_file(destination: &str, file: &ManifestFile) -> Result<()> {
    set_mode(destination, file.mode)?;

    let timestamp = UNIX_EPOCH + Duration::from_secs(file.timestamp.max(0) as u64);
    let times = std::fs::FileTimes::new()
        .set_accessed(timestamp)
        .set_modified(timestamp);
    let handle = std::fs::OpenOptions::new()
        .write(true)
        .open(destination)
        .map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open file '{destination}' for write"),
            )
        })?;
    handle.set_times(times).map_err(|error| {
        Error::throw_sys(
            error_type("file-info"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to set time for '{destination}'"),
        )
    })?;

    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push_str(&format!("{byte:02x}"));
    }
    result
}
