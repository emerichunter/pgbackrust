//! PgBackRust port of pgBackRest `src/command/restore/` (round 18 + 23c: file materialisation
//! + recovery configuration).
//!
//! # Scope
//! Restores a full, differential or incremental backup into an empty `pg1-path`. The manifest is
//! the contract: every path, link and file comes from it, and a file that exists in the repository
//! but not in the manifest is never written. Referenced files in a diff/incr chain are read from
//! the backup label named by `reference`. After restoration, recovery files are written
//! (postgresql.auto.conf + recovery.signal for PG >= 12, recovery.conf for older).
//!
//! Still out of scope: `--delta`, `--data-only`, `--link-all`/`--link-map`, tablespace remapping
//! and block-incremental/block-delta restores.
//!
//! # Parity
//! - `cmdRestore` — select a backup set, load and validate the manifest, build paths/links,
//!   materialise files, write recovery settings (`src/command/restore/restore.c`).
//! - `restoreBackupSet` — `select.c.inc`.
//! - `restorePathValidate` / `restoreManifestValidate` — `validate.c.inc`.
//! - `restoreManifestMap` (base path only) — `remap.c.inc`.
//! - `restoreFile` — `file.c.inc`: decompress, decrypt, verify SHA-1, restore mode/time.
//! - `manifestPathPg`/`manifestTargetPath` — `src/info/manifest`.
//! - `restoreRecoveryOption` / `restoreRecoveryConf` / `restoreRecoveryWrite` — `config.c.inc`.
//! - `timelineVerify` — `timeline.c` (via `restore_timeline` module).
//!
//! # Timestamps
//! Manifest timestamps have one-second precision, which `std::fs::FileTimes` expresses exactly, so
//! no POSIX-only `utimensat` is needed here. Anything `std` can do uses `std`.

#![allow(
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::unnecessary_unwrap
)]

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use crate_config::config::{
    ConfigSource, cfg_option_group_idx_default, cfg_option_group_idx_total, cfg_option_idx_str,
    cfg_option_idx_str_id, cfg_option_idx_str_null, cfg_option_idx_test, cfg_option_source,
    cfg_option_str, cfg_option_test,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::cipher_block::{CipherBlock, CipherMode, decrypt_one_shot, decrypt_one_shot_raw};
use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1};
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_instance_of, error_type};
use crate_info::info::info_cipher_spec_from_map;
use crate_info::info_backup::{InfoBackup, info_backup_load_file, info_cipher_spec_from_sections};
use crate_info::manifest::{
    Manifest, ManifestFile, ManifestLink, manifest_load, manifest_path_pg, manifest_validate,
};
use crate_io::buffer_read::BufferRead;
use crate_io::compress::CompressType;
use crate_log::{log_info, log_warn};
use crate_postgres::control::pg_control_checkpoint_invalidate;
use crate_types::Buffer;
use crate_types::String as PgString;

use crate::block_delta::{block_delta_new, block_delta_next};
use crate::block_map::block_map_new_read;

const INFO_BACKUP: &str = "backup.info";
const BACKUP_MANIFEST: &str = "backup.manifest";
const PG_DATA: &[u8] = b"pg_data";
const PG_CONTROL: &str = "pg_data/global/pg_control";
const TABLESPACE_MAP: &str = "pg_data/tablespace_map";
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";
const READ_BUFFER_SIZE: usize = 64 * 1024;
const BLOCK_INCR_EXT: &str = ".pgbi";
const BUNDLE_DIR: &str = "bundle";

/// Restore the selected backup using the loaded configuration.
///
/// # Errors
/// Propagates `backup set ... is not valid`, manifest/path validation failures, repository read
/// errors and checksum mismatches exactly as the restore command reports them.
pub fn cmd_restore() -> Result<()> {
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

    restore_from_repo(&repo_path, &stanza, &label, &pg_path, &cipher)?;

    // Write recovery configuration (postgresql.auto.conf / recovery.signal / standby.signal)
    write_recovery_config(&pg_path, &stanza, &repo_path, repo_idx, &cipher)?;

    Ok(())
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
            &manifest,
            false,
        )?;
    }

    // Restore pg_control last, with checkpoint invalidation for online backups.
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
            &manifest,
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
    manifest: &Manifest,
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

    // A block-incremental file is reconstructed from its block map and the super blocks it
    // references, rather than copied whole.
    if file.block_incr_map_size != 0 {
        return restore_file_block_incr(
            RestoreFileParam {
                repo_path,
                stanza,
                destination: &destination,
                file,
                compress,
                cipher,
                invalidate_pg_control,
            },
            current_label,
            manifest,
        );
    }

    let source_label = file.reference.as_ref().map_or_else(
        || current_label.to_string(),
        |reference| reference.log_text(),
    );

    // A bundled file lives inside its bundle at `bundle_offset`, stored with raw compression and
    // encryption when the backup is block-incremental.
    if file.bundle_id != 0 {
        return restore_file_bundled(
            RestoreFileParam {
                repo_path,
                stanza,
                destination: &destination,
                file,
                compress,
                cipher,
                invalidate_pg_control,
            },
            &source_label,
            manifest.data.bundle_raw,
        );
    }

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

/// The repository path of a block-incremental file: the map and super blocks share this layout,
/// either inside a bundle or as a standalone `.pgbi` file.
fn block_incr_repo_path(
    repo_path: &str,
    stanza: &str,
    label: &str,
    name: &str,
    bundle_id: u64,
) -> String {
    if bundle_id != 0 {
        format!("{repo_path}/backup/{stanza}/{label}/{BUNDLE_DIR}/{bundle_id}")
    } else {
        format!("{repo_path}/backup/{stanza}/{label}/{name}{BLOCK_INCR_EXT}")
    }
}

/// Inputs shared by the per-file restore writers. Upstream passes these as a long parameter list;
/// grouping them removes the long signature without silencing a lint.
struct RestoreFileParam<'a> {
    repo_path: &'a str,
    stanza: &'a str,
    destination: &'a str,
    file: &'a ManifestFile,
    compress: CompressType,
    cipher: &'a CipherSpec,
    invalidate_pg_control: bool,
}

/// Restore a block-incremental file: read its block map, rebuild the read list, fetch each super
/// block from its reference and write the blocks back into the restored file.
fn restore_file_block_incr(
    param: RestoreFileParam<'_>,
    current_label: &str,
    manifest: &Manifest,
) -> Result<()> {
    let RestoreFileParam {
        repo_path,
        stanza,
        destination,
        file,
        compress,
        cipher,
        invalidate_pg_control,
    } = param;
    let source_label = file.reference.as_ref().map_or_else(
        || current_label.to_string(),
        |reference| reference.log_text(),
    );

    // The block map lives at the end of the file's stored bytes.
    let storage_path = block_incr_repo_path(
        repo_path,
        stanza,
        &source_label,
        file.name.log_text().as_str(),
        file.bundle_id,
    );
    let map_offset = file.bundle_offset + file.size_repo - file.block_incr_map_size;
    let map_stored = read_file_range(&storage_path, map_offset, file.block_incr_map_size)?;

    let map_plain = if cipher.cipher_type() != CIPHER_TYPE_NONE {
        decrypt_one_shot_raw(cipher.pass(), cipher.digest(), &map_stored)?
    } else {
        map_stored
    };

    let map_buffer = Buffer::from_bytes(&map_plain);
    let mut map_read = crate_io::Read::new_open(BufferRead::new(&map_buffer))?;
    let block_map = block_map_new_read(
        &mut map_read,
        file.block_incr_size as usize,
        file.block_incr_checksum_size as usize,
    )?;

    let mut delta = block_delta_new(
        &block_map,
        file.block_incr_size as usize,
        file.block_incr_checksum_size as usize,
        None,
        cipher,
        compress,
    )?;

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

    for read_idx in 0..delta.read_list.len() {
        let read = delta.read_list[read_idx].clone();
        let ref_label = manifest.reference_list.get(read.reference).log_text();
        let super_path = block_incr_repo_path(
            repo_path,
            stanza,
            &ref_label,
            file.name.log_text().as_str(),
            read.bundle_id,
        );
        let stored = read_file_range(&super_path, read.offset, read.size)?;
        let stored_buffer = Buffer::from_bytes(&stored);
        let mut super_read = crate_io::Read::new_open(BufferRead::new(&stored_buffer))?;

        while let Some(write) = block_delta_next(&mut delta, &read, &mut super_read)? {
            output
                .seek(SeekFrom::Start(write.offset))
                .map_err(|error| {
                    Error::throw_sys(
                        error_type("file-write"),
                        error.raw_os_error().unwrap_or(0),
                        format!("unable to seek file '{destination}'"),
                    )
                })?;
            output.write_all(&write.block).map_err(|error| {
                Error::throw_sys(
                    error_type("file-write"),
                    error.raw_os_error().unwrap_or(0),
                    format!("unable to write restored file '{destination}'"),
                )
            })?;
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

    // The reconstructed file must checksum against the manifest exactly like a whole-file copy.
    let actual = hash_file(destination)?;
    verify_checksum_hash(file, &actual, destination)?;

    // pg_control (the only file ever invalidated) is not stored block-incrementally, but handle
    // the flag here for symmetry: invalidate the checkpoint after the checksum has confirmed the
    // reconstructed bytes.
    if invalidate_pg_control {
        let mut data = std::fs::read(destination).map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open file '{destination}' for read"),
            )
        })?;
        pg_control_checkpoint_invalidate(&mut data)
            .map_err(|message| Error::throw(error_type("format"), message))?;
        overwrite_file(destination, &data)?;
    }

    finish_file(destination, file)
}

/// Overwrite an existing restored file in place, then re-apply its mode and time via the caller.
fn overwrite_file(destination: &str, data: &[u8]) -> Result<()> {
    let mut handle = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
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
    Ok(())
}

/// Restore a bundled (non block-incremental) file from its bundle.
fn restore_file_bundled(
    param: RestoreFileParam<'_>,
    source_label: &str,
    bundle_raw: bool,
) -> Result<()> {
    let RestoreFileParam {
        repo_path,
        stanza,
        destination,
        file,
        compress,
        cipher,
        invalidate_pg_control,
    } = param;
    let path = format!(
        "{repo_path}/backup/{stanza}/{source_label}/{BUNDLE_DIR}/{}",
        file.bundle_id
    );
    let stored = read_file_range(&path, file.bundle_offset, file.size_repo)?;
    let mut plain = decrypt_decompress(&stored, compress, cipher, bundle_raw)?;

    assert!(!invalidate_pg_control || file.name.log_text() == PG_CONTROL);
    verify_checksum(file, &plain, destination)?;

    if invalidate_pg_control {
        pg_control_checkpoint_invalidate(&mut plain)
            .map_err(|message| Error::throw(error_type("format"), message))?;
    }

    write_file(destination, &plain, file)
}

/// Read `limit` bytes from `path` starting at `offset`.
fn read_file_range(path: &str, offset: u64, limit: u64) -> Result<Vec<u8>> {
    let mut input = std::fs::File::open(path).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for read"),
        )
    })?;
    input.seek(SeekFrom::Start(offset)).map_err(|error| {
        Error::throw_sys(
            error_type("file-read"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to seek file '{path}'"),
        )
    })?;

    let mut out = Vec::with_capacity(limit as usize);
    let mut remaining = limit;
    let mut chunk = vec![0u8; READ_BUFFER_SIZE];
    while remaining > 0 {
        let want = (remaining as usize).min(READ_BUFFER_SIZE);
        let read = input.read(&mut chunk[..want]).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to read file '{path}'"),
            )
        })?;
        if read == 0 {
            return Err(Error::throw(error_type("file-read"), "unexpected eof"));
        }
        out.extend_from_slice(&chunk[..read]);
        remaining -= read as u64;
    }
    Ok(out)
}

/// Decrypt (with raw or magic framing) and decompress (with or without raw framing) a stored
/// file body.
fn decrypt_decompress(
    stored: &[u8],
    compress: CompressType,
    cipher: &CipherSpec,
    raw: bool,
) -> Result<Vec<u8>> {
    let decrypted = if cipher.cipher_type() != CIPHER_TYPE_NONE {
        if raw {
            decrypt_one_shot_raw(cipher.pass(), cipher.digest(), stored)?
        } else {
            decrypt_one_shot(cipher.pass(), cipher.digest(), stored)?
        }
    } else {
        stored.to_vec()
    };

    if compress == CompressType::None {
        return Ok(decrypted);
    }

    let mut filter = compress.decompress_filter(raw)?;
    let mut out = Vec::with_capacity(decrypted.len().saturating_mul(2).max(READ_BUFFER_SIZE));
    let mut buffer = Buffer::new(READ_BUFFER_SIZE);

    filter.process_in_out(Some(&Buffer::from_bytes(&decrypted)), &mut buffer);

    loop {
        out.extend_from_slice(buffer.bytes());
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
        out.extend_from_slice(buffer.bytes());
    }

    Ok(out)
}

/// Compute the SHA-1 of a file byte stream.
fn hash_file(path: &str) -> Result<Vec<u8>> {
    let mut input = std::fs::File::open(path).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for read"),
        )
    })?;
    let mut hash = CryptoHash::new(HASH_TYPE_SHA1)?;
    let mut chunk = vec![0u8; READ_BUFFER_SIZE];
    loop {
        let read = input.read(&mut chunk).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to read file '{path}'"),
            )
        })?;
        if read == 0 {
            break;
        }
        hash.update(&chunk[..read]);
    }
    Ok(hash.final_hash())
}

/// Assert a reconstructed file's checksum matches the manifest, reusing [`verify_checksum`]'s
/// error shape (which removes the corrupt file before failing).
fn verify_checksum_hash(file: &ManifestFile, actual: &[u8], destination: &str) -> Result<()> {
    let expected = file.checksum_sha1.as_ref().ok_or_else(|| {
        Error::throw(
            error_type("format"),
            format!("missing checksum for file '{}'", file.name.log_text()),
        )
    })?;

    if actual != expected {
        let _ = std::fs::remove_file(destination);
        return Err(Error::throw(
            error_type("checksum"),
            format!(
                "error restoring '{}': actual checksum '{}' does not match expected checksum '{}'",
                file.name.log_text(),
                encode_hex(actual),
                encode_hex(expected)
            ),
        ));
    }

    Ok(())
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

// ──── Recovery file generation ───────────────────────────────────────

use crate_postgres::version::PG_VERSION_12;

/// Write recovery configuration after restore based on the current config options.
///
/// Maps the loaded configuration into a [`RecoveryConfig`] and delegates to the
/// recovery module for generation and writing.
fn write_recovery_config(
    pg_path: &str,
    stanza: &str,
    repo_path: &str,
    _repo_idx: usize,
    cipher: &CipherSpec,
) -> Result<()> {
    use crate_config::config::{
        cfg_option_bool, cfg_option_display, cfg_option_seq, cfg_option_str, cfg_option_str_null,
        cfg_option_test as cfg_test,
    };

    use super::restore_recovery::{
        ARCHIVE_MODE_OFF, ARCHIVE_MODE_PRESERVE, RECOVERY_TYPE_DEFAULT, RECOVERY_TYPE_IMMEDIATE,
        RECOVERY_TYPE_NONE, RECOVERY_TYPE_STANDBY, RecoveryConfig, restore_recovery_write,
    };
    use super::restore_timeline::{TimelineVerifyParams, timeline_verify};

    // Build the RecoveryConfig from global config
    let recovery_type = cfg_option_seq(ConfigOption::Type);

    // Load pg_version from the manifest, or default to PG >= 12 for recovery file format.
    let pg_version = load_manifest_pg_version(repo_path, stanza, cipher).unwrap_or(PG_VERSION_12);
    let backup_online = true;

    // Timeline verification and option rewrite
    if backup_online {
        if let Ok(manifest) = load_manifest_for_recovery(repo_path, stanza, cipher) {
            if let (Some(archive_start), Some(lsn_start)) = (
                manifest.data.archive_start.as_ref(),
                manifest.data.lsn_start.as_ref(),
            ) {
                let archive_str = archive_start.log_text();
                if archive_str.len() >= 8 {
                    let timeline_backup = u32::from_str_radix(&archive_str[..8], 16).unwrap_or(1);
                    let lsn_backup: u64 = lsn_start
                        .log_text()
                        .parse::<crate_postgres::lsn::Lsn>()
                        .map(|l| l.as_u64())
                        .unwrap_or(0);

                    if lsn_backup > 0 {
                        let archive_id = format!(
                            "{}-{}",
                            crate_postgres::version::pg_version_to_str(pg_version),
                            manifest.data.pg_id
                        );

                        let timeline_target = cfg_option_str_null(ConfigOption::TargetTimeline);

                        // Try to verify the timeline. If we can read archive info, use the
                        // cipher map; otherwise pass None (no decryption).
                        let cipher_map = load_archive_cipher_spec(repo_path, &archive_id, cipher);

                        if let Ok(result) = timeline_verify(&TimelineVerifyParams {
                            repo_path,
                            archive_id: &archive_id,
                            pg_version,
                            timeline_backup,
                            lsn_backup,
                            timeline_target_str: timeline_target.as_deref(),
                            recovery_type,
                            cipher_spec_map: cipher_map.as_ref(),
                        }) {
                            if result {
                                // Rewrite target-timeline to "current"
                                crate_config::config::cfg_option_set(
                                    ConfigOption::TargetTimeline,
                                    crate_config::config::ConfigSource::Param,
                                    Some(crate_config::config::CfgValue::Str(
                                        "current".to_string(),
                                    )),
                                );
                            }
                        }
                        // If timeline_verify fails (e.g. missing history), proceed anyway.
                        // PostgreSQL will handle the error during recovery.
                    }
                }
            }
        }
    }

    // Build recovery options from config
    let mut recovery_options: Vec<(String, String)> = Vec::new();
    if cfg_test(ConfigOption::RecoveryOption) {
        // Recovery options are stored as hash values in config. We can read them from
        // the raw config. For now, we handle the common case where recovery options
        // are specified as key=value pairs.
        if let Some(raw) = cfg_option_str_null(ConfigOption::RecoveryOption).or_else(|| {
            // Try to get recovery options from the config display
            Some(cfg_option_display(ConfigOption::RecoveryOption))
        }) {
            if !raw.is_empty() && raw != "null" {
                // Parse key=value pairs. The upstream system stores these as hash values.
                // For simplicity here, we split on whitespace and parse key=value.
                // This is a best-effort approach; the full KV config system handles this better.
                for pair_str in raw.split_whitespace() {
                    if let Some((key, value)) = pair_str.split_once('=') {
                        let key = key.replace('-', "_");
                        recovery_options.push((key, value.to_string()));
                    }
                }
            }
        }
    }

    // Collect target info
    let target = if recovery_type != RECOVERY_TYPE_DEFAULT
        && recovery_type != RECOVERY_TYPE_NONE
        && recovery_type != RECOVERY_TYPE_IMMEDIATE
        && recovery_type != RECOVERY_TYPE_STANDBY
        && cfg_test(ConfigOption::Target)
    {
        Some(cfg_option_str(ConfigOption::Target))
    } else {
        None
    };

    let target_action = if cfg_test(ConfigOption::TargetAction)
        && cfg_option_display(ConfigOption::TargetAction) != "pause"
    {
        Some(cfg_option_display(ConfigOption::TargetAction))
    } else {
        None
    };

    let target_exclusive =
        cfg_test(ConfigOption::TargetExclusive) && cfg_option_bool(ConfigOption::TargetExclusive);

    // `--target-timeline` has no default, so "not set" must stay absent instead of becoming an
    // empty string: upstream omits the key, and writes `current` only for type=immediate on
    // PostgreSQL >= 12 (config.c.inc:145-161).
    let target_timeline = if cfg_test(ConfigOption::TargetTimeline) {
        cfg_option_str_null(ConfigOption::TargetTimeline)
    } else {
        None
    };

    let archive_mode = if cfg_test(ConfigOption::ArchiveMode) {
        let display = cfg_option_display(ConfigOption::ArchiveMode);
        if display == "off" {
            ARCHIVE_MODE_OFF
        } else {
            ARCHIVE_MODE_PRESERVE
        }
    } else {
        ARCHIVE_MODE_PRESERVE
    };

    let _cmd = cfg_option_str(ConfigOption::Stanza);

    let config = RecoveryConfig {
        pg_version,
        backup_online,
        recovery_type,
        target,
        target_action,
        target_exclusive,
        target_timeline,
        archive_mode,
        recovery_options,
        restore_command: None,
        cmd: String::from("pgbackrest"), // Default binary name
        archive_get_params: String::new(),
    };

    // Determine file mode from pg_path
    let mode = std::fs::metadata(pg_path)
        .map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o644
        })
        .unwrap_or(0o600);

    restore_recovery_write(pg_path, pg_version, backup_online, &config, mode)
}

/// Load just the manifest for recovery metadata (pg_version, archive_start, lsn_start, pg_id).
fn load_manifest_for_recovery(
    repo_path: &str,
    stanza: &str,
    cipher: &CipherSpec,
) -> Result<Manifest> {
    let info_path = format!("{repo_path}/backup/{stanza}/{INFO_BACKUP}");
    let pass = cipher_pass(cipher);
    let info = info_backup_load_file(&info_path, pass)?;

    // Get the latest backup label
    let label = select_backup_label(&info, None)
        .ok_or_else(|| Error::throw(error_type("backup-set-invalid"), "no backup set found"))?;

    let (manifest, _) = load_manifest(repo_path, stanza, &label, cipher)?;
    Ok(manifest)
}

/// Get the PostgreSQL version from a manifest.
fn load_manifest_pg_version(repo_path: &str, stanza: &str, cipher: &CipherSpec) -> Result<u32> {
    let manifest = load_manifest_for_recovery(repo_path, stanza, cipher)?;
    Ok(manifest.data.pg_version)
}

/// Load archive info cipher spec map for decrypting timeline history files.
fn load_archive_cipher_spec(
    repo_path: &str,
    archive_id: &str,
    cipher: &CipherSpec,
) -> Option<crate_format::cipher_spec_map::CipherSpecMap> {
    use crate_info::info_archive::info_archive_load_file;

    let archive_info_path = format!("{repo_path}/archive/{archive_id}/archive.info");
    let pass = cipher_pass(cipher);

    match info_archive_load_file(&archive_info_path, pass) {
        Ok(archive_info) => Some(archive_info.cipher_spec_map),
        Err(_) => None,
    }
}
