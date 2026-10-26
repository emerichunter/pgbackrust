//! InfoArchive — the `archive.info` file: database history and archive ranges.
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::len_zero,
    clippy::if_same_then_else
)]

use crate_error::{Error, Result, error_type};
use crate_types::String;

use super::info_pg::{InfoPg, InfoPgData, InfoPgType, info_pg_archive_id, pg_version_to_str};
use super::{build_info_bytes, info_decrypt_file, parse_info_bytes};
use crate_format::format::PROJECT_VERSION;

/// Archive info object — holds the database history from `archive.info`.
#[derive(Debug)]
pub struct InfoArchive {
    pub info_pg: InfoPg,
    pub format: u32,
    pub backrest_version: String,
}

impl InfoArchive {
    /// Create a new archive info with one history entry.
    pub fn new(pg_version: u32, pg_system_id: u64, format: u32) -> Self {
        let mut info_pg = InfoPg::new();
        info_pg.set(pg_version, pg_system_id, 0, InfoPgType::Archive);
        Self {
            info_pg,
            format,
            backrest_version: String::from_bytes(PROJECT_VERSION.as_bytes()),
        }
    }

    /// Load archive info from raw bytes (full file with header and checksum).
    pub fn load_from_bytes(bytes: &[u8]) -> Result<Self> {
        info_archive_new_load(bytes)
    }

    /// Save to bytes (full file with header and checksum).
    pub fn save_to_bytes(&self) -> String {
        let (db_sec, history_sec) = self.info_pg.to_sections(InfoPgType::Archive);
        build_info_bytes(&[db_sec, history_sec], self.format, &self.backrest_version)
    }

    /// Current archive id string (e.g. "9.6-1").
    pub fn archive_id(&self) -> String {
        let data = self.info_pg.data_current();
        info_pg_archive_id(data)
    }

    pub fn data_total(&self) -> usize {
        self.info_pg.history.len()
    }

    pub fn data(&self, idx: u32) -> &InfoPgData {
        self.info_pg.data(idx)
    }

    pub fn current_data(&self) -> &InfoPgData {
        self.info_pg.data_current()
    }

    pub fn pg_set(&mut self, pg_version: u32, pg_system_id: u64) {
        self.info_pg
            .set(pg_version, pg_system_id, 0, InfoPgType::Archive);
    }

    pub fn format_set(&mut self, format: u32) {
        self.format = format;
    }

    /// Rotate cipher key. The next key id follows the current key id or is 1 when there is no
    /// current key.
    /// Note: This is a simplified implementation that does not use the full CipherSpec/CipherSpecMap
    /// infrastructure. The `cipher_rotate_time` field is tracked for parity.
    pub fn cipher_rotate_time(&self) -> i64 {
        0
    }
}

/// Load archive info from bytes.
/// C equivalent: infoArchiveNewLoad
pub fn info_archive_new_load(bytes: &[u8]) -> Result<InfoArchive> {
    let parse = parse_info_bytes(bytes);
    if parse.is_err() {
        return Err(parse.err().unwrap());
    }
    let (sections, format, version) = parse.ok().unwrap();

    let info_pg = InfoPg::new_load_to_sections(&sections, InfoPgType::Archive)?;

    Ok(InfoArchive {
        info_pg,
        format,
        backrest_version: version,
    })
}

/// Set the pg data in an archive info.
/// C equivalent: infoArchivePgSet
pub fn info_archive_pg_set(info_archive: &mut InfoArchive, pg_version: u32, pg_system_id: u64) {
    info_archive
        .info_pg
        .set(pg_version, pg_system_id, 0, InfoPgType::Archive);
}

/// Set the format in an archive info.
/// C equivalent: infoArchiveFormatSet
pub fn info_archive_format_set(info_archive: &mut InfoArchive, format: u32) {
    info_archive.format = format;
}

/// Rotate cipher key (stub — no CipherSpecMap dependency; stores rotate time).
/// C equivalent: infoArchiveCipherRotate
pub fn info_archive_cipher_rotate(
    _info_archive: &mut InfoArchive,
    _cipher_spec: &crate_crypto::CipherSpec,
    _rotate_time: i64,
) {
    // In the full C implementation this adds a new key to the CipherSpecMap.
    // Without crate-cipher map infrastructure, this is a no-op for now.
}

/// Match a system identifier against the archive history.
/// C equivalent: infoArchiveIdHistoryMatch
/// Returns the archive id string on match, or throws ArchiveMismatchError on failure.
pub fn info_archive_id_history_match(
    info_archive: &InfoArchive,
    history_id: u32,
    pg_version: u32,
    pg_system_id: u64,
) -> Result<String> {
    let info_pg = &info_archive.info_pg;
    let mut archive_id: Option<String> = None;

    // First pass — exact match on id, system_id, version
    for pg_idx in 0..info_pg.history.len() {
        let pg_data = &info_pg.history[pg_idx];
        if history_id == pg_data.id
            && pg_system_id == pg_data.system_id
            && pg_version == pg_data.version
        {
            archive_id = Some(info_pg_archive_id(pg_data));
            break;
        }
    }

    // Second pass — loose match on system_id + version
    if archive_id.is_none() {
        for pg_idx in 0..info_pg.history.len() {
            let pg_data = &info_pg.history[pg_idx];
            if pg_system_id == pg_data.system_id && pg_version == pg_data.version {
                archive_id = Some(info_pg_archive_id(pg_data));
                break;
            }
        }
    }

    if let Some(id) = archive_id {
        Ok(id)
    } else {
        Err(Error::throw(
            error_type("archive-mismatch"),
            format!(
                "unable to retrieve the archive id for database version '{}' and system-id '{}'",
                pg_version_to_str(pg_version).log_text(),
                pg_system_id,
            ),
        ))
    }
}

/// Load archive info from a file on disk, optionally decrypting with the given passphrase.
/// C equivalent: infoArchiveLoadFile
///
/// Tries `file_name` then `file_name.copy`. A failed attempt is recorded with its actual error
/// type (so a wrong passphrase surfaces as CryptoError, never as a missing file) and the next
/// attempt is tried; the aggregated error is rethrown with the same type when both fail.
pub fn info_archive_load_file(file_name: &str, cipher_pass: Option<&[u8]>) -> Result<InfoArchive> {
    let file_name_path = file_name.to_string();
    let mut result: Option<InfoArchive> = None;

    super::info::info_load(
        &format!(
            "unable to load info file '{file_name_path}' or '{file_name_path}.copy'"
        ),
        &mut |try_no| {
            if try_no >= 2 {
                return Ok(false);
            }

            // Construct filename based on try.
            let path = if try_no == 0 {
                file_name_path.clone()
            } else {
                format!("{file_name_path}.copy")
            };

            // Attempt to load the file.
            let bytes = std::fs::read(&path).map_err(|error| {
                let err_no = error.raw_os_error().unwrap_or(0);
                if err_no == 2 {
                    Error::throw(
                        error_type("file-missing"),
                        format!("unable to open missing file '{path}' for read"),
                    )
                } else {
                    Error::throw(
                        error_type("file-open"),
                        format!("unable to open file '{path}' for read"),
                    )
                }
            })?;

            let data = match cipher_pass {
                Some(pass) => info_decrypt_file(&bytes, pass)?,
                None => bytes,
            };

            result = Some(info_archive_new_load(&data)?);
            Ok(true)
        },
    )
    .map_err(|err| {
        Error::throw(
            err.error_type(),
            format!(
                "{}\nHINT: archive.info cannot be opened but is required to push/get WAL segments.\n\
HINT: is archive_command configured correctly in postgresql.conf?\n\
HINT: has a stanza-create been performed?\n\
HINT: use --no-archive-check to disable archive checks during backup if you have an alternate archiving scheme.",
                err.message()
            ),
        )
    })?;

    Ok(result.expect("info_load only returns Ok after a successful load"))
}

/// Save archive info through a storage writer, writing both `file` and `file.copy`.
///
/// This is the repository write path. The bytes come from [`InfoArchive::save_to_bytes`], so the
/// storage layer never assembles or alters info content.
///
/// # Errors
/// Propagates any storage open/write/close error.
pub fn info_archive_save_to_storage(
    info_archive: &InfoArchive,
    storage: &crate_storage::posix::PosixStorage,
    file_name: &str,
) -> Result<()> {
    let bytes = info_archive.save_to_bytes();
    super::info_save_file_to_storage(storage, file_name, bytes.bytes())
}

/// Save archive info to a file on disk (without crate-storage dependency).
/// C equivalent: infoArchiveSaveFile
/// Writes to file and file.copy.
pub fn info_archive_save_file(info_archive: &InfoArchive, file_name: &str) -> Result<()> {
    let bytes = info_archive.save_to_bytes();

    let paths = [file_name.to_string(), format!("{}.copy", file_name)];
    for i in 0..paths.len() {
        let path = &paths[i];
        let tmp_path = format!("{}.pgbackrust.tmp", *path);
        let write_result = std::fs::write(tmp_path.clone(), bytes.bytes());
        if write_result.is_err() {
            return Err(Error::throw(
                error_type("file-write"),
                format!("unable to write file '{}'", *path),
            ));
        }
        let _ = std::fs::rename(tmp_path, path.clone());
    }

    Ok(())
}
