//! InfoArchive — the `archive.info` file: database history and archive ranges.
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::len_zero,
    clippy::if_same_then_else
)]

use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_format::cipher_spec_map::{
    CipherSpecMap, cipher_spec_map_add_time, cipher_spec_map_dup, cipher_spec_map_new,
    cipher_spec_map_time,
};
use crate_format::format::{PROJECT_VERSION, REPOSITORY_FORMAT_6};
use crate_types::String;

use super::info::{
    info_cipher_spec_map_from_sections, info_cipher_spec_map_set, info_new, info_save,
    info_save_section, info_save_value,
};
use super::info_pg::{InfoPg, InfoPgData, InfoPgType, info_pg_archive_id, pg_version_to_str};

/// Archive info object — holds the database history from `archive.info`.
///
/// Mirrors `struct InfoArchive` (infoArchive.h). The `[cipher]` section and rotation time
/// live in the inner `Info` (see info.rs); here they are stored directly for convenience.
#[derive(Debug)]
pub struct InfoArchive {
    pub info_pg: InfoPg,
    pub format: u32,
    pub backrest_version: String,
    /// Cipher keys for dependent files.
    pub cipher_spec_map: CipherSpecMap,
}

impl InfoArchive {
    /// Create a new archive info with one history entry, mirroring `infoArchiveNew()`
    /// (infoArchive.c:61-89).
    ///
    /// `cipher_spec_map` holds the keys for dependent files. Pass `None` when the repository is
    /// not encrypted.
    pub fn new(
        pg_version: u32,
        pg_system_id: u64,
        format: u32,
        cipher_spec_map: Option<&CipherSpecMap>,
    ) -> Self {
        let mut info_pg = InfoPg::new();
        info_pg.set(pg_version, pg_system_id, 0, InfoPgType::Archive);
        Self {
            info_pg,
            format,
            backrest_version: String::from_bytes(PROJECT_VERSION.as_bytes()),
            cipher_spec_map: cipher_spec_map.map_or_else(cipher_spec_map_new, |m| m.clone()),
        }
    }

    /// Load archive info from raw bytes (full file with header and checksum).
    pub fn load_from_bytes(bytes: &[u8]) -> Result<Self> {
        info_archive_new_load(bytes)
    }

    /// Save to bytes (full file with header, checksum and `[cipher]` section).
    ///
    /// Returns the PLAINTEXT. The caller must encrypt via [`super::info_file_encrypt`] before
    /// writing to storage, or use the higher-level save functions.
    pub fn save_to_bytes(&self) -> Result<String> {
        // Build [db] and [db:history] sections.
        let (db_sec, history_sec) = self.info_pg.to_sections(InfoPgType::Archive);

        // Use the generic info_save engine which handles the [backrest] header, [cipher] section
        // (from the map, with per-key times stored in each item), checksum footer, and calls back
        // for content sections.
        let mut info_obj = info_new(self.format, None);
        info_cipher_spec_map_set(&mut info_obj, Some(&self.cipher_spec_map));

        info_save(&info_obj, &mut |save, section_next| {
            // Write [db] and [db:history] as the engine asks for them: both sort after [cipher],
            // so they are written when the engine requests the remaining sections.
            for section in [&db_sec, &history_sec] {
                if info_save_section(save, &section.name.log_text(), section_next) {
                    for (key, value) in &section.entries {
                        info_save_value(
                            save,
                            &section.name.log_text(),
                            &key.log_text(),
                            &value.log_text(),
                        )?;
                    }
                }
            }
            Ok(())
        })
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

    /// Rotation time (zero when none). Derived from the current key's add time.
    pub fn cipher_rotate_time(&self) -> i64 {
        match self.cipher_spec_map.id_current() {
            Some(id) => cipher_spec_map_time(&self.cipher_spec_map, id),
            None => 0,
        }
    }
}

/// Load archive info from bytes.
/// C equivalent: infoArchiveNewLoad
pub fn info_archive_new_load(bytes: &[u8]) -> Result<InfoArchive> {
    let (sections, format, version) = super::parse_info_bytes(bytes)?;

    let info_pg = InfoPg::new_load_to_sections(&sections, InfoPgType::Archive)?;

    // Extract the cipher map from the [cipher] section (per-key times are stored in each item).
    let cipher_spec_map =
        info_cipher_spec_map_from_sections(&sections, format, CIPHER_TYPE_AES_256_CBC)?;

    Ok(InfoArchive {
        info_pg,
        format,
        backrest_version: version,
        cipher_spec_map,
    })
}

/// Set the pg data in an archive info.
pub fn info_archive_pg_set(info_archive: &mut InfoArchive, pg_version: u32, pg_system_id: u64) {
    info_archive
        .info_pg
        .set(pg_version, pg_system_id, 0, InfoPgType::Archive);
}

/// Set the format in an archive info.
pub fn info_archive_format_set(info_archive: &mut InfoArchive, format: u32) {
    info_archive.format = format;
}

/// Rotate cipher key, mirroring `infoArchiveCipherRotate()` (infoArchive.c:115-141).
///
/// Adds a new key with the next id (following `cipher-pass-current`, or id `"1"` when there is
/// none) and sets the rotation time. The info file must already be at format >= 6.
///
/// # Panics
/// When the format is < 6, or the cipher spec has type none or digest 0.
pub fn info_archive_cipher_rotate(
    info_archive: &mut InfoArchive,
    cipher_spec: &CipherSpec,
    rotate_time: i64,
) {
    assert!(
        info_archive.format >= REPOSITORY_FORMAT_6,
        "assertion 'infoArchiveFormat(this) >= REPOSITORY_FORMAT_6' failed"
    );
    assert!(
        cipher_spec.cipher_type() != CIPHER_TYPE_NONE,
        "assertion 'cipherSpecType(cipherSpec) != cipherTypeNone' failed"
    );
    assert!(
        cipher_spec.digest() != 0,
        "assertion 'cipherSpecDigest(cipherSpec) != 0' failed"
    );

    // The next key id follows the current key id, or is the first key id when there is no current
    // key (infoArchive.c:130-131).
    let id_current = info_archive.cipher_spec_map.id_current();
    let next: u32 = match id_current {
        None => 1,
        Some(id) => id.parse::<u32>().unwrap_or(0) + 1,
    };
    let id = next.to_string();

    // infoCipherSpecAdd(info, id, cipherSpec, rotateTime) — adds the key under the id, recording
    // the add time, and makes it current (infoArchive.c:200, upstream 545c05e2e651).
    info_cipher_spec_add_indirect(
        &mut info_archive.cipher_spec_map,
        &id,
        cipher_spec,
        rotate_time,
    );
}

/// Add a key to the cipher map with its add time, mirroring `infoCipherSpecAdd()` (info.c:599-626).
fn info_cipher_spec_add_indirect(
    map: &mut CipherSpecMap,
    id: &str,
    cipher_spec: &CipherSpec,
    time: i64,
) {
    let mut new_map = cipher_spec_map_dup(map);
    cipher_spec_map_add_time(&mut new_map, id, cipher_spec, time);
    *map = new_map;
}

/// Match a system identifier against the archive history.
pub fn info_archive_id_history_match(
    info_archive: &InfoArchive,
    history_id: u32,
    pg_version: u32,
    pg_system_id: u64,
) -> Result<String> {
    let info_pg = &info_archive.info_pg;
    let mut archive_id: Option<String> = None;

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

            let path = if try_no == 0 {
                file_name_path.clone()
            } else {
                format!("{file_name_path}.copy")
            };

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
                Some(pass) => super::info_decrypt_file(&bytes, pass)?,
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
/// The same encrypted bytes are written to both destinations (identical salt).
pub fn info_archive_save_to_storage(
    info_archive: &InfoArchive,
    storage: &crate_storage::posix::PosixStorage,
    file_name: &str,
    cipher_spec: &CipherSpec,
) -> Result<()> {
    let bytes = info_archive.save_to_bytes()?;
    super::info_save_file_to_storage(
        storage,
        file_name,
        bytes.bytes(),
        cipher_spec,
        info_archive.format,
    )
}

/// Save archive info to a file on disk (without crate-storage dependency).
pub fn info_archive_save_file(
    info_archive: &InfoArchive,
    file_name: &str,
    cipher_spec: &CipherSpec,
) -> Result<()> {
    let bytes = info_archive.save_to_bytes()?;
    let encrypted = super::info_file_encrypt(bytes.bytes(), cipher_spec, info_archive.format)?;

    for path in [file_name.to_string(), format!("{}.copy", file_name)] {
        let tmp_path = format!("{}.pgbackrust.tmp", path);
        std::fs::write(&tmp_path, &encrypted).map_err(|_| {
            Error::throw(
                error_type("file-write"),
                format!("unable to write file '{}'", path),
            )
        })?;
        let _ = std::fs::rename(tmp_path.as_str(), path.as_str());
    }

    Ok(())
}
