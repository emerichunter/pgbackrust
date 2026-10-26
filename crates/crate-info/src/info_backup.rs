//! InfoBackup — the `backup.info` file: the list of backups with labels, types, sizes.
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::len_zero,
    clippy::if_same_then_else
)]

use crate_crypto::hash::{HASH_TYPE_MD5, HASH_TYPE_SHA1, HASH_TYPE_SHA256};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_types::json::{JsonRead, JsonWrite, json_to_var};
use crate_types::key_value::KeyValue;
use crate_types::string_list::StringList;
use crate_types::variant::{Variant, var_dup, var_kv};
use crate_types::{EncodingType, String, decode_to_bin};

use super::info_pg::{InfoPg, InfoPgData, InfoPgType};
use super::{InfoSection, build_info_bytes, info_decrypt_file, parse_info_bytes};
use crate_format::format::PROJECT_VERSION;

// ── Backup type ──────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BackupType {
    Full,
    Diff,
    Incr,
}

fn backup_type_from_str(s: &String) -> BackupType {
    let b = s.bytes();
    if b.len() >= 4 && b[0] == b'f' {
        BackupType::Full
    } else if b.len() >= 4 && b[0] == b'd' {
        BackupType::Diff
    } else {
        BackupType::Incr
    }
}

fn backup_type_to_str(bt: &BackupType) -> String {
    match bt {
        BackupType::Full => String::from_bytes(b"full"),
        BackupType::Diff => String::from_bytes(b"diff"),
        BackupType::Incr => String::from_bytes(b"incr"),
    }
}

// ── Data structures ──────────────────────────────────────────────────────

#[derive(Debug)]
pub struct InfoBackupData {
    pub backup_label: String,
    pub backrest_format: u32,
    pub backrest_version: String,
    pub backup_annotation: Option<Variant>,
    pub backup_archive_start: Option<String>,
    pub backup_archive_stop: Option<String>,
    pub backup_info_repo_size: u64,
    pub backup_info_repo_size_delta: u64,
    pub backup_info_repo_size_map: Option<u64>,
    pub backup_info_repo_size_map_delta: Option<u64>,
    pub backup_info_size: u64,
    pub backup_info_size_delta: u64,
    pub backup_lsn_start: Option<String>,
    pub backup_lsn_stop: Option<String>,
    pub backup_pg_id: u32,
    pub backup_prior: Option<String>,
    pub backup_reference: Option<StringList>,
    pub backup_timestamp_start: i64,
    pub backup_timestamp_stop: i64,
    pub backup_type: BackupType,
    pub backup_error: Option<bool>,
    pub option_archive_check: bool,
    pub option_archive_copy: bool,
    pub option_backup_standby: bool,
    pub option_checksum_page: bool,
    pub option_compress: bool,
    pub option_hardlink: bool,
    pub option_online: bool,
}

impl InfoBackupData {
    pub fn dup(&self) -> Self {
        Self {
            backup_label: self.backup_label.dup(),
            backrest_format: self.backrest_format,
            backrest_version: self.backrest_version.dup(),
            backup_annotation: self.backup_annotation.as_ref().map(var_dup),
            backup_archive_start: self.backup_archive_start.as_ref().map(|s| s.dup()),
            backup_archive_stop: self.backup_archive_stop.as_ref().map(|s| s.dup()),
            backup_info_repo_size: self.backup_info_repo_size,
            backup_info_repo_size_delta: self.backup_info_repo_size_delta,
            backup_info_repo_size_map: self.backup_info_repo_size_map,
            backup_info_repo_size_map_delta: self.backup_info_repo_size_map_delta,
            backup_info_size: self.backup_info_size,
            backup_info_size_delta: self.backup_info_size_delta,
            backup_lsn_start: self.backup_lsn_start.as_ref().map(|s| s.dup()),
            backup_lsn_stop: self.backup_lsn_stop.as_ref().map(|s| s.dup()),
            backup_pg_id: self.backup_pg_id,
            backup_prior: self.backup_prior.as_ref().map(|s| s.dup()),
            backup_reference: self.backup_reference.as_ref().map(|sl| sl.dup()),
            backup_timestamp_start: self.backup_timestamp_start,
            backup_timestamp_stop: self.backup_timestamp_stop,
            backup_type: self.backup_type,
            backup_error: self.backup_error,
            option_archive_check: self.option_archive_check,
            option_archive_copy: self.option_archive_copy,
            option_backup_standby: self.option_backup_standby,
            option_checksum_page: self.option_checksum_page,
            option_compress: self.option_compress,
            option_hardlink: self.option_hardlink,
            option_online: self.option_online,
        }
    }
}

#[derive(Debug)]
pub struct InfoBackup {
    pub info_pg: InfoPg,
    pub backups: Vec<InfoBackupData>,
    pub format: u32,
    pub backrest_version: String,
    pub updated: bool,
    /// Cipher used for files that depend on this info file (the manifest and backup files).
    ///
    /// The info file itself is opened with the repository cipher pass; the `[cipher]` section
    /// records the generated sub-passphrase that encrypted the manifest. `None` for an
    /// unencrypted repository or an info file without a `[cipher]` section.
    pub cipher_spec: Option<CipherSpec>,
}

// ── INI key names ────────────────────────────────────────────────────────

const SEC_BACKUP_CURRENT: &[u8] = b"backup:current";
const SEC_DB: &[u8] = b"db";
const SEC_DB_HISTORY: &[u8] = b"db:history";

const KEY_BACKUP_ANNOTATION: &[u8] = b"backup-annotation";
const KEY_BACKUP_ARCHIVE_START: &[u8] = b"backup-archive-start";
const KEY_BACKUP_ARCHIVE_STOP: &[u8] = b"backup-archive-stop";
const KEY_BACKUP_INFO_REPO_SIZE: &[u8] = b"backup-info-repo-size";
const KEY_BACKUP_INFO_REPO_SIZE_DELTA: &[u8] = b"backup-info-repo-size-delta";
const KEY_BACKUP_INFO_REPO_SIZE_MAP: &[u8] = b"backup-info-repo-size-map";
const KEY_BACKUP_INFO_REPO_SIZE_MAP_DELTA: &[u8] = b"backup-info-repo-size-map-delta";
const KEY_BACKUP_INFO_SIZE: &[u8] = b"backup-info-size";
const KEY_BACKUP_INFO_SIZE_DELTA: &[u8] = b"backup-info-size-delta";
const KEY_BACKUP_LSN_START: &[u8] = b"backup-lsn-start";
const KEY_BACKUP_LSN_STOP: &[u8] = b"backup-lsn-stop";
const KEY_BACKUP_PRIOR: &[u8] = b"backup-prior";
const KEY_BACKUP_REFERENCE: &[u8] = b"backup-reference";
const KEY_BACKUP_TIMESTAMP_START: &[u8] = b"backup-timestamp-start";
const KEY_BACKUP_TIMESTAMP_STOP: &[u8] = b"backup-timestamp-stop";
const KEY_BACKUP_TYPE: &[u8] = b"backup-type";
const KEY_BACKUP_ERROR: &[u8] = b"backup-error";
const KEY_OPT_ARCHIVE_CHECK: &[u8] = b"option-archive-check";
const KEY_OPT_ARCHIVE_COPY: &[u8] = b"option-archive-copy";
const KEY_OPT_BACKUP_STANDBY: &[u8] = b"option-backup-standby";
const KEY_OPT_CHECKSUM_PAGE: &[u8] = b"option-checksum-page";
const KEY_OPT_COMPRESS: &[u8] = b"option-compress";
const KEY_OPT_HARDLINK: &[u8] = b"option-hardlink";
const KEY_OPT_ONLINE: &[u8] = b"option-online";
const KEY_DB_ID: &[u8] = b"db-id";
const KEY_FORMAT: &[u8] = b"backrest-format";
const KEY_VERSION: &[u8] = b"backrest-version";

// ── InfoBackup API ───────────────────────────────────────────────────────

impl InfoBackup {
    pub fn new(pg_version: u32, pg_system_id: u64, pg_catalog_version: u32, format: u32) -> Self {
        let mut info_pg = InfoPg::new();
        info_pg.set(
            pg_version,
            pg_system_id,
            pg_catalog_version,
            InfoPgType::Backup,
        );
        Self {
            info_pg,
            backups: Vec::new(),
            format,
            backrest_version: String::from_bytes(PROJECT_VERSION.as_bytes()),
            updated: true,
            cipher_spec: None,
        }
    }

    pub fn load_from_bytes(bytes: &[u8]) -> Result<Self> {
        info_backup_new_load(bytes)
    }

    pub fn save_to_bytes(&self) -> String {
        let mut sections: Vec<InfoSection> = Vec::new();

        // [backup:current] — upstream emits this section only when it has at least one backup.
        // An empty stdout-style section with no entries is not written to the file.
        if !self.backups.is_empty() {
            let mut backup_entries: Vec<(String, String)> = Vec::new();
            for backup in &self.backups {
                backup_entries.push((backup.backup_label.dup(), encode_backup_json(backup)));
            }
            sections.push(InfoSection {
                name: String::from_bytes(SEC_BACKUP_CURRENT),
                entries: backup_entries,
            });
        }

        // [db] and [db:history] from info_pg
        let (db_sec, history_sec) = self.info_pg.to_sections(InfoPgType::Backup);
        sections.push(db_sec);
        sections.push(history_sec);

        build_info_bytes(&sections, self.format, &self.backrest_version)
    }

    // ── Accessors ──────────────────────────────────────────────────────

    pub fn pg_data(&self, idx: u32) -> &InfoPgData {
        self.info_pg.data(idx)
    }
    pub fn current_pg_data(&self) -> &InfoPgData {
        self.info_pg.data_current()
    }
    pub fn pg_data_total(&self) -> usize {
        self.info_pg.history.len()
    }
    pub fn backup_data_total(&self) -> usize {
        self.backups.len()
    }
    pub fn backup_data(&self, idx: u32) -> &InfoBackupData {
        &self.backups[idx as usize]
    }

    pub fn label_exists(&self, label: &String) -> bool {
        self.backups
            .iter()
            .any(|b| b.backup_label.bytes().eq(label.bytes()))
    }

    pub fn set_pg(&mut self, pg_version: u32, pg_system_id: u64, pg_catalog_version: u32) {
        self.info_pg.set(
            pg_version,
            pg_system_id,
            pg_catalog_version,
            InfoPgType::Backup,
        );
        self.updated = true;
    }

    pub fn format_set(&mut self, format: u32) {
        self.format = format;
        self.updated = true;
    }

    pub fn delete_backup(&mut self, label: &String) {
        let mut i = 0;
        while i < self.backups.len() {
            if self.backups[i].backup_label.bytes().eq(label.bytes()) {
                self.backups.remove(i);
            } else {
                i += 1;
            }
        }
        self.updated = true;
    }

    pub fn data_add(&mut self, backup: &InfoBackupData) {
        self.backups.push(backup.dup());
        self.backups
            .sort_by(|a, b| a.backup_label.bytes().cmp(b.backup_label.bytes()));
        self.updated = true;
    }

    pub fn data_annotation_set(&mut self, label: &String, annotation_kv: &KeyValue) {
        for b in &mut self.backups {
            if b.backup_label.bytes().eq(label.bytes()) {
                let mut kv = KeyValue::new();
                if b.backup_annotation.is_some() {
                    let inner_kv = var_kv(b.backup_annotation.as_ref().unwrap());
                    kv = inner_kv.dup();
                }
                let keys = annotation_kv.key_list();
                for k in keys {
                    let v = annotation_kv.get(k);
                    if v.is_some() {
                        let v_str = v.unwrap();
                        if v_str.size() == 0 {
                            kv.remove(k);
                        } else {
                            let opt_v: Option<String> = Some(v_str.dup());
                            kv.put(k, &opt_v);
                        }
                    }
                }
                if kv.is_empty() {
                    b.backup_annotation = None;
                } else {
                    b.backup_annotation = Some(Variant::KeyValue(kv));
                }
                break;
            }
        }
        self.updated = true;
    }

    pub fn data_dependent_list(&self, label: &String) -> StringList {
        let mut result = StringList::new();
        result.add(label);
        for idx in 0..self.backups.len() {
            let b = &self.backups[idx];
            if b.backup_prior.is_some() {
                let prior = b.backup_prior.as_ref().unwrap();
                if result.exists(prior) {
                    result.add(&b.backup_label);
                }
            }
        }
        result
    }

    pub fn data_label_list(&self, expression: Option<&String>) -> StringList {
        let mut result = StringList::new();
        for b in &self.backups {
            if expression.is_none() || b.backup_label.bytes().eq(expression.unwrap().bytes()) {
                result.add(&b.backup_label);
            }
        }
        result
    }

    pub fn data_to_log(&self, idx: u32) -> String {
        let data = self.backup_data(idx);
        info_backup_data_to_log(data)
    }
}

// ── JSON parsing ─────────────────────────────────────────────────────────

fn parse_backup_json(label: &String, value: &String) -> InfoBackupData {
    let mut jr = JsonRead::new(value);
    jr.object_begin();

    let mut data = InfoBackupData {
        backup_label: label.dup(),
        backrest_format: 0,
        backrest_version: String::new(),
        backup_annotation: None,
        backup_archive_start: None,
        backup_archive_stop: None,
        backup_info_repo_size: 0,
        backup_info_repo_size_delta: 0,
        backup_info_repo_size_map: None,
        backup_info_repo_size_map_delta: None,
        backup_info_size: 0,
        backup_info_size_delta: 0,
        backup_lsn_start: None,
        backup_lsn_stop: None,
        backup_pg_id: 0,
        backup_prior: None,
        backup_reference: None,
        backup_timestamp_start: 0,
        backup_timestamp_stop: 0,
        backup_type: BackupType::Full,
        backup_error: None,
        option_archive_check: false,
        option_archive_copy: false,
        option_backup_standby: false,
        option_checksum_page: false,
        option_compress: false,
        option_hardlink: false,
        option_online: false,
    };

    jr.read_key_require_z(KEY_FORMAT);
    data.backrest_format = jr.read_uint();

    jr.read_key_require_z(KEY_VERSION);
    {
        let v = jr.read_str();
        if let Some(vv) = v {
            data.backrest_version = vv;
        }
    }

    if jr.read_key_expect_z(KEY_BACKUP_ANNOTATION) {
        data.backup_annotation = jr.read_var();
    }

    if jr.read_key_expect_z(KEY_BACKUP_ARCHIVE_START) {
        data.backup_archive_start = jr.read_str();
    }

    if jr.read_key_expect_z(KEY_BACKUP_ARCHIVE_STOP) {
        data.backup_archive_stop = jr.read_str();
    }

    if jr.read_key_expect_z(KEY_BACKUP_ERROR) {
        data.backup_error = Some(jr.read_bool());
    }

    jr.read_key_require_z(KEY_BACKUP_INFO_REPO_SIZE);
    data.backup_info_repo_size = jr.read_uint64();

    jr.read_key_require_z(KEY_BACKUP_INFO_REPO_SIZE_DELTA);
    data.backup_info_repo_size_delta = jr.read_uint64();

    if jr.read_key_expect_z(KEY_BACKUP_INFO_REPO_SIZE_MAP) {
        data.backup_info_repo_size_map = Some(jr.read_uint64());
        jr.read_key_require_z(KEY_BACKUP_INFO_REPO_SIZE_MAP_DELTA);
        data.backup_info_repo_size_map_delta = Some(jr.read_uint64());
    }

    jr.read_key_require_z(KEY_BACKUP_INFO_SIZE);
    data.backup_info_size = jr.read_uint64();

    jr.read_key_require_z(KEY_BACKUP_INFO_SIZE_DELTA);
    data.backup_info_size_delta = jr.read_uint64();

    if jr.read_key_expect_z(KEY_BACKUP_LSN_START) {
        data.backup_lsn_start = jr.read_str();
    }

    if jr.read_key_expect_z(KEY_BACKUP_LSN_STOP) {
        data.backup_lsn_stop = jr.read_str();
    }

    if jr.read_key_expect_z(KEY_BACKUP_PRIOR) {
        data.backup_prior = jr.read_str();
    }

    if jr.read_key_expect_z(KEY_BACKUP_REFERENCE) {
        data.backup_reference = Some(jr.read_str_lst());
    }

    jr.read_key_require_z(KEY_BACKUP_TIMESTAMP_START);
    data.backup_timestamp_start = jr.read_int64();

    jr.read_key_require_z(KEY_BACKUP_TIMESTAMP_STOP);
    data.backup_timestamp_stop = jr.read_int64();

    jr.read_key_require_z(KEY_BACKUP_TYPE);
    {
        let ts = jr.read_str().expect("backup-type must be a string");
        data.backup_type = backup_type_from_str(&ts);
    }

    jr.read_key_require_z(KEY_DB_ID);
    data.backup_pg_id = jr.read_uint();

    jr.read_key_require_z(KEY_OPT_ARCHIVE_CHECK);
    data.option_archive_check = jr.read_bool();
    jr.read_key_require_z(KEY_OPT_ARCHIVE_COPY);
    data.option_archive_copy = jr.read_bool();
    jr.read_key_require_z(KEY_OPT_BACKUP_STANDBY);
    data.option_backup_standby = jr.read_bool();
    jr.read_key_require_z(KEY_OPT_CHECKSUM_PAGE);
    data.option_checksum_page = jr.read_bool();
    jr.read_key_require_z(KEY_OPT_COMPRESS);
    data.option_compress = jr.read_bool();
    jr.read_key_require_z(KEY_OPT_HARDLINK);
    data.option_hardlink = jr.read_bool();
    jr.read_key_require_z(KEY_OPT_ONLINE);
    data.option_online = jr.read_bool();

    data
}

// ── JSON writing ─────────────────────────────────────────────────────────

fn encode_backup_json(data: &InfoBackupData) -> String {
    let mut jw = JsonWrite::new();
    jw.object_begin();
    jw.key_z(KEY_FORMAT).write_uint(data.backrest_format);
    jw.key_z(KEY_VERSION)
        .write_str(Some(&data.backrest_version));

    if data.backup_annotation.is_some() {
        let ann = data.backup_annotation.as_ref().unwrap();
        jw.key_z(KEY_BACKUP_ANNOTATION).write_var(Some(ann));
    }
    jw.key_z(KEY_BACKUP_ARCHIVE_START)
        .write_str(data.backup_archive_start.as_ref());
    jw.key_z(KEY_BACKUP_ARCHIVE_STOP)
        .write_str(data.backup_archive_stop.as_ref());
    if let Some(err) = data.backup_error {
        jw.key_z(KEY_BACKUP_ERROR).write_bool(err);
    }

    jw.key_z(KEY_BACKUP_INFO_REPO_SIZE)
        .write_uint64(data.backup_info_repo_size);
    jw.key_z(KEY_BACKUP_INFO_REPO_SIZE_DELTA)
        .write_uint64(data.backup_info_repo_size_delta);

    if let Some(map) = data.backup_info_repo_size_map {
        jw.key_z(KEY_BACKUP_INFO_REPO_SIZE_MAP).write_uint64(map);
        jw.key_z(KEY_BACKUP_INFO_REPO_SIZE_MAP_DELTA)
            .write_uint64(data.backup_info_repo_size_map_delta.unwrap_or(0));
    }

    jw.key_z(KEY_BACKUP_INFO_SIZE)
        .write_uint64(data.backup_info_size);
    jw.key_z(KEY_BACKUP_INFO_SIZE_DELTA)
        .write_uint64(data.backup_info_size_delta);

    if data.backup_lsn_start.is_some() {
        let lsn = data.backup_lsn_start.as_ref().unwrap();
        jw.key_z(KEY_BACKUP_LSN_START).write_str(Some(lsn));
    }
    if data.backup_lsn_stop.is_some() {
        let lsn = data.backup_lsn_stop.as_ref().unwrap();
        jw.key_z(KEY_BACKUP_LSN_STOP).write_str(Some(lsn));
    }
    if data.backup_prior.is_some() {
        let prior = data.backup_prior.as_ref().unwrap();
        jw.key_z(KEY_BACKUP_PRIOR).write_str(Some(prior));
    }

    maybe_write_backup_reference(data, &mut jw);

    jw.key_z(KEY_BACKUP_TIMESTAMP_START)
        .write_int64(data.backup_timestamp_start);
    jw.key_z(KEY_BACKUP_TIMESTAMP_STOP)
        .write_int64(data.backup_timestamp_stop);
    jw.key_z(KEY_BACKUP_TYPE)
        .write_str(Some(&backup_type_to_str(&data.backup_type)));
    jw.key_z(KEY_DB_ID).write_uint(data.backup_pg_id);

    jw.key_z(KEY_OPT_ARCHIVE_CHECK)
        .write_bool(data.option_archive_check);
    jw.key_z(KEY_OPT_ARCHIVE_COPY)
        .write_bool(data.option_archive_copy);
    jw.key_z(KEY_OPT_BACKUP_STANDBY)
        .write_bool(data.option_backup_standby);
    jw.key_z(KEY_OPT_CHECKSUM_PAGE)
        .write_bool(data.option_checksum_page);
    jw.key_z(KEY_OPT_COMPRESS).write_bool(data.option_compress);
    jw.key_z(KEY_OPT_HARDLINK).write_bool(data.option_hardlink);
    jw.key_z(KEY_OPT_ONLINE).write_bool(data.option_online);

    jw.object_end();
    jw.result().dup()
}

fn maybe_write_backup_reference(data: &InfoBackupData, jw: &mut JsonWrite) {
    if data.backup_reference.is_some() {
        let mut sl = StringList::new();
        let src = data.backup_reference.as_ref().unwrap();
        for idx in 0..src.size() {
            sl.add(src.get(idx));
        }
        if sl.size() > 0 {
            jw.key_z(KEY_BACKUP_REFERENCE).write_str_lst(&sl);
        }
    }
}

// ── Free functions (public API) ──────────────────────────────────────────

/// Load backup info from bytes. C equivalent: infoBackupNewLoad
pub fn info_backup_new_load(bytes: &[u8]) -> Result<InfoBackup> {
    let parse = parse_info_bytes(bytes);
    if parse.is_err() {
        return Err(parse.err().unwrap());
    }
    let (sections, format, version) = parse.ok().unwrap();

    let mut backups: Vec<InfoBackupData> = Vec::new();

    for sec in &sections {
        let sec_b = sec.name.bytes();

        if sec_b.eq(SEC_DB) || sec_b.eq(SEC_DB_HISTORY) {
            continue;
        } else if sec_b.eq(SEC_BACKUP_CURRENT) {
            for (key, value) in &sec.entries {
                let backup = parse_backup_json(key, value);
                backups.push(backup);
            }
        }
    }

    let info_pg = InfoPg::new_load_to_sections(&sections, InfoPgType::Backup)?;

    backups.sort_by(|a, b| a.backup_label.bytes().cmp(b.backup_label.bytes()));

    Ok(InfoBackup {
        info_pg,
        backups,
        format,
        backrest_version: version,
        updated: false,
        cipher_spec: info_cipher_spec_from_sections(&sections, format)?,
    })
}

/// Extract the dependent-file cipher from the `[cipher]` section.
///
/// Format 5 stores one passphrase derived with SHA-1. Format 6 stores a map of key ids with their
/// own digest and a `cipher-pass-current` pointer (info.c:221-279). A format-6 key that derives
/// with SHA-1 was migrated from format 5 and stays as its text; any other format-6 key is 256
/// random bits stored as base64 and decoded before key derivation (upstream 528a84366a15).
/// A base64 decode failure is an error — falling back to the text would silently derive the wrong
/// key.
pub fn info_cipher_spec_from_sections(
    sections: &[InfoSection],
    format: u32,
) -> Result<Option<CipherSpec>> {
    let mut cipher_pass: Option<&String> = None;
    let mut current_id: Option<String> = None;

    for section in sections {
        if !section.name.bytes().eq(b"cipher") {
            continue;
        }
        for (key, value) in &section.entries {
            if key.bytes().eq(b"cipher-pass") {
                cipher_pass = Some(value);
            } else if key.bytes().eq(b"cipher-pass-current") {
                let mut reader = JsonRead::new(value);
                current_id = reader.read_str();
            }
        }
    }

    let value = match cipher_pass {
        Some(value) => value,
        None => return Ok(None),
    };

    if format < 6 {
        let mut reader = JsonRead::new(value);
        let pass = match reader.read_str() {
            Some(pass) => pass,
            None => return Ok(None),
        };
        return Ok(CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA1, pass.bytes()).ok());
    }

    let value_var = match json_to_var(value) {
        Some(var) => var,
        None => return Ok(None),
    };
    let map = var_kv(&value_var);
    let id = match current_id {
        Some(id) => id,
        None => match map.key_list().first() {
            Some(key) => key.dup(),
            None => return Ok(None),
        },
    };
    let key_data_entry = match map.get_var(&id) {
        Some(entry) => entry,
        None => return Ok(None),
    };
    let key_data_value = match key_data_entry.as_ref() {
        Some(value) => value,
        None => return Ok(None),
    };
    let key_data = var_kv(key_data_value);
    let key = match key_data.get(&String::from_bytes(b"key")) {
        Some(key) => key,
        None => return Ok(None),
    };
    let digest_name = match key_data.get(&String::from_bytes(b"digest")) {
        Some(digest) => digest,
        None => return Ok(None),
    };
    let digest = match digest_name.log_text().as_str() {
        "md5" => HASH_TYPE_MD5,
        "sha1" => HASH_TYPE_SHA1,
        "sha256" => HASH_TYPE_SHA256,
        _ => return Ok(None),
    };

    // digest == hashTypeSha1 ? BUFSTR(key) : bufNewDecode(encodingBase64, key)
    // (info.c, upstream 528a84366a15)
    let pass: Vec<u8> = if digest == HASH_TYPE_SHA1 {
        key.bytes().to_vec()
    } else {
        match decode_to_bin(EncodingType::Base64, key.bytes()) {
            Ok(decoded) => decoded,
            Err(err) => return Err(Error::throw(error_type("format"), err.message())),
        }
    };

    Ok(CipherSpec::new(CIPHER_TYPE_AES_256_CBC, digest, &pass).ok())
}

/// Set the pg data. C equivalent: infoBackupPgSet
pub fn info_backup_pg_set(
    info_backup: &mut InfoBackup,
    pg_version: u32,
    pg_system_id: u64,
    pg_catalog_version: u32,
) {
    info_backup.info_pg.set(
        pg_version,
        pg_system_id,
        pg_catalog_version,
        InfoPgType::Backup,
    );
    info_backup.updated = true;
}

/// Set the format. C equivalent: infoBackupFormatSet
pub fn info_backup_format_set(info_backup: &mut InfoBackup, format: u32) {
    info_backup.format = format;
    info_backup.updated = true;
}

/// Add a backup entry. C equivalent: infoBackupDataAdd
pub fn info_backup_data_add(info_backup: &mut InfoBackup, backup: &InfoBackupData) {
    info_backup.backups.push(backup.dup());
    info_backup
        .backups
        .sort_by(|a, b| a.backup_label.bytes().cmp(b.backup_label.bytes()));
    info_backup.updated = true;
}

/// Set annotation on a backup. C equivalent: infoBackupDataAnnotationSet
pub fn info_backup_data_annotation_set(
    info_backup: &mut InfoBackup,
    label: &String,
    annotation_kv: &KeyValue,
) {
    info_backup.data_annotation_set(label, annotation_kv);
}

/// Delete a backup by label. C equivalent: infoBackupDataDelete
pub fn info_backup_data_delete(info_backup: &mut InfoBackup, label: &String) {
    info_backup.delete_backup(label);
}

/// Get the dependent list for a backup label. C equivalent: infoBackupDataDependentList
pub fn info_backup_data_dependent_list(info_backup: &InfoBackup, label: &String) -> StringList {
    info_backup.data_dependent_list(label)
}

/// Get list of backup labels. C equivalent: infoBackupDataLabelList
pub fn info_backup_data_label_list(
    info_backup: &InfoBackup,
    expression: Option<&String>,
) -> StringList {
    info_backup.data_label_list(expression)
}

/// Format backup data for logging. C equivalent: infoBackupDataToLog
pub fn info_backup_data_to_log(data: &InfoBackupData) -> String {
    String::from_bytes(
        format!(
            "{{label: {}, pgId: {}}}",
            data.backup_label.log_text(),
            data.backup_pg_id,
        )
        .as_bytes(),
    )
}

/// Load backup info from a file on disk, optionally decrypting with the given passphrase.
/// C equivalent: infoBackupLoadFile
pub fn info_backup_load_file(file_name: &str, cipher_pass: Option<&[u8]>) -> Result<InfoBackup> {
    let paths = [file_name.to_string(), format!("{}.copy", file_name)];
    let mut last_err: Option<Error> = None;

    for i in 0..paths.len() {
        let path = &paths[i];
        if let Ok(bytes) = std::fs::read(path.clone()) {
            let data = if let Some(pass) = cipher_pass {
                match info_decrypt_file(&bytes, pass) {
                    Ok(decrypted) => decrypted,
                    Err(err) => {
                        last_err = Some(Error::throw(
                            error_type("crypto"),
                            err.message().to_string(),
                        ));
                        continue;
                    }
                }
            } else {
                bytes
            };
            let result = info_backup_new_load(&data);
            if result.is_ok() {
                return result;
            }
            last_err = Some(result.err().unwrap());
        } else {
            let err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err_no == 2 {
                last_err = Some(Error::throw(
                    error_type("file-missing"),
                    format!("unable to open missing file '{}' for read", *path),
                ));
            } else {
                last_err = Some(Error::throw(
                    error_type("file-open"),
                    format!("unable to open file '{}' for read", *path),
                ));
            }
        }
    }

    let err_msg = if last_err.is_some() {
        last_err.unwrap().message().to_string()
    } else {
        "unable to load info file".to_string()
    };

    let msg = format!(
        "unable to load info file '{0}' or '{0}.copy':\n{1}\n\
HINT: backup.info cannot be opened and is required to perform a backup.\n\
HINT: has a stanza-create been performed?",
        file_name, err_msg
    );

    Err(Error::throw(error_type("file-missing"), msg))
}

/// Load backup info and reconstruct it by cross-referencing manifests on disk.
/// C equivalent: infoBackupLoadFileReconstruct
pub fn info_backup_load_file_reconstruct(
    file_name: &str,
    cipher_pass: Option<&[u8]>,
) -> Result<InfoBackup> {
    let mut info_backup = info_backup_load_file(file_name, cipher_pass)?;

    // Phase 1: remove backups whose manifests are missing
    let mut idx = 0;
    while idx < info_backup.backups.len() {
        let label = &info_backup.backups[idx].backup_label;
        let manifest_path = format!("backup/{}/backup.manifest", label.log_text());

        if !std::path::Path::new(&manifest_path).exists() {
            let deps = info_backup.data_dependent_list(label);
            let mut dep_labels: Vec<String> = Vec::new();
            for d_idx in 0..deps.size() {
                dep_labels.push(deps.get(d_idx).dup());
            }
            for dep_label in &dep_labels {
                info_backup.delete_backup(dep_label);
            }
            idx = 0;
        } else {
            idx += 1;
        }
    }

    Ok(info_backup)
}

/// Save backup info through a storage writer, writing both `file` and `file.copy`.
///
/// This is the repository write path. The bytes come from [`InfoBackup::save_to_bytes`], so the
/// storage layer never assembles or alters info content.
///
/// # Errors
/// Propagates any storage open/write/close error.
pub fn info_backup_save_to_storage(
    info_backup: &InfoBackup,
    storage: &crate_storage::posix::PosixStorage,
    file_name: &str,
) -> Result<()> {
    let bytes = info_backup.save_to_bytes();
    super::info_save_file_to_storage(storage, file_name, bytes.bytes())
}

/// Save backup info to a file on disk (only if updated).
/// C equivalent: infoBackupSaveFile
pub fn info_backup_save_file(info_backup: &mut InfoBackup, file_name: &str) -> Result<()> {
    if !info_backup.updated {
        return Ok(());
    }

    let bytes = info_backup.save_to_bytes();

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

    info_backup.updated = false;

    Ok(())
}
