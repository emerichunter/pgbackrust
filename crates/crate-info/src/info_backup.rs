//! InfoBackup — the `backup.info` file: the list of backups with labels, types, sizes.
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
use crate_types::json::{JsonRead, JsonWrite};
use crate_types::string_list::StringList;
use crate_types::variant::Variant;

use super::info_pg::{
    INFO_KEY_DB_CATALOG_VERSION, INFO_KEY_DB_CONTROL_VERSION, INFO_KEY_DB_ID,
    INFO_KEY_DB_SYSTEM_ID, INFO_KEY_DB_VERSION, InfoPgData, InfoPgType, info_pg_data_from_json,
    info_pg_data_to_json, pg_version_to_str,
};
use super::{InfoSection, build_info_bytes, parse_info_bytes, to_json_quoted};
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

#[derive(Debug)]
pub struct InfoPg {
    pub history: Vec<InfoPgData>,
    pub history_current: u32,
}

#[derive(Debug)]
pub struct InfoBackup {
    pub info_pg: InfoPg,
    pub backups: Vec<InfoBackupData>,
    pub format: u32,
    pub backrest_version: String,
    pub updated: bool,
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
        let data = InfoPgData {
            id: 1,
            version: pg_version,
            system_id: pg_system_id,
            catalog_version: pg_catalog_version,
            control_version: pg_control_version(pg_version),
        };
        Self {
            info_pg: InfoPg {
                history: vec![data],
                history_current: 0,
            },
            backups: Vec::new(),
            format,
            backrest_version: String::from_bytes(PROJECT_VERSION.as_bytes()),
            updated: true,
        }
    }

    pub fn load_from_bytes(bytes: &[u8]) -> Result<Self> {
        let parse = parse_info_bytes(bytes);
        if parse.is_err() {
            return Err(parse.err().unwrap());
        }
        let (sections, format, version) = parse.ok().unwrap();

        let mut history: Vec<InfoPgData> = Vec::new();
        let mut current_id: u32 = 0;
        let mut backups: Vec<InfoBackupData> = Vec::new();

        for sec in &sections {
            let sec_b = sec.name.bytes();

            if sec_b.eq(SEC_DB) {
                for (key, value) in &sec.entries {
                    let mut jr = JsonRead::new(value);
                    if key.bytes().eq(INFO_KEY_DB_ID) {
                        current_id = jr.read_uint();
                    } else if key.bytes().eq(INFO_KEY_DB_SYSTEM_ID) {
                        // skip, only used from db:history
                    } else if key.bytes().eq(INFO_KEY_DB_VERSION) {
                        // skip, only used from db:history
                    } else if key.bytes().eq(INFO_KEY_DB_CATALOG_VERSION) {
                        // skip
                    } else if key.bytes().eq(INFO_KEY_DB_CONTROL_VERSION) {
                        // skip
                    }
                }
            } else if sec_b.eq(SEC_DB_HISTORY) {
                for (key, value) in &sec.entries {
                    let id = crate_types::convert::cvt_z_sub_n_to_uint(
                        key.bytes(),
                        0,
                        key.bytes().len(),
                    );
                    let mut jr = JsonRead::new(value);
                    jr.object_begin();
                    let data = info_pg_data_from_json(&mut jr, InfoPgType::Backup, id);
                    history.insert(0, data);
                }
            } else if sec_b.eq(SEC_BACKUP_CURRENT) {
                for (key, value) in &sec.entries {
                    let backup = parse_backup_json(key, value);
                    backups.push(backup);
                }
            }
        }

        if history.is_empty() {
            return Err(Error::throw(error_type("format"), "history is missing"));
        }
        if current_id == 0 {
            return Err(Error::throw(error_type("format"), "current id is missing"));
        }

        let mut history_current: u32 = u32::MAX;
        for idx in 0..history.len() {
            if history[idx].id == current_id {
                history_current = idx as u32;
                break;
            }
        }
        if history_current == u32::MAX {
            return Err(Error::throw(
                error_type("format"),
                "unable to find current id in history",
            ));
        }

        backups.sort_by(|a, b| a.backup_label.bytes().cmp(b.backup_label.bytes()));

        Ok(Self {
            info_pg: InfoPg {
                history,
                history_current,
            },
            backups,
            format,
            backrest_version: version,
            updated: false,
        })
    }

    pub fn save_to_bytes(&self) -> String {
        let mut sections: Vec<InfoSection> = Vec::new();

        // [backup:current]
        let mut backup_entries: Vec<(String, String)> = Vec::new();
        for backup in &self.backups {
            backup_entries.push((backup.backup_label.dup(), encode_backup_json(backup)));
        }
        sections.push(InfoSection {
            name: String::from_bytes(SEC_BACKUP_CURRENT),
            entries: backup_entries,
        });

        // [db]
        let cur = self.current_pg_data();
        let mut db_entries: Vec<(String, String)> = Vec::new();
        db_entries.push((
            String::from_bytes(INFO_KEY_DB_CATALOG_VERSION),
            String::from_bytes(format!("{}", cur.catalog_version).as_bytes()),
        ));
        db_entries.push((
            String::from_bytes(INFO_KEY_DB_CONTROL_VERSION),
            String::from_bytes(format!("{}", cur.control_version).as_bytes()),
        ));
        db_entries.push((
            String::from_bytes(INFO_KEY_DB_ID),
            String::from_bytes(format!("{}", cur.id).as_bytes()),
        ));
        db_entries.push((
            String::from_bytes(INFO_KEY_DB_SYSTEM_ID),
            String::from_bytes(format!("{}", cur.system_id).as_bytes()),
        ));
        let qv = to_json_quoted(&pg_version_to_str(cur.version));
        db_entries.push((String::from_bytes(INFO_KEY_DB_VERSION), qv));
        sections.push(InfoSection {
            name: String::from_bytes(SEC_DB),
            entries: db_entries,
        });

        // [db:history] — oldest first
        let mut history_entries: Vec<(String, String)> = Vec::new();
        for idx in (0..self.info_pg.history.len()).rev() {
            let data = &self.info_pg.history[idx];
            history_entries.push((
                String::from_bytes(format!("{}", data.id).as_bytes()),
                info_pg_data_to_json(data, InfoPgType::Backup),
            ));
        }
        sections.push(InfoSection {
            name: String::from_bytes(SEC_DB_HISTORY),
            entries: history_entries,
        });

        build_info_bytes(&sections, self.format, &self.backrest_version)
    }

    // ── Accessors ──────────────────────────────────────────────────────

    pub fn pg_data(&self, idx: u32) -> &InfoPgData {
        &self.info_pg.history[idx as usize]
    }
    pub fn current_pg_data(&self) -> &InfoPgData {
        &self.info_pg.history[self.info_pg.history_current as usize]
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

    pub fn set_pg(&mut self, pg_version: u32, pg_system_id: u64, pg_catalog_version: u32) {
        let new_id = if self.pg_data_total() > 0 {
            self.current_pg_data().id + 1
        } else {
            1
        };
        let data = InfoPgData {
            id: new_id,
            version: pg_version,
            system_id: pg_system_id,
            catalog_version: pg_catalog_version,
            control_version: pg_control_version(pg_version),
        };
        self.info_pg.history.insert(0, data);
        self.info_pg.history_current = 0;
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

    pub fn label_exists(&self, label: &String) -> bool {
        self.backups
            .iter()
            .any(|b| b.backup_label.bytes().eq(label.bytes()))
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

    // backrest-format
    jr.read_key_require_z(KEY_FORMAT);
    data.backrest_format = jr.read_uint();

    // backrest-version
    jr.read_key_require_z(KEY_VERSION);
    {
        let v = jr.read_str();
        if let Some(vv) = v {
            data.backrest_version = vv;
        }
    }

    // backup-annotation (optional)
    if jr.read_key_expect_z(KEY_BACKUP_ANNOTATION) {
        data.backup_annotation = jr.read_var();
    }

    // backup-archive-start (optional)
    if jr.read_key_expect_z(KEY_BACKUP_ARCHIVE_START) {
        data.backup_archive_start = jr.read_str();
    }

    // backup-archive-stop (optional)
    if jr.read_key_expect_z(KEY_BACKUP_ARCHIVE_STOP) {
        data.backup_archive_stop = jr.read_str();
    }

    // backup-error (optional)
    if jr.read_key_expect_z(KEY_BACKUP_ERROR) {
        data.backup_error = Some(jr.read_bool());
    }

    // backup-info-repo-size
    jr.read_key_require_z(KEY_BACKUP_INFO_REPO_SIZE);
    data.backup_info_repo_size = jr.read_uint64();

    // backup-info-repo-size-delta
    jr.read_key_require_z(KEY_BACKUP_INFO_REPO_SIZE_DELTA);
    data.backup_info_repo_size_delta = jr.read_uint64();

    // backup-info-repo-size-map + delta (optional pair)
    if jr.read_key_expect_z(KEY_BACKUP_INFO_REPO_SIZE_MAP) {
        data.backup_info_repo_size_map = Some(jr.read_uint64());
        jr.read_key_require_z(KEY_BACKUP_INFO_REPO_SIZE_MAP_DELTA);
        data.backup_info_repo_size_map_delta = Some(jr.read_uint64());
    }

    // backup-info-size
    jr.read_key_require_z(KEY_BACKUP_INFO_SIZE);
    data.backup_info_size = jr.read_uint64();

    // backup-info-size-delta
    jr.read_key_require_z(KEY_BACKUP_INFO_SIZE_DELTA);
    data.backup_info_size_delta = jr.read_uint64();

    // backup-lsn-start (optional)
    if jr.read_key_expect_z(KEY_BACKUP_LSN_START) {
        data.backup_lsn_start = jr.read_str();
    }

    // backup-lsn-stop (optional)
    if jr.read_key_expect_z(KEY_BACKUP_LSN_STOP) {
        data.backup_lsn_stop = jr.read_str();
    }

    // backup-prior (optional)
    if jr.read_key_expect_z(KEY_BACKUP_PRIOR) {
        data.backup_prior = jr.read_str();
    }

    // backup-reference (optional)
    if jr.read_key_expect_z(KEY_BACKUP_REFERENCE) {
        data.backup_reference = Some(jr.read_str_lst());
    }

    // backup-timestamp-start
    jr.read_key_require_z(KEY_BACKUP_TIMESTAMP_START);
    data.backup_timestamp_start = jr.read_int64();

    // backup-timestamp-stop
    jr.read_key_require_z(KEY_BACKUP_TIMESTAMP_STOP);
    data.backup_timestamp_stop = jr.read_int64();

    // backup-type
    jr.read_key_require_z(KEY_BACKUP_TYPE);
    {
        let ts = jr.read_str().expect("backup-type must be a string");
        data.backup_type = backup_type_from_str(&ts);
    }

    // db-id
    jr.read_key_require_z(KEY_DB_ID);
    data.backup_pg_id = jr.read_uint();

    // options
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

    jw.result().dup()
}

fn maybe_write_backup_reference(data: &InfoBackupData, jw: &mut JsonWrite) {
    // Use a workaround for compiler limitation with StringList in if/let patterns
    let mut written = false;
    let mut sl = StringList::new();
    if data.backup_reference.is_some() {
        // Can't use `let ref = ...` due to parser quirk, so use copy approach
        let src = data.backup_reference.as_ref().unwrap();
        for idx in 0..src.size() {
            sl.add(src.get(idx));
        }
        written = true;
    }
    if written {
        jw.key_z(KEY_BACKUP_REFERENCE).write_str_lst(&sl);
    }
}

fn pg_control_version(pg_version: u32) -> u32 {
    if pg_version >= 170000 {
        1700
    } else if pg_version >= 160000 {
        1600
    } else if pg_version >= 150000 {
        1500
    } else if pg_version >= 140000 {
        1400
    } else if pg_version >= 130000 {
        1300
    } else if pg_version >= 120000 {
        1200
    } else if pg_version >= 110000 {
        1100
    } else if pg_version >= 100000 {
        1000
    } else if pg_version >= 90600 {
        960
    } else {
        0
    }
}
