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
use crate_types::json::JsonRead;

use super::info_pg::{
    INFO_KEY_DB_ID, INFO_KEY_DB_SYSTEM_ID, INFO_KEY_DB_VERSION, InfoPgData, InfoPgType,
    info_pg_data_from_json, info_pg_data_to_json, pg_version_to_str,
};
use super::{InfoSection, build_info_bytes, parse_info_bytes, to_json_quoted};
use crate_format::format::PROJECT_VERSION;

/// Archive info object — holds the database history from `archive.info`.
#[derive(Debug)]
pub struct InfoArchive {
    pub history: Vec<InfoPgData>,
    pub history_current: u32,
    pub format: u32,
    pub backrest_version: String,
}

impl InfoArchive {
    /// Create a new archive info with one history entry.
    pub fn new(pg_version: u32, pg_system_id: u64, format: u32) -> Self {
        let data = InfoPgData {
            id: 1,
            version: pg_version,
            system_id: pg_system_id,
            catalog_version: 0,
            control_version: 0,
        };
        Self {
            history: vec![data],
            history_current: 0,
            format,
            backrest_version: String::from_bytes(PROJECT_VERSION.as_bytes()),
        }
    }

    /// Load archive info from raw bytes (full file with header and checksum).
    pub fn load_from_bytes(bytes: &[u8]) -> Result<Self> {
        let parse = parse_info_bytes(bytes);
        if parse.is_err() {
            return Err(parse.err().unwrap());
        }
        let (sections, format, version) = parse.ok().unwrap();

        let mut history: Vec<InfoPgData> = Vec::new();
        let mut current_id: u32 = 0;

        for sec in &sections {
            let sec_b = sec.name.bytes();

            if sec_b.eq(b"db") {
                for (key, value) in &sec.entries {
                    if key.bytes().eq(INFO_KEY_DB_ID) {
                        let mut jr = JsonRead::new(value);
                        current_id = jr.read_uint();
                    }
                }
            }
        }

        for sec in &sections {
            if sec.name.bytes().eq(b"db:history") {
                for (key, value) in &sec.entries {
                    let id = crate_types::convert::cvt_z_sub_n_to_uint(
                        key.bytes(),
                        0,
                        key.bytes().len(),
                    );
                    let mut jr = JsonRead::new(value);
                    jr.object_begin();
                    let data = info_pg_data_from_json(&mut jr, InfoPgType::Archive, id);
                    history.insert(0, data);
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

        Ok(Self {
            history,
            history_current,
            format,
            backrest_version: version,
        })
    }

    /// Save to bytes (full file with header and checksum).
    pub fn save_to_bytes(&self) -> String {
        let current_data = &self.history[self.history_current as usize];
        let mut sections: Vec<InfoSection> = Vec::new();

        // [db] section
        let mut db_entries: Vec<(String, String)> = Vec::new();
        db_entries.push((
            String::from_bytes(INFO_KEY_DB_ID),
            String::from_bytes(format!("{}", current_data.id).as_bytes()),
        ));
        db_entries.push((
            String::from_bytes(INFO_KEY_DB_SYSTEM_ID),
            String::from_bytes(format!("{}", current_data.system_id).as_bytes()),
        ));
        let quoted_ver = to_json_quoted(&pg_version_to_str(current_data.version));
        db_entries.push((String::from_bytes(INFO_KEY_DB_VERSION), quoted_ver));
        sections.push(InfoSection {
            name: String::from_bytes(b"db"),
            entries: db_entries,
        });

        // [db:history] section — oldest first
        let mut history_entries: Vec<(String, String)> = Vec::new();
        for idx in (0..self.history.len()).rev() {
            let data = &self.history[idx];
            let json = info_pg_data_to_json(data, InfoPgType::Archive);
            history_entries.push((String::from_bytes(format!("{}", data.id).as_bytes()), json));
        }
        sections.push(InfoSection {
            name: String::from_bytes(b"db:history"),
            entries: history_entries,
        });

        build_info_bytes(&sections, self.format, &self.backrest_version)
    }

    /// Current archive id string (e.g. "9.6-1").
    pub fn archive_id(&self) -> String {
        let data = &self.history[self.history_current as usize];
        super::info_pg::info_pg_archive_id(data)
    }

    pub fn data_total(&self) -> usize {
        self.history.len()
    }

    pub fn data(&self, idx: u32) -> &InfoPgData {
        &self.history[idx as usize]
    }

    pub fn current_data(&self) -> &InfoPgData {
        &self.history[self.history_current as usize]
    }
}
