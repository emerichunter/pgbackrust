//! InfoPg — PostgreSQL version, system id, and control data.
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::len_zero,
    clippy::if_same_then_else
)]

use super::{InfoSection, build_info_bytes, parse_info_bytes, to_json_quoted};
use crate_error::{Error, Result, error_type};
use crate_types::String;
use crate_types::json::{JsonRead, JsonWrite};

/// PostgreSQL version constants.
pub const PG_VERSION_10: u32 = 100000;
pub const PG_VERSION_11: u32 = 110000;
pub const PG_VERSION_12: u32 = 120000;
pub const PG_VERSION_13: u32 = 130000;
pub const PG_VERSION_14: u32 = 140000;
pub const PG_VERSION_15: u32 = 150000;
pub const PG_VERSION_16: u32 = 160000;
pub const PG_VERSION_17: u32 = 170000;
pub const PG_VERSION_18: u32 = 180000;

/// Info file type.
#[derive(Clone, Copy, PartialEq)]
pub enum InfoPgType {
    Backup,
    Archive,
}

/// One entry in the PostgreSQL history.
#[derive(Clone, Debug, PartialEq)]
pub struct InfoPgData {
    pub id: u32,
    pub system_id: u64,
    pub catalog_version: u32,
    pub control_version: u32,
    pub version: u32,
}

/// PostgreSQL info handler: history of database info entries.
#[derive(Clone, Debug, Default)]
pub struct InfoPg {
    pub history: Vec<InfoPgData>,
    pub history_current: u32,
}

impl InfoPg {
    pub fn new() -> Self {
        Self {
            history: Vec::new(),
            history_current: 0,
        }
    }

    pub fn set(
        &mut self,
        pg_version: u32,
        pg_system_id: u64,
        pg_catalog_version: u32,
        pg_type: InfoPgType,
    ) {
        let pg_data_id = if self.history.len() > 0 {
            self.current_data_id() + 1
        } else {
            1
        };
        let data = InfoPgData {
            id: pg_data_id,
            version: pg_version,
            system_id: pg_system_id,
            catalog_version: if pg_type == InfoPgType::Backup {
                pg_catalog_version
            } else {
                0
            },
            control_version: if pg_type == InfoPgType::Backup {
                pg_control_version(pg_version)
            } else {
                0
            },
        };
        self.history.insert(0, data);
        self.history_current = 0;
    }

    pub fn data_total(&self) -> usize {
        self.history.len()
    }

    pub fn data(&self, idx: u32) -> &InfoPgData {
        &self.history[idx as usize]
    }

    pub fn data_current(&self) -> &InfoPgData {
        self.data(self.data_current_id())
    }

    pub fn data_current_id(&self) -> u32 {
        self.history_current
    }

    pub fn current_data_id(&self) -> u32 {
        self.data_current().id
    }

    pub fn new_load_to_sections(sections: &[InfoSection], pg_type: InfoPgType) -> Result<Self> {
        let mut history: Vec<InfoPgData> = Vec::new();
        let mut current_id: u32 = 0;

        for sec in sections {
            let sec_b = sec.name.bytes();

            if sec_b.eq(b"db") {
                for (key, value) in &sec.entries {
                    if key.bytes().eq(INFO_KEY_DB_ID) {
                        let mut jr = JsonRead::new(value);
                        current_id = jr.read_uint();
                    }
                }
            } else if sec_b.eq(b"db:history") {
                for (key, value) in &sec.entries {
                    let id = crate_types::convert::cvt_z_sub_n_to_uint(
                        key.bytes(),
                        0,
                        key.bytes().len(),
                    );
                    let mut jr = JsonRead::new(value);
                    jr.object_begin();
                    let data = info_pg_data_from_json(&mut jr, pg_type, id);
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
        })
    }

    pub fn to_sections(&self, pg_type: InfoPgType) -> (InfoSection, InfoSection) {
        let current_data = self.data_current();

        let mut db_entries: Vec<(String, String)> = Vec::new();

        // Upstream writes catalog/control first for backup info, then id/system-id/version. The
        // order is part of the file bytes and therefore part of the compatibility surface.
        if pg_type == InfoPgType::Backup {
            db_entries.push((
                String::from_bytes(INFO_KEY_DB_CATALOG_VERSION),
                String::from_bytes(format!("{}", current_data.catalog_version).as_bytes()),
            ));
            db_entries.push((
                String::from_bytes(INFO_KEY_DB_CONTROL_VERSION),
                String::from_bytes(format!("{}", current_data.control_version).as_bytes()),
            ));
        }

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

        let db_section = InfoSection {
            name: String::from_bytes(b"db"),
            entries: db_entries,
        };

        let mut history_entries: Vec<(String, String)> = Vec::new();
        for idx in (0..self.history.len()).rev() {
            let data = &self.history[idx];
            let json = info_pg_data_to_json(data, pg_type);
            history_entries.push((String::from_bytes(format!("{}", data.id).as_bytes()), json));
        }
        let history_section = InfoSection {
            name: String::from_bytes(b"db:history"),
            entries: history_entries,
        };

        (db_section, history_section)
    }

    pub fn new_load_from_bytes(bytes: &[u8], pg_type: InfoPgType) -> Result<(Self, u32, String)> {
        let parse = parse_info_bytes(bytes);
        if parse.is_err() {
            return Err(parse.err().unwrap());
        }
        let (sections, format, version) = parse.ok().unwrap();
        let info_pg = Self::new_load_to_sections(&sections, pg_type)?;
        Ok((info_pg, format, version))
    }

    pub fn save_to_bytes(
        &self,
        pg_type: InfoPgType,
        format: u32,
        version: &String,
    ) -> Result<String> {
        let (db_sec, history_sec) = self.to_sections(pg_type);
        build_info_bytes(&[db_sec, history_sec], format, version)
    }
}

/// Byte-oriented equivalent of C `infoPgNewLoad`.
///
/// The C signature takes an `IoRead` and a cipher spec, because it streams the file through the
/// shared info loader in `info.c`. That loader is not ported yet, so this takes the bytes a reader
/// would have produced and returns the format and version the C function keeps internally.
///
/// Behaviour is identical where it matters and is validated here rather than left to the caller:
/// history must exist, a current id must be present, and that id must appear in the history. All
/// three errors carry upstream's text, exactly.
///
/// # Errors
///
/// `FormatError` if the file is not valid INI, if `db:history` is missing, if `db.id` is missing,
/// or if the current id does not appear in the history.
pub fn info_pg_new_load(bytes: &[u8], pg_type: InfoPgType) -> Result<(InfoPg, u32, String)> {
    let (sections, format, version) = parse_info_bytes(bytes)?;
    let info_pg = InfoPg::new_load_to_sections(&sections, pg_type)?;
    Ok((info_pg, format, version))
}

/// Byte-oriented equivalent of C `infoPgSave`, returning the file contents instead of writing them
/// through an `IoWrite`. Same sections, same order, same checksum, same format and version fields.
///
/// # Errors
/// `FormatError` when a key or value contains a linefeed.
pub fn info_pg_save(
    info: &InfoPg,
    pg_type: InfoPgType,
    format: u32,
    version: &String,
) -> Result<String> {
    info.save_to_bytes(pg_type, format, version)
}

fn find_byte(bytes: &[u8], needle: u8) -> i32 {
    for i in 0..bytes.len() {
        if bytes[i] == needle {
            return i as i32;
        }
    }
    -1
}

/// Parse a pg version string into its packed integer form.
pub fn pg_version_from_str(version_str: &String) -> u32 {
    let bytes = version_str.bytes();
    let dot_idx = find_byte(bytes, b'.');

    if dot_idx == -1 {
        let v = crate_types::convert::cvt_z_sub_n_to_uint(bytes, 0, bytes.len());
        v * 10000
    } else {
        let major = crate_types::convert::cvt_z_sub_n_to_uint(bytes, 0, dot_idx as usize);
        let minor = crate_types::convert::cvt_z_sub_n_to_uint(
            bytes,
            dot_idx as usize + 1,
            bytes.len() - dot_idx as usize - 1,
        );
        major * 10000 + minor * 100
    }
}

/// Convert a packed pg version to its string form.
pub fn pg_version_to_str(version: u32) -> String {
    if version >= PG_VERSION_10 {
        String::from_bytes(format!("{}", version / 10000).as_bytes())
    } else {
        String::from_bytes(format!("{}.{}", version / 10000, version % 10000 / 100).as_bytes())
    }
}

/// Build archive id: `"{version}-{id}"`.
pub fn info_pg_archive_id(pg_data: &InfoPgData) -> String {
    let ver_str = pg_version_to_str(pg_data.version);
    String::from_bytes(format!("{}-{}", ver_str.log_text(), pg_data.id).as_bytes())
}

// Keys
pub const INFO_KEY_DB_CATALOG_VERSION: &[u8] = b"db-catalog-version";
pub const INFO_KEY_DB_CONTROL_VERSION: &[u8] = b"db-control-version";
pub const INFO_KEY_DB_ID: &[u8] = b"db-id";
pub const INFO_KEY_DB_SYSTEM_ID: &[u8] = b"db-system-id";
pub const INFO_KEY_DB_VERSION: &[u8] = b"db-version";

/// Encode InfoPgData as JSON (for db:history section).
pub fn info_pg_data_to_json(data: &InfoPgData, type_: InfoPgType) -> String {
    let mut json = JsonWrite::new();
    json.object_begin();

    if type_ == InfoPgType::Backup {
        json.key_z(INFO_KEY_DB_CATALOG_VERSION)
            .write_uint(data.catalog_version);
        json.key_z(INFO_KEY_DB_CONTROL_VERSION)
            .write_uint(data.control_version);
    }

    if type_ == InfoPgType::Archive {
        json.key_z(INFO_KEY_DB_ID).write_uint64(data.system_id);
    }

    if type_ == InfoPgType::Backup {
        json.key_z(INFO_KEY_DB_SYSTEM_ID)
            .write_uint64(data.system_id);
    }

    json.key_z(INFO_KEY_DB_VERSION)
        .write_str(Some(&pg_version_to_str(data.version)));

    json.object_end();
    json.result().dup()
}

/// Decode JSON into InfoPgData (from db:history section).
/// The JsonRead cursor should be positioned at the object begin.
pub fn info_pg_data_from_json(jr: &mut JsonRead, type_: InfoPgType, id: u32) -> InfoPgData {
    let mut data = InfoPgData {
        id,
        version: 0,
        system_id: 0,
        catalog_version: 0,
        control_version: 0,
    };

    if type_ == InfoPgType::Backup {
        jr.read_key_require_z(INFO_KEY_DB_CATALOG_VERSION);
        data.catalog_version = jr.read_uint();
        jr.read_key_require_z(INFO_KEY_DB_CONTROL_VERSION);
        data.control_version = jr.read_uint();
    }

    let sys_key = if type_ == InfoPgType::Archive {
        INFO_KEY_DB_ID
    } else {
        INFO_KEY_DB_SYSTEM_ID
    };
    jr.read_key_require_z(sys_key);
    data.system_id = jr.read_uint64();

    jr.read_key_require_z(INFO_KEY_DB_VERSION);
    let ver_str_opt = jr.read_str();
    if let Some(v) = ver_str_opt {
        data.version = pg_version_from_str(&v);
    }

    data
}

/// Format InfoPgData for logging.
/// C equivalent: infoPgDataToLog format {id: %u, version: %u, systemId: %lu, catalogVersion: %u}
pub fn info_pg_data_to_log(data: &InfoPgData) -> String {
    String::from_bytes(
        format!(
            "{{id: {}, version: {}, systemId: {}, catalogVersion: {}}}",
            data.id, data.version, data.system_id, data.catalog_version,
        )
        .as_bytes(),
    )
}

fn pg_control_version(pg_version: u32) -> u32 {
    // Mirrors postgres/interface.auto.c.inc. PostgreSQL 13 through 16 share control version
    // 1300; only 17+ increased it.
    if pg_version >= 190000 {
        1905
    } else if pg_version >= 180000 {
        1800
    } else if pg_version >= 170000 {
        1700
    } else if pg_version >= 130000 {
        1300
    } else if pg_version >= 120000 {
        1200
    } else if pg_version >= 110000 {
        1100
    } else if pg_version >= 100000 {
        1000
    } else {
        0
    }
}
