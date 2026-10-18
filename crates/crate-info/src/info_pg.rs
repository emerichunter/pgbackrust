//! InfoPg — PostgreSQL version, system id, and control data.
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::len_zero,
    clippy::if_same_then_else
)]

use crate_types::String;
use crate_types::json::{JsonRead, JsonWrite};

/// PostgreSQL version constants.
pub const PG_VERSION_96: u32 = 90600;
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
