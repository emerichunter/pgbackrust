//! Manifest module — port of pgBackRest `src/info/manifest/`.
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::manual_find,
    clippy::len_zero,
    clippy::if_same_then_else,
    clippy::unnecessary_unwrap,
    clippy::bool_assert_comparison,
    clippy::manual_range_contains,
    clippy::vec_init_then_push,
    clippy::unnecessary_cast,
    clippy::needless_borrow,
    clippy::too_many_arguments
)]

use crate_error::{Error, Result, error_type};
use crate_format::format::PROJECT_VERSION;
use crate_types::{
    String,
    json::{JsonRead, JsonWrite},
    string_id::StringId,
    string_list::StringList,
    variant::{Variant, var_bool, var_dup, var_new_str, var_str, var_type},
};

use super::{InfoSection, build_info_bytes, parse_info_bytes, to_json_quoted};

// ── Constants ──────────────────────────────────────────────────────────────

pub const BACKUP_MANIFEST_EXT: &[u8] = b".manifest";
pub const BACKUP_MANIFEST_FILE: &[u8] = b"backup.manifest";

pub const MANIFEST_TARGET_PGDATA: &[u8] = b"pg_data";
pub const MANIFEST_TARGET_PGTBLSPC: &[u8] = b"pg_tblspc";

pub const BLOCK_INCR_SIZE_FACTOR: u64 = 8192;
pub const BLOCK_INCR_CHECKSUM_SIZE_MIN: u32 = 6;

const MANIFEST_SECTION_BACKUP: &[u8] = b"backup";
const MANIFEST_SECTION_BACKUP_DB: &[u8] = b"backup:db";
const MANIFEST_SECTION_BACKUP_OPTION: &[u8] = b"backup:option";
const MANIFEST_SECTION_BACKUP_TARGET: &[u8] = b"backup:target";
const MANIFEST_SECTION_DB: &[u8] = b"db";
const MANIFEST_SECTION_METADATA: &[u8] = b"metadata";
const MANIFEST_SECTION_TARGET_FILE: &[u8] = b"target:file";
const MANIFEST_SECTION_TARGET_FILE_DEFAULT: &[u8] = b"target:file:default";
const MANIFEST_SECTION_TARGET_LINK: &[u8] = b"target:link";
const MANIFEST_SECTION_TARGET_LINK_DEFAULT: &[u8] = b"target:link:default";
const MANIFEST_SECTION_TARGET_PATH: &[u8] = b"target:path";
const MANIFEST_SECTION_TARGET_PATH_DEFAULT: &[u8] = b"target:path:default";

const MANIFEST_TARGET_TYPE_LINK: &[u8] = b"link";
const MANIFEST_TARGET_TYPE_PATH: &[u8] = b"path";

const MANIFEST_KEY_BLOCK_INCR: StringId = 0x1220;
const MANIFEST_KEY_BLOCK_INCR_CHECKSUM: StringId = 0xd220;
const MANIFEST_KEY_BLOCK_INCR_MAP: StringId = 0x35220;
const MANIFEST_KEY_BUNDLE_ID: StringId = 0x25c20;
const MANIFEST_KEY_BUNDLE_OFFSET: StringId = 0x3dc20;
const MANIFEST_KEY_CHECKSUM: StringId = 0x6d66b195030;
const MANIFEST_KEY_CHECKSUM_REPO: StringId = 0x2c720;
const MANIFEST_KEY_DESTINATION: StringId = 0x39e9a05c9a4ca40;
const MANIFEST_KEY_FILE: StringId = 0x2b1260;
const MANIFEST_KEY_PATH: StringId = 0x450300;
const MANIFEST_KEY_REFERENCE: StringId = 0x51b8b2298b20;
const MANIFEST_KEY_SIZE: StringId = 0x2e9330;
const MANIFEST_KEY_SIZE_ORIGINAL: StringId = 0x3f530;
const MANIFEST_KEY_SIZE_REPO: StringId = 0x5d267b7c0b20;
const MANIFEST_KEY_TIMESTAMP: StringId = 0x10686932b5340;
const MANIFEST_KEY_TYPE: StringId = 0x2c3340;

// ── Enums ──────────────────────────────────────────────────────────────────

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

fn backup_type_to_str(bt: BackupType) -> String {
    match bt {
        BackupType::Full => String::from_bytes(b"full"),
        BackupType::Diff => String::from_bytes(b"diff"),
        BackupType::Incr => String::from_bytes(b"incr"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CompressType {
    None,
    Gz,
    Bz2,
    Lz4,
    Zst,
}

fn compress_type_from_str(s: &String) -> CompressType {
    let b = s.bytes();
    if b.len() >= 2 && b[0] == b'n' {
        CompressType::None
    } else if b.len() >= 2 && b[0] == b'g' {
        CompressType::Gz
    } else if b.len() >= 2 && b[0] == b'b' {
        CompressType::Bz2
    } else if b.len() >= 2 && b[0] == b'l' {
        CompressType::Lz4
    } else {
        CompressType::Zst
    }
}

fn compress_type_to_str(ct: CompressType) -> String {
    match ct {
        CompressType::None => String::from_bytes(b"none"),
        CompressType::Gz => String::from_bytes(b"gz"),
        CompressType::Bz2 => String::from_bytes(b"bz2"),
        CompressType::Lz4 => String::from_bytes(b"lz4"),
        CompressType::Zst => String::from_bytes(b"zst"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ManifestTargetType {
    Path,
    Link,
}

fn target_type_from_str(s: &String) -> ManifestTargetType {
    match s.bytes().first() {
        Some(b'p') => ManifestTargetType::Path,
        _ => ManifestTargetType::Link,
    }
}

fn target_type_to_str(tt: ManifestTargetType) -> String {
    match tt {
        ManifestTargetType::Path => String::from_bytes(MANIFEST_TARGET_TYPE_PATH),
        ManifestTargetType::Link => String::from_bytes(MANIFEST_TARGET_TYPE_LINK),
    }
}

// ── Data types ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct ManifestDb {
    pub name: String,
    pub id: u32,
    pub last_system_id: u32,
}

#[derive(Clone, Debug)]
pub struct ManifestFile {
    pub name: String,
    pub copy: bool,
    pub delta: bool,
    pub resume: bool,
    pub checksum_page: bool,
    pub checksum_page_error: bool,
    pub mode: u32,
    pub checksum_sha1: Option<Vec<u8>>,
    pub checksum_repo_sha1: Option<Vec<u8>>,
    pub checksum_page_error_list: Option<String>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub reference: Option<String>,
    pub bundle_id: u64,
    pub bundle_offset: u64,
    pub block_incr_size: u64,
    pub block_incr_checksum_size: u64,
    pub block_incr_map_size: u64,
    pub size: u64,
    pub size_original: u64,
    pub size_repo: u64,
    pub timestamp: i64,
}

#[derive(Clone, Debug)]
pub struct ManifestLink {
    pub name: String,
    pub destination: String,
    pub user: Option<String>,
    pub group: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ManifestPath {
    pub name: String,
    pub mode: u32,
    pub user: Option<String>,
    pub group: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ManifestTarget {
    pub name: String,
    pub type_: ManifestTargetType,
    pub path: String,
    pub file: Option<String>,
    pub tablespace_id: u32,
    pub tablespace_name: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ManifestBlockIncrSizeMap {
    pub file_size: u32,
    pub block_size: u32,
}

#[derive(Clone, Debug)]
pub struct ManifestBlockIncrAgeMap {
    pub file_age: u32,
    pub block_multiplier: u32,
}

#[derive(Clone, Debug)]
pub struct ManifestBlockIncrChecksumSizeMap {
    pub block_size: u32,
    pub checksum_size: u32,
}

#[derive(Clone, Debug)]
pub struct ManifestBlockIncrMap {
    pub size_map: Vec<ManifestBlockIncrSizeMap>,
    pub age_map: Vec<ManifestBlockIncrAgeMap>,
    pub checksum_size_map: Vec<ManifestBlockIncrChecksumSizeMap>,
}

#[derive(Clone, Debug)]
pub struct ManifestData {
    pub backrest_version: String,
    pub backup_label: Option<String>,
    pub backup_label_prior: Option<String>,
    pub backup_timestamp_copy_start: i64,
    pub backup_timestamp_start: i64,
    pub backup_timestamp_stop: i64,
    pub backup_type: BackupType,
    pub bundle: bool,
    pub bundle_raw: bool,
    pub block_incr: bool,
    pub archive_start: Option<String>,
    pub archive_stop: Option<String>,
    pub lsn_start: Option<String>,
    pub lsn_stop: Option<String>,
    pub pg_id: u32,
    pub pg_version: u32,
    pub pg_system_id: u64,
    pub pg_catalog_version: u32,
    pub annotation: Option<Variant>,
    pub backup_option_archive_check: bool,
    pub backup_option_archive_copy: bool,
    pub backup_option_standby: Option<Variant>,
    pub backup_option_buffer_size: Option<Variant>,
    pub backup_option_checksum_page: Option<Variant>,
    pub backup_option_compress_type: CompressType,
    pub backup_option_compress_level: Option<Variant>,
    pub backup_option_compress_level_network: Option<Variant>,
    pub backup_option_delta: Option<Variant>,
    pub backup_option_hard_link: bool,
    pub backup_option_online: bool,
    pub backup_option_process_max: Option<Variant>,
}

// ── Manifest ───────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct Manifest {
    pub data: ManifestData,
    pub db_list: Vec<ManifestDb>,
    pub file_list: Vec<ManifestFile>,
    pub link_list: Vec<ManifestLink>,
    pub path_list: Vec<ManifestPath>,
    pub target_list: Vec<ManifestTarget>,
    pub reference_list: StringList,
    pub format: u32,
    pub file_mode_default: u32,
    pub file_user_default: Option<String>,
    pub file_group_default: Option<String>,
}

// ── new ────────────────────────────────────────────────────────────────────

impl Manifest {
    pub fn new(format: u32) -> Self {
        Self {
            data: ManifestData {
                backrest_version: String::from_bytes(PROJECT_VERSION.as_bytes()),
                backup_label: None,
                backup_label_prior: None,
                backup_timestamp_copy_start: 0,
                backup_timestamp_start: 0,
                backup_timestamp_stop: 0,
                backup_type: BackupType::Full,
                bundle: false,
                bundle_raw: false,
                block_incr: false,
                archive_start: None,
                archive_stop: None,
                lsn_start: None,
                lsn_stop: None,
                pg_id: 0,
                pg_version: 0,
                pg_system_id: 0,
                pg_catalog_version: 0,
                annotation: None,
                backup_option_archive_check: false,
                backup_option_archive_copy: false,
                backup_option_standby: None,
                backup_option_buffer_size: None,
                backup_option_checksum_page: None,
                backup_option_compress_type: CompressType::None,
                backup_option_compress_level: None,
                backup_option_compress_level_network: None,
                backup_option_delta: None,
                backup_option_hard_link: false,
                backup_option_online: false,
                backup_option_process_max: None,
            },
            db_list: Vec::new(),
            file_list: Vec::new(),
            link_list: Vec::new(),
            path_list: Vec::new(),
            target_list: Vec::new(),
            reference_list: StringList::new(),
            format,
            file_mode_default: 0o600,
            file_user_default: None,
            file_group_default: None,
        }
    }

    pub fn backup_label_set(&mut self, label: &String) {
        self.data.backup_label = Some(label.dup());
    }
}

// ── Helpers ────────────────────────────────────────────────────────────────

fn owner_get(owner: Option<&Variant>) -> Option<String> {
    if let Some(v) = owner {
        if var_type(v) == crate_types::variant::VariantType::Bool {
            return None;
        }
        return Some(var_str(v).dup());
    }
    None
}

fn owner_var(owner: Option<&String>) -> Variant {
    match owner {
        None => Variant::Bool(false),
        Some(s) => var_new_str(s),
    }
}

fn owner_eq(a: Option<&String>, b: Option<&String>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(va), Some(vb)) => va.bytes().eq(vb.bytes()),
        _ => false,
    }
}

fn json_str(s: &String) -> String {
    to_json_quoted(s)
}

fn json_bool(v: bool) -> String {
    if v {
        String::from_bytes(b"true")
    } else {
        String::from_bytes(b"false")
    }
}

fn json_num(v: u64) -> String {
    String::from_bytes(format!("{}", v).as_bytes())
}

fn json_opt_str(s: Option<&String>) -> String {
    match s {
        None => String::from_bytes(b"null"),
        Some(v) => json_str(v),
    }
}

fn json_var(v: &Variant) -> String {
    let mut jw = JsonWrite::new();
    jw.write_var(Some(v));
    jw.result().dup()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut result = String::new();
    for b in bytes {
        let hi = (b >> 4) & 0x0f;
        let lo = b & 0x0f;
        result.cat_chr(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 });
        result.cat_chr(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 });
    }
    result
}

fn decode_hex(s: &[u8]) -> Vec<u8> {
    let mut result: Vec<u8> = Vec::new();
    let mut i = 0;
    while i + 1 < s.len() {
        let hi = if s[i] >= b'0' && s[i] <= b'9' {
            s[i] - b'0'
        } else if s[i] >= b'a' && s[i] <= b'f' {
            s[i] - b'a' + 10
        } else if s[i] >= b'A' && s[i] <= b'F' {
            s[i] - b'A' + 10
        } else {
            0u8
        };
        let lo = if s[i + 1] >= b'0' && s[i + 1] <= b'9' {
            s[i + 1] - b'0'
        } else if s[i + 1] >= b'a' && s[i + 1] <= b'f' {
            s[i + 1] - b'a' + 10
        } else if s[i + 1] >= b'A' && s[i + 1] <= b'F' {
            s[i + 1] - b'A' + 10
        } else {
            0u8
        };
        result.push((hi << 4) | lo);
        i += 2;
    }
    result
}

fn parse_octal_mode(bytes: &[u8]) -> u32 {
    let mut val: u32 = 0;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b >= b'0' && b <= b'7' {
            val = (val << 3) | (b - b'0') as u32;
        }
    }
    val
}

fn parse_uint(bytes: &[u8]) -> u32 {
    let mut val: u32 = 0;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b >= b'0' && b <= b'9' {
            val = val * 10 + (b - b'0') as u32;
        }
    }
    val
}

fn format_octal(mode: u32) -> String {
    String::from_bytes(format!("{:04o}", mode).as_bytes())
}

fn pg_version_from_bytes(bytes: &[u8]) -> u32 {
    let dot = find_byte(bytes, b'.');
    if dot < 0 {
        parse_uint(bytes) * 10000
    } else {
        parse_uint(&bytes[..dot as usize]) * 10000 + parse_uint(&bytes[dot as usize + 1..]) * 100
    }
}

fn pg_version_to_str(version: u32) -> String {
    if version >= 100000 {
        String::from_bytes(format!("{}", version / 10000).as_bytes())
    } else {
        String::from_bytes(format!("{}.{}", version / 10000, version % 10000 / 100).as_bytes())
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

fn find_byte(bytes: &[u8], needle: u8) -> i32 {
    for i in 0..bytes.len() {
        if bytes[i] == needle {
            return i as i32;
        }
    }
    -1
}

fn bytes_starts_with(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    for i in 0..needle.len() {
        if haystack[i] != needle[i] {
            return false;
        }
    }
    true
}

// No separate sort function; entries sorted inline

// ── Save ───────────────────────────────────────────────────────────────────

pub fn manifest_save(manifest: &Manifest) -> String {
    let data = &manifest.data;
    let mut sections: Vec<InfoSection> = Vec::new();

    // [backup]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        if let Some(s) = data.archive_start.as_ref() {
            e.push((String::from_bytes(b"backup-archive-start"), json_str(s)));
        }
        if let Some(s) = data.archive_stop.as_ref() {
            e.push((String::from_bytes(b"backup-archive-stop"), json_str(s)));
        }
        if data.block_incr {
            e.push((String::from_bytes(b"backup-block-incr"), json_bool(true)));
        }
        if data.bundle {
            e.push((String::from_bytes(b"backup-bundle"), json_bool(true)));
        }
        if data.bundle_raw {
            e.push((String::from_bytes(b"backup-bundle-raw"), json_bool(true)));
        }
        e.push((
            String::from_bytes(b"backup-label"),
            json_opt_str(data.backup_label.as_ref()),
        ));
        if let Some(s) = data.lsn_start.as_ref() {
            e.push((String::from_bytes(b"backup-lsn-start"), json_str(s)));
        }
        if let Some(s) = data.lsn_stop.as_ref() {
            e.push((String::from_bytes(b"backup-lsn-stop"), json_str(s)));
        }
        if let Some(s) = data.backup_label_prior.as_ref() {
            e.push((String::from_bytes(b"backup-prior"), json_str(s)));
        }
        {
            let ref_str = manifest.reference_list.join(b",");
            e.push((String::from_bytes(b"backup-reference"), json_str(&ref_str)));
        }
        e.push((
            String::from_bytes(b"backup-timestamp-copy-start"),
            json_num(data.backup_timestamp_copy_start as u64),
        ));
        e.push((
            String::from_bytes(b"backup-timestamp-start"),
            json_num(data.backup_timestamp_start as u64),
        ));
        e.push((
            String::from_bytes(b"backup-timestamp-stop"),
            json_num(data.backup_timestamp_stop as u64),
        ));
        e.push((
            String::from_bytes(b"backup-type"),
            json_str(&backup_type_to_str(data.backup_type)),
        ));
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_BACKUP),
            entries: e,
        });
    }

    // [backup:db]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        e.push((
            String::from_bytes(b"db-catalog-version"),
            json_num(data.pg_catalog_version as u64),
        ));
        e.push((
            String::from_bytes(b"db-control-version"),
            json_num(pg_control_version(data.pg_version) as u64),
        ));
        e.push((String::from_bytes(b"db-id"), json_num(data.pg_id as u64)));
        e.push((
            String::from_bytes(b"db-system-id"),
            json_num(data.pg_system_id),
        ));
        e.push((
            String::from_bytes(b"db-version"),
            json_str(&pg_version_to_str(data.pg_version)),
        ));
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_BACKUP_DB),
            entries: e,
        });
    }

    // [backup:option]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        e.push((
            String::from_bytes(b"option-archive-check"),
            json_bool(data.backup_option_archive_check),
        ));
        e.push((
            String::from_bytes(b"option-archive-copy"),
            json_bool(data.backup_option_archive_copy),
        ));
        if let Some(v) = data.backup_option_standby.as_ref() {
            e.push((String::from_bytes(b"option-backup-standby"), json_var(v)));
        }
        if let Some(v) = data.backup_option_buffer_size.as_ref() {
            e.push((String::from_bytes(b"option-buffer-size"), json_var(v)));
        }
        if let Some(v) = data.backup_option_checksum_page.as_ref() {
            e.push((String::from_bytes(b"option-checksum-page"), json_var(v)));
        }
        e.push((
            String::from_bytes(b"option-compress"),
            json_bool(data.backup_option_compress_type != CompressType::None),
        ));
        if let Some(v) = data.backup_option_compress_level.as_ref() {
            e.push((String::from_bytes(b"option-compress-level"), json_var(v)));
        }
        if let Some(v) = data.backup_option_compress_level_network.as_ref() {
            e.push((
                String::from_bytes(b"option-compress-level-network"),
                json_var(v),
            ));
        }
        e.push((
            String::from_bytes(b"option-compress-type"),
            json_str(&compress_type_to_str(data.backup_option_compress_type)),
        ));
        if let Some(v) = data.backup_option_delta.as_ref() {
            e.push((String::from_bytes(b"option-delta"), json_var(v)));
        }
        e.push((
            String::from_bytes(b"option-hardlink"),
            json_bool(data.backup_option_hard_link),
        ));
        e.push((
            String::from_bytes(b"option-online"),
            json_bool(data.backup_option_online),
        ));
        if let Some(v) = data.backup_option_process_max.as_ref() {
            e.push((String::from_bytes(b"option-process-max"), json_var(v)));
        }
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_BACKUP_OPTION),
            entries: e,
        });
    }

    // [backup:target]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        for t in &manifest.target_list {
            e.push((t.name.dup(), target_to_json(t)));
        }
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_BACKUP_TARGET),
            entries: e,
        });
    }

    // [db]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        for db in &manifest.db_list {
            e.push((db.name.dup(), db_to_json(db)));
        }
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_DB),
            entries: e,
        });
    }

    // [metadata]
    if let Some(ann) = data.annotation.as_ref() {
        let mut e: Vec<(String, String)> = Vec::new();
        e.push((String::from_bytes(b"annotation"), json_var(ann)));
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_METADATA),
            entries: e,
        });
    }

    // [target:file]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        for f in &manifest.file_list {
            e.push((
                f.name.dup(),
                file_to_json(
                    f,
                    manifest.file_mode_default,
                    &manifest.file_user_default,
                    &manifest.file_group_default,
                ),
            ));
        }
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_TARGET_FILE),
            entries: e,
        });
    }

    // [target:file:default]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        e.push((
            String::from_bytes(b"group"),
            json_var(&owner_var(manifest.file_group_default.as_ref())),
        ));
        e.push((
            String::from_bytes(b"mode"),
            json_str(&format_octal(manifest.file_mode_default)),
        ));
        e.push((
            String::from_bytes(b"user"),
            json_var(&owner_var(manifest.file_user_default.as_ref())),
        ));
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_TARGET_FILE_DEFAULT),
            entries: e,
        });
    }

    // [target:link]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        for link in &manifest.link_list {
            e.push((
                link.name.dup(),
                link_to_json(
                    link,
                    &manifest.file_group_default,
                    &manifest.file_user_default,
                ),
            ));
        }
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_TARGET_LINK),
            entries: e,
        });
    }

    // [target:link:default]
    if manifest.link_list.len() > 0 {
        let mut e: Vec<(String, String)> = Vec::new();
        e.push((
            String::from_bytes(b"group"),
            json_var(&owner_var(manifest.file_group_default.as_ref())),
        ));
        e.push((
            String::from_bytes(b"user"),
            json_var(&owner_var(manifest.file_user_default.as_ref())),
        ));
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_TARGET_LINK_DEFAULT),
            entries: e,
        });
    }

    // [target:path]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        for p in &manifest.path_list {
            e.push((
                p.name.dup(),
                path_to_json(p, &manifest.file_group_default, &manifest.file_user_default),
            ));
        }
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_TARGET_PATH),
            entries: e,
        });
    }

    // [target:path:default]
    {
        let mut e: Vec<(String, String)> = Vec::new();
        e.push((
            String::from_bytes(b"group"),
            json_var(&owner_var(manifest.file_group_default.as_ref())),
        ));
        e.push((String::from_bytes(b"mode"), json_str(&format_octal(0o700))));
        e.push((
            String::from_bytes(b"user"),
            json_var(&owner_var(manifest.file_user_default.as_ref())),
        ));
        e.sort_by(|a, b| a.0.bytes().cmp(b.0.bytes()));
        sections.push(InfoSection {
            name: String::from_bytes(MANIFEST_SECTION_TARGET_PATH_DEFAULT),
            entries: e,
        });
    }

    build_info_bytes(&sections, manifest.format, &manifest.data.backrest_version)
}

fn target_to_json(t: &ManifestTarget) -> String {
    let mut jw = JsonWrite::new();
    jw.object_begin();
    if let Some(f) = t.file.as_ref() {
        jw.key_str_id(MANIFEST_KEY_FILE).write_str(Some(f));
    }
    jw.key_str_id(MANIFEST_KEY_PATH).write_str(Some(&t.path));
    if t.tablespace_id != 0 {
        jw.key_z(b"tablespace-id")
            .write_str(Some(&String::from_bytes(
                format!("{}", t.tablespace_id).as_bytes(),
            )));
    }
    if let Some(ts) = t.tablespace_name.as_ref() {
        jw.key_z(b"tablespace-name").write_str(Some(ts));
    }
    jw.key_str_id(MANIFEST_KEY_TYPE)
        .write_str(Some(&target_type_to_str(t.type_)));
    jw.object_end();
    jw.result().dup()
}

fn db_to_json(db: &ManifestDb) -> String {
    let mut jw = JsonWrite::new();
    jw.object_begin();
    jw.key_z(b"db-id").write_uint(db.id);
    jw.key_z(b"db-last-system-id").write_uint(db.last_system_id);
    jw.object_end();
    jw.result().dup()
}

fn file_to_json(
    f: &ManifestFile,
    file_mode_default: u32,
    file_user_default: &Option<String>,
    file_group_default: &Option<String>,
) -> String {
    let mut jw = JsonWrite::new();
    jw.object_begin();

    if f.block_incr_size != 0 {
        jw.key_str_id(MANIFEST_KEY_BLOCK_INCR)
            .write_uint64(f.block_incr_size / BLOCK_INCR_SIZE_FACTOR);
        if f.block_incr_checksum_size != BLOCK_INCR_CHECKSUM_SIZE_MIN as u64 {
            jw.key_str_id(MANIFEST_KEY_BLOCK_INCR_CHECKSUM)
                .write_uint64(f.block_incr_checksum_size);
        }
        if f.block_incr_map_size != 0 {
            jw.key_str_id(MANIFEST_KEY_BLOCK_INCR_MAP)
                .write_uint64(f.block_incr_map_size);
        }
    }

    if f.bundle_id != 0 {
        jw.key_str_id(MANIFEST_KEY_BUNDLE_ID)
            .write_uint64(f.bundle_id);
        if f.bundle_offset != 0 {
            jw.key_str_id(MANIFEST_KEY_BUNDLE_OFFSET)
                .write_uint64(f.bundle_offset);
        }
    }

    if f.size != 0 {
        if let Some(cs) = f.checksum_sha1.as_ref() {
            jw.key_str_id(MANIFEST_KEY_CHECKSUM)
                .write_str(Some(&encode_hex(&cs)));
        }
    }

    if f.checksum_page {
        jw.key_z(b"checksum-page")
            .write_bool(!f.checksum_page_error);
        if let Some(el) = f.checksum_page_error_list.as_ref() {
            jw.key_z(b"checksum-page-error").write_json(Some(el));
        }
    }

    if !owner_eq(f.group.as_ref(), file_group_default.as_ref()) {
        jw.key_z(b"group")
            .write_var(Some(&owner_var(f.group.as_ref())));
    }

    if f.mode != file_mode_default {
        jw.key_z(b"mode").write_str(Some(&format_octal(f.mode)));
    }

    if let Some(cs) = f.checksum_repo_sha1.as_ref() {
        jw.key_str_id(MANIFEST_KEY_CHECKSUM_REPO)
            .write_str(Some(&encode_hex(&cs)));
    }

    if let Some(r) = f.reference.as_ref() {
        jw.key_str_id(MANIFEST_KEY_REFERENCE).write_str(Some(r));
    }

    if f.size_repo != f.size {
        jw.key_str_id(MANIFEST_KEY_SIZE_REPO)
            .write_uint64(f.size_repo);
    }

    jw.key_str_id(MANIFEST_KEY_SIZE).write_uint64(f.size);

    if f.size_original != f.size {
        jw.key_str_id(MANIFEST_KEY_SIZE_ORIGINAL)
            .write_uint64(f.size_original);
    }

    jw.key_str_id(MANIFEST_KEY_TIMESTAMP)
        .write_uint64(f.timestamp as u64);

    if !owner_eq(f.user.as_ref(), file_user_default.as_ref()) {
        jw.key_z(b"user")
            .write_var(Some(&owner_var(f.user.as_ref())));
    }

    jw.object_end();
    jw.result().dup()
}

fn link_to_json(
    link: &ManifestLink,
    group_default: &Option<String>,
    user_default: &Option<String>,
) -> String {
    let mut jw = JsonWrite::new();
    jw.object_begin();
    jw.key_str_id(MANIFEST_KEY_DESTINATION)
        .write_str(Some(&link.destination));
    if !owner_eq(link.group.as_ref(), group_default.as_ref()) {
        jw.key_z(b"group")
            .write_var(Some(&owner_var(link.group.as_ref())));
    }
    if !owner_eq(link.user.as_ref(), user_default.as_ref()) {
        jw.key_z(b"user")
            .write_var(Some(&owner_var(link.user.as_ref())));
    }
    jw.object_end();
    jw.result().dup()
}

fn path_to_json(
    p: &ManifestPath,
    group_default: &Option<String>,
    user_default: &Option<String>,
) -> String {
    let mut jw = JsonWrite::new();
    jw.object_begin();
    if !owner_eq(p.group.as_ref(), group_default.as_ref()) {
        jw.key_z(b"group")
            .write_var(Some(&owner_var(p.group.as_ref())));
    }
    if p.mode != 0o700 && p.mode != 0 {
        jw.key_z(b"mode").write_str(Some(&format_octal(p.mode)));
    }
    if !owner_eq(p.user.as_ref(), user_default.as_ref()) {
        jw.key_z(b"user")
            .write_var(Some(&owner_var(p.user.as_ref())));
    }
    jw.object_end();
    jw.result().dup()
}

// ── Load ───────────────────────────────────────────────────────────────────

pub fn manifest_load(bytes: &[u8]) -> Result<Manifest> {
    let parse = parse_info_bytes(bytes);
    if parse.is_err() {
        return Err(parse.err().unwrap());
    }
    let (sections, format, version) = parse.ok().unwrap();

    let mut manifest = Manifest::new(format);
    manifest.data.backrest_version = version;

    let mut reference_list_found = false;
    let mut metadata_annotation: Option<Variant> = None;

    for sec in &sections {
        let sb = sec.name.bytes();

        if sb.eq(MANIFEST_SECTION_BACKUP) {
            for (key, value) in &sec.entries {
                let mut jr = JsonRead::new(value);
                let kb = key.bytes();

                if kb.eq(b"backup-archive-start") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.archive_start = Some(v);
                    }
                } else if kb.eq(b"backup-archive-stop") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.archive_stop = Some(v);
                    }
                } else if kb.eq(b"backup-block-incr") {
                    manifest.data.block_incr = jr.read_bool();
                } else if kb.eq(b"backup-bundle") {
                    manifest.data.bundle = jr.read_bool();
                } else if kb.eq(b"backup-bundle-raw") {
                    manifest.data.bundle_raw = jr.read_bool();
                } else if kb.eq(b"backup-label") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.backup_label = Some(v);
                    }
                } else if kb.eq(b"backup-lsn-start") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.lsn_start = Some(v);
                    }
                } else if kb.eq(b"backup-lsn-stop") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.lsn_stop = Some(v);
                    }
                } else if kb.eq(b"backup-prior") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.backup_label_prior = Some(v);
                    }
                } else if kb.eq(b"backup-reference") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.reference_list = StringList::from_split(&v, b",");
                        reference_list_found = true;
                    }
                } else if kb.eq(b"backup-timestamp-copy-start") {
                    manifest.data.backup_timestamp_copy_start = jr.read_int64();
                } else if kb.eq(b"backup-timestamp-start") {
                    manifest.data.backup_timestamp_start = jr.read_int64();
                } else if kb.eq(b"backup-timestamp-stop") {
                    manifest.data.backup_timestamp_stop = jr.read_int64();
                } else if kb.eq(b"backup-type") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.backup_type = backup_type_from_str(&v);
                    }
                }
            }
        } else if sb.eq(MANIFEST_SECTION_BACKUP_DB) {
            for (key, value) in &sec.entries {
                let mut jr = JsonRead::new(value);
                let kb = key.bytes();
                if kb.eq(b"db-catalog-version") {
                    manifest.data.pg_catalog_version = jr.read_uint();
                } else if kb.eq(b"db-id") {
                    manifest.data.pg_id = jr.read_uint();
                } else if kb.eq(b"db-system-id") {
                    manifest.data.pg_system_id = jr.read_uint64();
                } else if kb.eq(b"db-version") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.pg_version = pg_version_from_bytes(v.bytes());
                    }
                }
            }
        } else if sb.eq(MANIFEST_SECTION_BACKUP_OPTION) {
            for (key, value) in &sec.entries {
                let mut jr = JsonRead::new(value);
                let kb = key.bytes();
                if kb.eq(b"option-archive-check") {
                    manifest.data.backup_option_archive_check = jr.read_bool();
                } else if kb.eq(b"option-archive-copy") {
                    manifest.data.backup_option_archive_copy = jr.read_bool();
                } else if kb.eq(b"option-backup-standby") {
                    manifest.data.backup_option_standby = jr.read_var();
                } else if kb.eq(b"option-buffer-size") {
                    manifest.data.backup_option_buffer_size = jr.read_var();
                } else if kb.eq(b"option-checksum-page") {
                    manifest.data.backup_option_checksum_page = jr.read_var();
                } else if kb.eq(b"option-compress") {
                    if jr.read_bool() {
                        manifest.data.backup_option_compress_type = CompressType::Gz;
                    }
                } else if kb.eq(b"option-compress-level") {
                    manifest.data.backup_option_compress_level = jr.read_var();
                } else if kb.eq(b"option-compress-level-network") {
                    manifest.data.backup_option_compress_level_network = jr.read_var();
                } else if kb.eq(b"option-compress-type") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.data.backup_option_compress_type = compress_type_from_str(&v);
                    }
                } else if kb.eq(b"option-delta") {
                    manifest.data.backup_option_delta = jr.read_var();
                } else if kb.eq(b"option-hardlink") {
                    manifest.data.backup_option_hard_link = jr.read_bool();
                } else if kb.eq(b"option-online") {
                    manifest.data.backup_option_online = jr.read_bool();
                } else if kb.eq(b"option-process-max") {
                    manifest.data.backup_option_process_max = jr.read_var();
                }
            }
        } else if sb.eq(MANIFEST_SECTION_BACKUP_TARGET) {
            for (key, value) in &sec.entries {
                manifest.target_list.push(read_target_entry(key, value));
            }
        } else if sb.eq(MANIFEST_SECTION_DB) {
            for (key, value) in &sec.entries {
                manifest.db_list.push(read_db_entry(key, value));
            }
        } else if sb.eq(MANIFEST_SECTION_METADATA) {
            for (key, value) in &sec.entries {
                if key.bytes().eq(b"annotation") {
                    let mut jr = JsonRead::new(value);
                    metadata_annotation = jr.read_var();
                }
            }
        } else if sb.eq(MANIFEST_SECTION_TARGET_FILE) {
            for (key, value) in &sec.entries {
                let file = read_file_entry(key, value, &manifest, reference_list_found);
                // Update reference list if needed
                if let Some(r) = file.reference.as_ref() {
                    if !reference_list_found {
                        manifest.reference_list.add_if_missing(r);
                    }
                }
                manifest.file_list.push(file);
            }
        } else if sb.eq(MANIFEST_SECTION_TARGET_FILE_DEFAULT) {
            for (key, value) in &sec.entries {
                let mut jr = JsonRead::new(value);
                let kb = key.bytes();
                if kb.eq(b"group") {
                    manifest.file_group_default = owner_get(jr.read_var().as_ref());
                } else if kb.eq(b"mode") {
                    let s = jr.read_str();
                    if let Some(v) = s {
                        manifest.file_mode_default = parse_octal_mode(v.bytes());
                    }
                } else if kb.eq(b"user") {
                    manifest.file_user_default = owner_get(jr.read_var().as_ref());
                }
            }
        } else if sb.eq(MANIFEST_SECTION_TARGET_LINK) {
            for (key, value) in &sec.entries {
                manifest.link_list.push(read_link_entry(key, value));
            }
        } else if sb.eq(MANIFEST_SECTION_TARGET_PATH) {
            for (key, value) in &sec.entries {
                manifest.path_list.push(read_path_entry(key, value));
            }
        }
    }

    if let Some(v) = metadata_annotation {
        manifest.data.annotation = Some(var_dup(&v));
    }

    Ok(manifest)
}

fn read_target_entry(name: &String, value: &String) -> ManifestTarget {
    let mut jr = JsonRead::new(value);
    jr.object_begin();
    let mut t = ManifestTarget {
        name: name.dup(),
        type_: ManifestTargetType::Path,
        path: String::new(),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    };

    if jr.read_key_expect_str_id(MANIFEST_KEY_FILE) {
        let s = jr.read_str();
        if let Some(v) = s {
            t.file = Some(v);
        }
    }
    jr.read_key_require_str_id(MANIFEST_KEY_PATH);
    let s = jr.read_str();
    if let Some(v) = s {
        t.path = v;
    }

    if jr.read_key_expect_z(b"tablespace-id") {
        let s = jr.read_str();
        if let Some(v) = s {
            t.tablespace_id = parse_uint(v.bytes());
        }
        jr.read_key_require_z(b"tablespace-name");
        let ts = jr.read_str();
        if let Some(v) = ts {
            t.tablespace_name = Some(v);
        }
    }

    jr.read_key_require_str_id(MANIFEST_KEY_TYPE);
    let s = jr.read_str();
    if let Some(v) = s {
        t.type_ = target_type_from_str(&v);
    }
    jr.object_end();
    t
}

fn read_db_entry(name: &String, value: &String) -> ManifestDb {
    let mut jr = JsonRead::new(value);
    jr.object_begin();
    let mut db = ManifestDb {
        name: name.dup(),
        id: 0,
        last_system_id: 0,
    };
    jr.read_key_require_z(b"db-id");
    db.id = jr.read_uint();
    jr.read_key_require_z(b"db-last-system-id");
    db.last_system_id = jr.read_uint();
    jr.object_end();
    db
}

fn read_file_entry(
    name: &String,
    value: &String,
    manifest: &Manifest,
    _ref_list_found: bool,
) -> ManifestFile {
    let mut jr = JsonRead::new(value);
    jr.object_begin();

    let mut f = ManifestFile {
        name: name.dup(),
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: manifest.file_mode_default,
        checksum_sha1: None,
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: manifest.file_user_default.as_ref().map(|s| s.dup()),
        group: manifest.file_group_default.as_ref().map(|s| s.dup()),
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: BLOCK_INCR_CHECKSUM_SIZE_MIN as u64,
        block_incr_map_size: 0,
        size: 0,
        size_original: 0,
        size_repo: 0,
        timestamp: 0,
    };

    if jr.read_key_expect_str_id(MANIFEST_KEY_BLOCK_INCR) {
        f.block_incr_size = jr.read_uint64() * BLOCK_INCR_SIZE_FACTOR;
        if jr.read_key_expect_str_id(MANIFEST_KEY_BLOCK_INCR_CHECKSUM) {
            f.block_incr_checksum_size = jr.read_uint64();
        }
        if jr.read_key_expect_str_id(MANIFEST_KEY_BLOCK_INCR_MAP) {
            f.block_incr_map_size = jr.read_uint64();
        }
    }

    if jr.read_key_expect_str_id(MANIFEST_KEY_BUNDLE_ID) {
        f.bundle_id = jr.read_uint64();
        if jr.read_key_expect_str_id(MANIFEST_KEY_BUNDLE_OFFSET) {
            f.bundle_offset = jr.read_uint64();
        }
    }

    if jr.read_key_expect_str_id(MANIFEST_KEY_CHECKSUM) {
        let s = jr.read_str();
        if let Some(v) = s {
            f.checksum_sha1 = Some(decode_hex(v.bytes()));
        }
    }

    if jr.read_key_expect_z(b"checksum-page") {
        f.checksum_page = true;
        f.checksum_page_error = !jr.read_bool();
        if jr.read_key_expect_z(b"checksum-page-error") {
            let v = jr.read_var();
            if let Some(v_val) = v {
                f.checksum_page_error_list = Some(json_var(&v_val));
            }
        }
    }

    if jr.read_key_expect_z(b"group") {
        f.group = owner_get(jr.read_var().as_ref());
    }
    if jr.read_key_expect_z(b"mode") {
        let s = jr.read_str();
        if let Some(v) = s {
            f.mode = parse_octal_mode(v.bytes());
        }
    }

    if jr.read_key_expect_str_id(MANIFEST_KEY_CHECKSUM_REPO) {
        let s = jr.read_str();
        if let Some(v) = s {
            f.checksum_repo_sha1 = Some(decode_hex(v.bytes()));
        }
    }

    if jr.read_key_expect_str_id(MANIFEST_KEY_REFERENCE) {
        let s = jr.read_str();
        if let Some(v) = s {
            f.reference = Some(v);
        }
    }

    let repo_size_exists = jr.read_key_expect_str_id(MANIFEST_KEY_SIZE_REPO);
    if repo_size_exists {
        f.size_repo = jr.read_uint64();
    }

    jr.read_key_require_str_id(MANIFEST_KEY_SIZE);
    f.size = jr.read_uint64();
    if !repo_size_exists {
        f.size_repo = f.size;
    }
    if f.size == 0 {
        f.checksum_sha1 = None;
    }

    if jr.read_key_expect_str_id(MANIFEST_KEY_SIZE_ORIGINAL) {
        f.size_original = jr.read_uint64();
    } else {
        f.size_original = f.size;
    }

    jr.read_key_require_str_id(MANIFEST_KEY_TIMESTAMP);
    f.timestamp = jr.read_int64();

    if jr.read_key_expect_z(b"user") {
        f.user = owner_get(jr.read_var().as_ref());
    }

    jr.object_end();
    f
}

fn read_link_entry(name: &String, value: &String) -> ManifestLink {
    let mut jr = JsonRead::new(value);
    jr.object_begin();
    let mut link = ManifestLink {
        name: name.dup(),
        destination: String::new(),
        user: None,
        group: None,
    };
    jr.read_key_require_str_id(MANIFEST_KEY_DESTINATION);
    let s = jr.read_str();
    if let Some(v) = s {
        link.destination = v;
    }
    if jr.read_key_expect_z(b"group") {
        link.group = owner_get(jr.read_var().as_ref());
    }
    if jr.read_key_expect_z(b"user") {
        link.user = owner_get(jr.read_var().as_ref());
    }
    jr.object_end();
    link
}

fn read_path_entry(name: &String, value: &String) -> ManifestPath {
    let mut jr = JsonRead::new(value);
    jr.object_begin();
    let mut p = ManifestPath {
        name: name.dup(),
        mode: 0,
        user: None,
        group: None,
    };
    if jr.read_key_expect_z(b"group") {
        p.group = owner_get(jr.read_var().as_ref());
    }
    if jr.read_key_expect_z(b"mode") {
        let s = jr.read_str();
        if let Some(v) = s {
            p.mode = parse_octal_mode(v.bytes());
        }
    }
    if jr.read_key_expect_z(b"user") {
        p.user = owner_get(jr.read_var().as_ref());
    }
    jr.object_end();
    p
}

// ── Lookups ────────────────────────────────────────────────────────────────

impl Manifest {
    pub fn file_find(&self, name: &String) -> Option<&ManifestFile> {
        for f in &self.file_list {
            if f.name.bytes().eq(name.bytes()) {
                return Some(f);
            }
        }
        None
    }
    pub fn file_exists(&self, name: &String) -> bool {
        self.file_find(name).is_some()
    }
    pub fn file_total(&self) -> usize {
        self.file_list.len()
    }
    pub fn file(&self, idx: u32) -> &ManifestFile {
        &self.file_list[idx as usize]
    }

    pub fn file_add(&mut self, f: &ManifestFile) {
        self.file_list.push(f.clone());
        self.file_list
            .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    }
    pub fn file_remove(&mut self, name: &String) {
        let mut i = 0;
        while i < self.file_list.len() {
            if self.file_list[i].name.bytes().eq(name.bytes()) {
                self.file_list.remove(i);
            } else {
                i += 1;
            }
        }
    }
    pub fn file_update(&mut self, f: &ManifestFile) {
        for i in 0..self.file_list.len() {
            if self.file_list[i].name.bytes().eq(f.name.bytes()) {
                self.file_list[i] = f.clone();
                return;
            }
        }
        self.file_list.push(f.clone());
        self.file_list
            .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    }

    pub fn link_find(&self, name: &String) -> Option<&ManifestLink> {
        for l in &self.link_list {
            if l.name.bytes().eq(name.bytes()) {
                return Some(l);
            }
        }
        None
    }
    pub fn link_total(&self) -> usize {
        self.link_list.len()
    }
    pub fn link(&self, idx: u32) -> &ManifestLink {
        &self.link_list[idx as usize]
    }
    pub fn link_add(&mut self, l: &ManifestLink) {
        self.link_list.push(l.clone());
        self.link_list
            .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    }
    pub fn link_remove(&mut self, name: &String) {
        let mut i = 0;
        while i < self.link_list.len() {
            if self.link_list[i].name.bytes().eq(name.bytes()) {
                self.link_list.remove(i);
            } else {
                i += 1;
            }
        }
    }
    pub fn link_update(&mut self, name: &String, destination: &String) {
        for l in &mut self.link_list {
            if l.name.bytes().eq(name.bytes()) {
                l.destination = destination.dup();
                break;
            }
        }
    }

    pub fn path_find(&self, name: &String) -> Option<&ManifestPath> {
        for p in &self.path_list {
            if p.name.bytes().eq(name.bytes()) {
                return Some(p);
            }
        }
        None
    }
    pub fn path_total(&self) -> usize {
        self.path_list.len()
    }
    pub fn path(&self, idx: u32) -> &ManifestPath {
        &self.path_list[idx as usize]
    }
    pub fn path_add(&mut self, p: &ManifestPath) {
        self.path_list.push(p.clone());
        self.path_list
            .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    }

    pub fn target_find(&self, name: &String) -> Option<&ManifestTarget> {
        for t in &self.target_list {
            if t.name.bytes().eq(name.bytes()) {
                return Some(t);
            }
        }
        None
    }
    pub fn target_base(&self) -> Option<&ManifestTarget> {
        self.target_find(&String::from_bytes(MANIFEST_TARGET_PGDATA))
    }
    pub fn target_total(&self) -> usize {
        self.target_list.len()
    }
    pub fn target(&self, idx: u32) -> &ManifestTarget {
        &self.target_list[idx as usize]
    }
    pub fn target_add(&mut self, t: &ManifestTarget) {
        self.target_list.push(t.clone());
        self.target_list
            .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    }
    pub fn target_remove(&mut self, name: &String) {
        let mut i = 0;
        while i < self.target_list.len() {
            if self.target_list[i].name.bytes().eq(name.bytes()) {
                self.target_list.remove(i);
            } else {
                i += 1;
            }
        }
    }
    pub fn target_update(&mut self, name: &String, path: &String, file: Option<&String>) {
        for t in &mut self.target_list {
            if t.name.bytes().eq(name.bytes()) {
                t.path = path.dup();
                t.file = file.map(|s| s.dup());
                break;
            }
        }
    }

    pub fn db_total(&self) -> usize {
        self.db_list.len()
    }
    pub fn db(&self, idx: u32) -> &ManifestDb {
        &self.db_list[idx as usize]
    }
    pub fn db_find(&self, name: &String) -> Option<&ManifestDb> {
        for db in &self.db_list {
            if db.name.bytes().eq(name.bytes()) {
                return Some(db);
            }
        }
        None
    }
    pub fn reference_list(&self) -> &StringList {
        &self.reference_list
    }
}

// ── Parity API: free functions matching C FN_EXTERN surface ─────────

/// Strip the "pg_data/" prefix from a manifest path to get the PostgreSQL-relative path.
/// C equivalent: manifestPathPg (manifest.c:819)
pub fn manifest_path_pg(manifest_path: &String) -> String {
    let bytes = manifest_path.bytes();
    let pg_data_prefix = b"pg_data/";
    if bytes.len() > pg_data_prefix.len() && bytes[..pg_data_prefix.len()].eq(pg_data_prefix) {
        String::from_bytes(&bytes[pg_data_prefix.len()..])
    } else if bytes.eq(b"pg_data") {
        String::new()
    } else {
        // For tablespace targets or other non-pg_data paths, return as-is
        manifest_path.dup()
    }
}

/// Return the absolute path for a target. If the target path is already absolute (starts with '/'),
/// return it directly. Otherwise construct it relative to the base pg_data target path.
/// C equivalent: manifestTargetPath (store.c.inc:725)
pub fn manifest_target_path(manifest: &Manifest, target: &ManifestTarget) -> String {
    let tpath = target.path.bytes();
    if tpath.len() > 0 && tpath[0] == b'/' {
        return target.path.dup();
    }
    // Construct: base_path / path_prefix / target.path
    let base = manifest.target_base();
    if base.is_none() {
        return target.path.dup();
    }
    let base_path = base.unwrap().path.bytes();
    // Get the directory part of the target's name relative to pg_data
    let pg_rel = manifest_path_pg(&target.name);
    let pg_rel_bytes = pg_rel.bytes();
    let mut result = String::from_bytes(base_path);
    let rbytes = result.bytes();
    if rbytes.len() > 0 && rbytes[rbytes.len() - 1] != b'/' {
        result.cat_chr(b'/');
    }
    if pg_rel_bytes.len() > 0 {
        // Add directory prefix from pg_rel (strip filename part)
        let mut last_slash: i32 = -1;
        for i in 0..pg_rel_bytes.len() {
            if pg_rel_bytes[i] == b'/' {
                last_slash = i as i32;
            }
        }
        if last_slash >= 0 {
            result.cat(&String::from_bytes(&pg_rel_bytes[..last_slash as usize]));
            result.cat_chr(b'/');
        }
    }
    result.cat(&target.path);
    result
}

/// Validate the manifest. In non-strict mode, checks that all files have checksums.
/// In strict mode, also checks zero-length checksums and non-zero repo sizes.
/// C equivalent: manifestValidate (manifest.c:769)
pub fn manifest_validate(manifest: &Manifest, strict: bool) -> Result<()> {
    let mut error: Option<String> = None;

    for file_idx in 0..manifest.file_total() {
        let file = manifest.file(file_idx as u32);

        // All files must have a checksum
        if file.checksum_sha1.is_none() {
            let msg = format!("\nmissing checksum for file '{}'", file.name.log_text());
            if error.is_some() {
                let mut e = error.unwrap();
                e.cat_z(msg.as_bytes());
                error = Some(e);
            } else {
                error = Some(String::from_bytes(msg.as_bytes()));
            }
        }

        if strict {
            // Zero-length files must have a specific checksum
            if file.size == 0 && file.checksum_sha1.is_some() {
                // SHA1 of empty string: da39a3ee5e6b4b0d3255bfef95601890afd80709
                let zero_hash: Vec<u8> = vec![
                    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95,
                    0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
                ];
                let cs = file.checksum_sha1.as_ref().unwrap();
                if cs.len() != 20 || !cs.eq(&zero_hash) {
                    let msg = format!(
                        "\ninvalid checksum '{}' for zero size file '{}'",
                        encode_hex(cs).log_text(),
                        file.name.log_text()
                    );
                    if error.is_some() {
                        let mut e = error.unwrap();
                        e.cat_z(msg.as_bytes());
                        error = Some(e);
                    } else {
                        error = Some(String::from_bytes(msg.as_bytes()));
                    }
                }
            }

            // Non-zero size files must have non-zero repo size
            if file.size_repo == 0 && file.size != 0 {
                let msg = format!(
                    "\nrepo size must be > 0 for file '{}'",
                    file.name.log_text()
                );
                if error.is_some() {
                    let mut e = error.unwrap();
                    e.cat_z(msg.as_bytes());
                    error = Some(e);
                } else {
                    error = Some(String::from_bytes(msg.as_bytes()));
                }
            }
        }
    }

    if error.is_some() {
        return Err(Error::throw(
            error_type("format"),
            format!("manifest validation failed:{}", error.unwrap().log_text()),
        ));
    }

    Ok(())
}

/// Ensure symlink targets do not point to the same file, directory or subdirectory of another link.
/// C equivalent: manifestLinkCheck (link.c.inc:184)
pub fn manifest_link_check(manifest: &Manifest) -> Result<()> {
    // Collect link targets with their absolute paths
    let mut link_items: Vec<(String, Option<String>, String)> = Vec::new(); // (abs_path, file, target_name)

    for target_idx in 0..manifest.target_total() {
        let target = manifest.target(target_idx as u32);

        if target.type_ != ManifestTargetType::Link {
            continue;
        }

        let abs_path = manifest_target_path(manifest, target);

        // Check: link destination must not be in PGDATA
        let mut found_in_pgdata = false;
        let abs_path_s = abs_path.log_text();
        let base = manifest.target_base();
        if base.is_some() {
            let base_str = format!("{}/", base.unwrap().path.log_text());
            if bytes_starts_with(abs_path_s.as_bytes(), base_str.as_bytes()) {
                found_in_pgdata = true;
            }
        }
        if found_in_pgdata {
            return Err(Error::throw(
                error_type("link-destination"),
                format!(
                    "link '{}' destination '{}' is in PGDATA",
                    manifest_path_pg(&target.name).log_text(),
                    abs_path.log_text(),
                ),
            ));
        }

        // Check against previously collected links
        for (prior_path, prior_file, prior_name) in &link_items {
            let prior_path_str = prior_path.log_text();
            let abs_path_log = abs_path.log_text();

            if prior_file.is_some() && target.file.is_some() {
                // Both are file links - check if they point to the same file
                if prior_file
                    .as_ref()
                    .unwrap()
                    .bytes()
                    .eq(target.file.as_ref().unwrap().bytes())
                    && prior_path_str.eq(&abs_path_log)
                {
                    return Err(Error::throw(
                        error_type("link-destination"),
                        format!(
                            "link '{}' ({}/{}) destination is the same file as link '{}' ({}/{})",
                            manifest_path_pg(&target.name).log_text(),
                            abs_path_log,
                            target.file.as_ref().unwrap().log_text(),
                            manifest_path_pg(&prior_name).log_text(),
                            prior_path_str,
                            prior_file.as_ref().unwrap().log_text(),
                        ),
                    ));
                }
            } else if prior_file.is_none() && target.file.is_none() {
                // Both are path links - check for parent/subdirectory overlap
                let abs_path_bytes = String::from_bytes(abs_path_log.as_bytes());
                let prior_path_bytes = String::from_bytes(prior_path_str.as_bytes());
                if bytes_starts_with(abs_path_bytes.bytes(), prior_path_bytes.bytes())
                    || bytes_starts_with(prior_path_bytes.bytes(), abs_path_bytes.bytes())
                {
                    return Err(Error::throw(
                        error_type("link-destination"),
                        format!(
                            "link '{}' ({}) destination is the same directory as link '{}' ({})",
                            manifest_path_pg(&target.name).log_text(),
                            abs_path_log,
                            manifest_path_pg(&prior_name).log_text(),
                            prior_path_str,
                        ),
                    ));
                }
            }
        }

        link_items.push((
            abs_path,
            target.file.as_ref().map(|s| s.dup()),
            target.name.dup(),
        ));
    }

    Ok(())
}

/// Type alias: Rust stores ManifestFile directly (not packed), so ManifestFilePack ≅ ManifestFile.
pub type ManifestFilePack = ManifestFile;

/// Unpack a file from pack format into a full ManifestFile.
/// In the Rust representation files are always unpacked, so this returns a clone.
/// C equivalent: manifestFileUnpack (store.c.inc:272)
pub fn manifest_file_unpack(_manifest: &Manifest, file_pack: &ManifestFile) -> ManifestFile {
    file_pack.clone()
}

/// Find a file in pack format by name. Throws if not found (matching C behavior).
/// C equivalent: manifestFilePackFind (store.c.inc:458)
pub fn manifest_file_pack_find<'a>(manifest: &'a Manifest, name: &String) -> &'a ManifestFile {
    let found = manifest.file_find(name);
    if found.is_none() {
        // In C this would throw AssertError
        panic!("unable to find '{}' in manifest file list", name.log_text());
    }
    found.unwrap()
}

/// Load a manifest from raw bytes (the bytes of a complete .manifest file).
/// C equivalent: manifestNewLoad (manifest.c:672) — but without IoRead/CipherSpec.
/// The full IO version lives in [manifest_load_file] for file-based loading.
pub fn manifest_new_load(bytes: &[u8]) -> Result<Manifest> {
    manifest_load(bytes)
}

/// Load a backup manifest from a file. Tries the given filename, then filename + ".copy".
/// C equivalent: manifestLoadFile (serialize.c.inc:1057)
pub fn manifest_load_file(file_name: &str) -> Result<Manifest> {
    let paths = [file_name.to_string(), format!("{}.copy", file_name)];
    let mut last_err: Option<Error> = None;

    for i in 0..paths.len() {
        let path = &paths[i];
        if let Ok(bytes) = std::fs::read(path.clone()) {
            let result = manifest_new_load(&bytes);
            if result.is_ok() {
                return result;
            }
            last_err = Some(result.err().unwrap());
        } else {
            let _err_no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            last_err = Some(Error::throw(
                error_type("file-open"),
                format!("unable to open file '{}' for read", *path),
            ));
        }
    }

    let err_msg = if last_err.is_some() {
        last_err.unwrap().message().to_string()
    } else {
        "unable to load backup manifest file".to_string()
    };

    let msg = format!(
        "unable to load backup manifest file '{}' or '{}.copy':\n{}\n\
HINT: backup.manifest cannot be opened and is required to perform a restore.",
        file_name, file_name, err_msg
    );

    Err(Error::throw(error_type("file-missing"), msg))
}

/// Validate timestamps in the manifest before a backup. Sets copy start time and compress type.
/// If `delta` is false, checks for files with timestamps in the future.
/// C equivalent: manifestBuildValidate (manifest.c:309)
pub fn manifest_build_validate(
    manifest: &mut Manifest,
    delta: bool,
    copy_start: i64,
    compress_type: CompressType,
) {
    // Store the delta option
    if delta {
        manifest.data.backup_option_delta = Some(Variant::Bool(true));
    } else {
        manifest.data.backup_option_delta = None;
    }

    // If online, add one second to copy start time
    manifest.data.backup_timestamp_copy_start = copy_start
        + (if manifest.data.backup_option_online {
            1
        } else {
            0
        });

    // Store compress type
    manifest.data.backup_option_compress_type = compress_type;

    // Check for timestamp anomalies if delta is not already enabled
    if !delta {
        for file_idx in 0..manifest.file_total() {
            let file = manifest.file(file_idx as u32);
            if file.timestamp > copy_start {
                manifest.data.backup_option_delta = Some(Variant::Bool(true));
                break;
            }
        }
    }
}

/// Complete the manifest build by setting final values (LSN, archive, options, db list, etc.).
/// C equivalent: manifestBuildComplete (manifest.c:572)
pub fn manifest_build_complete(
    manifest: &mut Manifest,
    lsn_start: Option<&String>,
    archive_start: Option<&String>,
    timestamp_stop: i64,
    lsn_stop: Option<&String>,
    archive_stop: Option<&String>,
    pg_id: u32,
    pg_system_id: u64,
    db_list: Option<&Vec<(u32, String, u32)>>, // (id, name, last_system_id) tuples
    option_archive_check: bool,
    option_archive_copy: bool,
    option_buffer_size: u64,
    option_compress_level: u32,
    option_compress_level_network: u32,
    option_hard_link: bool,
    option_process_max: u32,
    option_standby: bool,
    annotation: Option<&crate_types::key_value::KeyValue>,
) {
    // Save info
    if let Some(s) = lsn_start {
        manifest.data.lsn_start = Some(s.dup());
    }
    if let Some(s) = archive_start {
        manifest.data.archive_start = Some(s.dup());
    }
    manifest.data.backup_timestamp_stop = timestamp_stop;
    if let Some(s) = lsn_stop {
        manifest.data.lsn_stop = Some(s.dup());
    }
    if let Some(s) = archive_stop {
        manifest.data.archive_stop = Some(s.dup());
    }
    manifest.data.pg_id = pg_id;
    manifest.data.pg_system_id = pg_system_id;

    // Save db list
    if let Some(dbs) = db_list {
        for db_entry in dbs {
            manifest.db_list.push(ManifestDb {
                name: db_entry.1.dup(),
                id: db_entry.0,
                last_system_id: db_entry.2,
            });
        }
        manifest
            .db_list
            .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    }

    // Save annotation
    if let Some(ann) = annotation {
        if !ann.is_empty() {
            let mut kv = crate_types::key_value::KeyValue::new();
            let keys = ann.key_list();
            for k_idx in 0..keys.len() {
                let k = keys[k_idx];
                let v = ann.get(k);
                if let Some(v_val) = v {
                    if v_val.size() > 0 {
                        kv.put(k, &Some(v_val.dup()));
                    }
                }
            }
            if !kv.is_empty() {
                manifest.data.annotation = Some(Variant::KeyValue(kv));
            }
        }
    }

    // Save options
    manifest.data.backup_option_archive_check = option_archive_check;
    manifest.data.backup_option_archive_copy = option_archive_copy;
    manifest.data.backup_option_buffer_size = Some(Variant::UInt(option_buffer_size as u32));
    manifest.data.backup_option_compress_level = Some(Variant::UInt(option_compress_level));
    manifest.data.backup_option_compress_level_network =
        Some(Variant::UInt(option_compress_level_network));
    manifest.data.backup_option_hard_link = option_hard_link;
    manifest.data.backup_option_process_max = Some(Variant::UInt(option_process_max));
    manifest.data.backup_option_standby = Some(Variant::Bool(option_standby));
}

/// Create a new manifest for a PostgreSQL data directory (simplified; no storage scanning).
/// In the full C version this scans the filesystem via `storagePg`. Without that dependency,
/// this creates the skeleton with metadata — the caller adds files/links/paths/targets.
/// C equivalent: manifestNewBuild (manifest.c:77)
pub fn manifest_new_build(
    _storage_pg: &(), // placeholder — would be Storage in the full version
    pg_version: u32,
    pg_catalog_version: u32,
    format: u32,
    timestamp_start: i64,
    online: bool,
    checksum_page: bool,
    bundle: bool,
    block_incr: bool,
    _block_incr_map: Option<&ManifestBlockIncrMap>,
    _exclude_list: Option<&StringList>,
    _tablespace_list: Option<&()>,
) -> Manifest {
    let mut this = Manifest::new(format);
    this.data.pg_version = pg_version;
    this.data.pg_catalog_version = pg_catalog_version;
    this.data.backup_timestamp_start = timestamp_start;
    this.data.backup_type = BackupType::Full;
    this.data.backup_option_online = online;
    if checksum_page {
        this.data.backup_option_checksum_page = Some(Variant::Bool(true));
    }
    this.data.bundle = bundle;
    this.data.block_incr = block_incr;
    this.data.bundle_raw = block_incr;
    this
}

/// Create a diff/incr backup by comparing to a previous backup manifest.
/// C equivalent: manifestBuildIncr (manifest.c:422)
pub fn manifest_build_incr(
    manifest: &mut Manifest,
    prior: &Manifest,
    backup_type: BackupType,
    archive_start: Option<&String>,
) {
    // ASSERT: backup_type must be Diff or Incr
    if backup_type != BackupType::Diff && backup_type != BackupType::Incr {
        panic!("manifest_build_incr requires backup type Diff or Incr");
    }

    // Set prior backup label
    if let Some(label) = prior.data.backup_label.as_ref() {
        manifest.data.backup_label_prior = Some(label.dup());
    }

    // Copy reference list from prior
    manifest.reference_list = prior.reference_list.dup();

    // Set diff/incr backup type
    manifest.data.backup_type = backup_type;

    // Bundle raw must not change
    manifest.data.bundle_raw = prior.data.bundle_raw;

    // Enable delta if timelines differ
    if archive_start.is_some() && prior.data.archive_stop.is_some() {
        let a_bytes = archive_start.unwrap().bytes();
        let prior_stop = prior.data.archive_stop.as_ref().unwrap().bytes();
        // Compare first 8 chars (timeline part of WAL name)
        let timeline_match =
            a_bytes.len() >= 8 && prior_stop.len() >= 8 && a_bytes[..8].eq(&prior_stop[..8]);
        if !timeline_match {
            manifest.data.backup_option_delta = Some(Variant::Bool(true));
        }
    }

    // Enable delta if online option changed
    if prior.data.backup_option_online != manifest.data.backup_option_online {
        manifest.data.backup_option_delta = Some(Variant::Bool(true));
    }

    // Process file references from prior manifest
    let delta = manifest.data.backup_option_delta.is_some()
        && var_bool(manifest.data.backup_option_delta.as_ref().unwrap());

    for file_idx in 0..manifest.file_total() {
        let file = manifest.file(file_idx as u32);
        let file_clone = file.clone();

        // Check if prior file exists
        let prior_file = prior.file_find(&file_clone.name);

        if prior_file.is_some() {
            let pf = prior_file.unwrap();
            let file_size_equal = file_clone.size == pf.size;
            let file_block_incr_preserve =
                pf.block_incr_map_size > 0 && file_clone.size >= pf.block_incr_size;

            // Perform delta if enabled and file size equal but not zero
            let mut updated = file_clone.clone();
            if delta && file_size_equal && file_clone.size != 0 {
                updated.delta = true;
            }

            // Do not copy if both are zero-length
            if file_clone.size == 0 && pf.size == 0 {
                updated.copy = false;
            }

            // If delta is disabled and size/timestamp are equal then don't copy
            if !delta && file_size_equal && file_clone.timestamp == pf.timestamp {
                updated.copy = false;
            }

            // Preserve values from prior if sizes equal
            if file_size_equal || file_block_incr_preserve {
                updated.size = pf.size;
                updated.size_repo = pf.size_repo;
                if let Some(cs) = pf.checksum_sha1.as_ref() {
                    updated.checksum_sha1 = Some(cs.clone());
                }
                if let Some(cs) = pf.checksum_repo_sha1.as_ref() {
                    updated.checksum_repo_sha1 = Some(cs.clone());
                }
                if pf.reference.is_some() {
                    updated.reference = pf.reference.as_ref().map(|s| s.dup());
                } else if prior.data.backup_label.is_some() {
                    updated.reference = prior.data.backup_label.as_ref().map(|s| s.dup());
                }
                updated.checksum_page = pf.checksum_page;
                updated.checksum_page_error = pf.checksum_page_error;
                if let Some(el) = pf.checksum_page_error_list.as_ref() {
                    updated.checksum_page_error_list = Some(el.dup());
                }
                updated.bundle_id = pf.bundle_id;
                updated.bundle_offset = pf.bundle_offset;
                updated.block_incr_size = pf.block_incr_size;
                updated.block_incr_checksum_size = pf.block_incr_checksum_size;
                updated.block_incr_map_size = pf.block_incr_map_size;
            }

            manifest.file_update(&updated);
        }
    }
}
