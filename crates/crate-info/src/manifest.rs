//! Manifest module — port of pgBackRest `src/info/manifest/`.
//!
//! # Parity sources
//!
//! The manifest walk and its checksum inputs are ported from
//! `src/info/manifest/build.c.inc` (`manifestBuildInfo`) and
//! `src/info/manifest/manifest.c` (`manifestBuildValidate`, `manifestBuildIncr`). The copy path
//! that consumes this manifest lives in `src/command/backup/file.c.inc` (`backupFile`). Streaming
//! behaviour added in round 16 also follows `src/common/type/buffer.c` (`bufCatC`) and the
//! `src/common/compress/{gz,bz2,lz4,zst}/compress.c` encoders.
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

use crate_crypto::cipher_block::{CipherBlockHeader, decrypt_one_shot, encrypt_one_shot};
use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1};
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_crypto::xxhash::XX_HASH_SIZE_MAX;
use crate_error::{Error, Result, error_type};
use crate_format::format::PROJECT_VERSION;
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{FileType, InfoLevel, Storage, StorageInfo, write_options_default};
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

// ── PostgreSQL version constants ─────────────────────────────────────────────
//(none — version-independent paths and constants used instead)
const PG_VERSION_12: u32 = 120000;
const PG_VERSION_13: u32 = 130000;

// ── PostgreSQL path/file constants ───────────────────────────────────────────
const PG_FILE_PGINTERNALINIT: &[u8] = b"pg_internal.init";
const PG_FILE_RECOVERYSIGNAL: &[u8] = b"recovery.signal";
const PG_FILE_STANDBYSIGNAL: &[u8] = b"standby.signal";
const PG_FILE_RECOVERYCONF: &[u8] = b"recovery.conf";
const PG_FILE_RECOVERYDONE: &[u8] = b"recovery.done";
const PG_FILE_BACKUPLABEL: &[u8] = b"backup_label";
const PG_FILE_BACKUPLABELOLD: &[u8] = b"backup_label.old";
const PG_FILE_BACKUPMANIFEST: &[u8] = b"backup_manifest";
const PG_FILE_BACKUPMANIFEST_TMP: &[u8] = b"backup_manifest.tmp";
const PG_FILE_POSTGRESQLAUTOCONFTMP: &[u8] = b"postgresql.auto.conf.tmp";
const PG_FILE_POSTMTROPTS: &[u8] = b"postmaster.opts";
const PG_FILE_POSTMTRPID: &[u8] = b"postmaster.pid";
const PG_FILE_PGFILENODEMAP: &[u8] = b"pg_filenode.map";
const PG_FILE_PGVERSION: &[u8] = b"PG_VERSION";
const PG_FILE_PGCONTROL: &[u8] = b"pg_control";
const PG_PREFIX_PGSQLTMP: &[u8] = b"pgsql_tmp";
const PG_PATH_PGWAL: &[u8] = b"pg_wal";
const PG_PATH_ARCHIVE_STATUS: &[u8] = b"archive_status";
const PG_PATH_BASE: &[u8] = b"base";
const PG_PATH_GLOBAL: &[u8] = b"global";
const PG_PATH_PGDYNSHMEM: &[u8] = b"pg_dynshmem";
const PG_PATH_PGNOTIFY: &[u8] = b"pg_notify";
const PG_PATH_PGREPLSLOT: &[u8] = b"pg_replslot";
const PG_PATH_PGSERIAL: &[u8] = b"pg_serial";
const PG_PATH_PGSNAPSHOTS: &[u8] = b"pg_snapshots";
const PG_PATH_PGSTATTMP: &[u8] = b"pg_stat_tmp";
const PG_PATH_PGSUBTRANS: &[u8] = b"pg_subtrans";

fn pg_wal_path_name() -> &'static [u8] {
    PG_PATH_PGWAL
}

fn pg_tablespace_id_str(pg_version: u32, pg_catalog_version: u32) -> String {
    let ver_str = pg_version_to_str(pg_version);
    String::from_bytes(format!("PG_{}_{}", ver_str.log_text(), pg_catalog_version).as_bytes())
}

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
    /// Cipher keys for the files this manifest describes, i.e. the backup data. Empty when the
    /// backup is unencrypted. Mirrors the `Info.cipherSpecMap` of the manifest's info object
    /// (`infoCipherSpec`, info.c): the data files are encrypted with the key stored under the
    /// default id (`"0"`).
    pub cipher_spec_map: crate_format::cipher_spec_map::CipherSpecMap,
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
            cipher_spec_map: crate_format::cipher_spec_map::cipher_spec_map_new(),
        }
    }

    pub fn backup_label_set(&mut self, label: &String) {
        self.data.backup_label = Some(label.dup());

        // The current backup always joins the reference list, even for a full backup. Upstream does
        // this in manifestBackupLabelSet() so every manifest carries the complete backup set.
        self.reference_list.add(label);
    }

    /// Cipher spec for the files this manifest describes (the backup data), or the none spec when
    /// the backup is unencrypted. Mirrors `manifestCipherSpec()` (manifest.h:246-251), which reads
    /// the default key from the manifest's info object.
    ///
    /// # Errors
    /// `CryptoError` when the map has keys but none under the default id.
    pub fn cipher_spec(&self) -> Result<CipherSpec> {
        crate_info_map_default(&self.cipher_spec_map)
    }

    /// Set the passphrase the files this manifest describes are encrypted with. `None` clears it,
    /// which is what the history and restored manifest copies do so they outlive the backup without
    /// carrying its key. Mirrors `manifestCipherSpecSet()` (manifest.h:253-256, `infoCipherSpecSet`,
    /// info.c:686-717).
    pub fn cipher_spec_set(&mut self, cipher_spec: Option<&CipherSpec>) {
        use crate_format::cipher_spec_map::{
            CIPHER_SPEC_MAP_ID_DEFAULT, cipher_spec_map_add, cipher_spec_map_new,
        };

        match cipher_spec {
            Some(spec) if spec.cipher_type() != crate_crypto::spec::CIPHER_TYPE_NONE => {
                assert!(
                    spec.digest() != 0,
                    "assertion 'cipherSpecDigest(cipherSpec) != 0' failed"
                );

                let mut map = cipher_spec_map_new();
                cipher_spec_map_add(&mut map, CIPHER_SPEC_MAP_ID_DEFAULT, spec);
                self.cipher_spec_map = map;
            }
            _ => {
                self.cipher_spec_map = cipher_spec_map_new();
            }
        }
    }
}

/// Default key of a manifest cipher map, or the none spec when the map is empty. Mirrors
/// `infoCipherSpec()` (info.c:557-570) for the manifest's info object.
fn crate_info_map_default(
    map: &crate_format::cipher_spec_map::CipherSpecMap,
) -> Result<CipherSpec> {
    if map.is_empty() {
        return Ok(CipherSpec::none());
    }

    Ok(crate_format::cipher_spec_map::cipher_spec_map_get(
        map,
        crate_format::cipher_spec_map::CIPHER_SPEC_MAP_ID_DEFAULT,
    )?
    .clone())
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
    // PG_CONTROL_VERSION per PostgreSQL release (pgBackRest src/postgres/interface/version.vendor.h).
    if pg_version >= 190000 {
        1905
    } else if pg_version >= 180000 {
        1800
    } else if pg_version >= 170000 {
        1700
    } else if pg_version >= 130000 {
        1300
    } else if pg_version >= 120000 {
        1201
    } else if pg_version >= 110000 {
        1100
    } else if pg_version >= 100000 {
        1002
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

pub fn manifest_save(manifest: &Manifest) -> Result<String> {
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
    if !manifest.target_list.is_empty() {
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
    if !manifest.db_list.is_empty() {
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
    if !manifest.file_list.is_empty() {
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
    if !manifest.link_list.is_empty() {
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
    if !manifest.path_list.is_empty() {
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

    // The `[cipher]` section holds the passphrase the backup data was encrypted with. It is
    // written by the info engine between the sections that sort before it (`[backup*]`) and those
    // that sort after (`[db]`, `[metadata]`, `[target:*]`), so it is inserted at the same position
    // `infoSave()` would write it — keeping the byte order (and checksum) identical to upstream.
    if !manifest.cipher_spec_map.is_empty() {
        let entries =
            super::info::info_cipher_section_entries(manifest.format, &manifest.cipher_spec_map);
        let position = sections
            .iter()
            .position(|sec| {
                sec.name
                    .compare(&String::from_bytes(super::info::INFO_SECTION_CIPHER))
                    > 0
            })
            .unwrap_or(sections.len());
        sections.insert(
            position,
            InfoSection {
                name: String::from_bytes(super::info::INFO_SECTION_CIPHER),
                entries,
            },
        );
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

/// Write a manifest through the storage writer (atomic, fsync, mode 0600).
/// This is the production write path. Use [`manifest_save`] for test/debug strings.
pub fn manifest_save_to_storage(
    manifest: &Manifest,
    storage: &PosixStorage,
    name: &str,
) -> Result<()> {
    let bytes = manifest_save(manifest)?;
    let opts = write_options_default();
    let mut w = storage.new_write(name, &opts);
    // No compression for manifest files
    w.set_compression(None);
    w.open()?;
    w.write(bytes.bytes())?;
    w.close()?;
    Ok(())
}

/// Write a manifest encrypted with `cipher_spec`, wrapping [`manifest_save_to_storage`].
///
/// A manifest is encrypted with the raw block cipher (the `Salted__` magic) rather than the
/// repository format header: the format is already known from `backup.info`, so the file only needs
/// the salt and digest the spec supplies. Mirrors `backupManifestSaveCopy()`
/// (`complete.c.inc:6-33`), which adds `cipherBlockFilterGroupAdd(cipherBlockHeaderMagic)`.
///
/// # Errors
/// Propagates any storage open/write/close error or a crypto error from the cipher.
pub fn manifest_save_to_storage_cipher(
    manifest: &Manifest,
    storage: &PosixStorage,
    name: &str,
    cipher_spec: &CipherSpec,
) -> Result<()> {
    let bytes = manifest_save(manifest)?;
    let stored = if cipher_spec.cipher_type() == CIPHER_TYPE_NONE {
        bytes.bytes().to_vec()
    } else {
        encrypt_one_shot(
            cipher_spec.pass(),
            cipher_spec.digest(),
            CipherBlockHeader::Magic,
            bytes.bytes(),
        )?
    };

    let opts = write_options_default();
    let mut w = storage.new_write(name, &opts);
    w.set_compression(None);
    w.open()?;
    w.write(&stored)?;
    w.close()?;
    Ok(())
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

    // Two passes: the `:default` sections must be read before the file/link/path entries, because
    // entries inherit user/group/mode from them. In a real manifest `[target:file]` precedes
    // `[target:file:default]`, so a single in-order pass would bake the wrong defaults.
    for pass in 0..2 {
        for sec in &sections {
            let sb = sec.name.bytes();

            let is_entry = sb.eq(MANIFEST_SECTION_TARGET_FILE)
                || sb.eq(MANIFEST_SECTION_TARGET_LINK)
                || sb.eq(MANIFEST_SECTION_TARGET_PATH);
            // Pass 0: everything except the entry lists. Pass 1: only the entry lists.
            if pass == 0 && is_entry {
                continue;
            }
            if pass == 1 && !is_entry {
                continue;
            }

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
                    let file = read_file_entry(key, value, &manifest, reference_list_found)?;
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
                    manifest
                        .path_list
                        .push(read_path_entry(key, value, &manifest));
                }
            }
        }
    }

    if let Some(v) = metadata_annotation {
        manifest.data.annotation = Some(var_dup(&v));
    }

    // The `[cipher]` section names the passphrase the backup data files were encrypted with. A
    // manifest with no cipher section describes an unencrypted backup, so the map stays empty.
    manifest.cipher_spec_map = super::info::info_cipher_spec_map_from_sections(
        &sections,
        format,
        crate_crypto::spec::CIPHER_TYPE_AES_256_CBC,
    )?;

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
) -> Result<ManifestFile> {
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

            // Checksum size must be >= BLOCK_INCR_CHECKSUM_SIZE_MIN and <= XX_HASH_SIZE_MAX
            if f.block_incr_checksum_size < BLOCK_INCR_CHECKSUM_SIZE_MIN as u64
                || f.block_incr_checksum_size > XX_HASH_SIZE_MAX as u64
            {
                return Err(Error::throw(
                    error_type("format"),
                    format!(
                        "invalid block checksum size {} for file '{}'",
                        f.block_incr_checksum_size,
                        name.log_text()
                    ),
                ));
            }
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
    // A zero-length file always has the static SHA-1 of the empty string, even though the
    // checksum is omitted from the on-disk manifest to save space.
    if f.size == 0 {
        f.checksum_sha1 = Some(HASH_TYPE_SHA1_ZERO.to_vec());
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
    Ok(f)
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

fn read_path_entry(name: &String, value: &String, manifest: &Manifest) -> ManifestPath {
    let mut jr = JsonRead::new(value);
    jr.object_begin();
    let mut p = ManifestPath {
        name: name.dup(),
        mode: 0o700,
        user: manifest.file_user_default.as_ref().map(|s| s.dup()),
        group: manifest.file_group_default.as_ref().map(|s| s.dup()),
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

/// Load a backup manifest encrypted with `cipher_spec`, trying `file_name` then `.copy`.
///
/// Mirrors `manifestLoadFile()` (`serialize.c.inc:1010-1090`): a manifest has no header of its own,
/// so it is decrypted raw with the spec the caller resolved from `backup.info` and the digest that
/// spec supplies.
///
/// # Errors
/// A crypto error when the passphrase is wrong, or the same aggregated load error
/// [`manifest_load_file`] returns when neither file loads.
pub fn manifest_load_file_cipher(file_name: &str, cipher_spec: &CipherSpec) -> Result<Manifest> {
    let paths = [file_name.to_string(), format!("{}.copy", file_name)];
    let mut last_err: Option<Error> = None;

    for path in &paths {
        let Ok(stored) = std::fs::read(path) else {
            last_err = Some(Error::throw(
                error_type("file-open"),
                format!("unable to open file '{path}' for read"),
            ));
            continue;
        };

        let bytes = if cipher_spec.cipher_type() == CIPHER_TYPE_NONE {
            stored
        } else {
            match decrypt_one_shot(cipher_spec.pass(), cipher_spec.digest(), &stored) {
                Ok(bytes) => bytes,
                Err(error) => {
                    last_err = Some(error);
                    continue;
                }
            }
        };

        match manifest_new_load(&bytes) {
            Ok(manifest) => return Ok(manifest),
            Err(error) => last_err = Some(error),
        }
    }

    let detail = last_err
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

/// Convert a std String to a crate_types::String.
/// The Storage trait returns `std::String` for user/group; the manifest stores `crate_types::String`.
fn to_crate_string(s: &str) -> crate_types::String {
    crate_types::String::from_bytes(s.as_bytes())
}

/// A filesystem entry to add to the manifest: name, type, size, modification time, mode, user, group
/// and link destination.
type SortedEntry = (
    std::string::String,
    FileType,
    u64,
    i64,
    u32,
    Option<std::string::String>,
    Option<std::string::String>,
    Option<std::string::String>,
);

/// List a directory for [`manifest_build_info`], sorted by name. A directory that cannot be listed
/// yields no entries.
fn manifest_build_entries(storage: &dyn Storage, pg_path: &str) -> Vec<SortedEntry> {
    let Ok(entries) = storage.info_list(pg_path, InfoLevel::Detail) else {
        return Vec::new();
    };

    let mut sorted_entries: Vec<SortedEntry> = entries
        .into_iter()
        .filter_map(|entry| {
            let name = entry.name.clone()?;
            (name != "." && name != "..").then(|| manifest_build_entry(name, entry))
        })
        .collect();
    sorted_entries.sort_by(|a, b| a.0.cmp(&b.0));
    sorted_entries
}

/// Pair a storage entry with the name it takes in the manifest.
fn manifest_build_entry(name: std::string::String, info: StorageInfo) -> SortedEntry {
    (
        name,
        info.file_type,
        info.size,
        info.time_modified,
        info.mode,
        info.user,
        info.group,
        info.link_destination,
    )
}

/// Add filesystem entries to the manifest, recursing into paths and links.
/// This is the Rust equivalent of `manifestBuildInfo()` in build.c.inc.
///
/// `entries` are children of `pg_path`, known in the manifest as `manifest_parent_name`. They are
/// usually the whole directory, but a followed link passes only the entry it leads to.
fn manifest_build_info(
    manifest: &mut Manifest,
    storage: &dyn Storage,
    pg_version: u32,
    online: bool,
    checksum_page: bool,
    bundle: bool,
    block_incr: bool,
    block_incr_map: Option<&ManifestBlockIncrMap>,
    manifest_parent_name: &[u8],
    pg_path: &str,
    entries: Vec<SortedEntry>,
    db_path: bool,
    excluded_single: &[Vec<u8>],
    excluded_content: &[Vec<u8>],
    manifest_wal_name: &[u8],
    tablespace_id: &[u8],
    tablespace_list: Option<&Vec<(u32, String)>>,
    timestamp_start: i64,
) {
    for (
        entry_name,
        entry_type,
        entry_size,
        entry_mtime,
        entry_mode,
        entry_user,
        entry_group,
        entry_link_dest,
    ) in entries
    {
        // Skip pgsql_tmp entries
        if entry_name.starts_with(std::str::from_utf8(PG_PREFIX_PGSQLTMP).unwrap()) {
            continue;
        }

        // Build manifest name: parent + "/" + entry_name
        let mut manifest_name_bytes: Vec<u8> = manifest_parent_name.to_vec();
        manifest_name_bytes.push(b'/');
        manifest_name_bytes.extend_from_slice(entry_name.as_bytes());

        // Check exclusion lists
        if excluded_single
            .iter()
            .any(|ex| ex.as_slice() == manifest_name_bytes.as_slice())
        {
            continue;
        }

        // Convert optional std String fields to crate_types::String
        let cu: Option<crate_types::String> =
            entry_user.as_ref().map(|s| to_crate_string(s.as_str()));
        let cg: Option<crate_types::String> =
            entry_group.as_ref().map(|s| to_crate_string(s.as_str()));

        match entry_type {
            // ── Paths ──────────────────────────────────────────────────────
            FileType::Path => {
                // No paths allowed directly under pg_tblspc
                if manifest_parent_name.ends_with(MANIFEST_TARGET_PGTBLSPC)
                    && (manifest_parent_name.len()
                        == MANIFEST_TARGET_PGDATA.len() + 1 + MANIFEST_TARGET_PGTBLSPC.len())
                {
                    continue; // C throws error but we'll be lenient for now
                }

                let mpath = ManifestPath {
                    name: crate_types::String::from_bytes(&manifest_name_bytes),
                    mode: entry_mode,
                    user: cu.clone(),
                    group: cg.clone(),
                };
                manifest.path_add(&mpath);

                // Check if this path's contents are excluded
                if excluded_content
                    .iter()
                    .any(|ex| ex.as_slice() == manifest_name_bytes.as_slice())
                {
                    continue;
                }

                // Skip contents of certain paths in the base pg_data directory
                if manifest_parent_name == MANIFEST_TARGET_PGDATA {
                    let entry_bytes = entry_name.as_bytes();
                    if entry_bytes == PG_PATH_PGDYNSHMEM
                        || entry_bytes == PG_PATH_PGNOTIFY
                        || entry_bytes == PG_PATH_PGREPLSLOT
                        || entry_bytes == PG_PATH_PGSERIAL
                        || entry_bytes == PG_PATH_PGSNAPSHOTS
                        || entry_bytes == PG_PATH_PGSTATTMP
                        || entry_bytes == PG_PATH_PGSUBTRANS
                    {
                        continue;
                    }
                }

                // Skip archive_status contents when online
                if online
                    && manifest_parent_name == manifest_wal_name
                    && entry_name.as_bytes() == PG_PATH_ARCHIVE_STATUS
                {
                    continue;
                }

                // Determine if this path contains database relations
                let sub_db_path = is_db_path(&manifest_name_bytes, tablespace_id);

                // Recurse
                let sub_pg_path = format!("{}/{}", pg_path, entry_name);
                manifest_build_info(
                    manifest,
                    storage,
                    pg_version,
                    online,
                    checksum_page,
                    bundle,
                    block_incr,
                    block_incr_map,
                    &manifest_name_bytes,
                    &sub_pg_path,
                    manifest_build_entries(storage, &sub_pg_path),
                    sub_db_path,
                    excluded_single,
                    excluded_content,
                    manifest_wal_name,
                    tablespace_id,
                    tablespace_list,
                    timestamp_start,
                );
            }

            // ── Files ──────────────────────────────────────────────────────
            FileType::File => {
                // No files allowed directly under pg_tblspc
                if manifest_parent_name.ends_with(MANIFEST_TARGET_PGTBLSPC)
                    && (manifest_parent_name.len()
                        == MANIFEST_TARGET_PGDATA.len() + 1 + MANIFEST_TARGET_PGTBLSPC.len())
                {
                    continue;
                }

                // Skip pg_internal.init files in db paths
                if db_path && entry_name.as_bytes().starts_with(PG_FILE_PGINTERNALINIT) {
                    let remaining = &entry_name.as_bytes()[PG_FILE_PGINTERNALINIT.len()..];
                    if remaining.is_empty()
                        || (remaining.starts_with(b".")
                            && remaining[1..].iter().all(|c| c.is_ascii_digit()))
                    {
                        continue;
                    }
                }

                // Skip files in root data path
                if manifest_parent_name == MANIFEST_TARGET_PGDATA {
                    let entry_bytes = entry_name.as_bytes();
                    let skip = if pg_version >= PG_VERSION_12 {
                        entry_bytes == PG_FILE_RECOVERYSIGNAL
                            || entry_bytes == PG_FILE_STANDBYSIGNAL
                    } else {
                        entry_bytes == PG_FILE_RECOVERYCONF || entry_bytes == PG_FILE_RECOVERYDONE
                    };
                    if skip
                        || entry_bytes == PG_FILE_POSTGRESQLAUTOCONFTMP
                        || entry_bytes == PG_FILE_BACKUPLABEL
                        || entry_bytes == PG_FILE_BACKUPLABELOLD
                        || (pg_version >= PG_VERSION_13
                            && (entry_bytes == PG_FILE_BACKUPMANIFEST
                                || entry_bytes == PG_FILE_BACKUPMANIFEST_TMP))
                        || entry_bytes == PG_FILE_POSTMTROPTS
                        || entry_bytes == PG_FILE_POSTMTRPID
                    {
                        continue;
                    }
                }

                // Skip WAL path contents when online
                if online && manifest_parent_name == manifest_wal_name {
                    continue;
                }

                // Skip temp relations in db paths: starts with "t" + digits + "_"
                if db_path {
                    let entry_bytes = entry_name.as_bytes();
                    if entry_bytes.len() > 2
                        && entry_bytes[0] == b't'
                        && entry_bytes[1].is_ascii_digit()
                    {
                        let mut has_underscore = false;
                        for &b in &entry_bytes[2..] {
                            if b == b'_' {
                                has_underscore = true;
                                break;
                            }
                            if !b.is_ascii_digit() {
                                break;
                            }
                        }
                        if has_underscore {
                            continue;
                        }
                    }
                }

                // Add file to manifest
                let mut file = ManifestFile {
                    name: crate_types::String::from_bytes(&manifest_name_bytes),
                    copy: true,
                    delta: false,
                    resume: false,
                    checksum_page: false,
                    checksum_page_error: false,
                    mode: entry_mode,
                    checksum_sha1: None,
                    checksum_repo_sha1: None,
                    checksum_page_error_list: None,
                    user: cu.clone(),
                    group: cg.clone(),
                    reference: None,
                    bundle_id: 0,
                    bundle_offset: 0,
                    block_incr_size: 0,
                    block_incr_checksum_size: BLOCK_INCR_CHECKSUM_SIZE_MIN as u64,
                    block_incr_map_size: 0,
                    size: entry_size,
                    size_original: entry_size,
                    size_repo: entry_size,
                    timestamp: entry_mtime,
                };

                // Zero-length bundled files don't need copying
                if entry_size == 0 && bundle {
                    file.copy = false;
                    file.checksum_sha1 = Some(HASH_TYPE_SHA1_ZERO.to_vec());
                }

                // Block incremental sizing
                if entry_size != 0 && block_incr {
                    if let Some(ref map) = block_incr_map {
                        let bi_size = manifest_build_block_incr_size(
                            map,
                            entry_size,
                            entry_mtime,
                            timestamp_start,
                        );
                        file.block_incr_size = bi_size;
                        if bi_size > 0 {
                            file.block_incr_checksum_size =
                                manifest_build_block_incr_checksum_size(map, bi_size as u64) as u64;
                        }
                    }
                }

                // Page checksum flag
                if db_path && checksum_page {
                    let name_bytes = &manifest_name_bytes;
                    let ends_with_fnmap = name_bytes.len() >= PG_FILE_PGFILENODEMAP.len()
                        && &name_bytes[name_bytes.len() - PG_FILE_PGFILENODEMAP.len()..]
                            == PG_FILE_PGFILENODEMAP;
                    let ends_with_pgver = name_bytes.len() >= PG_FILE_PGVERSION.len()
                        && &name_bytes[name_bytes.len() - PG_FILE_PGVERSION.len()..]
                            == PG_FILE_PGVERSION;
                    if !ends_with_fnmap && !ends_with_pgver {
                        let mut control_path = Vec::new();
                        control_path.extend_from_slice(MANIFEST_TARGET_PGDATA);
                        control_path.push(b'/');
                        control_path.extend_from_slice(PG_PATH_GLOBAL);
                        control_path.push(b'/');
                        control_path.extend_from_slice(PG_FILE_PGCONTROL);
                        if name_bytes != control_path.as_slice() {
                            file.checksum_page = true;
                        }
                    }
                }

                // Compute the source SHA-1 checksum. This is the same hash the copy phase records
                // as `checksum` (SHA-1 of the unmodified file content), so it is deterministic and
                // matches an oracle-written manifest regardless of the compress implementation.
                // Stream it: a relation file can be far larger than the buffer and the walk only
                // needs the digest, not the bytes.
                if entry_size != 0 {
                    let content_path = format!("{}/{}", pg_path, entry_name);
                    if let Ok(digest) = hash_file_sha1(&content_path) {
                        file.checksum_sha1 = Some(digest);
                    }
                }

                manifest.file_add(&file);
            }

            // ── Links ──────────────────────────────────────────────────────
            FileType::Link => {
                let link_dest = entry_link_dest.clone().unwrap_or_default();

                // The link is recorded under the name it has in the data directory, tablespaces
                // included: restore looks up `pg_data/pg_tblspc/<oid>`.
                manifest.link_add(&ManifestLink {
                    name: crate_types::String::from_bytes(&manifest_name_bytes),
                    destination: crate_types::String::from_bytes(link_dest.as_bytes()),
                    user: cu.clone(),
                    group: cg.clone(),
                });

                let mut target = ManifestTarget {
                    name: crate_types::String::from_bytes(&manifest_name_bytes),
                    type_: ManifestTargetType::Link,
                    path: crate_types::String::from_bytes(link_dest.as_bytes()),
                    file: None,
                    tablespace_id: 0,
                    tablespace_name: None,
                };

                // Where the entry the link leads to is found, and its parent in the manifest. A
                // regular link is followed in place, under its own name.
                let mut linked_parent_name = manifest_parent_name.to_vec();
                let mut linked_pg_path = pg_path.to_string();
                let mut linked_name = entry_name.clone();

                // Check if this is a tablespace link (in pg_tblspc)
                let is_tablespace = manifest_parent_name.len()
                    == MANIFEST_TARGET_PGDATA.len() + 1 + MANIFEST_TARGET_PGTBLSPC.len()
                    && manifest_parent_name.ends_with(MANIFEST_TARGET_PGTBLSPC);

                if is_tablespace {
                    // Strip pg_data off the target name so it begins with pg_tblspc instead. This
                    // reflects how the files are stored in the backup directory.
                    let target_name = &manifest_name_bytes[MANIFEST_TARGET_PGDATA.len() + 1..];
                    target.name = crate_types::String::from_bytes(target_name);
                    target.tablespace_id = entry_name.parse().unwrap_or(0);

                    // The name comes from the list, or from the oid when there is none (offline)
                    target.tablespace_name = if let Some(ts_list) = tablespace_list {
                        ts_list
                            .iter()
                            .find(|(id, _)| *id == target.tablespace_id)
                            .map(|(_, name)| name.clone())
                    } else {
                        Some(crate_types::String::from_bytes(
                            format!("ts{entry_name}").as_bytes(),
                        ))
                    };

                    // Add a dummy pg_tblspc path if not present, with the attributes of pg_data. It
                    // is ignored by restore but is part of the manifest format.
                    let tblspc_name = crate_types::String::from_bytes(MANIFEST_TARGET_PGTBLSPC);
                    if manifest.path_find(&tblspc_name).is_none() {
                        let base = manifest
                            .path_find(&crate_types::String::from_bytes(MANIFEST_TARGET_PGDATA))
                            .expect("pg_data is added before the walk")
                            .clone();
                        manifest.path_add(&ManifestPath {
                            name: tblspc_name,
                            ..base
                        });
                    }

                    // The link destination is not where data is stored, since PostgreSQL creates a
                    // subpath per version and catalog, so it is also a dummy path. It takes the
                    // attributes of pg_data/pg_tblspc.
                    let parent = manifest
                        .path_find(&crate_types::String::from_bytes(manifest_parent_name))
                        .expect("a path is added before its contents")
                        .clone();
                    manifest.path_add(&ManifestPath {
                        name: target.name.clone(),
                        ..parent
                    });

                    // Only the subpath of this version is part of the cluster
                    linked_parent_name = target_name.to_vec();
                    linked_pg_path = format!("{pg_path}/{entry_name}");
                    linked_name = std::string::String::from_utf8_lossy(tablespace_id).into_owned();
                }

                let linked = storage
                    .info(
                        &format!("{linked_pg_path}/{linked_name}"),
                        InfoLevel::Detail,
                        true,
                    )
                    .ok()
                    .filter(|info| info.exists);

                // The target of a link to a file is the path of that file and its name
                if linked
                    .as_ref()
                    .is_some_and(|info| info.file_type != FileType::Path)
                {
                    let (path, file) = match link_dest.rsplit_once('/') {
                        Some(("", file)) => ("/", file),
                        Some(split) => split,
                        None => ("", link_dest.as_str()),
                    };
                    target.path = crate_types::String::from_bytes(path.as_bytes());
                    target.file = Some(crate_types::String::from_bytes(file.as_bytes()));
                }
                manifest.target_add(&target);

                // Add what the link leads to, and nothing else from the directory it is found in
                if let Some(linked) = linked {
                    manifest_build_info(
                        manifest,
                        storage,
                        pg_version,
                        online,
                        checksum_page,
                        bundle,
                        block_incr,
                        block_incr_map,
                        &linked_parent_name,
                        &linked_pg_path,
                        vec![manifest_build_entry(linked_name, linked)],
                        db_path,
                        excluded_single,
                        excluded_content,
                        manifest_wal_name,
                        tablespace_id,
                        tablespace_list,
                        timestamp_start,
                    );
                }
            }

            // ── Special files ──────────────────────────────────────────────
            FileType::Special => {
                // Skip special files (warn but carry on)
            }
        }
    }
}

/// Determine if a manifest path is a database path (matches the dbPathExp regex).
fn is_db_path(manifest_name: &[u8], tablespace_id: &[u8]) -> bool {
    // Match: pg_data/global or pg_data/base/[0-9]+ or pg_tblspc/[0-9]+/<version>/[0-9]+
    let pg_data_len = MANIFEST_TARGET_PGDATA.len();
    if manifest_name.len() <= pg_data_len {
        return false;
    }
    // Must start with pg_data or pg_tblspc
    if manifest_name.starts_with(MANIFEST_TARGET_PGDATA) {
        let rest = &manifest_name[pg_data_len..];
        if rest.starts_with(b"/") {
            let rest = &rest[1..];
            if rest == PG_PATH_GLOBAL {
                return true;
            }
            if rest.starts_with(PG_PATH_BASE) {
                let after_base = &rest[PG_PATH_BASE.len()..];
                if after_base.starts_with(b"/")
                    && after_base[1..].iter().all(|c| c.is_ascii_digit())
                {
                    return true;
                }
            }
        }
    }
    if manifest_name.starts_with(MANIFEST_TARGET_PGTBLSPC) {
        let rest = &manifest_name[MANIFEST_TARGET_PGTBLSPC.len()..];
        if rest.len() > 1 && rest[0] == b'/' {
            let parts: Vec<&[u8]> = rest[1..].split(|c| *c == b'/').collect();
            if parts.len() == 3
                && parts[0].iter().all(|c| c.is_ascii_digit())
                && parts[1] == tablespace_id
                && parts[2].iter().all(|c| c.is_ascii_digit())
            {
                return true;
            }
        }
    }
    false
}

/// Calculate block incremental size from the size map.
fn manifest_build_block_incr_size(
    map: &ManifestBlockIncrMap,
    file_size: u64,
    file_mtime: i64,
    timestamp_start: i64,
) -> u64 {
    let mut result: u64 = 0;
    for size_map in &map.size_map {
        if file_size >= size_map.file_size as u64 {
            result = size_map.block_size as u64;
            break;
        }
    }
    if result > 0 {
        let file_age = timestamp_start - file_mtime;
        for age_map in &map.age_map {
            if file_age >= age_map.file_age as i64 {
                result *= age_map.block_multiplier as u64;
                break;
            }
        }
    }
    result
}

/// Calculate block incremental checksum size.
fn manifest_build_block_incr_checksum_size(map: &ManifestBlockIncrMap, block_size: u64) -> u32 {
    let mut result = BLOCK_INCR_CHECKSUM_SIZE_MIN;
    for cs_map in &map.checksum_size_map {
        if block_size >= cs_map.block_size as u64 {
            result = cs_map.checksum_size;
            break;
        }
    }
    result
}

/// C equivalent: manifestNewBuild (manifest.c:77)
pub fn manifest_new_build(
    storage_pg: &dyn Storage,
    pg_version: u32,
    pg_catalog_version: u32,
    format: u32,
    timestamp_start: i64,
    online: bool,
    checksum_page: bool,
    bundle: bool,
    block_incr: bool,
    block_incr_map: Option<&ManifestBlockIncrMap>,
    exclude_list: Option<&[String]>,
    tablespace_list: Option<&Vec<(u32, String)>>,
) -> Manifest {
    assert!(pg_version != 0);

    let mut this = Manifest::new(format);
    this.data.pg_version = pg_version;
    this.data.pg_catalog_version = pg_catalog_version;
    this.data.backup_timestamp_start = timestamp_start;
    this.data.backup_type = BackupType::Full;
    this.data.backup_option_online = online;
    this.data.bundle = bundle;
    this.data.block_incr = block_incr;
    this.data.bundle_raw = block_incr;

    // The option is always present in an upstream manifest, even when false (`manifestNew` sets
    // `backupOptionChecksumPage` unconditionally at `manifest.c:113`), so it must not be dropped.
    this.data.backup_option_checksum_page = Some(Variant::Bool(checksum_page));

    // Get the pg path from storage
    let pg_path = storage_pg.base_path().to_string();

    // Get info for the base PGDATA path
    let base_info = match storage_pg.info(&pg_path, InfoLevel::Detail, true) {
        Ok(info) => info,
        Err(_) => {
            // Create a minimal info
            StorageInfo {
                name: None,
                level: InfoLevel::Detail,
                exists: true,
                file_type: FileType::Path,
                size: 0,
                time_modified: 0,
                version_id: None,
                mode: 0o700,
                user_id: 0,
                group_id: 0,
                user: None,
                group: None,
                link_destination: None,
            }
        }
    };

    // Add the pg_data path entry
    let pg_data_path = ManifestPath {
        name: String::from_bytes(MANIFEST_TARGET_PGDATA),
        mode: base_info.mode,
        user: base_info
            .user
            .clone()
            .map(|u| String::from_bytes(u.as_bytes())),
        group: base_info
            .group
            .clone()
            .map(|g| String::from_bytes(g.as_bytes())),
    };

    // Set file defaults from the base path
    this.file_user_default = base_info
        .user
        .clone()
        .map(|u| String::from_bytes(u.as_bytes()));
    this.file_group_default = base_info
        .group
        .clone()
        .map(|g| String::from_bytes(g.as_bytes()));
    this.file_mode_default = base_info.mode & 0o640; // S_IRUSR | S_IWUSR | S_IRGRP = 0o640

    this.path_add(&pg_data_path);

    // Add the pg_data target
    let pg_data_target = ManifestTarget {
        name: String::from_bytes(MANIFEST_TARGET_PGDATA),
        type_: ManifestTargetType::Path,
        path: String::from_bytes(pg_path.as_bytes()),
        file: None,
        tablespace_id: 0,
        tablespace_name: None,
    };
    this.target_add(&pg_data_target);

    // Build exclusion lists
    let mut excluded_single: Vec<Vec<u8>> = Vec::new();
    let mut excluded_content: Vec<Vec<u8>> = Vec::new();
    if let Some(ex_list) = exclude_list {
        for ex in ex_list {
            let mut ex_bytes = MANIFEST_TARGET_PGDATA.to_vec();
            ex_bytes.push(b'/');
            ex_bytes.extend_from_slice(ex.bytes());
            if ex.bytes().last() == Some(&b'/') {
                // Exclude contents of path
                excluded_content.push(ex_bytes[..ex_bytes.len() - 1].to_vec());
            } else {
                excluded_single.push(ex_bytes);
            }
        }
    }

    // Build WAL manifest name
    let wal_path = pg_wal_path_name();
    let mut manifest_wal_name = MANIFEST_TARGET_PGDATA.to_vec();
    manifest_wal_name.push(b'/');
    manifest_wal_name.extend_from_slice(wal_path);

    // Get tablespace id format string
    let ts_id = pg_tablespace_id_str(pg_version, pg_catalog_version);

    // Walk the pg directory
    manifest_build_info(
        &mut this,
        storage_pg,
        pg_version,
        online,
        checksum_page,
        bundle,
        block_incr,
        block_incr_map,
        MANIFEST_TARGET_PGDATA,
        &pg_path,
        manifest_build_entries(storage_pg, &pg_path),
        false,
        &excluded_single,
        &excluded_content,
        &manifest_wal_name,
        ts_id.bytes(),
        tablespace_list,
        timestamp_start,
    );

    // Sort all lists
    this.file_list
        .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    this.link_list
        .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    this.path_list
        .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));
    this.target_list
        .sort_by(|a, b| a.name.bytes().cmp(b.name.bytes()));

    // Remove unlogged relations (files with _init counterparts)
    let mut file_idx: i32 = 0;
    let mut last_relation_file_id: Vec<u8> = Vec::new();
    let mut last_relation_unlogged = false;

    while (file_idx as usize) < this.file_list.len() {
        let file_name = &this.file_list[file_idx as usize].name;

        // Check if this file looks like a relation in a db path
        if is_db_path_for_relation(file_name.bytes(), ts_id.bytes()) {
            let fname = file_name.bytes();
            // Get the filename (without path) by finding the last /
            if let Some(last_slash) = fname.iter().rposition(|&c| c == b'/') {
                let file_base = &fname[last_slash + 1..];

                // Extract numeric prefix from filename
                let mut relation_id: Vec<u8> = Vec::new();
                let mut name_idx = 0;
                while name_idx < file_base.len() && file_base[name_idx].is_ascii_digit() {
                    relation_id.push(file_base[name_idx]);
                    name_idx += 1;
                }

                if !relation_id.is_empty() {
                    // Check if this is a new relation_id
                    if relation_id != last_relation_file_id {
                        // Build _init filename
                        let dir_part = &fname[..last_slash + 1];
                        let mut init_name: Vec<u8> = dir_part.to_vec();
                        init_name.extend_from_slice(&relation_id);
                        init_name.extend_from_slice(b"_init");

                        // Check if _init file exists
                        let init_name_str = String::from_bytes(&init_name);
                        last_relation_unlogged = this.file_exists(&init_name_str);
                        last_relation_file_id = relation_id;
                    }

                    if last_relation_unlogged {
                        this.file_remove(&file_name.clone());
                        continue;
                    }
                }
            }
        }
        file_idx += 1;
    }

    this
}

/// Check if a manifest path is a database relation path for unlogged relation removal.
fn is_db_path_for_relation(manifest_name: &[u8], tablespace_id: &[u8]) -> bool {
    if !is_db_path(manifest_name, tablespace_id) {
        return false;
    }
    // Must also contain a relation file: after the db path, there should be a numeric filename
    let parts: Vec<&[u8]> = manifest_name.split(|c| *c == b'/').collect();
    if parts.len() < 3 {
        return false;
    }
    // The last component must start with a digit
    matches!(
        parts.last(),
        Some(p) if !p.is_empty() && p[0].is_ascii_digit()
    )
}

/// Chunk size used when hashing a source file during the manifest walk.
const MANIFEST_HASH_BUFFER_SIZE: usize = 1024 * 1024;

/// SHA-1 a file without holding it in memory.
///
/// The manifest walk uses this only to record the source checksum. Reading the whole file worked
/// for small relations but a single multi-megabyte file set the process high-water mark for the
/// rest of the backup, so the read is chunked and the digest is streaming.
fn hash_file_sha1(path: &str) -> Result<Vec<u8>> {
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for read"),
        )
    })?;
    let mut hash = CryptoHash::new(HASH_TYPE_SHA1)?;
    let mut chunk = vec![0u8; MANIFEST_HASH_BUFFER_SIZE];

    loop {
        let read = file.read(&mut chunk).map_err(|error| {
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

/// SHA-1 hash of zero-length data.
const HASH_TYPE_SHA1_ZERO: [u8; 20] = [
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
    0xaf, 0xd8, 0x07, 0x09,
];

/// Enable delta when timestamps or sizes look anomalous relative to the prior manifest.
/// C equivalent: manifestDeltaCheck (manifest.c:352)
fn manifest_delta_check(manifest: &mut Manifest, prior: &Manifest) {
    if let Some(value) = manifest.data.backup_option_delta.as_ref() {
        if var_bool(value) {
            return;
        }
    }

    let mut enable_delta = false;

    for file_idx in 0..manifest.file_total() {
        let file = manifest.file(file_idx as u32);
        let name = file.name.dup();
        let timestamp = file.timestamp;
        let size_original = file.size_original;

        if let Some(prior_file) = prior.file_find(&name) {
            // Timestamp earlier than the prior backup.
            if timestamp < prior_file.timestamp {
                enable_delta = true;
                break;
            }

            // Size changed without a corresponding timestamp change.
            if size_original != prior_file.size_original && timestamp == prior_file.timestamp {
                enable_delta = true;
                break;
            }
        }
    }

    if enable_delta {
        manifest.data.backup_option_delta = Some(Variant::Bool(true));
    }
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

    // Enable delta if/when there are timestamp anomalies
    manifest_delta_check(manifest, prior);

    // Process file references from prior manifest
    let delta = match manifest.data.backup_option_delta.as_ref() {
        Some(value) => var_bool(value),
        None => false,
    };

    for file_idx in 0..manifest.file_total() {
        let file = manifest.file(file_idx as u32);
        let file_clone = file.clone();

        // Only files that will be copied can reference a prior file. Bundled zero-length files
        // have copy disabled at build time and never reference the prior file.
        let prior_file = if file_clone.copy {
            prior.file_find(&file_clone.name)
        } else {
            None
        };

        if prior_file.is_some() {
            let pf = prior_file.unwrap();
            let file_size_equal = file_clone.size == pf.size;
            let file_block_incr_preserve =
                pf.block_incr_map_size > 0 && file_clone.size >= pf.block_incr_size;

            // Perform delta if enabled and file size equal but not zero
            let mut updated = file_clone.clone();
            updated.delta = delta && file_size_equal && file_clone.size != 0;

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

                // Gate block incremental fields: copy from prior only when the prior has a
                // block map. Without a prior map the file would end up stored without block
                // incremental even though it was eligible. When the prior has no map and the
                // file will not be copied, zero the block_incr fields (the build-time values
                // are kept when the file will be copied).  (upstream 1eefc207e82a)
                if pf.block_incr_map_size != 0 {
                    updated.block_incr_size = pf.block_incr_size;
                    updated.block_incr_checksum_size = pf.block_incr_checksum_size;
                    updated.block_incr_map_size = pf.block_incr_map_size;
                } else if !updated.copy {
                    updated.block_incr_size = 0;
                    updated.block_incr_checksum_size = 0;
                }
            }

            manifest.file_update(&updated);
        }
    }
}
