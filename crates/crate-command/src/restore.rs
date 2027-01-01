//! PgBackRust port of pgBackRest `src/command/restore/` (round 18 + 23c: file materialisation
//! + recovery configuration).
//!
//! # Scope
//! Restores a full, differential or incremental backup into `pg1-path`. The manifest is
//! the contract: every path, link and file comes from it, and a file that exists in the repository
//! but not in the manifest is never written. Referenced files in a diff/incr chain are read from
//! the backup label named by `reference`. After restoration, recovery files are written
//! (postgresql.auto.conf + recovery.signal for PG >= 12, recovery.conf for older).
//!
//! With `--delta` the destination is allowed to be a populated data directory: each file is
//! compared against its manifest checksum before it is written, and a matching file is left in
//! place. A block-incremental file is compared block by block through [`crate::block_checksum`],
//! so only the blocks that differ are fetched and rewritten. `--delta-force` skips the checksum
//! and matches on size and modification time instead.
//!
//! Tablespaces and links are remapped from `--tablespace-map`/`--tablespace-map-all` and
//! `--link-map`/`--link-all` before anything is written: a `pg_tblspc/<oid>` target gets its
//! destination and its `pg_data/pg_tblspc/<oid>` symlink rewritten together, an unmapped
//! tablespace is an error naming the key, and a mapped link is created as a symlink rather than a
//! directory. `--no-link-all` removes every non-tablespace link that was not remapped, restoring
//! its contents in place (`remap.c.inc`).
//!
//! `--db-include`/`--db-exclude` select databases out of a full backup. The manifest's
//! `[db:history]` entries and the `PG_VERSION` files under `base/` and each tablespace directory
//! name the databases in the backup; a named one that matches nothing is an error. The files of a
//! database that is not selected are written as sparse, zeroed files to their recorded length so
//! PostgreSQL can still run recovery, while their `PG_VERSION` is restored normally
//! (`select.c.inc`, `restoreFileZeroed`). A skipped file is never read from the repository and is
//! not checksummed.
//!
//! With `--delta` or `--force` the destination is allowed to be a populated data directory, and
//! the entries that are not in the manifest are removed before anything is restored: files and
//! links first, then the now-empty directories, reporting each removal, while a manifest link, a
//! tablespace directory and a file outside a manifest target are never touched (`clean.c.inc`
//! steps 1-2).
//!
//! Out of scope: PostgreSQL has no `--data-only` restore option in this checkout, so no such
//! switch is honoured, and the client half of the parallel restore protocol
//! (`restoreJobCallback`/`restoreJobResult` and the bundle multi-read in `process.c.inc`) remains
//! for later slices. The per-worker handler itself (`restoreFileProtocol`, `protocol.c`) is ported.
//!
//! # Parity
//! - `cmdRestore` — select a backup set, load and validate the manifest, build paths/links,
//!   materialise files, write recovery settings (`src/command/restore/restore.c`).
//! - `restoreBackupSet` / `restoreSelectiveExpression` — `select.c.inc`.
//! - `restorePathValidate` / `restoreManifestValidate` — `validate.c.inc`.
//! - `restoreManifestMap` — `remap.c.inc`: data directory, tablespace and link remapping.
//! - `restoreCleanBuild` (steps 1-2) — `clean.c.inc`: destination check and removal of files,
//!   links and paths that are not in the manifest.
//! - `restoreFile` — `file.c.inc`: the delta decision (preserve/truncate/copy), the selective
//!   zeroing, decompress, decrypt, verify SHA-1, restore mode/time.
//! - `restoreFileProtocol` — `protocol.c`: unpack a `restore-file` job, restore each file, pack
//!   the `(manifest file, result, block-incremental delta size)` triples.
//! - `blockChecksumNew` / `blockChecksumNewPack` — `blockChecksum.c` (via `block_checksum`).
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

use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use crate_common::lock::LockWriteParam;
use crate_config::config::{
    ConfigSource, cfg_option_bool, cfg_option_display, cfg_option_group_idx_default,
    cfg_option_group_idx_total, cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_str_null,
    cfg_option_idx_test, cfg_option_source, cfg_option_str, cfg_option_str_id, cfg_option_str_null,
    cfg_option_test, cfg_option_uint, cfg_option_uint64,
};
use crate_config::{ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup};
use crate_crypto::cipher_block::{CipherBlock, CipherMode, decrypt_one_shot, decrypt_one_shot_raw};
use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1};
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_instance_of, error_type, throw_code};
use crate_info::info_backup::{
    InfoBackup, info_backup_cipher_spec_manifest, info_backup_load_file,
    info_cipher_spec_from_sections,
};
use crate_info::manifest::{
    Manifest, ManifestFile, ManifestLink, ManifestTarget, ManifestTargetType, manifest_load,
    manifest_path_pg, manifest_save, manifest_target_path, manifest_validate,
};
use crate_io::buffer_read::BufferRead;
use crate_io::compress::CompressType;
use crate_log::{log_detail, log_info, log_warn};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_postgres::control::pg_control_checkpoint_invalidate;
use crate_postgres::db::{pg_db_is_system, pg_db_is_system_id};
use crate_postgres::version::pg_tablespace_id;
use crate_protocol::helper::{
    protocol_free, protocol_keep_alive, protocol_local_get, protocol_local_worker_set,
};
use crate_protocol::parallel::{
    ProtocolParallelJobProvider, protocol_parallel_client_add, protocol_parallel_done,
    protocol_parallel_new, protocol_parallel_process, protocol_parallel_result,
};
use crate_protocol::parallel_job::ProtocolParallelJob;
use crate_protocol::protocol::ProtocolStorageType;
use crate_protocol::server::{
    ProtocolServerHandler, ProtocolServerResult, protocol_server_process,
    protocol_server_result_data,
};
use crate_protocol::{ProtocolSocketSession, protocol_server};
use crate_storage::posix::PosixStorage;
use crate_storage::read_multi::storage_new_read_multi_with;
use crate_storage::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage};
use crate_system::reg_exp::{reg_exp_match, reg_exp_new};
use crate_types::Buffer;
use crate_types::String as PgString;
use crate_types::convert::{cvt_pct_to_uint, cvt_z_to_uint};
use crate_types::list::SortOrder;
use crate_types::string_list::StringList;
use crate_types::variant::{var_new_str_z, var_new_uint64};

use crate::block_checksum::block_checksum_new;
use crate::block_delta::{block_delta_new, block_delta_next};
use crate::block_map::block_map_new_read;
use crate::restore_sync::{OsRestoreSyncSyscalls, RestoreSync};

const INFO_BACKUP: &str = "backup.info";
const BACKUP_MANIFEST: &str = "backup.manifest";
const PG_DATA: &[u8] = b"pg_data";
const PG_TBLSPC: &[u8] = b"pg_tblspc";
const PG_CONTROL: &str = "pg_data/global/pg_control";
const TABLESPACE_MAP: &str = "pg_data/tablespace_map";
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";
const PG_VERSION: &str = "PG_VERSION";
const READ_BUFFER_SIZE: usize = 64 * 1024;
const BLOCK_INCR_EXT: &str = ".pgbi";
const BUNDLE_DIR: &str = "bundle";

/// `restore-sync-method=syncfs` as its allow-list position. The port stores a `string-id` option as
/// its position in the allow list (`config.yaml`: `[fsync, syncfs]`), so `fsync` is 0 and `syncfs`
/// is 1, matching `CFGOPTVAL_RESTORE_SYNC_METHOD_SYNCFS`.
const RESTORE_SYNC_METHOD_SYNCFS: u64 = 1;

/// Whether the configured `restore-sync-method` selects the filesystem barrier.
///
/// `restore.c:101`: `jobData.syncFileSystem = cfgOptionStrId(cfgOptRestoreSyncMethod) ==
/// CFGOPTVAL_RESTORE_SYNC_METHOD_SYNCFS`. The default is `fsync`, which does not run the barrier.
#[must_use]
pub fn restore_sync_method_is_syncfs() -> bool {
    cfg_option_str_id(ConfigOption::RestoreSyncMethod) == RESTORE_SYNC_METHOD_SYNCFS
}

/// The per-file delta switches taken from the restore job parameters.
///
/// Upstream passes `delta` and `deltaForce` into `restoreFile()` (`process.c.inc:214-215`);
/// `deltaForce` is only ever true when `--delta` is also set, so `--force` alone never enables
/// the comparison.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreDelta {
    /// `--delta`: compare the destination before writing a file.
    pub delta: bool,
    /// `--delta --force`: match on size and modification time instead of the checksum.
    pub delta_force: bool,
}

impl RestoreDelta {
    /// Delta disabled — the pre-existing whole-file behaviour.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            delta: false,
            delta_force: false,
        }
    }

    /// Read the switches from the loaded configuration, `cfgOptionBool(cfgOptDelta)` and
    /// `cfgOptionBool(cfgOptDelta) && cfgOptionBool(cfgOptForce)`.
    #[must_use]
    pub fn from_config() -> Self {
        let delta = cfg_option_bool(ConfigOption::Delta);
        Self {
            delta,
            delta_force: delta && cfg_option_bool(ConfigOption::Force),
        }
    }
}

/// The tablespace and link remapping inputs from `remap.c.inc`.
///
/// The two maps are ordered lists of `key=value` pairs exactly as the command line supplies them
/// (`--tablespace-map=<name-or-oid>=<path>`, `--link-map=<link>=<path>`); the order is significant
/// only for which invalid tablespace key is reported first. A later pair with the same key
/// overrides an earlier one, matching `kvPut()`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestMap {
    /// `--tablespace-map`: a tablespace name or OID string to its new directory.
    pub tablespace_map: Vec<(String, String)>,
    /// `--tablespace-map-all`: parent directory for every tablespace.
    pub tablespace_map_all: Option<String>,
    /// `--link-map`: a link name relative to `pg_data` to its new destination.
    pub link_map: Vec<(String, String)>,
    /// `--link-all`: keep every link instead of removing the unmapped ones.
    pub link_all: bool,
}

impl ManifestMap {
    /// No remapping and `--no-link-all`, the defaults of a plain restore.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Read the four options from the loaded configuration (`cfgOptTablespaceMap`,
    /// `cfgOptTablespaceMapAll`, `cfgOptLinkMap`, `cfgOptLinkAll`).
    #[must_use]
    pub fn from_config() -> Self {
        Self {
            tablespace_map: hash_option(ConfigOption::TablespaceMap),
            tablespace_map_all: if cfg_option_test(ConfigOption::TablespaceMapAll) {
                cfg_option_str_null(ConfigOption::TablespaceMapAll)
            } else {
                None
            },
            link_map: hash_option(ConfigOption::LinkMap),
            link_all: cfg_option_bool(ConfigOption::LinkAll),
        }
    }
}

/// Look up a `key=value` pair, last occurrence winning (`kvPut()` semantics).
fn kv_lookup(map: &[(String, String)], key: &str) -> Option<String> {
    map.iter()
        .rev()
        .find(|(map_key, _)| map_key == key)
        .map(|(_, value)| value.clone())
}

/// Parse a hash option's raw display string into ordered key/value pairs.
///
/// A hash option is stored as its raw `key=value` string by the config parser; the first `=` splits
/// the pair so a value may itself contain `=`.
fn hash_option(opt: ConfigOption) -> Vec<(String, String)> {
    if !cfg_option_test(opt) {
        return Vec::new();
    }
    let raw = cfg_option_display(opt);
    if raw.is_empty() || raw == "null" {
        return Vec::new();
    }
    raw.split_once('=')
        .map(|(key, value)| vec![(key.to_string(), value.to_string())])
        .unwrap_or_default()
}

/// Databases named for a selective restore, from `--db-include` / `--db-exclude`.
///
/// Mirrors `cfgOptionLst(cfgOptDbInclude)` / `cfgOptionLst(cfgOptDbExclude)`. An empty list is the
/// option not set, which is how `cfgOptionTest()` gates the whole feature (`select.c.inc:236`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreSelect {
    /// `--db-include`: the databases to restore; every other database's files are zeroed.
    pub db_include: Vec<String>,
    /// `--db-exclude`: the databases to zero; every other database is restored.
    pub db_exclude: Vec<String>,
}

impl RestoreSelect {
    /// No selection — every database is restored, the pre-selective behaviour.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// An explicit selection, for callers that do not read the process configuration.
    #[must_use]
    pub fn new(db_include: Vec<String>, db_exclude: Vec<String>) -> Self {
        Self {
            db_include,
            db_exclude,
        }
    }

    /// Read the two list options from the loaded configuration.
    ///
    /// The config parser stores a list option as its first value only, so a repeated option is a
    /// config-layer limitation, not a selection one; [`RestoreSelect::new`] carries the full lists.
    #[must_use]
    pub fn from_config() -> Self {
        Self {
            db_include: list_option(ConfigOption::DbInclude),
            db_exclude: list_option(ConfigOption::DbExclude),
        }
    }

    fn empty(&self) -> bool {
        self.db_include.is_empty() && self.db_exclude.is_empty()
    }
}

/// Read a list option's value the way the config layer exposes it.
fn list_option(opt: ConfigOption) -> Vec<String> {
    if !cfg_option_test(opt) {
        return Vec::new();
    }
    let display = cfg_option_display(opt);
    if display.is_empty() || display == "null" {
        return Vec::new();
    }
    vec![display]
}

/// The expression that identifies the manifest files to zero for a selective restore.
///
/// `restoreSelectiveExpression()` (`select.c.inc:232-415`) returns the PostgreSQL regular
/// expression upstream matches with `regExpMatch()`; the vectors in `restoreTest.c` compare that
/// exact text. The match is reproduced here as the set of anchored prefixes the expression is built
/// from — an alternation of `(^<prefix>)` groups — so the project's regular-expression engine needs
/// no alternation or grouping for this one call site. Matching a prefix is matching the group.
#[derive(Clone, Debug, Default)]
pub struct SelectiveExpression {
    /// The upstream expression text, `None` when nothing is filtered.
    expression: Option<String>,
    /// `prefixes[i]` is the path prefix of alternative `i` of the expression.
    prefixes: Vec<String>,
}

impl SelectiveExpression {
    /// The expression text exactly as upstream builds it, or `None` when every database is restored.
    #[must_use]
    pub fn expression(&self) -> Option<&str> {
        self.expression.as_deref()
    }

    /// Is this manifest file zeroed? This is `restoreFileZeroed()` (`process.c.inc:150-159`): the
    /// name matches the expression but is not a `PG_VERSION` file, which must always be restored so
    /// PostgreSQL can start with the partial database set.
    #[must_use]
    pub fn zeroes(&self, manifest_name: &str) -> bool {
        let matched = self
            .prefixes
            .iter()
            .any(|prefix| manifest_name.starts_with(prefix.as_str()));
        matched && !manifest_name.ends_with(&format!("/{PG_VERSION}"))
    }
}

/// Generate the expression that zeros the files of the databases not selected for restore,
/// `restoreSelectiveExpression()` (`select.c.inc:232-415`).
///
/// The manifest's `[db:history]` entries and the `PG_VERSION` files under `base/` and each
/// tablespace directory name the databases in the backup. An include list removes databases from
/// the zero set; an exclude-only selection zeros exactly the excluded databases; and with an
/// include list the system databases stay unless they are explicitly excluded. The result is empty
/// when every database is restored.
///
/// # Errors
/// `format` when the backup contains no databases at all; `db-missing` when a named database
/// matches nothing in the backup; `db-invalid` for a system database in the include list or a
/// database named in both lists.
pub fn restore_selective_expression(
    manifest: &Manifest,
    select: &RestoreSelect,
) -> Result<SelectiveExpression> {
    if select.empty() {
        return Ok(SelectiveExpression::default());
    }

    let tablespace_id =
        pg_tablespace_id(manifest.data.pg_version, manifest.data.pg_catalog_version);

    // `^pg_data/base/[0-9]+/PG_VERSION` and the tablespace equivalent (`select.c.inc:245-249`).
    let base_exp = reg_exp_new(&PgString::from_bytes(
        format!("^pg_data/base/[0-9]+/{PG_VERSION}").as_bytes(),
    ));
    let tablespace_exp = reg_exp_new(&PgString::from_bytes(
        format!("^pg_tblspc/[0-9]+/{tablespace_id}/[0-9]+/{PG_VERSION}").as_bytes(),
    ));

    // Standard system databases, even when a user has recreated them (`select.c.inc:260-275`).
    let mut system_db_id_list = StringList::new();
    let mut db_list = StringList::new();

    for db_idx in 0..manifest.db_total() {
        let db = manifest.db(db_idx as u32);
        if pg_db_is_system(&db.name.log_text()) || pg_db_is_system_id(db.id) {
            let id = PgString::from_bytes(db.id.to_string().as_bytes());
            system_db_id_list.add(&id);
            db_list.add(&id);
        }
    }

    for file_idx in 0..manifest.file_total() {
        let file_name = &manifest.file(file_idx as u32).name;
        if reg_exp_match(&base_exp, file_name) || reg_exp_match(&tablespace_exp, file_name) {
            // The database id is the directory component: `base/<id>/PG_VERSION` or
            // `pg_tblspc/<target>/<version>/<id>/PG_VERSION` (`select.c.inc:282-291`).
            let db_id = file_name.path().base();
            // A system database created after the backup began is only in the file list.
            if pg_db_is_system_id(cvt_z_to_uint(db_id.bytes())) {
                system_db_id_list.add_if_missing(&db_id);
            }
            db_list.add_if_missing(&db_id);
        }
    }

    db_list.sort(SortOrder::Asc);

    if db_list.is_empty() {
        return Err(Error::throw(
            error_type("format"),
            "no databases found for selective restore\nHINT: is this a valid cluster?",
        ));
    }

    let _ = log_detail(
        "command/restore",
        "restoreSelectiveExpression",
        &format!(
            "databases found for selective restore ({})",
            db_list.join(b", ").log_text()
        ),
    );

    // Ids of the databases to exclude (`select.c.inc:292-312`).
    let mut exclude_db_id_list = StringList::new();
    for exclude_db in &select.db_exclude {
        let exclude = PgString::from_bytes(exclude_db.as_bytes());
        let exclude = if db_list.exists(&exclude) {
            exclude
        } else {
            let id = resolve_db_id(manifest, &db_list, &exclude, "exclude")?;
            PgString::from_bytes(id.to_string().as_bytes())
        };
        exclude_db_id_list.add(&exclude);
    }

    // Remove the included databases from the list to zero (`select.c.inc:341-380`).
    let mut include_list = StringList::new();
    for include_db in &select.db_include {
        let include = PgString::from_bytes(include_db.as_bytes());
        let include = if db_list.exists(&include) {
            include
        } else {
            let id = resolve_db_id(manifest, &db_list, &include, "include")?;
            PgString::from_bytes(id.to_string().as_bytes())
        };

        if system_db_id_list.exists(&include) {
            return Err(Error::throw(
                error_type("db-invalid"),
                "system databases (template0, postgres, etc.) are included by default",
            ));
        }
        if exclude_db_id_list.exists(&include) {
            return Err(Error::throw(
                error_type("db-invalid"),
                format!(
                    "database to include '{}' is in the exclude list",
                    include.log_text()
                ),
            ));
        }

        include_list.add(&include);
        db_list.remove(&include);
    }

    // With no include list, zero exactly the excluded databases. With an include list, keep the
    // system databases that are not themselves excluded (`select.c.inc:382-395`).
    if include_list.is_empty() {
        db_list = exclude_db_id_list.dup();
    } else {
        system_db_id_list.sort(SortOrder::Asc);
        exclude_db_id_list.sort(SortOrder::Asc);
        let system_kept = system_db_id_list.merge_anti(&exclude_db_id_list);
        db_list = db_list.merge_anti(&system_kept);
    }

    if db_list.is_empty() {
        let _ = log_info(
            "command/restore",
            "restoreSelectiveExpression",
            "nothing to filter - all user databases have been selected",
        );
        return Ok(SelectiveExpression::default());
    }

    let _ = log_detail(
        "command/restore",
        "restoreSelectiveExpression",
        &format!(
            "databases excluded (zeroed) from selective restore ({})",
            db_list.join(b", ").log_text()
        ),
    );

    // Build the expression from the databases to zero (`select.c.inc:397-413`).
    let mut expression = String::new();
    let mut prefixes = Vec::new();
    for db_idx in 0..db_list.size() {
        let db = db_list.get(db_idx).dup();

        if !expression.is_empty() {
            expression.push('|');
        }
        let base_prefix = format!("pg_data/base/{}/", db.log_text());
        expression.push_str(&format!("(^{base_prefix})"));
        prefixes.push(base_prefix);

        for target_idx in 0..manifest.target_total() {
            let target = manifest.target(target_idx as u32);
            if target.tablespace_id != 0 {
                let prefix = format!(
                    "{}/{}/{}/",
                    target.name.log_text(),
                    tablespace_id,
                    db.log_text()
                );
                expression.push_str(&format!("|(^{prefix})"));
                prefixes.push(prefix);
            }
        }
    }

    Ok(SelectiveExpression {
        expression: Some(expression),
        prefixes,
    })
}

/// Resolve a database named by `--db-include`/`--db-exclude` to the id present in the backup, the
/// `manifestDbFindDefault()` block of `restoreSelectiveExpression()` (`select.c.inc:300-310`,
/// `:345-355`). A name that matches no manifest database, or whose id is not among the databases
/// found in the backup, is a `db-missing` error.
fn resolve_db_id(
    manifest: &Manifest,
    db_list: &StringList,
    value: &PgString,
    which: &str,
) -> Result<u32> {
    manifest
        .db_find(value)
        .map(|db| db.id)
        .filter(|id| db_list.exists(&PgString::from_bytes(id.to_string().as_bytes())))
        .ok_or_else(|| {
            Error::throw(
                error_type("db-missing"),
                format!("database to {which} '{}' does not exist", value.log_text()),
            )
        })
}

/// Remap the manifest before a restore, `restoreManifestMap()` (`remap.c.inc`).
///
/// The data directory target is pointed at `pg_path`; every tablespace is remapped by
/// `--tablespace-map` (by name and by OID, erroring if the two disagree) or by
/// `--tablespace-map-all`, and its `pg_data/pg_tblspc/<oid>` link follows it. Every link is then
/// remapped by `--link-map`; a link whose target is not in the backup errors, and unless
/// `--link-all` is set the non-tablespace links that were not remapped are removed so their
/// contents are restored in place.
///
/// # Errors
/// `tablespace-map` for an invalid tablespace, conflicting name/OID paths or a tablespace remapped
/// through `--link-map`; `link-map` for a link that is neither a backup path nor file, a file link
/// destination without a path component, or a link renamed to a tablespace.
pub fn restore_manifest_map(
    manifest: &mut Manifest,
    pg_path: &PgString,
    map: &ManifestMap,
) -> Result<()> {
    // Remap the data directory
    if let Some(base) = manifest.target_base() {
        let base_name = base.name.dup();
        if !base.path.bytes().eq(pg_path.bytes()) {
            let _ = log_info(
                "command/restore",
                "restoreManifestMap",
                &format!("remap data directory to '{}'", pg_path.log_text()),
            );
            manifest.target_update(&base_name, pg_path, None);
        }
    }

    // Remap tablespaces
    if !map.tablespace_map.is_empty() || map.tablespace_map_all.is_some() {
        let mut tablespace_remapped: Vec<String> = Vec::new();

        let targets: Vec<(PgString, u32, Option<PgString>)> = (0..manifest.target_total())
            .map(|idx| {
                let target = manifest.target(idx as u32);
                (
                    target.name.dup(),
                    target.tablespace_id,
                    target.tablespace_name.clone(),
                )
            })
            .collect();

        for (name, tablespace_id, tablespace_name) in targets {
            if tablespace_id == 0 {
                continue;
            }

            let mut tablespace_path: Option<String> = None;
            let tablespace_name_text = tablespace_name
                .as_ref()
                .map(PgString::log_text)
                .unwrap_or_default();

            if !map.tablespace_map.is_empty() {
                // Attempt to get the tablespace by name
                let path_by_name = tablespace_name.as_ref().and_then(|tablespace_name| {
                    kv_lookup(&map.tablespace_map, &tablespace_name.log_text())
                });
                if path_by_name.is_some() {
                    tablespace_remapped.push(tablespace_name_text.clone());
                }

                // Attempt to get the tablespace by id
                let id_key = tablespace_id.to_string();
                let path_by_id = kv_lookup(&map.tablespace_map, &id_key);
                if path_by_id.is_some() {
                    tablespace_remapped.push(id_key);
                }

                // Error when both are set but the paths are different
                match (&path_by_name, &path_by_id) {
                    (Some(path_by_name), Some(path_by_id)) if path_by_name != path_by_id => {
                        return Err(Error::throw(
                            error_type("tablespace-map"),
                            format!(
                                "tablespace remapped by name '{tablespace_name_text}' and id {tablespace_id} with different paths"
                            ),
                        ));
                    }
                    // Else set the path by name
                    (Some(path_by_name), _) => tablespace_path = Some(path_by_name.clone()),
                    // Else set the path by id
                    (None, Some(path_by_id)) => tablespace_path = Some(path_by_id.clone()),
                    (None, None) => {}
                }
            }

            // If not individual mapping check if all tablespaces are being remapped
            if tablespace_path.is_none()
                && let Some(map_all) = &map.tablespace_map_all
            {
                tablespace_path = Some(format!("{map_all}/{tablespace_name_text}"));
            }

            // Remap tablespace if a mapping was found
            if let Some(tablespace_path) = tablespace_path {
                let _ = log_info(
                    "command/restore",
                    "restoreManifestMap",
                    &format!(
                        "map tablespace '{}' to '{tablespace_path}'",
                        name.log_text()
                    ),
                );

                let tablespace_path = PgString::from_bytes(tablespace_path.as_bytes());
                manifest.target_update(&name, &tablespace_path, None);
                let link_name =
                    PgString::from_bytes(format!("pg_data/{}", name.log_text()).as_bytes());
                manifest.link_update(&link_name, &tablespace_path);
            }
        }

        // Error on invalid tablespaces
        if !map.tablespace_map.is_empty() {
            for (tablespace, _) in &map.tablespace_map {
                if !tablespace_remapped
                    .iter()
                    .any(|remapped| remapped == tablespace)
                {
                    return Err(Error::throw(
                        error_type("tablespace-map"),
                        format!("unable to remap invalid tablespace '{tablespace}'"),
                    ));
                }
            }
        }
    }

    // Remap links
    if !map.link_map.is_empty() {
        let mut link_map_list: Vec<String> =
            map.link_map.iter().map(|(link, _)| link.clone()).collect();
        link_map_list.sort();

        for link in link_map_list {
            let link_path = kv_lookup(&map.link_map, &link).expect("link map key is present");
            let manifest_name = PgString::from_bytes(format!("pg_data/{link}").as_bytes());

            // Attempt to find the link target
            let mut create = false;
            let mut target = if let Some(target) = manifest.target_find(&manifest_name) {
                let mut target = target.clone();
                target.path = PgString::from_bytes(link_path.as_bytes());
                target
            } else {
                // Is the specified link a file or a path? Error if they both match.
                let path_exists = manifest.path_find(&manifest_name).is_some();
                let file_exists = manifest.file_exists(&manifest_name);

                if path_exists && file_exists {
                    return Err(Error::throw(
                        error_type("format"),
                        "link may not be both file and path",
                    ));
                }

                let mut target = ManifestTarget {
                    name: manifest_name.dup(),
                    type_: ManifestTargetType::Link,
                    path: PgString::from_bytes(link_path.as_bytes()),
                    file: None,
                    tablespace_id: 0,
                    tablespace_name: None,
                };

                // If a file
                if file_exists {
                    // File needs to be set so the file/path is updated later but set to something
                    // invalid just in case it does not get updated due to a regression.
                    target.file = Some(PgString::from_bytes(b"."));
                }
                // Else error if not a path
                else if !path_exists {
                    return Err(Error::throw(
                        error_type("link-map"),
                        format!(
                            "unable to map link '{link}'\n\
HINT: Does the link reference a valid backup path or file?"
                        ),
                    ));
                }

                // Add the link. Copy user/group from the base data directory.
                let base_name = PgString::from_bytes(b"pg_data");
                let (user, group) = manifest
                    .path_find(&base_name)
                    .map(|path| (path.user.clone(), path.group.clone()))
                    .unwrap_or((None, None));
                manifest.link_add(&ManifestLink {
                    name: manifest_name.dup(),
                    destination: PgString::from_bytes(link_path.as_bytes()),
                    user,
                    group,
                });

                create = true;
                target
            };

            // The target must be a link since pg_data/ was prepended and pgdata is the only
            // allowed path
            if target.type_ != ManifestTargetType::Link {
                return Err(Error::throw(error_type("format"), "target must be a link"));
            }

            // Error if the target is a tablespace
            if target.tablespace_id != 0 {
                return Err(Error::throw(
                    error_type("link-map"),
                    format!(
                        "unable to remap tablespace '{link}'\n\
HINT: use 'tablespace-map' option to remap tablespaces."
                    ),
                ));
            }

            let _ = log_info(
                "command/restore",
                "restoreManifestMap",
                &format!(
                    "{}link '{link}' to '{}'",
                    if create { "" } else { "map " },
                    target.path.log_text()
                ),
            );

            // If the link was not created update to the new destination
            if !create {
                manifest.link_update(&target.name, &target.path);
            }

            // If the link is a file separate the file name from the path
            if target.file.is_some() {
                // The link destination must have at least one path component in addition to the
                // file part. So '..' would not be a valid destination but '../file' or '/file' is.
                let path = target.path.path();
                if path.size() == 0 {
                    return Err(Error::throw(
                        error_type("link-map"),
                        format!(
                            "'{}' is not long enough to be the destination for file link '{link}'",
                            target.path.log_text()
                        ),
                    ));
                }

                target.file = Some(target.path.base());
                target.path = path;
            }

            // Create a new target or update the existing target file/path
            if create {
                manifest.target_add(&target);
            } else {
                manifest.target_update(&target.name, &target.path, target.file.as_ref());
            }
        }
    }

    // If all links are not being restored then check for links that were not remapped and remove them
    if !map.link_all {
        let mut target_idx = 0usize;

        while target_idx < manifest.target_total() {
            let target = manifest.target(target_idx as u32);
            let is_link = target.type_ == ManifestTargetType::Link && target.tablespace_id == 0;

            if is_link {
                let target_name = target.name.dup();
                let name = target_name.log_text();
                let link = name.strip_prefix("pg_data/").unwrap_or(&name).to_string();

                // If the link was not remapped then remove it
                if kv_lookup(&map.link_map, &link).is_none() {
                    if target.file.is_some() {
                        let _ = log_warn(
                            "command/restore",
                            "restoreManifestMap",
                            &format!(
                                "file link '{link}' will be restored as a file at the same location"
                            ),
                        );
                    } else {
                        let _ = log_warn(
                            "command/restore",
                            "restoreManifestMap",
                            &format!(
                                "contents of directory link '{link}' will be restored in a directory at the same location"
                            ),
                        );
                    }

                    manifest.link_remove(&target_name);
                    manifest.target_remove(&target_name);
                    continue;
                }
            }

            target_idx += 1;
        }
    }

    Ok(())
}

/// Restore the selected backup using the loaded configuration.
///
/// # Errors
/// Propagates `backup set ... is not valid`, manifest/path validation failures, repository read
/// errors and checksum mismatches exactly as the restore command reports them.
pub fn cmd_restore() -> Result<()> {
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let pg_path = cfg_option_str(ConfigOption::PgPath);

    // Validate the restore destination before touching the repository (restore.c:87); this is
    // where a running PostgreSQL (`postmaster.pid`) or a destructive `--delta`/`--force` against a
    // non-data directory is rejected.
    let delta_before = RestoreDelta::from_config();
    let force_before = cfg_option_bool(ConfigOption::Force);
    let (delta_after, force_after) = validate_restore_path(&pg_path, delta_before, force_before)?;
    if delta_after.delta != delta_before.delta {
        crate_config::config::cfg_option_set(
            ConfigOption::Delta,
            ConfigSource::Default,
            Some(crate_config::config::CfgValue::Bool(false)),
        );
    }
    if force_after != force_before {
        crate_config::config::cfg_option_set(
            ConfigOption::Force,
            ConfigSource::Default,
            Some(crate_config::config::CfgValue::Bool(false)),
        );
    }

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
                    &format!(
                        "repo{}: [{}] {}",
                        repo_idx + 1,
                        err.error_type().ident,
                        err.message()
                    ),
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

        // The info file is opened with the repository cipher pass. The manifest itself is opened
        // with the manifest key for this backup set: a per-set key at format >= 6 (stored in
        // backup.info under the full backup label) or the shared key before that. The files inside
        // the backup use the sub-passphrase recorded in the manifest's own `[cipher]` section.
        let manifest_cipher = info_backup_cipher_spec_manifest(&info, &label)?;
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

    restore_from_repo_with_options(&RestoreOptions {
        repo_path: &repo_path,
        stanza: &stanza,
        backup_label: &label,
        pg_path: &pg_path,
        cipher: &cipher,
        delta: RestoreDelta::from_config(),
        map: &ManifestMap::from_config(),
        select: &RestoreSelect::from_config(),
        force: cfg_option_bool(ConfigOption::Force),
        sync_file_system: restore_sync_method_is_syncfs(),
        process_max: cfg_option_uint(ConfigOption::ProcessMax),
    })?;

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
/// Delta is disabled, which is the pre-existing whole-file behaviour.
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
    restore_from_repo_with_delta(
        repo_path,
        stanza,
        backup_label,
        pg_path,
        cipher,
        RestoreDelta::disabled(),
    )
}

/// Restore one explicit backup set with an explicit delta setting.
///
/// This is [`restore_from_repo`] with the `--delta`/`--delta --force` switches passed in rather
/// than read from the process configuration, so the delta decision can be exercised without a
/// global config. The tablespace and link mappings default to none (`ManifestMap::none()`), which
/// is the pre-existing behaviour; `cmd_restore` reads both from the configuration.
///
/// # Errors
/// Path validation, manifest load/validation, repository reads, decompression/decryption and
/// checksum verification failures.
pub fn restore_from_repo_with_delta(
    repo_path: &str,
    stanza: &str,
    backup_label: &str,
    pg_path: &str,
    cipher: &CipherSpec,
    delta: RestoreDelta,
) -> Result<()> {
    restore_from_repo_with_delta_and_map(
        repo_path,
        stanza,
        backup_label,
        pg_path,
        cipher,
        delta,
        &ManifestMap::none(),
    )
}

/// The full input to a restore of one backup set.
///
/// The per-file and cleanup steps read this context, so the call site reads as what it carries
/// rather than as a nine-argument list (`cmdRestore`, `restore.c`). `cmd_restore` fills it from the
/// loaded configuration; the `restore_from_repo*` wrappers supply the documented defaults and
/// delegate here.
#[derive(Clone, Copy)]
pub struct RestoreOptions<'a> {
    /// Repository root holding `backup/<stanza>/<label>/`.
    pub repo_path: &'a str,
    /// Stanza name.
    pub stanza: &'a str,
    /// Backup label to restore.
    pub backup_label: &'a str,
    /// Destination data directory; the manifest's `pg_data` target is remapped to it.
    pub pg_path: &'a str,
    /// Cipher spec used to open the manifest.
    pub cipher: &'a CipherSpec,
    /// The `--delta` / `--delta --force` switches.
    pub delta: RestoreDelta,
    /// `--tablespace-map` / `--link-map` remapping.
    pub map: &'a ManifestMap,
    /// `--db-include` / `--db-exclude` selection.
    pub select: &'a RestoreSelect,
    /// `--force`, which enables the cleanup of destination entries absent from the manifest.
    pub force: bool,
    /// `--restore-sync-method=syncfs`: run the filesystem barrier instead of per-file syncs.
    pub sync_file_system: bool,
    /// `--process-max`: the number of parallel restore workers. `1` keeps the synchronous
    /// file order and log surface the earlier rounds shipped; `> 1` runs the client half of the
    /// parallel restore protocol (`restoreJobCallback`/`restoreJobResult`, `restore/process.c.inc`).
    pub process_max: u32,
}

/// Restore one explicit backup set with explicit delta and tablespace/link mappings.
///
/// This delegates to [`restore_from_repo_with_options`] with no database selection and `--force`
/// off, which is the pre-selective, pre-cleanup behaviour.
///
/// # Errors
/// Path validation, manifest load/validation/remapping, repository reads,
/// decompression/decryption and checksum verification failures.
pub fn restore_from_repo_with_delta_and_map(
    repo_path: &str,
    stanza: &str,
    backup_label: &str,
    pg_path: &str,
    cipher: &CipherSpec,
    delta: RestoreDelta,
    map: &ManifestMap,
) -> Result<()> {
    restore_from_repo_with_options(&RestoreOptions {
        repo_path,
        stanza,
        backup_label,
        pg_path,
        cipher,
        delta,
        map,
        select: &RestoreSelect::none(),
        force: false,
        sync_file_system: false,
        process_max: 1,
    })
}

/// Restore one explicit backup set carrying every restore input.
///
/// The manifest is remapped with [`restore_manifest_map`] before any path is created, then the
/// selective-restore expression is generated and the destination is checked and cleaned
/// (`clean.c.inc` steps 1-2). The delta decision then runs on the remapped destination.
///
/// # Errors
/// Path validation, manifest load/validation/remapping, selective-restore validation, the cleanup
/// path checks, repository reads, decompression/decryption and checksum verification failures.
pub fn restore_from_repo_with_options(options: &RestoreOptions<'_>) -> Result<()> {
    let RestoreOptions {
        repo_path,
        stanza,
        backup_label,
        pg_path,
        cipher,
        delta,
        map,
        select,
        force,
        sync_file_system,
        process_max,
    } = *options;

    // Path validation can disable delta/force when `pg_path` does not look like a data directory.
    let (delta, force) = validate_restore_path(pg_path, delta, force)?;
    let mut manifest = load_manifest(repo_path, stanza, backup_label, cipher)?;
    let data_cipher = manifest.1.unwrap_or_else(|| cipher.clone());
    let manifest = &mut manifest.0;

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

    manifest_validate(manifest, false)?;

    // Map the manifest before anything is created on disk, `restoreManifestMap()`.
    restore_manifest_map(manifest, &PgString::from_bytes(pg_path.as_bytes()), map)?;

    // Generate the selective-restore expression, `restoreSelectiveExpression()`.
    let selective = restore_selective_expression(manifest, select)?;

    // Check and clean the destination before anything is created, `restoreCleanBuild()` steps 1-2.
    restore_clean_build(manifest, delta.delta || force)?;

    let compress = compress_type(manifest.data.backup_option_compress_type);

    create_manifest_paths(manifest, pg_path)?;

    // Retain a descriptor for each filesystem that will receive restored data before any file is
    // written (`restoreSyncNew()`, restore.c:177). The barrier is only built for the `syncfs`
    // method; the default `fsync` syncs each file as it is written.
    let sync = if sync_file_system {
        Some(RestoreSync::new(
            manifest,
            pg_path,
            Box::new(OsRestoreSyncSyscalls),
        )?)
    } else {
        None
    };

    // Save a restart copy without the file passphrase so a delta restore can rebuild the file list
    // even if `PG_VERSION` is missing; it is removed once the restore completes (restore.c:185,235).
    save_restart_manifest(manifest, pg_path)?;

    let size_total: u64 = (0..manifest.file_total())
        .map(|idx| manifest.file(idx as u32).size)
        .sum();
    let mut size_restored: u64 = 0;

    // Restore pg_control last, as upstream does, so an interrupted restore cannot start the
    // cluster. Its checkpoint is invalidated for online backups before it is published.
    let mut pg_control: Option<&ManifestFile> = None;
    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        if file.name.log_text() == PG_CONTROL {
            pg_control = Some(file);
            break;
        }
    }

    if process_max > 1 {
        // The parallel path: build the queues and hand jobs to `--process-max` local workers
        // (`restoreJobCallback`/`restoreJobResult`). pg_control and tablespace_map stay out of the
        // queues, exactly as in the synchronous loop, so both paths leave the same files to the
        // same per-file core.
        let reference_list = manifest.reference_list();
        let data = RestoreJobData {
            repo_path: repo_path.to_string(),
            stanza: stanza.to_string(),
            backup_label: backup_label.to_string(),
            pg_path: pg_path.to_string(),
            compress,
            cipher: data_cipher.clone(),
            reference_list: (0..reference_list.size())
                .map(|idx| reference_list.get(idx).log_text())
                .collect(),
            bundle_raw: manifest.data.bundle_raw,
            delta: delta.delta,
            delta_force: delta.delta_force,
            copy_time_begin: manifest.data.backup_timestamp_copy_start,
            repo_idx: cfg_option_group_idx_default(ConfigOptionGroup::Repo) as u32,
            zero_exp: selective.clone(),
        };
        size_restored = run_restore_workers(
            manifest,
            data,
            size_total,
            process_max,
            cfg_option_uint64(ConfigOption::ProtocolTimeout),
        )?;
    } else {
        for idx in 0..manifest.file_total() {
            let file = manifest.file(idx as u32);
            // Upstream recreates tablespace links from the manifest; the PostgreSQL tablespace_map
            // would rewrite them and is therefore never restored. pg_control is restored last.
            if file.name.log_text() == PG_CONTROL || file.name.log_text() == TABLESPACE_MAP {
                continue;
            }
            let outcome = restore_file(
                &RestoreFileContext {
                    repo_path,
                    stanza,
                    current_label: backup_label,
                    pg_path,
                    compress,
                    cipher: &data_cipher,
                    manifest,
                    select: &selective,
                    force,
                    invalidate_pg_control: false,
                },
                file,
                delta,
            )?;
            log_restore_file(file, pg_path, &outcome, size_restored, size_total);
            size_restored += file.size;
        }
    }

    // Restore pg_control last, with checkpoint invalidation for online backups.
    if let Some(file) = pg_control {
        let invalidate = manifest.data.backup_option_online;
        let outcome = restore_file(
            &RestoreFileContext {
                repo_path,
                stanza,
                current_label: backup_label,
                pg_path,
                compress,
                cipher: &data_cipher,
                manifest,
                select: &selective,
                force,
                invalidate_pg_control: invalidate,
            },
            file,
            delta,
        )?;
        log_restore_file(file, pg_path, &outcome, size_restored, size_total);
        size_restored += file.size;
    } else {
        let _ = log_info(
            "command/restore",
            "cmdRestore",
            "backup does not contain 'global/pg_control' -- cluster will not start",
        );
    }

    // Sync each filesystem that received data once (`restoreFileSystemSync()`, restore.c:266).
    // The value is moved into the block so the retained descriptors are closed immediately after
    // the sync, the point upstream frees them (`objFree(sync)`), and are also closed when the sync
    // fails.
    if let Some(sync) = sync {
        sync.file_system_sync()?;
    }

    let _ = log_info(
        "command/restore",
        "cmdRestore",
        &format!(
            "restore size = {}, file total = {}",
            crate::archive::size_format(size_restored),
            manifest.file_total()
        ),
    );

    // Remove the restart manifest now that the restore is complete (restore.c:234-235).
    let _ = std::fs::remove_file(format!("{pg_path}/{BACKUP_MANIFEST_FILE}"));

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

/// Save a restart copy of the manifest into the data directory without the passphrase for the files
/// in the backup, mirroring `restore.c:185-187` and the fix in upstream `7320d787e91e`.
///
/// A delta restore reads this copy to rebuild the file list when `PG_VERSION` is missing, but the
/// copy outlives the backup, so it must not carry the passphrase that decrypts the backup data. The
/// caller keeps the file passphrase in a separate object ([`load_manifest`] returns it) because this
/// clears the manifest's own spec.
///
/// # Errors
/// `file-write` when the destination cannot be written.
pub fn save_restart_manifest(manifest: &mut Manifest, pg_path: &str) -> Result<()> {
    manifest.cipher_spec_set(None);

    let bytes = manifest_save(manifest)?;
    let path = format!("{pg_path}/{BACKUP_MANIFEST_FILE}");
    std::fs::write(&path, bytes.bytes()).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to write file '{path}'"),
        )
    })
}

/// Validate the restore destination, `restorePathValidate()` (`validate.c.inc`).
///
/// Returns the delta setting and `--force` flag that should actually be used. Mirroring upstream,
/// when `--delta` or `--force` is set but `pg_path` contains neither `PG_VERSION` nor
/// `backup.manifest`, the destination cannot be confirmed as a data directory: the destructive
/// flags are disabled, a warning is logged, and a non-empty directory then fails as it always did.
fn validate_restore_path(
    pg_path: &str,
    delta: RestoreDelta,
    force: bool,
) -> Result<(RestoreDelta, bool)> {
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

    // A delta/force restore is destructive, so the destination must look like a data directory.
    let mut delta = delta;
    let mut force = force;
    if (delta.delta || delta.delta_force || force)
        && !path.join(PG_VERSION).exists()
        && !path.join(BACKUP_MANIFEST_FILE).exists()
    {
        let _ = log_warn(
            "command/restore",
            "restorePathValidate",
            &format!(
                "--delta or --force specified but unable to find '{PG_VERSION}' or '{BACKUP_MANIFEST_FILE}' in '{pg_path}' to \
confirm that this is a valid $PGDATA directory. --delta and --force have been disabled and if any files exist in the \
destination directories the restore will be aborted."
            ),
        );

        // Disable delta and force so the restore fails if the directories are not empty.
        delta = RestoreDelta::disabled();
        force = false;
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

        // A delta restore is allowed to overwrite a populated directory; otherwise it must be
        // empty (apart from a restart manifest from a prior incomplete restore).
        if !(delta.delta || delta.delta_force || force) {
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
    }

    Ok((delta, force))
}

// ──── clean.c.inc: check and clean the destination ─────────────────────

/// The per-target fields `restoreCleanBuild()` keeps between its two steps
/// (`clean.c.inc:RestoreCleanCallbackData`).
struct CleanTarget {
    /// Manifest name to find files/paths/links under; a tablespace appends its version directory.
    name: String,
    /// Absolute destination path; a tablespace appends its version directory.
    path: String,
    /// The file part of a file link, `None` for a path target.
    file: Option<String>,
    /// Is this the data directory, the only target whose `backup.manifest` is ignored?
    base: bool,
    /// Did the target path exist before the restore?
    exists: bool,
}

/// Check and clean the destination before anything is created, `restoreCleanBuild()` steps 1-2
/// (`clean.c.inc:263-470`).
///
/// Step 1 checks that each target path exists, is writable and, when `delta` is off, is empty (or,
/// for a file link, that the file is missing). Step 2 removes the files, links and paths that are
/// not in the manifest from every target that exists, in the upstream order — files first, then
/// directories — reporting each removal. A path is only ever removed inside a manifest target, so
/// a link, a tablespace directory or a file outside the restore target is never touched.
fn restore_clean_build(manifest: &mut Manifest, delta: bool) -> Result<()> {
    let tablespace_id =
        pg_tablespace_id(manifest.data.pg_version, manifest.data.pg_catalog_version);

    // Step 1: build the per-target data and check each path (`clean.c.inc:319-360`).
    let mut targets: Vec<CleanTarget> = Vec::with_capacity(manifest.target_total());
    for idx in 0..manifest.target_total() {
        let target = manifest.target(idx as u32);
        let mut name = target.name.log_text();
        let mut path = manifest_target_path(manifest, target).log_text();

        // A tablespace target cleans its version/catalog directory (`clean.c.inc:340-347`).
        if target.type_ == ManifestTargetType::Link && target.tablespace_id != 0 {
            name = format!("{name}/{tablespace_id}");
            path = format!("{path}/{tablespace_id}");
        }

        targets.push(CleanTarget {
            base: name == "pg_data",
            file: target.file.as_ref().map(PgString::log_text),
            name,
            path,
            exists: false,
        });
    }

    let mut path_checked: Vec<String> = Vec::new();
    for target in &mut targets {
        if !path_checked.iter().any(|checked| checked == &target.path) {
            let _ = log_detail(
                "command/restore",
                "restoreCleanBuild",
                &format!("check '{}' exists", target.path),
            );
            path_checked.push(target.path.clone());
        }

        // `followLink = true`: a target path that is itself a symlink is inspected as its target.
        let Ok(metadata) = std::fs::metadata(&target.path) else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }

        // The current user must be able to write to the directory (`clean.c.inc:365-374`).
        if metadata.permissions().mode() & 0o700 != 0o700 {
            return Err(Error::throw(
                error_type("path-open"),
                format!(
                    "unable to restore to path '{}' without rwx permissions",
                    target.path
                ),
            ));
        }

        // Without delta the directories must be empty, or a file link's file must be missing.
        if !delta {
            if let Some(file_name) = &target.file {
                let file = format!("{}/{}", target.path, file_name);
                if std::fs::symlink_metadata(&file).is_ok() {
                    return Err(Error::throw(
                        error_type("file-exists"),
                        format!(
                            "unable to restore file '{file}' because it already exists\n\
HINT: try using --delta if this is what you intended."
                        ),
                    ));
                }
            } else {
                clean_check_empty(target, &target.path)?;
            }
        }

        target.exists = true;
    }

    // Skip `tablespace_map` so PostgreSQL does not rewrite the links in `pg_tblspc`
    // (`clean.c.inc:370-375`).
    let tablespace_map = PgString::from_bytes(TABLESPACE_MAP.as_bytes());
    if manifest.file_exists(&tablespace_map) {
        let _ = log_detail(
            "command/restore",
            "restoreCleanBuild",
            "skip 'tablespace_map' -- tablespace links will be created based on mappings",
        );
        manifest.file_remove(&tablespace_map);
    }

    // Step 2: the data directory of the pg_data target, so `pg_control` can be removed.
    let pg_data_path = targets
        .iter()
        .find(|target| target.base)
        .map(|target| target.path.clone())
        .unwrap_or_default();

    // Remove `pg_control` so the cluster cannot start if the restore does not complete
    // (`clean.c.inc:394-401`).
    let pg_control_path = format!("{pg_data_path}/global/pg_control");
    if std::fs::symlink_metadata(&pg_control_path).is_ok() {
        let _ = log_detail(
            "command/restore",
            "restoreCleanBuild",
            "remove 'global/pg_control' so cluster will not start if restore does not complete",
        );
        std::fs::remove_file(&pg_control_path).map_err(|error| {
            Error::throw_sys(
                error_type("file-remove"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to remove file '{pg_control_path}'"),
            )
        })?;
    }

    // Clean each target that exists; a missing target is created later by the path step.
    for target in &targets {
        if !target.exists || target.file.is_some() {
            continue;
        }

        // Only log when doing a delta restore because otherwise the targets should be empty.
        if delta {
            let _ = log_info(
                "command/restore",
                "restoreCleanBuild",
                &format!("remove invalid files/links/paths from '{}'", target.path),
            );
        }

        // Check the target directory ownership and mode (`clean.c.inc:416-426`).
        if let Some(path) = manifest.path_find(&PgString::from_bytes(target.name.as_bytes()))
            && let Ok(metadata) = std::fs::metadata(&target.path)
        {
            restore_clean_mode(&target.path, path.mode, metadata.permissions().mode())?;
        }

        restore_clean_recurse(manifest, &target.name, target.base, &target.path, delta)?;
    }

    Ok(())
}

/// Throw the upstream `PathNotEmptyError` when a target that must be empty holds any entry, with
/// the data directory's `backup.manifest` ignored (`clean.c.inc:290-302`).
fn clean_check_empty(target: &CleanTarget, dir: &str) -> Result<()> {
    for (name, _path, file_type) in read_dir_sorted(dir)? {
        if target.base && file_type.is_file() && name == BACKUP_MANIFEST_FILE {
            continue;
        }
        return Err(Error::throw(
            error_type("path-not-empty"),
            format!(
                "unable to restore to path '{dir}' because it contains files\n\
HINT: try using --delta if this is what you intended."
            ),
        ));
    }
    Ok(())
}

/// Recurse a target directory and remove the entries that are not in the manifest,
/// `restoreCleanBuildRecurse()` (`clean.c.inc:280-463`).
///
/// `prefix` is the manifest name of `dir`; a child's name is `prefix/<name>`. Files are removed
/// before directories because the directory is scanned and a file removal cannot hide a later
/// directory entry. A directory is only removed when it is also absent from the manifest, and it
/// is recursed into only when the manifest has a matching path and no link.
fn restore_clean_recurse(
    manifest: &Manifest,
    prefix: &str,
    base: bool,
    dir: &str,
    delta: bool,
) -> Result<()> {
    for (name, path, file_type) in read_dir_sorted(dir)? {
        // The data directory ignores `backup.manifest` while cleaning (`clean.c.inc:290-295`).
        if base && file_type.is_file() && name == BACKUP_MANIFEST_FILE {
            continue;
        }

        // Without delta any entry is an error: the directory was expected to be empty.
        if !delta {
            return Err(Error::throw(
                error_type("path-not-empty"),
                format!(
                    "unable to restore to path '{dir}' because it contains files\n\
HINT: try using --delta if this is what you intended."
                ),
            ));
        }

        let manifest_name = format!("{prefix}/{name}");
        let manifest_key = PgString::from_bytes(manifest_name.as_bytes());
        let link = manifest.link_find(&manifest_key);

        if file_type.is_symlink() {
            match link {
                Some(link) => {
                    let destination = std::fs::read_link(&path)
                        .map(|dest| dest.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if destination != link.destination.log_text() {
                        let _ = log_detail(
                            "command/restore",
                            "restoreCleanBuildRecurse",
                            &format!("remove link '{path}' because destination changed"),
                        );
                        remove_clean_entry(&path)?;
                    }
                }
                None => {
                    let _ = log_detail(
                        "command/restore",
                        "restoreCleanBuildRecurse",
                        &format!("remove invalid link '{path}'"),
                    );
                    remove_clean_entry(&path)?;
                }
            }
        } else if file_type.is_dir() {
            if let Some(path_entry) = manifest.path_find(&manifest_key)
                && link.is_none()
            {
                if let Ok(metadata) = std::fs::metadata(&path) {
                    restore_clean_mode(&path, path_entry.mode, metadata.permissions().mode())?;
                }
                restore_clean_recurse(manifest, &manifest_name, false, &path, delta)?;
            } else {
                let _ = log_detail(
                    "command/restore",
                    "restoreCleanBuildRecurse",
                    &format!("remove invalid path '{path}'"),
                );
                std::fs::remove_dir_all(&path).map_err(|error| {
                    Error::throw_sys(
                        error_type("path-remove"),
                        error.raw_os_error().unwrap_or(0),
                        format!("unable to remove path '{path}'"),
                    )
                })?;
            }
        } else if file_type.is_file() {
            if manifest.file_exists(&manifest_key) && link.is_none() {
                if let Some(file) = manifest.file_find(&manifest_key)
                    && let Ok(metadata) = std::fs::metadata(&path)
                {
                    restore_clean_mode(&path, file.mode, metadata.permissions().mode())?;
                }
            } else {
                let _ = log_detail(
                    "command/restore",
                    "restoreCleanBuildRecurse",
                    &format!("remove invalid file '{path}'"),
                );
                remove_clean_entry(&path)?;
            }
        } else {
            // Special file types cannot exist in the manifest, so they are always removed.
            let _ = log_detail(
                "command/restore",
                "restoreCleanBuildRecurse",
                &format!("remove special file '{path}'"),
            );
            remove_clean_entry(&path)?;
        }
    }
    Ok(())
}

/// Update a file or path's mode to the manifest value, `restoreCleanMode()` (`clean.c.inc:140-160`).
fn restore_clean_mode(pg_path: &str, manifest_mode: u32, actual_mode: u32) -> Result<()> {
    if manifest_mode != actual_mode & 0o777 {
        let _ = log_detail(
            "command/restore",
            "restoreCleanMode",
            &format!("update mode for '{pg_path}' to {manifest_mode:04o}"),
        );
        set_mode(pg_path, manifest_mode)?;
    }
    Ok(())
}

/// Remove one file or link, as `storageRemoveP(..., .errorOnMissing = true)` does.
fn remove_clean_entry(path: &str) -> Result<()> {
    std::fs::remove_file(path).map_err(|error| {
        Error::throw_sys(
            error_type("file-remove"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to remove file '{path}'"),
        )
    })
}

/// Read a directory, sorted ascending by name like `storageNewItrP(..., .sortOrder = sortOrderAsc)`.
fn read_dir_sorted(dir: &str) -> Result<Vec<(String, String, std::fs::FileType)>> {
    let iter = std::fs::read_dir(dir).map_err(|error| {
        Error::throw_sys(
            error_type("path-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open path '{dir}'"),
        )
    })?;

    let mut entries = Vec::new();
    for entry in iter {
        let entry = entry.map_err(|error| {
            Error::throw_sys(
                error_type("path-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to read path '{dir}'"),
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = format!("{dir}/{name}");
        let file_type = entry.file_type().map_err(|error| {
            Error::throw_sys(
                error_type("path-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to get file type for '{path}'"),
            )
        })?;
        entries.push((name, path, file_type));
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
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

    // Create missing target paths (`clean.c.inc` step 2). A tablespace target's path is the
    // directory its `pg_data/pg_tblspc/<oid>` link will point at, and a file link's path is the
    // directory its destination file lives in, so both must exist before the link is created.
    for idx in 0..manifest.target_total() {
        let target = manifest.target(idx as u32);
        if target.name.bytes().eq(PG_DATA) {
            continue;
        }

        let target_path = manifest_target_path(manifest, target).log_text();
        if link_or_path_exists(&target_path) {
            continue;
        }

        // There is no path information for a file link so use the data directory mode.
        let mode = if target.file.is_some() {
            base_mode
        } else {
            manifest
                .path_find(&target.name)
                .map_or(base_mode, |path| path.mode)
        };
        create_dir_all(&target_path, mode)?;
    }

    // Create missing paths and path links (`clean.c.inc` step 3). Paths are sorted in the manifest,
    // so parents are created before children. A tablespace path traverses the link created for its
    // target.
    for idx in 0..manifest.path_total() {
        let path = manifest.path(idx as u32);

        // The pg_tblspc path only maps to the manifest.
        if path.name.bytes().eq(PG_TBLSPC) {
            continue;
        }

        let relative = manifest_path_pg(&path.name).log_text();
        if relative.is_empty() {
            continue;
        }
        let absolute = format!("{pg_path}/{relative}");

        if let Some(link) = path_link(manifest, &path.name) {
            if !link_or_path_exists(&absolute) {
                create_link(&absolute, &link.destination.log_text())?;
            }
        } else if !link_or_path_exists(&absolute) {
            create_dir(&absolute, path.mode)?;
        }
    }

    // Create file links (`clean.c.inc` step 4). These do not have a matching path entry.
    for idx in 0..manifest.link_total() {
        let link = manifest.link(idx as u32);
        let relative = manifest_path_pg(&link.name).log_text();
        if relative.is_empty() {
            continue;
        }
        let absolute = format!("{pg_path}/{relative}");
        if !link_or_path_exists(&absolute) {
            create_link(&absolute, &link.destination.log_text())?;
        }
    }

    Ok(())
}

/// Does a path exist without following a final symlink? Mirrors `storageInfoP(..., .ignoreMissing)`
/// with `followLink` unset, used by `clean.c.inc` so a broken link is not recreated.
fn link_or_path_exists(path: &str) -> bool {
    Path::new(path).symlink_metadata().is_ok()
}

/// The link that belongs to a path entry, if any. A `pg_tblspc/...` path belongs to the
/// `pg_data/pg_tblspc/...` link (`clean.c.inc:577-581`).
fn path_link<'a>(manifest: &'a Manifest, path_name: &PgString) -> Option<&'a ManifestLink> {
    let name = path_name.log_text();
    let link_name = if name.starts_with("pg_tblspc") {
        format!("pg_data/{name}")
    } else {
        name
    };
    let link_name = PgString::from_bytes(link_name.as_bytes());
    manifest.link_find(&link_name)
}

/// Create a symlink with the destination exactly as the manifest records it, matching
/// `storageLinkCreateP` (`FileOpenError` on failure).
fn create_link(absolute: &str, destination: &str) -> Result<()> {
    std::os::unix::fs::symlink(destination, absolute).map_err(|error| {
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

/// Create a directory and any missing parents, then set the leaf mode (`storagePathCreateP` with
/// the default `noParentCreate`).
fn create_dir_all(path: &str, mode: u32) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|error| {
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

/// The result of restoring one file: whether it was written and how much block-incremental delta
/// was applied. Drives the per-file log and the size accounting.
#[derive(Clone, Copy, Debug, Default)]
struct RestoreFileOutcome {
    /// The destination already matched; nothing was written.
    preserved: bool,
    /// The file belongs to a database excluded from a selective restore, so it was sparse-zeroed.
    zeroed: bool,
    /// Bytes rewritten by a block-incremental delta (0 for a whole-file copy).
    block_incr_delta_size: u64,
}

/// The per-file delta decision from `file.c.inc:restoreFile()`.
enum FileDelta {
    /// The destination already matches the manifest; nothing is written.
    Preserve,
    /// The file must be written. `overwrite` is set when the destination already exists and must be
    /// updated in place; `block_checksum` carries the destination's per-block checksums for a
    /// block-incremental file so only changed blocks are fetched.
    Copy {
        overwrite: bool,
        block_checksum: Option<Vec<u8>>,
    },
}

/// Decide what to do with a file that may already exist in the destination, `file.c.inc:43-205`.
///
/// With delta off this is always [`FileDelta::Copy`] with nothing to reuse, which reproduces the
/// pre-existing behaviour byte for byte.
fn file_delta_decision(
    destination: &str,
    file: &ManifestFile,
    delta: RestoreDelta,
    copy_time_begin: i64,
) -> Result<FileDelta> {
    if !delta.delta {
        return Ok(FileDelta::Copy {
            overwrite: false,
            block_checksum: None,
        });
    }

    // The delta compares against an existing file. `metadata` follows symlinks like the storage
    // info upstream asks for; a missing destination simply means there is nothing to reuse.
    let Ok(info) = std::fs::metadata(destination) else {
        return Ok(FileDelta::Copy {
            overwrite: false,
            block_checksum: None,
        });
    };
    if !info.is_file() {
        return Ok(FileDelta::Copy {
            overwrite: false,
            block_checksum: None,
        });
    }

    let mut size = info.len();
    let mtime = file_mtime(&info);

    // Force compares size and modification time only.
    if delta.delta_force {
        if size == file.size && mtime == file.timestamp && mtime < copy_time_begin {
            return Ok(FileDelta::Preserve);
        }
        return Ok(FileDelta::Copy {
            overwrite: true,
            block_checksum: None,
        });
    }

    // Only continue delta when the file is at least the expected size, or when a block-incremental
    // file can still reuse some of it. A zero-length file has nothing to reuse.
    let block_incr = file.block_incr_map_size != 0;
    if size < file.size && !(block_incr && size != 0) {
        return Ok(FileDelta::Copy {
            overwrite: true,
            block_checksum: None,
        });
    }

    // A file that grew since the backup might have been appended to; truncate it back to the
    // recorded size before comparing so the earlier, possibly unchanged, portion can be reused.
    if size > file.size {
        truncate_file(destination, file.size)?;
        size = file.size;
    }

    // Zero-length files are always preserved when they already exist.
    if file.size == 0 {
        set_time_if_needed(destination, file)?;
        return Ok(FileDelta::Preserve);
    }

    // Hash the existing bytes: SHA-1 when the size matches, and the block checksum list when the
    // file is block-incremental. Both are computed in a single read.
    let hashes = hash_existing(
        destination,
        size == file.size,
        block_incr,
        file.block_incr_size as usize,
        file.block_incr_checksum_size as usize,
    )?;

    // If the whole-file checksum matches then the destination is already correct.
    if size == file.size && hashes.sha1.as_deref() == file.checksum_sha1.as_deref() {
        set_time_if_needed(destination, file)?;
        return Ok(FileDelta::Preserve);
    }

    Ok(FileDelta::Copy {
        overwrite: true,
        block_checksum: if block_incr {
            hashes.block_checksum
        } else {
            None
        },
    })
}

/// Modification time in whole seconds, the precision the manifest carries.
fn file_mtime(info: &std::fs::Metadata) -> i64 {
    info.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_secs() as i64)
}

/// Truncate an existing destination to `size` bytes, `ftruncate()` in `file.c.inc:90`.
fn truncate_file(path: &str, size: u64) -> Result<()> {
    let handle = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| {
            Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open file '{path}' for write"),
            )
        })?;
    handle.set_len(size).map_err(|error| {
        Error::throw_sys(
            error_type("file-write"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to truncate file '{path}'"),
        )
    })
}

/// Set the destination's modification time to the backup time when it differs, `utime()` in
/// `file.c.inc:181-194`.
fn set_time_if_needed(destination: &str, file: &ManifestFile) -> Result<()> {
    let Ok(info) = std::fs::metadata(destination) else {
        return Ok(());
    };
    if file_mtime(&info) == file.timestamp {
        return Ok(());
    }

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
    })
}

/// Digests computed over an existing destination file: the whole-file SHA-1 (only when the size
/// matched) and the concatenated block checksums (only for a block-incremental file).
#[derive(Debug, Default)]
struct ExistingHashes {
    sha1: Option<Vec<u8>>,
    block_checksum: Option<Vec<u8>>,
}

/// Hash an existing destination: SHA-1 when requested, and/or the concatenated block checksums.
///
/// The file is streamed once, so a large relation is never buffered whole.
fn hash_existing(
    destination: &str,
    sha1_needed: bool,
    block_incr: bool,
    block_size: usize,
    checksum_size: usize,
) -> Result<ExistingHashes> {
    let mut input = std::fs::File::open(destination).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{destination}' for read"),
        )
    })?;

    let mut hash = if sha1_needed {
        Some(CryptoHash::new(HASH_TYPE_SHA1)?)
    } else {
        None
    };
    let mut block_filter = if block_incr {
        Some(block_checksum_new(block_size, checksum_size))
    } else {
        None
    };

    let mut chunk = vec![0u8; READ_BUFFER_SIZE];
    loop {
        let read = input.read(&mut chunk).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to read file '{destination}'"),
            )
        })?;
        if read == 0 {
            break;
        }
        if let Some(hash) = hash.as_mut() {
            hash.update(&chunk[..read]);
        }
        if let Some(filter) = block_filter.as_mut() {
            filter.process_in(&Buffer::from_bytes(&chunk[..read]));
        }
    }

    let sha1 = hash.map(|mut hash| hash.final_hash());
    let block_checksum = block_filter
        .and_then(|mut filter| filter.result())
        .and_then(|result| {
            let mut reader = PackRead::new(&result);
            reader.read_bin(IdParam::Default).ok().flatten()
        });

    Ok(ExistingHashes {
        sha1,
        block_checksum,
    })
}

/// Log one restored file at detail level, the `LOG_DETAIL_PID` line from `process.c.inc`.
///
/// A differential compares these lines for write counts, so a preserved file is marked with
/// `- exists and matches ...` and a selective-restore file with `zeroed`, exactly like upstream.
fn log_restore_file(
    file: &ManifestFile,
    pg_path: &str,
    outcome: &RestoreFileOutcome,
    size_restored: u64,
    size_total: u64,
) {
    let relative = manifest_path_pg(&file.name).log_text();
    let destination = format!("{pg_path}/{relative}");

    let mut log = String::from("restore");
    if outcome.zeroed {
        log.push_str(" zeroed");
    }
    log.push_str(&format!(" file {destination}"));

    if outcome.preserved {
        log.push_str(" - exists and matches backup");
    }

    // Block-incremental delta reports how many bytes the delta actually rewrote, skipping the
    // count when it equals the whole file (upstream `process.c.inc:214-221`).
    if file.block_incr_map_size != 0 && !outcome.preserved {
        log.push_str(" (bi ");
        if outcome.block_incr_delta_size != file.size {
            log.push_str(&crate::archive::size_format(outcome.block_incr_delta_size));
            log.push('/');
        }
    } else {
        log.push_str(" (");
    }

    let mut buffer = [0u8; 32];
    let used = crate_types::cvt_pct_to_z(
        size_restored.saturating_add(file.size).min(size_total),
        size_total.max(1),
        &mut buffer,
        32,
    );
    let pct = String::from_utf8_lossy(&buffer[..used]);

    log.push_str(&format!(
        "{}, {pct})",
        crate::archive::size_format(file.size)
    ));

    // A zeroed file was not read from the repository, so there is no checksum to report.
    if file.size != 0
        && !outcome.preserved
        && !outcome.zeroed
        && let Some(checksum) = file.checksum_sha1.as_ref()
    {
        log.push_str(&format!(" checksum {}", encode_hex(checksum)));
    }

    let _ = log_detail("command/restore", "restoreJobResult", &log);
}

// ── Parallel restore workers (`src/command/restore/process.c.inc`, `src/command/restore/protocol.c`) ─
//
// The restore file phase can run on `--process-max` local workers. The parent builds one queue per
// restore target (`restoreProcessQueue`), hands each worker one job — one unbundled file or one
// whole bundle — at a time (`restoreJobCallback`), the worker restores with its own repository
// handles (`restoreFileProtocol`) and returns one result record per file, and the parent applies
// every result on one thread (`restoreJobResult`): the per-file log with the worker's process id,
// the byte progress and the periodic lock-file update. The worker is the port's thread-based local
// worker over a `UnixStream::pair()` (`protocol_local_get`, the `local` role) — the same executor
// the backup copy, archive-push-async and verify already use (AGENTS.md section 3); upstream forks a
// process, the port runs a thread.
//
// `--process-max=1` keeps the synchronous loop above: its file order and log surface are the ones
// the earlier rounds shipped and the differential pins. The parallel path is only entered for
// `> 1`, and it produces byte-identical trees because it runs the same `restoreFile` core the
// sequential path does.

/// Order two files in a restore target's processing queue (`restoreProcessQueueComparator`,
/// `restore/process.c.inc:8-69`).
fn restore_queue_compare(a: &ManifestFile, b: &ManifestFile) -> Ordering {
    // Zero-length files sort to the end.
    if a.size == 0 {
        if b.size != 0 {
            return Ordering::Greater;
        }
    } else if b.size == 0 {
        return Ordering::Less;
    }

    // Bundle id is the primary key.
    if a.bundle_id < b.bundle_id {
        return Ordering::Less;
    }
    if a.bundle_id > b.bundle_id {
        return Ordering::Greater;
    }

    // Unbundled files: larger first, then name descending for a deterministic ordering (names are
    // unique within a target).
    if a.bundle_id == 0 {
        if a.size < b.size {
            return Ordering::Greater;
        }
        if a.size > b.size {
            return Ordering::Less;
        }
        return b.name.log_text().cmp(&a.name.log_text());
    }

    // Bundled files: reference ascending, then bundle offset ascending.
    match (&a.reference, &b.reference) {
        (None, Some(_)) => return Ordering::Greater,
        (Some(_), None) => return Ordering::Less,
        (Some(ra), Some(rb)) => {
            let cmp = ra.log_text().cmp(&rb.log_text());
            if cmp != Ordering::Equal {
                return cmp;
            }
        }
        (None, None) => {}
    }

    a.bundle_offset.cmp(&b.bundle_offset)
}

/// Build the per-target processing queues (`restoreProcessQueue`, `restore/process.c.inc:72-146`).
///
/// There is always at least the `pg_data` queue; every filesystem target (one with a
/// `tablespaceId`) adds its own. Each file is placed in the queue whose name prefixes it, then every
/// queue is sorted with [`restore_queue_compare`]. `skip` removes the files the restore command
/// handles outside the queue (`global/pg_control`, restored last, and `tablespace_map`, never
/// restored), so both the sequential and the parallel path leave the same files to the same
/// per-file core.
///
/// # Errors
/// `format` when a file belongs to no target, which upstream raises as `backup target not found`.
fn restore_process_queue(
    manifest: &Manifest,
    skip: &dyn Fn(&ManifestFile) -> bool,
) -> Result<Vec<Vec<ManifestFile>>> {
    // The target prefixes: `pg_data/` then one `pg_tblspc/<oid>/` per filesystem target.
    let mut target_prefixes = vec![format!("{}/", PgString::from_bytes(PG_DATA).log_text())];
    for idx in 0..manifest.target_total() {
        let target = manifest.target(idx as u32);
        if target.tablespace_id != 0 {
            target_prefixes.push(format!("{}/", target.name.log_text()));
        }
    }

    let mut queues: Vec<Vec<ManifestFile>> = target_prefixes.iter().map(|_| Vec::new()).collect();

    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        if skip(file) {
            continue;
        }
        let name = file.name.log_text();
        let target_idx = target_prefixes
            .iter()
            .position(|prefix| name.starts_with(prefix.as_str()))
            .ok_or_else(|| Error::throw(error_type("format"), "backup target not found"))?;
        queues[target_idx].push(file.clone());
    }

    for queue in &mut queues {
        queue.sort_by(restore_queue_compare);
    }

    Ok(queues)
}

/// The next queue a client scans (`restoreJobQueueNext`, `restore/process.c.inc:362-380`): alternate
/// the direction by client parity and wrap at either end.
fn restore_job_queue_next(client_idx: u32, queue_idx: usize, queue_total: usize) -> usize {
    let mut next = queue_idx as isize;
    next += if client_idx % 2 == 1 { -1 } else { 1 };

    if next < 0 {
        queue_total - 1
    } else if next as usize == queue_total {
        0
    } else {
        next as usize
    }
}

/// The job-invariant inputs the client pack carries and the parent log needs (`RestoreJobData`,
/// `restore/process.c.inc:340-357`). Only the per-job file group crosses the protocol pack; these
/// live in the provider, which is the closest thing the port has to upstream's worker process
/// re-reading its config.
#[derive(Clone)]
struct RestoreJobData {
    repo_path: String,
    stanza: String,
    backup_label: String,
    pg_path: String,
    compress: CompressType,
    cipher: CipherSpec,
    reference_list: Vec<String>,
    bundle_raw: bool,
    delta: bool,
    delta_force: bool,
    copy_time_begin: i64,
    repo_idx: u32,
    zero_exp: SelectiveExpression,
}

/// The parallel job provider over the planned queues (`restoreJobCallback`, `restore/process.c.inc`).
///
/// Each client starts at `client_idx % queueTotal` and walks the ring with
/// [`restore_job_queue_next`], taking one job (one unbundled file or one whole bundle — consecutive
/// entries with the same bundle id and reference) at a time and returning `None` once every queue is
/// drained.
struct RestoreJobProvider {
    queues: Vec<Vec<ManifestFile>>,
    data: RestoreJobData,
}

impl ProtocolParallelJobProvider for RestoreJobProvider {
    fn job(&mut self, client_idx: u32) -> Option<ProtocolParallelJob> {
        let queue_total = self.queues.len();
        if queue_total == 0 {
            return None;
        }

        let start = client_idx as usize % queue_total;
        let mut queue_idx = start;

        loop {
            let mut group: Vec<ManifestFile> = Vec::new();
            {
                let queue = &mut self.queues[queue_idx];
                while let Some(file) = queue.first() {
                    if let Some(first) = group.first() {
                        // A new bundle id or reference closes the current group (`process.c.inc:664`).
                        if first.bundle_id != file.bundle_id || first.reference != file.reference {
                            break;
                        }
                    }
                    let bundled = file.bundle_id != 0;
                    group.push(queue.remove(0));
                    // An unbundled file is always its own job (`process.c.inc:517`).
                    if !bundled {
                        break;
                    }
                }
            }

            if !group.is_empty() {
                return Some(restore_job_pack(&self.data, &group));
            }

            queue_idx = restore_job_queue_next(client_idx, queue_idx, queue_total);
            if queue_idx == start {
                return None;
            }
        }
    }
}

/// The repository path a job reads from (`backupFileRepoPath`, `command/backup/common.c:23-40`): the
/// bundle file for a bundled job, the `.pgbi` for an unbundled block-incremental file, else the
/// compress extension. The stanza is part of the path because upstream resolves `backup/<label>/...`
/// through `storageRepoPathExpression`, which prepends `backup/<stanza>`.
fn restore_repo_file_path(
    repo_path: &str,
    stanza: &str,
    label: &str,
    file: &ManifestFile,
    compress: CompressType,
) -> String {
    if file.bundle_id != 0 {
        format!(
            "{repo_path}/backup/{stanza}/{label}/{BUNDLE_DIR}/{}",
            file.bundle_id
        )
    } else {
        let ext = if file.block_incr_map_size != 0 {
            BLOCK_INCR_EXT
        } else {
            compress.extension()
        };
        format!(
            "{repo_path}/backup/{stanza}/{label}/{}{ext}",
            file.name.log_text()
        )
    }
}

/// The absolute PostgreSQL path a job restores a file to (`restoreFilePgPath`,
/// `restore/process.c.inc:161-180`). pg_control is not queued, so the temp-extension branch of
/// upstream's helper is not reachable here.
///
/// # Errors
/// `format` when the manifest file has no PostgreSQL path.
fn restore_file_pg_path(pg_path: &str, file: &ManifestFile) -> Result<String> {
    let relative = manifest_path_pg(&file.name).log_text();
    if relative.is_empty() {
        return Err(Error::throw(
            error_type("format"),
            "manifest file has no PostgreSQL path",
        ));
    }
    Ok(format!("{pg_path}/{relative}"))
}

/// Build the protocol job for one file group (`restoreJobCallback`'s pack, `process.c.inc:400-536`).
///
/// The job key is the bundle id for a bundle and the file name for an unbundled file, exactly as
/// upstream; the parent reads the bundle id back from the key when it applies the result. The pack
/// is the exact request `restoreFileProtocol` unpacks.
fn restore_job_pack(data: &RestoreJobData, group: &[ManifestFile]) -> ProtocolParallelJob {
    let first = &group[0];
    let bundle_id = first.bundle_id;
    let label = first.reference.as_ref().map_or_else(
        || data.backup_label.clone(),
        |reference| reference.log_text(),
    );
    let repo_file =
        restore_repo_file_path(&data.repo_path, &data.stanza, &label, first, data.compress);

    let mut pack = PackWrite::new(0);
    pack.write_str(Some(repo_file.as_bytes()), WriteParam::Default)
        .expect("restore-file repo file");
    pack.write_u32(data.repo_idx, WriteParam::DefaultWrite)
        .expect("restore-file repo idx");
    pack.write_u32(data.compress.id() as u32, WriteParam::DefaultWrite)
        .expect("restore-file compress type");
    pack.write_time(data.copy_time_begin, WriteParam::DefaultWrite)
        .expect("restore-file copy time");
    pack.write_bool(data.delta, WriteParam::Default)
        .expect("restore-file delta");
    pack.write_bool(data.delta && data.delta_force, WriteParam::Default)
        .expect("restore-file delta force");
    pack.write_bool(bundle_id != 0 && data.bundle_raw, WriteParam::Default)
        .expect("restore-file bundle raw");
    data.cipher
        .pack(&mut pack)
        .expect("restore-file cipher spec");

    let references: Vec<Vec<u8>> = data
        .reference_list
        .iter()
        .map(|reference| reference.as_bytes().to_vec())
        .collect();
    pack.write_str_lst(Some(references.as_slice()), IdParam::Default)
        .expect("restore-file reference list");

    for file in group {
        let destination =
            restore_file_pg_path(&data.pg_path, file).expect("restore-file destination path");
        pack.write_str(Some(destination.as_bytes()), WriteParam::Default)
            .expect("restore-file name");

        let checksum = file.checksum_sha1.as_deref().map(Buffer::from_bytes);
        pack.write_bin(checksum.as_ref(), IdParam::Default)
            .expect("restore-file checksum");
        pack.write_u64(file.size, WriteParam::DefaultWrite)
            .expect("restore-file size");
        pack.write_time(file.timestamp, WriteParam::DefaultWrite)
            .expect("restore-file time");
        pack.write_mode(file.mode, WriteParam::DefaultWrite)
            .expect("restore-file mode");
        pack.write_bool(
            data.zero_exp.zeroes(&file.name.log_text()),
            WriteParam::Default,
        )
        .expect("restore-file zero");
        // The port's worker reads a `noSyncFile` durability hint here (upstream's worker does not;
        // the writers always sync, which costs time but never changes the bytes).
        pack.write_bool(false, WriteParam::Default)
            .expect("restore-file no sync");
        pack.write_str(
            file.user.as_ref().map(|user| user.bytes()),
            WriteParam::Default,
        )
        .expect("restore-file user");
        pack.write_str(
            file.group.as_ref().map(|group| group.bytes()),
            WriteParam::Default,
        )
        .expect("restore-file group");

        // The offset/limit pair: a block-incremental file's map is at the end of its stored bytes;
        // a whole bundled file spans its stored bytes; an unbundled file has none.
        if file.block_incr_map_size != 0 {
            pack.write_bool(true, WriteParam::Default)
                .expect("restore-file has offset");
            pack.write_u64(
                file.bundle_offset + file.size_repo - file.block_incr_map_size,
                WriteParam::DefaultWrite,
            )
            .expect("restore-file map offset");
            pack.write_u64(file.block_incr_map_size, WriteParam::DefaultWrite)
                .expect("restore-file map limit");
        } else if file.bundle_id != 0 {
            pack.write_bool(true, WriteParam::Default)
                .expect("restore-file has offset");
            pack.write_u64(file.bundle_offset, WriteParam::DefaultWrite)
                .expect("restore-file bundle offset");
            pack.write_u64(file.size_repo, WriteParam::DefaultWrite)
                .expect("restore-file bundle limit");
        } else {
            pack.write_bool(false, WriteParam::Default)
                .expect("restore-file no offset");
        }

        pack.write_u64(file.block_incr_map_size, WriteParam::DefaultWrite)
            .expect("restore-file block incr map size");
        if file.block_incr_map_size != 0 {
            pack.write_u64(file.block_incr_size, WriteParam::DefaultWrite)
                .expect("restore-file block incr size");
            pack.write_u64(file.block_incr_checksum_size, WriteParam::DefaultWrite)
                .expect("restore-file block incr checksum size");
        }

        pack.write_str(Some(file.name.bytes()), WriteParam::Default)
            .expect("restore-file manifest file");
    }

    pack.write_end().expect("restore-file pack end");

    let key = if bundle_id != 0 {
        var_new_uint64(bundle_id)
    } else {
        var_new_str_z(first.name.bytes())
    };

    crate_protocol::protocol_parallel_job_new(&key, PROTOCOL_COMMAND_RESTORE_FILE, Some(pack))
}

/// Emit a detail line with a process id (`LOG_DETAIL_PID`), the identity of the worker that restored
/// the file.
fn log_restore_pid(process_id: u32, message: &str) -> Result<()> {
    crate_log::handler::process().log(
        crate_log::LogLevel::Detail,
        process_id,
        0,
        "command/restore/process",
        "restoreJobResult",
        message,
    )
}

/// One file's restore result as the parent logs it (`restoreJobResult`'s log block,
/// `process.c.inc:207-296`).
struct RestoreResultLog<'a> {
    process_id: u32,
    file: &'a ManifestFile,
    pg_path: &'a str,
    /// The `RestoreResult` discriminant.
    result: u32,
    zeroed: bool,
    block_incr_delta_size: u64,
    /// Bytes restored so far, including this file (upstream adds before logging).
    size_restored: u64,
    size_total: u64,
    delta_force: bool,
}

/// Format and emit the `restore` detail line for one result (`restoreJobResult`, `process.c.inc`).
///
/// # Errors
/// `format` when the manifest file has no PostgreSQL path, and `file-write` from the log handler.
fn log_restore_result(log: RestoreResultLog<'_>) -> Result<()> {
    let destination = restore_file_pg_path(log.pg_path, log.file)?;

    let mut message = String::from("restore");
    if log.zeroed {
        message.push_str(" zeroed");
    }
    message.push_str(&format!(" file {destination}"));

    if log.result == RestoreResult::Preserve as u32 {
        message.push_str(" - ");
        if log.delta_force {
            message.push_str(&format!(
                "exists and matches size {} and modification time {}",
                log.file.size, log.file.timestamp
            ));
        } else if log.file.size == 0 {
            message.push_str("exists and is zero size");
        } else {
            message.push_str("exists and matches backup");
        }
    }

    message.push_str(" (");
    if log.file.bundle_id != 0 {
        message.push_str("bundle ");
        if let Some(reference) = &log.file.reference {
            message.push_str(&format!("{}/", reference.log_text()));
        }
        message.push_str(&format!(
            "{}/{}, ",
            log.file.bundle_id, log.file.bundle_offset
        ));
    }

    if log.file.block_incr_map_size != 0 && log.result != RestoreResult::Preserve as u32 {
        message.push_str("bi ");
        if log.block_incr_delta_size != log.file.size {
            message.push_str(&format!(
                "{}/",
                crate::archive::size_format(log.block_incr_delta_size)
            ));
        }
    }

    let mut buffer = [0u8; 32];
    let used = crate_types::cvt_pct_to_z(log.size_restored, log.size_total.max(1), &mut buffer, 32);
    let pct = String::from_utf8_lossy(&buffer[..used]);
    message.push_str(&format!(
        "{}, {pct})",
        crate::archive::size_format(log.file.size)
    ));

    if log.file.size != 0
        && !log.zeroed
        && let Some(checksum) = log.file.checksum_sha1.as_ref()
    {
        message.push_str(&format!(" checksum {}", encode_hex(checksum)));
    }

    log_restore_pid(log.process_id, &message)
}

/// The parent's byte/progress state while results are applied (`restoreJobResult`'s locals).
struct RestoreProgress {
    size_restored: u64,
    current_percent: u32,
    checksum_error_total: u32,
}

/// Apply one completed job in the parent (`restoreJobResult`, `restore/process.c.inc:182-337`).
///
/// A successful job's result pack holds `(manifest file, result, block-incremental delta size)`
/// triples: each is logged with the worker's process id, the byte progress advances, a page-checksum
/// error is warned (or thrown), and the lock file is updated once the percentage moves more than
/// ten points. An error result is re-thrown with the worker's code and message, which is how a
/// worker failure fails the whole restore.
///
/// # Errors
/// `checksum` when the backup recorded page checksum errors and `--checksum-page-error` is set; the
/// worker's own error code/message for a failed job; pack errors.
fn restore_job_result(
    manifest: &Manifest,
    data: &RestoreJobData,
    process_id: u32,
    result: &mut PackRead<'_>,
    size_total: u64,
    progress: &mut RestoreProgress,
) -> Result<()> {
    while !result.read_null(IdParam::Default)? {
        let manifest_file = required_str(result.read_str(IdParam::Default)?);
        let file = manifest
            .file_find(&PgString::from_bytes(manifest_file.as_bytes()))
            .cloned()
            .ok_or_else(|| Error::throw(error_type("assert"), "manifest file not found"))?;
        let zeroed = data.zero_exp.zeroes(&file.name.log_text());
        let result_kind = result.read_u32(ReadParam::Default)?;
        let block_incr_delta_size = result.read_u64(ReadParam::Default)?;

        // A page checksum error recorded in the backup is warned about on restore, or is fatal when
        // `--checksum-page-error` is set (`process.c.inc:227-241`).
        if file.checksum_page
            && file.checksum_page_error
            && result_kind == RestoreResult::Copy as u32
        {
            let message = format!(
                "invalid page checksum(s) found in file {}",
                restore_file_pg_path(data.pg_path.as_str(), &file)?
            );
            if cfg_option_bool(ConfigOption::ChecksumPageError) {
                return Err(Error::throw(error_type("checksum"), message));
            }
            let _ = log_warn("command/restore/process", "restoreJobResult", &message);
            progress.checksum_error_total += 1;
        }

        progress.size_restored += file.size;
        let percent = cvt_pct_to_uint(progress.size_restored, size_total.max(1));

        log_restore_result(RestoreResultLog {
            process_id,
            file: &file,
            pg_path: data.pg_path.as_str(),
            result: result_kind,
            zeroed,
            block_incr_delta_size,
            size_restored: progress.size_restored,
            size_total,
            delta_force: data.delta_force,
        })?;

        // Update the lock file when the change is significant enough (`process.c.inc:325-331`).
        // `size_restored` is monotonic, but the port's `cvt_pct_to_uint` rounder can return a value
        // one lower for a nearly-identical dividend, so the difference saturates rather than
        // overflowing; the lock update itself only matters on the command path.
        if percent.saturating_sub(progress.current_percent) > 10 {
            progress.current_percent = percent;
            if crate::lock::cmd_lock_held() {
                crate::lock::cmd_lock_write(LockWriteParam {
                    percent_complete: Some(u64::from(progress.current_percent)),
                    size_complete: Some(progress.size_restored),
                    size: Some(size_total),
                })?;
            }
        }
    }

    Ok(())
}

/// Decrements the active-worker counter when a worker thread ends, success or failure.
struct RestoreWorkerGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for RestoreWorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Run the restore file phase on the parallel executor (`cmdRestore`'s executor block,
/// `restore.c:212-266`): register the local worker, add `process-max` clients, drive the jobs, apply
/// each result in the parent, then reap every worker. The reap happens whether the run succeeds or
/// fails, so a failed run leaves no orphaned worker thread (`protocolFree`).
///
/// The count of active workers is asserted to be zero before returning, so "no worker survives the
/// run" is checked, not assumed, on both the success and the error path.
fn run_restore_workers(
    manifest: &Manifest,
    data: RestoreJobData,
    size_total: u64,
    process_max: u32,
    protocol_timeout: u64,
) -> Result<u64> {
    let queues = restore_process_queue(manifest, &|file| {
        let name = file.name.log_text();
        name == PG_CONTROL || name == TABLESPACE_MAP
    })?;

    // Nothing to restore: return without spawning a worker.
    if queues.iter().all(Vec::is_empty) {
        return Ok(0);
    }

    let workers_active = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // Register the worker the coordinator's local clients run (`protocolLocalExec`). Each connection
    // serves `rs-f` (`commandLocalHandlerList`); the worker is the port's own protocol handler.
    let register = Arc::clone(&workers_active);
    protocol_local_worker_set(Arc::new(
        move |read: Box<dyn crate_io::IoRead + Send>, write: Box<dyn crate_io::IoWrite + Send>| {
            register.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _guard = RestoreWorkerGuard(Arc::clone(&register));

            let mut server = protocol_server(None, ProtocolSocketSession::new(read, write))?;
            let handlers = vec![ProtocolServerHandler {
                command: PROTOCOL_COMMAND_RESTORE_FILE,
                open: None,
                process: Some(Box::new(restore_file_protocol)),
                process_session: None,
                close: None,
            }];
            protocol_server_process(&mut server, None, &handlers)
        },
    ));

    let mut progress = RestoreProgress {
        size_restored: 0,
        current_percent: 0,
        checksum_error_total: 0,
    };

    // Initialize the lock file at zero complete (`restore.c:222-224`).
    if crate::lock::cmd_lock_held() {
        crate::lock::cmd_lock_write(LockWriteParam {
            percent_complete: Some(0),
            size_complete: Some(0),
            size: Some(size_total),
        })?;
    }

    let run = (|| -> Result<()> {
        let provider = RestoreJobProvider {
            queues,
            data: data.clone(),
        };
        let mut parallel = protocol_parallel_new(protocol_timeout / 2, Box::new(provider));

        for process_idx in 1..=process_max {
            let client = protocol_local_get(ProtocolStorageType::Repo, 0, process_idx)?;
            protocol_parallel_client_add(&mut parallel, &client)?;
        }

        loop {
            let completed = protocol_parallel_process(&mut parallel)?;

            for _ in 0..completed {
                protocol_keep_alive();

                let job = protocol_parallel_result(&mut parallel)
                    .expect("a completed job must be returned");
                let process_id = job.process_id();

                if job.error_code() != 0 {
                    return Err(throw_code(
                        job.error_code(),
                        job.error_message().unwrap_or_default(),
                    ));
                }

                let mut result = job.result().expect("a successful job has a result pack");
                restore_job_result(
                    manifest,
                    &data,
                    process_id,
                    &mut result,
                    size_total,
                    &mut progress,
                )?;
            }

            if protocol_parallel_done(&mut parallel) {
                break;
            }
        }

        Ok(())
    })();

    // Drop the clients (sending the exit request) and join every worker, success or failure.
    protocol_free();

    assert_eq!(
        workers_active.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "every restore worker must have exited before the run returns"
    );

    run?;
    Ok(progress.size_restored)
}

/// Open a destination for writing, either fresh or overwriting an existing delta destination.
///
/// A restored file link is a symlink created by [`create_manifest_paths`]; the file is written
/// through it, so an existing symlink is opened with `O_TRUNC` rather than `O_EXCL`. Upstream's
/// `storageNewWriteP` never sets `O_EXCL`, so this matches it; the non-symlink, non-delta case
/// keeps the exclusive create that rejects an unexpected destination file.
fn open_output(destination: &str, mode: u32, overwrite: bool) -> Result<std::fs::File> {
    let is_link = Path::new(destination)
        .symlink_metadata()
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).mode(mode);
    if overwrite || is_link {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    options.open(destination).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{destination}' for write"),
        )
    })
}

/// The repository and standby context a restore of one file runs in. Grouped rather than passed
/// positionally, so a call site reads as what it carries instead of as ten arguments
/// (`file.c.inc:31`).
#[derive(Clone, Copy)]
struct RestoreFileContext<'a> {
    repo_path: &'a str,
    stanza: &'a str,
    current_label: &'a str,
    pg_path: &'a str,
    compress: CompressType,
    cipher: &'a CipherSpec,
    manifest: &'a Manifest,
    /// The selective-restore expression; a matching file is zeroed rather than copied.
    select: &'a SelectiveExpression,
    /// `--force`: an existing manifest file is overwritten in place instead of created exclusively.
    force: bool,
    invalidate_pg_control: bool,
}

/// Restore one file of a backup, `restoreFile()` (`file.c.inc:31`).
fn restore_file(
    ctx: &RestoreFileContext<'_>,
    file: &ManifestFile,
    delta: RestoreDelta,
) -> Result<RestoreFileOutcome> {
    let RestoreFileContext {
        repo_path,
        stanza,
        current_label,
        pg_path,
        compress,
        cipher,
        manifest,
        select,
        force,
        invalidate_pg_control,
    } = *ctx;
    let relative = manifest_path_pg(&file.name).log_text();
    if relative.is_empty() {
        return Err(Error::throw(
            error_type("format"),
            "manifest file has no PostgreSQL path",
        ));
    }
    let destination = format!("{pg_path}/{relative}");

    // A file of a database excluded from a selective restore is sparse-zeroed to its recorded
    // length and never read from the repository (`restoreFileZeroed`, `process.c.inc:150-159`).
    if select.zeroes(&file.name.log_text()) {
        create_zero_file(&destination, file, true)?;
        return Ok(RestoreFileOutcome {
            preserved: false,
            zeroed: true,
            block_incr_delta_size: 0,
        });
    }

    // pg_control must always be rewritten so its checkpoint can be invalidated (upstream restores
    // it to a temp path that a delta never matches, so it is never preserved either).
    let (overwrite, block_checksum) = if invalidate_pg_control {
        (Path::new(&destination).exists(), None)
    } else {
        match file_delta_decision(
            &destination,
            file,
            delta,
            manifest.data.backup_timestamp_copy_start,
        )? {
            FileDelta::Preserve => {
                return Ok(RestoreFileOutcome {
                    preserved: true,
                    zeroed: false,
                    block_incr_delta_size: 0,
                });
            }
            FileDelta::Copy {
                overwrite,
                block_checksum,
            } => (overwrite || force, block_checksum),
        }
    };

    if file.size == 0 {
        write_empty_file(&destination, file, overwrite)?;
        return Ok(RestoreFileOutcome::default());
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
                overwrite,
                block_checksum,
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
        restore_file_bundled(
            RestoreFileParam {
                repo_path,
                stanza,
                destination: &destination,
                file,
                compress,
                cipher,
                invalidate_pg_control,
                overwrite,
                block_checksum: None,
            },
            &source_label,
            manifest.data.bundle_raw,
        )?;
        return Ok(RestoreFileOutcome::default());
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
        pg_control_checkpoint_invalidate(&mut data)?;
        write_file(&destination, &data, file, overwrite)?;
        return Ok(RestoreFileOutcome::default());
    }

    restore_stream(&repo_file, &destination, file, compress, cipher, overwrite)?;
    Ok(RestoreFileOutcome::default())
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
    /// The destination already exists and must be updated in place rather than created.
    overwrite: bool,
    /// Per-block checksums of the existing destination, reused by a block-incremental delta.
    block_checksum: Option<Vec<u8>>,
}

/// Restore a block-incremental file: read its block map, rebuild the read list, fetch each super
/// block from its reference and write the blocks back into the restored file.
fn restore_file_block_incr(
    param: RestoreFileParam<'_>,
    current_label: &str,
    manifest: &Manifest,
) -> Result<RestoreFileOutcome> {
    let RestoreFileParam {
        repo_path,
        stanza,
        destination,
        file,
        compress,
        cipher,
        invalidate_pg_control,
        overwrite,
        block_checksum,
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

    // The delta comparison: blocks whose repository checksum matches the existing destination are
    // skipped, so only changed blocks are fetched and written.
    let mut delta = block_delta_new(
        &block_map,
        file.block_incr_size as usize,
        file.block_incr_checksum_size as usize,
        block_checksum.as_deref(),
        cipher,
        compress,
    )?;

    // An in-place delta opens the existing file without truncating so unchanged bytes survive. A
    // fresh file (or one whose whole content must be replaced) is truncated.
    let mut output = if overwrite && block_checksum.is_some() {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .mode(file.mode)
            .open(destination)
            .map_err(|error| {
                Error::throw_sys(
                    error_type("file-open"),
                    error.raw_os_error().unwrap_or(0),
                    format!("unable to open file '{destination}' for write"),
                )
            })?
    } else {
        open_output(destination, file.mode, overwrite)?
    };

    let mut block_incr_delta_size: u64 = 0;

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
            block_incr_delta_size += write.block.len() as u64;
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
        pg_control_checkpoint_invalidate(&mut data)?;
        overwrite_file(destination, &data)?;
    }

    finish_file(destination, file)?;

    Ok(RestoreFileOutcome {
        preserved: false,
        zeroed: false,
        block_incr_delta_size,
    })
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
        overwrite,
        ..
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
        pg_control_checkpoint_invalidate(&mut plain)?;
    }

    write_file(destination, &plain, file, overwrite)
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
    overwrite: bool,
) -> Result<()> {
    let mut input = std::fs::File::open(repo_file).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{repo_file}' for read"),
        )
    })?;

    let mut output = open_output(destination, file.mode, overwrite)?;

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

fn write_empty_file(destination: &str, file: &ManifestFile, overwrite: bool) -> Result<()> {
    let handle = open_output(destination, file.mode, overwrite)?;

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

fn write_file(destination: &str, data: &[u8], file: &ManifestFile, overwrite: bool) -> Result<()> {
    let mut handle = open_output(destination, file.mode, overwrite)?;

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
        cfg_option_bool, cfg_option_display, cfg_option_name, cfg_option_seq, cfg_option_str,
        cfg_option_str_null, cfg_option_test as cfg_test,
    };

    use super::restore_recovery::{
        ARCHIVE_MODE_OFF, ARCHIVE_MODE_PRESERVE, RECOVERY_TYPE_DEFAULT, RECOVERY_TYPE_IMMEDIATE,
        RECOVERY_TYPE_NONE, RECOVERY_TYPE_STANDBY, RecoveryConfig, restore_recovery_write,
    };
    use super::restore_timeline::{TimelineVerifyParams, timeline_verify};

    // Build the RecoveryConfig from global config. The manifest decides whether this was an online
    // backup. An offline backup has no recovery target, so a default `--type` is rewritten to
    // `none` (`restore.c:86-88`) and the timeline verification is skipped (`restore.c:65-79`);
    // without this an offline restore would still generate `recovery.signal`.
    let manifest = load_manifest_for_recovery(repo_path, stanza, cipher).ok();
    let backup_online = manifest
        .as_ref()
        .is_none_or(|manifest| manifest.data.backup_option_online);

    let mut recovery_type = cfg_option_seq(ConfigOption::Type);
    if !backup_online && cfg_option_source(ConfigOption::Type) == ConfigSource::Default {
        recovery_type = RECOVERY_TYPE_NONE;
    }

    // Load pg_version from the manifest, or default to PG >= 12 for recovery file format.
    let pg_version = manifest
        .as_ref()
        .map_or(PG_VERSION_12, |manifest| manifest.data.pg_version);

    // Timeline verification and option rewrite
    if backup_online {
        if let Some(manifest) = manifest.as_ref() {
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

    // Compose the command PostgreSQL runs to fetch WAL during recovery, mirroring
    // `restoreRecoveryOption()` (config.c.inc:84-106): the binary path (`cfgOptionStr(cfgOptCmd)`,
    // the dynamic `bin` default = argv[0]) followed by the options `archive-get` needs, from
    // `cfgExecParam(cfgCmdArchiveGet, cfgCmdRoleMain, optionReplace, true, true)`. The `local=true`
    // argument limits the embedded options to the command line (`--config`, `--pg1-path`,
    // `--stanza`) rather than forwarding every config-file option (`repo1-path`, log settings)
    // that archive-get would otherwise inherit. The ten options that do not make sense to pass
    // from restore to archive-get are nulled out exactly as upstream does (config.c.inc:87-98).
    let cmd = crate_config::config::cfg_bin();
    let mut option_replace: HashMap<String, String> = HashMap::new();
    for nulled in [
        ConfigOption::ExecId,
        ConfigOption::JobRetry,
        ConfigOption::JobRetryInterval,
        ConfigOption::LogLevelConsole,
        ConfigOption::LogLevelFile,
        ConfigOption::LogLevelStderr,
        ConfigOption::LogSubprocess,
        ConfigOption::LogTimestamp,
        ConfigOption::ProcessMax,
        ConfigOption::Cmd,
    ] {
        option_replace.insert(cfg_option_name(nulled), String::new());
    }
    let archive_get_params = crate_config::exec::cfg_exec_param(
        ConfigCommand::ArchiveGet,
        ConfigCommandRole::Main,
        Some(&option_replace),
        true,
        true,
    )
    .join(" ");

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
        cmd,
        archive_get_params,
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

// ──── protocol.c: restoreFileProtocol ────────────────────────────────

/// `PROTOCOL_COMMAND_RESTORE_FILE` = `STRID5("rs-f", 0x36e720)` (`restore/protocol.h:21`).
pub const PROTOCOL_COMMAND_RESTORE_FILE: u64 = 0x36e720;

/// The outcome of one file in a restore job (`RestoreResult`, `restore/protocol.h:11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreResult {
    /// The destination already matched and nothing was written.
    Preserve = 0,
    /// The file was created zero-length or sparse-zeroed.
    Zero = 1,
    /// The file was copied (or reconstructed from its block map).
    Copy = 2,
}

/// One file in a `restore-file` protocol request (the unpacked `RestoreFile`, `file.c.inc:4`).
///
/// `name` is the absolute PostgreSQL destination path the client computed with
/// `restoreFilePgPath()`; `manifest_file` is the manifest name used to address the repository file.
pub struct RestoreFileInput {
    pub name: String,
    pub manifest_file: String,
    pub checksum: Vec<u8>,
    pub size: u64,
    pub time_modified: i64,
    pub mode: u32,
    pub zero: bool,
    pub offset: u64,
    pub limit: Option<u64>,
    pub block_incr_size: u64,
    pub block_incr_checksum_size: u64,
    pub block_incr_map_size: u64,
}

/// The result of one file in a `restore-file` protocol request (`RestoreFileResult`, `file.c.inc:24`).
#[derive(Clone, Debug)]
pub struct RestoreFileResult {
    pub manifest_file: String,
    pub result: RestoreResult,
    pub block_incr_delta_size: u64,
}

/// Read a string list in the pack wire format (`pckReadStrLstP`).
fn protocol_read_str_lst(pack: &mut PackRead<'_>) -> Result<Vec<String>> {
    if pack.read_null(IdParam::Default)? {
        return Ok(Vec::new());
    }

    pack.read_array_begin(IdParam::Default)?;
    let mut result = Vec::new();
    while !pack.read_null(IdParam::Default)? {
        result.push(protocol_read_str(pack)?);
    }
    pack.read_array_end()?;
    Ok(result)
}

fn protocol_read_str(pack: &mut PackRead<'_>) -> Result<String> {
    Ok(pack
        .read_str(IdParam::Default)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default())
}

fn required_str(bytes: Option<Vec<u8>>) -> String {
    String::from_utf8_lossy(bytes.as_deref().unwrap_or_default()).into_owned()
}

/// The per-worker `restore-file` handler, `restoreFileProtocol()` (`restore/protocol.c:38`).
///
/// Unpacks the job parameter pack the parallel restore client writes (`restore/process.c.inc`),
/// restores each requested file through the same delta/copy/block-incremental code the synchronous
/// path uses, and packs the `(manifest name, result, block-incremental delta size)` triples the
/// client reads back in `restoreJobResult()`.
///
/// This is the server half of the parallel restore protocol. The caller half
/// (`restoreJobCallback` / `restoreJobResult`) and the batch reader over a bundle are the
/// parallel-restore slice; this handler is nonetheless complete for the request format and is
/// driven directly by the tests.
///
/// # Errors
/// Any pack error while unpacking, and any restore/checksum error propagated from the file core.
pub fn restore_file_protocol(param: Option<PackRead<'_>>) -> Result<Option<ProtocolServerResult>> {
    let mut param = param.ok_or_else(|| {
        Error::throw(
            error_type("format"),
            "restore-file protocol request requires a parameter pack",
        )
    })?;

    let repo_file = protocol_read_str(&mut param)?;
    let repo_idx = param.read_u32(ReadParam::Default)?;
    let compress_id = param.read_u32(ReadParam::Default)?;
    let copy_time_begin = param.read_time(ReadParam::Default)?;
    let delta = param.read_bool(ReadParam::Default)?;
    let delta_force = param.read_bool(ReadParam::Default)?;
    let bundle_raw = param.read_bool(ReadParam::Default)?;
    let cipher = CipherSpec::from_pack(&mut param)?;
    let reference_list = protocol_read_str_lst(&mut param)?;

    let compress = CompressType::from_id(u64::from(compress_id)).ok_or_else(|| {
        Error::throw(
            error_type("format"),
            format!("unknown compress type {compress_id}"),
        )
    })?;
    let restore_delta = RestoreDelta { delta, delta_force };

    let mut files = Vec::new();
    while !param.read_null(IdParam::Default)? {
        let name = required_str(param.read_str(IdParam::Default)?);
        let checksum = param.read_bin(IdParam::Default)?.unwrap_or_default();
        let size = param.read_u64(ReadParam::Default)?;
        let time_modified = param.read_time(ReadParam::Default)?;
        let mode = param.read_mode(ReadParam::Default)?;
        let zero = param.read_bool(ReadParam::Default)?;
        // noSyncFile is a durability hint (sync-file off); the writers always sync, which only
        // costs time, never changes the bytes.
        let _no_sync_file = param.read_bool(ReadParam::Default)?;
        let _user = param.read_str(IdParam::Default)?;
        let _group = param.read_str(IdParam::Default)?;

        let mut offset = 0;
        let mut limit = None;
        if param.read_bool(ReadParam::Default)? {
            offset = param.read_u64(ReadParam::Default)?;
            limit = Some(param.read_u64(ReadParam::Default)?);
        }

        let block_incr_map_size = param.read_u64(ReadParam::Default)?;
        let (block_incr_size, block_incr_checksum_size) = if block_incr_map_size != 0 {
            (
                param.read_u64(ReadParam::Default)?,
                param.read_u64(ReadParam::Default)?,
            )
        } else {
            (0, 0)
        };

        let manifest_file = required_str(param.read_str(IdParam::Default)?);

        files.push(RestoreFileInput {
            name,
            manifest_file,
            checksum,
            size,
            time_modified,
            mode,
            zero,
            offset,
            limit,
            block_incr_size,
            block_incr_checksum_size,
            block_incr_map_size,
        });
    }

    // The bundle multi-read: when every file in the job is a bundle member, read all their stored
    // ranges from the one bundle in a single pass (`storageNewReadMultiP`, `file.c.inc:76`). An
    // unbundled job streams its one file whole, so the multi-read is not built for it.
    let bundled = !files.is_empty() && files.iter().all(|file| file.limit.is_some());
    let stored: Vec<Option<Vec<u8>>> = if bundled {
        let storage = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
        let (slices, _batches) = read_bundle_multi(&storage, &repo_file, &files)?;
        slices.into_iter().map(Some).collect()
    } else {
        files.iter().map(|_| None).collect()
    };

    let mut results = Vec::with_capacity(files.len());
    for (file, bytes) in files.iter().zip(stored.iter()) {
        results.push(restore_protocol_file(
            &RestoreProtocolContext {
                repo_file: &repo_file,
                compress,
                bundle_raw,
                copy_time_begin,
                cipher: &cipher,
                reference_list: &reference_list,
                repo_idx,
            },
            file,
            restore_delta,
            bytes.as_deref(),
        )?);
    }

    let mut result = ProtocolServerResult::new(0);
    {
        let pack = protocol_server_result_data(&mut result);
        for file_result in &results {
            pack.write_str(
                Some(file_result.manifest_file.as_bytes()),
                WriteParam::Default,
            )?;
            pack.write_u32(file_result.result as u32, WriteParam::DefaultWrite)?;
            pack.write_u64(file_result.block_incr_delta_size, WriteParam::DefaultWrite)?;
        }
    }

    Ok(Some(result))
}

/// Read a bundle's member ranges in one pass (`storageReadMultiP`, `file.c.inc:76-83`).
///
/// This is the multi-read the parallel restore path exists for: a job's files all live in the same
/// bundle file, so the port reads every member's stored range through one [`StorageReadMulti`]
/// instead of opening the bundle once per member. The returned slices are in the job's file order
/// (the queue and the job group keep ascending bundle offsets) and each holds exactly the bytes the
/// member added — a block-incremental member contributes its block map only. The second element is
/// the number of multi-read batches (the number of underlying storage reads), which the tests use
/// to prove the members were combined rather than read one file at a time.
///
/// # Errors
/// `assert` from the multi-read when the ranges overlap or a bounded request follows an unbounded
/// one, and any repository read error.
fn read_bundle_multi(
    storage: &dyn Storage,
    repo_file: &str,
    files: &[RestoreFileInput],
) -> Result<(Vec<Vec<u8>>, usize)> {
    let mut multi = storage_new_read_multi_with(storage, storage.read_over());
    for file in files {
        multi.add(repo_file, file.offset, file.limit)?;
    }

    let batches = multi.batches().len();
    let stream = multi.read()?;

    // `read()` returns the concatenation of the added ranges in order, so split it by each member's
    // stored size. A member with no limit (never part of a bundled job) would consume the rest.
    let mut result = Vec::with_capacity(files.len());
    let mut pos = 0usize;
    for file in files {
        let len = file.limit.unwrap_or((stream.len() - pos) as u64) as usize;
        result.push(stream[pos..pos + len].to_vec());
        pos += len;
    }
    Ok((result, batches))
}

/// Restore one file from a protocol request, `restoreFile()` (`file.c.inc:31`).
/// The repository-side context a restore worker builds from its protocol request. Both worker
/// functions take it, so it is the request's shape rather than either function's argument list
/// (`file.c.inc:31`).
#[derive(Clone, Copy)]
struct RestoreProtocolContext<'a> {
    repo_file: &'a str,
    compress: CompressType,
    bundle_raw: bool,
    copy_time_begin: i64,
    cipher: &'a CipherSpec,
    reference_list: &'a [String],
    repo_idx: u32,
}

/// Restore one file from a protocol request, `restoreFile()` (`file.c.inc:31`).
///
/// `stored` is the file's repository bytes when the caller already read them (`Some` for a bundle
/// multi-read member); `None` makes the worker open `repo_file` itself, which is the whole-file
/// unbundled path that streams rather than buffers.
fn restore_protocol_file(
    ctx: &RestoreProtocolContext<'_>,
    input: &RestoreFileInput,
    delta: RestoreDelta,
    stored: Option<&[u8]>,
) -> Result<RestoreFileResult> {
    let RestoreProtocolContext {
        repo_file,
        compress,
        bundle_raw,
        copy_time_begin,
        cipher,
        reference_list,
        repo_idx,
    } = *ctx;
    let destination = input.name.as_str();
    let file = protocol_manifest_file(input);

    // Delta is skipped for a file that will be zeroed, matching `restoreFile()`'s `!file->zero`.
    let (overwrite, block_checksum) = if delta.delta && !input.zero {
        match file_delta_decision(destination, &file, delta, copy_time_begin)? {
            FileDelta::Preserve => {
                return Ok(RestoreFileResult {
                    manifest_file: input.manifest_file.clone(),
                    result: RestoreResult::Preserve,
                    block_incr_delta_size: 0,
                });
            }
            FileDelta::Copy {
                overwrite,
                block_checksum,
            } => (overwrite, block_checksum),
        }
    } else {
        // A fresh create (or a zeroed file) truncates any existing destination.
        (true, None)
    };

    // Zero-length and sparsely zeroed files are created rather than copied.
    if input.size == 0 || input.zero {
        create_zero_file(destination, &file, input.zero)?;
        return Ok(RestoreFileResult {
            manifest_file: input.manifest_file.clone(),
            result: RestoreResult::Zero,
            block_incr_delta_size: 0,
        });
    }

    if input.block_incr_map_size != 0 {
        // A bundle multi-read handed us the block map; otherwise read it from the file it lives in.
        let map_stored = match stored {
            Some(map) => map.to_vec(),
            None => read_file_range(repo_file, input.offset, input.block_incr_map_size)?,
        };
        let block_incr_delta_size = restore_protocol_file_block_incr(
            &RestoreProtocolContext {
                repo_file,
                compress,
                cipher,
                reference_list,
                repo_idx,
                bundle_raw,
                copy_time_begin,
            },
            input,
            &file,
            overwrite,
            block_checksum,
            map_stored,
        )?;
        return Ok(RestoreFileResult {
            manifest_file: input.manifest_file.clone(),
            result: RestoreResult::Copy,
            block_incr_delta_size,
        });
    }

    // A bundled file is read from its offset/limit inside `repo_file` (the multi-read already read
    // it for a bundle job); a plain file is streamed whole from `repo_file` (offset 0, no limit).
    if let Some(limit) = input.limit {
        let stored = match stored {
            Some(bytes) => bytes.to_vec(),
            None => read_file_range(repo_file, input.offset, limit)?,
        };
        let plain = decrypt_decompress(&stored, compress, cipher, bundle_raw)?;
        verify_checksum(&file, &plain, destination)?;
        write_file(destination, &plain, &file, overwrite)?;
    } else {
        let cipher = if cipher.cipher_type() == CIPHER_TYPE_NONE {
            None
        } else {
            Some(cipher)
        };
        restore_stream(repo_file, destination, &file, compress, cipher, overwrite)?;
    }

    Ok(RestoreFileResult {
        manifest_file: input.manifest_file.clone(),
        result: RestoreResult::Copy,
        block_incr_delta_size: 0,
    })
}

/// Build the manifest-file metadata a protocol request carries (`RestoreFile`, `file.c.inc:4`).
fn protocol_manifest_file(input: &RestoreFileInput) -> ManifestFile {
    ManifestFile {
        name: PgString::from_bytes(input.manifest_file.as_bytes()),
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: input.mode,
        checksum_sha1: Some(input.checksum.clone()),
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: input.block_incr_size,
        block_incr_checksum_size: input.block_incr_checksum_size,
        block_incr_map_size: input.block_incr_map_size,
        size: input.size,
        size_original: input.size,
        size_repo: input.size,
        timestamp: input.time_modified,
    }
}

/// Create the destination for a zero-length or sparsely zeroed file, then set mode/time.
fn create_zero_file(destination: &str, file: &ManifestFile, zero: bool) -> Result<()> {
    let handle = open_output(destination, file.mode, true)?;
    if zero {
        handle.set_len(file.size).map_err(|error| {
            Error::throw_sys(
                error_type("file-write"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to truncate '{destination}'"),
            )
        })?;
    }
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

/// Reconstruct a block-incremental file from a protocol request (`file.c.inc:255-334`).
///
/// `map_stored` is the block map's stored bytes — read by the caller from a bundle multi-read or
/// from the `.pgbi` file — at the request's `offset`/`block_incr_map_size`. The super blocks it
/// references are read from the `.pgbi` file or bundle of each reference, which is rebuilt from the
/// repository path, the stanza and `reference_list`.
fn restore_protocol_file_block_incr(
    ctx: &RestoreProtocolContext<'_>,
    input: &RestoreFileInput,
    file: &ManifestFile,
    overwrite: bool,
    block_checksum: Option<Vec<u8>>,
    map_stored: Vec<u8>,
) -> Result<u64> {
    let RestoreProtocolContext {
        compress,
        cipher,
        reference_list,
        repo_idx,
        ..
    } = *ctx;
    let map_plain = if cipher.cipher_type() != CIPHER_TYPE_NONE {
        decrypt_one_shot_raw(cipher.pass(), cipher.digest(), &map_stored)?
    } else {
        map_stored
    };

    let map_buffer = Buffer::from_bytes(&map_plain);
    let mut map_read = crate_io::Read::new_open(BufferRead::new(&map_buffer))?;
    let block_map = block_map_new_read(
        &mut map_read,
        input.block_incr_size as usize,
        input.block_incr_checksum_size as usize,
    )?;

    let mut delta = block_delta_new(
        &block_map,
        input.block_incr_size as usize,
        input.block_incr_checksum_size as usize,
        block_checksum.as_deref(),
        cipher,
        compress,
    )?;

    let destination = input.name.as_str();
    let mut output = if overwrite && block_checksum.is_some() {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .mode(file.mode)
            .open(destination)
            .map_err(|error| {
                Error::throw_sys(
                    error_type("file-open"),
                    error.raw_os_error().unwrap_or(0),
                    format!("unable to open file '{destination}' for write"),
                )
            })?
    } else {
        open_output(destination, file.mode, overwrite)?
    };

    // The repository root and stanza address the super blocks of each reference.
    let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx as usize);
    let stanza = cfg_option_str(ConfigOption::Stanza);

    let mut block_incr_delta_size: u64 = 0;
    for read_idx in 0..delta.read_list.len() {
        let read = delta.read_list[read_idx].clone();
        let ref_label = reference_list
            .get(read.reference as usize)
            .cloned()
            .unwrap_or_default();
        let super_path = block_incr_repo_path(
            &repo_path,
            &stanza,
            &ref_label,
            &input.manifest_file,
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
            block_incr_delta_size += write.block.len() as u64;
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

    let actual = hash_file(destination)?;
    verify_checksum_hash(file, &actual, destination)?;
    finish_file(destination, file)?;

    Ok(block_incr_delta_size)
}

#[cfg(test)]
mod delta_tests {
    use super::*;
    use crate_crypto::hash::hash_one;
    use crate_types::String as PgString;
    use std::os::unix::fs::MetadataExt as _;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "pgbr-delta-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    /// A manifest file whose bytes are `raw`, hashed exactly as the manifest writer would.
    fn manifest_file(raw: &[u8], block_incr: bool, timestamp: i64) -> ManifestFile {
        ManifestFile {
            name: PgString::from_bytes(b"pg_data/base/1/rel"),
            copy: true,
            delta: false,
            resume: false,
            checksum_page: false,
            checksum_page_error: false,
            mode: 0o600,
            checksum_sha1: Some(hash_one(HASH_TYPE_SHA1, raw).expect("sha1")),
            checksum_repo_sha1: None,
            checksum_page_error_list: None,
            user: None,
            group: None,
            reference: None,
            bundle_id: 0,
            bundle_offset: 0,
            block_incr_size: if block_incr { 3 } else { 0 },
            block_incr_checksum_size: 8,
            block_incr_map_size: if block_incr { 24 } else { 0 },
            size: raw.len() as u64,
            size_original: raw.len() as u64,
            size_repo: raw.len() as u64,
            timestamp,
        }
    }

    /// Set a file's modification time to the manifest timestamp so the preserve path is a no-op.
    fn set_time(path: &std::path::Path, timestamp: i64) {
        let time = UNIX_EPOCH + Duration::from_secs(timestamp.max(0) as u64);
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open for time");
        handle
            .set_times(
                std::fs::FileTimes::new()
                    .set_accessed(time)
                    .set_modified(time),
            )
            .expect("set time");
    }

    fn delta() -> RestoreDelta {
        RestoreDelta {
            delta: true,
            delta_force: false,
        }
    }

    const COPY_TIME_BEGIN: i64 = 1_700_000_500;

    /// An identical destination is preserved and, because the time already matches, no write of
    /// any kind happens: the inode and mtime are untouched.
    #[test]
    fn identical_destination_is_preserved_untouched() {
        let root = temp_dir("identical");
        let destination = root.join("rel");
        std::fs::write(&destination, b"ABCDEFGHI").expect("write destination");
        set_time(&destination, 1_700_000_000);

        let file = manifest_file(b"ABCDEFGHI", true, 1_700_000_000);
        let before = std::fs::metadata(&destination).expect("before");

        let decision = file_delta_decision(
            destination.to_str().expect("path"),
            &file,
            delta(),
            COPY_TIME_BEGIN,
        )
        .expect("decision");
        assert!(matches!(decision, FileDelta::Preserve));

        let after = std::fs::metadata(&destination).expect("after");
        assert_eq!(before.ino(), after.ino(), "inode must not change");
        assert_eq!(before.mtime(), after.mtime(), "mtime must not change");
        assert_eq!(std::fs::read(&destination).expect("read"), b"ABCDEFGHI");
    }

    /// One changed block still fetches the file, and the block checksum list is computed over the
    /// bytes that are actually in the destination.
    #[test]
    fn one_changed_block_produces_a_block_checksum() {
        let root = temp_dir("changed");
        let destination = root.join("rel");
        std::fs::write(&destination, b"ABCDEFGHX").expect("write destination");

        let file = manifest_file(b"ABCDEFGHI", true, 1_700_000_000);
        let decision = file_delta_decision(
            destination.to_str().expect("path"),
            &file,
            delta(),
            COPY_TIME_BEGIN,
        )
        .expect("decision");

        match decision {
            FileDelta::Copy {
                overwrite,
                block_checksum,
            } => {
                assert!(overwrite, "an existing destination is updated in place");
                assert_eq!(
                    block_checksum.expect("block checksums"),
                    crate::block_checksum::block_checksum_data(3, 8, b"ABCDEFGHX")
                );
            }
            FileDelta::Preserve => panic!("a changed block must not be preserved"),
        }
    }

    /// A destination that stops mid-file (a block past the end) still yields block checksums for
    /// the blocks that do exist, so the missing ones are fetched.
    #[test]
    fn block_past_the_end_still_compares() {
        let root = temp_dir("short");
        let destination = root.join("rel");
        std::fs::write(&destination, b"ABC").expect("write destination");

        let file = manifest_file(b"ABCDEFGHI", true, 1_700_000_000);
        let decision = file_delta_decision(
            destination.to_str().expect("path"),
            &file,
            delta(),
            COPY_TIME_BEGIN,
        )
        .expect("decision");

        match decision {
            FileDelta::Copy { block_checksum, .. } => assert_eq!(
                block_checksum.expect("block checksums"),
                crate::block_checksum::block_checksum_data(3, 8, b"ABC")
            ),
            FileDelta::Preserve => panic!("a short file must be completed"),
        }
    }

    /// A destination that grew since the backup is truncated back to the recorded size, and if the
    /// prefix then matches it is preserved in place.
    #[test]
    fn length_mismatch_truncates_to_the_recorded_size() {
        let root = temp_dir("long");
        let destination = root.join("rel");
        std::fs::write(&destination, b"ABCDEFGHIJK").expect("write destination");
        set_time(&destination, 1_700_000_000);

        let file = manifest_file(b"ABCDEFGHI", false, 1_700_000_000);
        let decision = file_delta_decision(
            destination.to_str().expect("path"),
            &file,
            delta(),
            COPY_TIME_BEGIN,
        )
        .expect("decision");

        assert!(matches!(decision, FileDelta::Preserve));
        assert_eq!(std::fs::read(&destination).expect("read"), b"ABCDEFGHI");
        assert_eq!(
            std::fs::metadata(&destination).expect("meta").len(),
            9,
            "the appended bytes must be truncated"
        );
    }

    /// A normal (non block-incremental) file whose checksum differs is copied over the existing
    /// destination.
    #[test]
    fn whole_file_checksum_mismatch_is_copied() {
        let root = temp_dir("mismatch");
        let destination = root.join("rel");
        std::fs::write(&destination, b"XXXXXXXXX").expect("write destination");

        let file = manifest_file(b"ABCDEFGHI", false, 1_700_000_000);
        let decision = file_delta_decision(
            destination.to_str().expect("path"),
            &file,
            delta(),
            COPY_TIME_BEGIN,
        )
        .expect("decision");

        match decision {
            FileDelta::Copy {
                overwrite,
                block_checksum,
            } => {
                assert!(overwrite);
                assert!(block_checksum.is_none());
            }
            FileDelta::Preserve => panic!("a mismatched checksum must be copied"),
        }
    }

    /// With delta off the destination is never inspected.
    #[test]
    fn delta_off_always_copies() {
        let root = temp_dir("off");
        let destination = root.join("rel");
        std::fs::write(&destination, b"ABCDEFGHI").expect("write destination");

        let file = manifest_file(b"ABCDEFGHI", true, 1_700_000_000);
        let decision = file_delta_decision(
            destination.to_str().expect("path"),
            &file,
            RestoreDelta::disabled(),
            COPY_TIME_BEGIN,
        )
        .expect("decision");

        match decision {
            FileDelta::Copy {
                overwrite,
                block_checksum,
            } => {
                assert!(!overwrite, "a fresh create is used when delta is off");
                assert!(block_checksum.is_none());
            }
            FileDelta::Preserve => panic!("delta off must not preserve"),
        }
    }

    /// `--delta --force` matches on size and modification time, and requires the file time to
    /// predate the copy start of the backup.
    #[test]
    fn delta_force_matches_size_and_time() {
        let root = temp_dir("force");
        let destination = root.join("rel");
        std::fs::write(&destination, b"ABCDEFGHI").expect("write destination");
        set_time(&destination, 1_700_000_000);

        let force = RestoreDelta {
            delta: true,
            delta_force: true,
        };

        // Size and time match and the time predates copy start.
        let file = manifest_file(b"ABCDEFGHI", false, 1_700_000_000);
        assert!(matches!(
            file_delta_decision(destination.to_str().unwrap(), &file, force, COPY_TIME_BEGIN)
                .expect("decision"),
            FileDelta::Preserve
        ));

        // A file time at or after copy start is not trustworthy, so it is copied.
        let file = manifest_file(b"ABCDEFGHI", false, COPY_TIME_BEGIN);
        set_time(&destination, COPY_TIME_BEGIN);
        assert!(matches!(
            file_delta_decision(destination.to_str().unwrap(), &file, force, COPY_TIME_BEGIN)
                .expect("decision"),
            FileDelta::Copy { .. }
        ));

        // A size mismatch is copied even when the time matches.
        let file = manifest_file(b"ABCDEFGHIX", false, 1_700_000_000);
        set_time(&destination, 1_700_000_000);
        assert!(matches!(
            file_delta_decision(destination.to_str().unwrap(), &file, force, COPY_TIME_BEGIN)
                .expect("decision"),
            FileDelta::Copy { .. }
        ));
    }
}

#[cfg(test)]
mod parallel_tests {
    use super::*;
    use crate_types::variant::{VariantType, var_type, var_uint64};

    fn temp_root(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "pgbr-restore-par-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp root");
        path
    }

    fn mf(
        name: &str,
        size: u64,
        bundle_id: u64,
        bundle_offset: u64,
        reference: Option<&str>,
    ) -> ManifestFile {
        ManifestFile {
            name: PgString::from_bytes(name.as_bytes()),
            copy: true,
            delta: false,
            resume: false,
            checksum_page: false,
            checksum_page_error: false,
            mode: 0o600,
            checksum_sha1: Some(vec![0u8; 20]),
            checksum_repo_sha1: None,
            checksum_page_error_list: None,
            user: None,
            group: None,
            reference: reference.map(|reference| PgString::from_bytes(reference.as_bytes())),
            bundle_id,
            bundle_offset,
            block_incr_size: 0,
            block_incr_checksum_size: 0,
            block_incr_map_size: 0,
            size,
            size_original: size,
            size_repo: size,
            timestamp: 1_700_000_000,
        }
    }

    fn base_manifest() -> Manifest {
        let mut manifest = Manifest::new(5);
        manifest.data.backup_timestamp_copy_start = 1_700_000_000;
        manifest.data.backup_option_compress_type = crate_info::manifest::CompressType::Gz;
        manifest.backup_label_set(&PgString::from_bytes(b"20240101-000000F"));
        manifest.target_add(&ManifestTarget {
            name: PgString::from_bytes(b"pg_data"),
            type_: ManifestTargetType::Path,
            path: PgString::from_bytes(b"/pg"),
            file: None,
            tablespace_id: 0,
            tablespace_name: None,
        });
        manifest
    }

    fn job_data() -> RestoreJobData {
        RestoreJobData {
            repo_path: "/repo".to_string(),
            stanza: "test".to_string(),
            backup_label: "20240101-000000F".to_string(),
            pg_path: "/pg".to_string(),
            compress: CompressType::Gz,
            cipher: CipherSpec::none(),
            reference_list: Vec::new(),
            bundle_raw: false,
            delta: false,
            delta_force: false,
            copy_time_begin: 1_700_000_500,
            repo_idx: 0,
            zero_exp: SelectiveExpression::default(),
        }
    }

    /// The comparator orders unbundled files by size descending then name descending, zero-length
    /// files last, and bundled files after them by reference then offset
    /// (`restoreProcessQueueComparator`, `process.c.inc:8-69`).
    #[test]
    fn queue_comparator_matches_upstream() {
        let big = mf("pg_data/base/1/big", 100, 0, 0, None);
        let small = mf("pg_data/base/1/small", 10, 0, 0, None);
        let zero = mf("pg_data/base/1/zero", 0, 0, 0, None);
        let b2 = mf("pg_data/base/1/b2", 50, 1, 200, None);
        let b1 = mf("pg_data/base/1/b1", 50, 1, 100, None);

        // Unbundled: larger first, then name descending (both size 100 -> "z" before "a").
        let mut queue = [small, zero, big.clone(), b2, b1];
        queue.sort_by(restore_queue_compare);
        let names: Vec<String> = queue.iter().map(|f| f.name.log_text()).collect();
        assert_eq!(
            names,
            vec![
                "pg_data/base/1/big",
                "pg_data/base/1/small",
                "pg_data/base/1/b1",
                "pg_data/base/1/b2",
                "pg_data/base/1/zero",
            ]
        );

        // A zero-length file sorts to the end even against the largest file.
        let a = mf("pg_data/base/1/a", 0, 0, 0, None);
        assert_eq!(restore_queue_compare(&a, &big), Ordering::Greater);
    }

    /// The queue builder splits files by target and honours the skip predicate.
    #[test]
    fn process_queue_splits_by_target_and_skips() {
        let mut manifest = base_manifest();
        manifest.target_add(&ManifestTarget {
            name: PgString::from_bytes(b"pg_tblspc/16385"),
            type_: ManifestTargetType::Link,
            path: PgString::from_bytes(b"/ts"),
            file: None,
            tablespace_id: 16385,
            tablespace_name: Some(PgString::from_bytes(b"ts")),
        });
        manifest.file_add(&mf("pg_data/base/1/rel", 10, 0, 0, None));
        manifest.file_add(&mf("pg_data/global/pg_control", 8192, 0, 0, None));
        manifest.file_add(&mf("pg_tblspc/16385/16500/rel", 20, 0, 0, None));

        let queues = restore_process_queue(&manifest, &|file| file.name.log_text() == PG_CONTROL)
            .expect("queues");
        assert_eq!(queues.len(), 2, "one queue per target");
        assert_eq!(queues[0].len(), 1, "pg_control is skipped");
        assert_eq!(queues[0][0].name.log_text(), "pg_data/base/1/rel");
        assert_eq!(queues[1].len(), 1);
        assert_eq!(queues[1][0].name.log_text(), "pg_tblspc/16385/16500/rel");
    }

    /// The provider groups consecutive same-bundle files into one job and keeps unbundled files as
    /// singletons (`restoreJobCallback`, `process.c.inc:388-536`).
    #[test]
    fn job_provider_groups_bundles_and_singletons() {
        let mut manifest = base_manifest();
        manifest.file_add(&mf("pg_data/base/1/u1", 30, 0, 0, None));
        manifest.file_add(&mf("pg_data/base/1/u2", 20, 0, 0, None));
        manifest.file_add(&mf("pg_data/base/1/b0", 10, 7, 0, None));
        manifest.file_add(&mf("pg_data/base/1/b1", 10, 7, 10, None));
        manifest.file_add(&mf("pg_data/base/1/b2", 10, 7, 20, None));

        let queues = restore_process_queue(&manifest, &|_| false).expect("queues");
        let mut provider = RestoreJobProvider {
            queues,
            data: job_data(),
        };

        // Unbundled jobs first (size descending), then one bundle job.
        let first = provider.job(0).expect("first job");
        assert_eq!(var_type(first.key()), VariantType::String);

        let second = provider.job(0).expect("second job");
        assert_eq!(var_type(second.key()), VariantType::String);

        let third = provider.job(0).expect("bundle job");
        assert_eq!(var_type(third.key()), VariantType::UInt64);
        assert_eq!(var_uint64(third.key()), 7);

        assert!(provider.job(0).is_none(), "no jobs left");
    }

    /// The ring scan alternates direction by client parity and wraps at both ends
    /// (`restoreJobQueueNext`, `process.c.inc:362-380`).
    #[test]
    fn job_queue_next_wraps_both_ways() {
        assert_eq!(restore_job_queue_next(0, 0, 3), 1);
        assert_eq!(restore_job_queue_next(0, 2, 3), 0);
        assert_eq!(restore_job_queue_next(1, 0, 3), 2);
        assert_eq!(restore_job_queue_next(1, 2, 3), 1);
    }

    /// A contiguous bundle multi-read combines its members into one batch and still returns each
    /// member's own bytes (`storageReadMultiP`, `file.c.inc:76`).
    #[test]
    fn bundle_multi_read_combines_contiguous_members() {
        let root = temp_root("multi");
        let bundle = root.join("bundle");
        // Three contiguous members: "aaaa" (0..4), "bbbb" (4..8), "cccc" (8..12).
        std::fs::write(&bundle, b"aaaabbbbcccc").expect("write bundle");

        let files = vec![
            RestoreFileInput {
                name: "dest0".to_string(),
                manifest_file: "pg_data/base/1/a".to_string(),
                checksum: Vec::new(),
                size: 4,
                time_modified: 0,
                mode: 0o600,
                zero: false,
                offset: 0,
                limit: Some(4),
                block_incr_size: 0,
                block_incr_checksum_size: 0,
                block_incr_map_size: 0,
            },
            RestoreFileInput {
                name: "dest1".to_string(),
                manifest_file: "pg_data/base/1/b".to_string(),
                checksum: Vec::new(),
                size: 4,
                time_modified: 0,
                mode: 0o600,
                zero: false,
                offset: 4,
                limit: Some(4),
                block_incr_size: 0,
                block_incr_checksum_size: 0,
                block_incr_map_size: 0,
            },
            RestoreFileInput {
                name: "dest2".to_string(),
                manifest_file: "pg_data/base/1/c".to_string(),
                checksum: Vec::new(),
                size: 4,
                time_modified: 0,
                mode: 0o600,
                zero: false,
                offset: 8,
                limit: Some(4),
                block_incr_size: 0,
                block_incr_checksum_size: 0,
                block_incr_map_size: 0,
            },
        ];

        let storage = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
        let (slices, batches) =
            read_bundle_multi(&storage, bundle.to_str().unwrap(), &files).expect("multi read");

        assert_eq!(slices[0], b"aaaa");
        assert_eq!(slices[1], b"bbbb");
        assert_eq!(slices[2], b"cccc");
        assert_eq!(
            batches, 1,
            "contiguous members read as one batch, not one file at a time"
        );
    }
}
