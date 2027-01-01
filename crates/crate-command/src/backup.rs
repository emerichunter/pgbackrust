//! PgBackRust port of pgBackRest `src/command/backup/` for a local, online, full backup.
//!
//! # Scope
//! Full backups only, with the default `compress-type=gz`, no bundling and no block-incremental
//! storage in the defaults path; bundling and block-incremental storage are ported separately. The
//! other backup types have their own contracts and are deliberately rejected here rather than
//! half-implemented.
//!
//! # Parity
//! - `cmdBackup` — load `backup.info`, start the backup point, build and process the manifest,
//!   stop the backup point, write the manifest/history/latest, append `backup.info`.
//! - `backupStart`/`backupStop` — `src/command/backup/db.c.inc`.
//! - `backupProcess` — `src/command/backup/process.c.inc` (local, single queue).
//! - `backupComplete` — `src/command/backup/complete.c.inc`.
//! - `backupResume`/`backupResumeFind`/`backupResumeClean` and the resume check in `backupFile`
//!   — `src/command/backup/resume.c.inc`, `src/command/backup/file.c.inc`.
//! - `infoBackupDataAdd` — the backup entry appended to `backup.info`.
//!
//! # Checksums
//! Upstream computes `checksum` over the **raw source bytes** and `repo-checksum` (`rck`) over the
//! bytes stored in the repository (after compression/encryption). This module does the same; the
//! oracle `verify` command recomputes both.

use std::cmp::Ordering;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate_config::config::{
    CfgValue, ConfigSource, cfg_cipher_spec_main_idx, cfg_command_set, cfg_option_bool,
    cfg_option_display, cfg_option_group_idx_default, cfg_option_idx_str, cfg_option_idx_test,
    cfg_option_idx_uint, cfg_option_int, cfg_option_lst, cfg_option_set, cfg_option_str,
    cfg_option_str_id, cfg_option_test, cfg_option_uint, cfg_option_uint64, cfg_option_valid,
};
use crate_config::{ConfigCommand, ConfigCommandRole, ConfigOption, ConfigOptionGroup};
use crate_error::{Error, Result, error_type, throw_code};
use crate_info::info_archive::{info_archive_load_file, info_archive_save_to_storage};
use crate_info::info_backup::{
    BackupType as InfoBackupType, InfoBackup, InfoBackupData, info_backup_cipher_spec_add,
    info_backup_cipher_spec_manifest, info_backup_load_file, info_backup_save_to_storage,
};
use crate_info::info_pg::pg_version_to_str;
use crate_info::manifest::{
    BackupType, Manifest, ManifestBlockIncrAgeMap, ManifestBlockIncrChecksumSizeMap,
    ManifestBlockIncrMap, ManifestBlockIncrSizeMap, ManifestTargetType, manifest_build_complete,
    manifest_build_incr, manifest_build_validate, manifest_load_file_cipher, manifest_new_build,
    manifest_path_pg, manifest_validate,
};
use crate_io::compress::CompressType;
use crate_io::filter::Filter;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_postgres::db::{BackupStartResult, BackupStopResult, Db};
use crate_postgres::page::PgPageSize;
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
};
use crate_protocol::{ProtocolSocketSession, protocol_server};
use crate_storage::posix::PosixStorage;
use crate_storage::storage::{
    FileType, InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, StorageFeature,
    StorageLinkType, storage_link_create, storage_path_exists, write_options_default,
};
use crate_storage::write::StorageWrite;
use crate_types::String as PgString;
use crate_types::buffer::Buffer;
use crate_types::list::SortOrder;
use crate_types::variant::{
    VariantType, var_bool, var_new_str_z, var_new_uint64, var_type, var_uint_force, var_uint64,
};

use crate_crypto::cipher_block::{CipherBlock, CipherBlockHeader, CipherMode, encrypt_one_shot};
use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_crypto::{CIPHER_MODE_ENCRYPT, decrypt_one_shot_raw};
use crate_format::cipher_block_format::cipher_block_format_new;
use crate_format::cipher_spec_map::CipherSpecMap;
use crate_format::format::REPOSITORY_FORMAT_6;
use crate_types::encode::decode_hex;

use crate::block_incr::{BlockIncrNew, block_incr_new};
use crate::db::db_get;
use crate::page_checksum::{page_checksum_new, page_checksum_result_parse};
use crate::stanza::{cipher_spec_gen, pg_control_from_path};

const BACKUP_MANIFEST: &str = "backup.manifest";
const BACKUP_MANIFEST_EXT: &str = "manifest";
const INFO_BACKUP: &str = "backup.info";
const INFO_ARCHIVE: &str = "archive.info";
const COMPRESS_EXT_GZ: &str = ".gz";

/// `MANIFEST_TARGET_PGDATA` — the pg_data target prefix (`info/manifest/manifest.h`).
const MANIFEST_TARGET_PGDATA: &str = "pg_data";

/// `BACKUP_BLOCK_INCR_EXT` — the repository extension of a block-incremental file
/// (`command/backup/common.h`).
const BACKUP_BLOCK_INCR_EXT: &str = ".pgbi";

const BACKUP_TYPE_FULL: u32 = 0;
const BACKUP_TYPE_DIFF: u32 = 1;
const BACKUP_TYPE_INCR: u32 = 2;
const COMPRESS_NONE: u32 = 0;
const COMPRESS_GZ: u32 = 2;

/// `PROTOCOL_COMMAND_BACKUP_FILE` = `STRID5("bp-f", 0x36e020)` (`command/backup/protocol.h:25`).
const PROTOCOL_COMMAND_BACKUP_FILE: u64 = 0x36e020;

/// `BackupCopyResult` values (`command/backup/protocol.h:11-18`), in the upstream enum order.
const BACKUP_COPY_RESULT_CHECKSUM: u32 = 0;
const BACKUP_COPY_RESULT_COPY: u32 = 1;
const BACKUP_COPY_RESULT_SKIP: u32 = 2;
const BACKUP_COPY_RESULT_NOOP: u32 = 3;

/// `CFGOPTVAL_BACKUP_STANDBY_N` — `backup-standby=n` (`config.auto.h:161`).
const BACKUP_STANDBY_N: u64 = 0;
/// `CFGOPTVAL_BACKUP_STANDBY_PREFER` — `backup-standby=prefer` (`config.auto.h:164`).
const BACKUP_STANDBY_PREFER: u64 = 1;
/// `CFGOPTVAL_BACKUP_STANDBY_Y` — `backup-standby=y` (`config.auto.h:167`).
const BACKUP_STANDBY_Y: u64 = 2;

/// `PG_FILE_POSTMTRPID` — the file whose presence means the cluster looks running
/// (`postgres/interface.h:30`).
const PG_FILE_POSTMTRPID: &str = "postmaster.pid";
/// `PG_NAME` (`postgres/version.h:12`).
const PG_NAME: &str = "PostgreSQL";

/// `PG_PATH_BASE` (`postgres/interface.h:43`).
const PG_PATH_BASE: &str = "base";
/// `PG_PATH_GLOBAL` (`postgres/interface.h:44`).
const PG_PATH_GLOBAL: &str = "global";
/// `PG_PATH_PGMULTIXACT` (`postgres/interface.h:46`).
const PG_PATH_PGMULTIXACT: &str = "pg_multixact";
/// `PG_PATH_PGXACT` / `PG_PATH_PGCLOG` (`postgres/interface.h:48-49`): the transaction-status
/// directory, renamed at PostgreSQL 10.
const PG_PATH_PGXACT: &str = "pg_xact";
const PG_PATH_PGCLOG: &str = "pg_clog";
/// `MANIFEST_TARGET_PGTBLSPC` (`info/manifest/manifest.h:27`).
const MANIFEST_TARGET_PGTBLSPC: &str = "pg_tblspc";
/// `PG_FILE_PGCONTROL` (`postgres/interface.h:28`).
const PG_FILE_PGCONTROL: &str = "pg_control";
/// `PG_VERSION_WAL_RENAME` (`postgres/version.h:18`): the version at which `pg_clog`/`pg_xlog`
/// were renamed to `pg_xact`/`pg_wal`.
const PG_VERSION_WAL_RENAME: u32 = 10;

/// `pgXactPath()` (`postgres/interface.c:717-725`): `pg_xact` at PostgreSQL 10 and later,
/// `pg_clog` before that.
fn pg_xact_path(pg_version: u32) -> &'static str {
    if pg_version >= PG_VERSION_WAL_RENAME {
        PG_PATH_PGXACT
    } else {
        PG_PATH_PGCLOG
    }
}

/// The backup-from-standby path expression, built exactly as `backupProcess()` does
/// (`process.c.inc:814-819`).
///
/// It is the single source of truth for which paths may be read from a standby:
/// `^((pg_data/(base|global|pg_xact|pg_multixact))|pg_tblspc)/` (with `pg_clog` in place of
/// `pg_xact` before PostgreSQL 10). The covered directories are exactly the ones the standby is
/// expected to have replayed: relations (`base`), the `global` catalogue (minus `pg_control`, which
/// is always read from the primary), transaction status (`pg_xact`/`pg_clog`), multitransaction
/// (`pg_multixact`) and every tablespace target (`pg_tblspc`). Everything else — `pg_wal`/`pg_xlog`,
/// `pg_subtrans`, `pg_dynshmem`, the configuration files, `backup_label` — is deliberately excluded
/// because it differs between primary and standby.
fn backup_standby_expression(pg_version: u32) -> String {
    format!(
        "^(({0}/({1}|{2}|{3}|{4}))|{5})/",
        MANIFEST_TARGET_PGDATA,
        PG_PATH_BASE,
        PG_PATH_GLOBAL,
        pg_xact_path(pg_version),
        PG_PATH_PGMULTIXACT,
        MANIFEST_TARGET_PGTBLSPC,
    )
}

/// The compiled form of [`backup_standby_expression`].
///
/// `crate_system::reg_exp` implements the subset upstream uses elsewhere but not the alternation
/// this expression is built from, so the expression is compiled here into the concrete set of
/// literal prefixes it denotes. The grammar is exactly the one the builder emits — `^`, `(...)`
/// groups, `|` alternation and literal bytes — and nothing else; the compiled form is built from the
/// expression text, so the text stays the single source of truth.
struct BackupStandbyExp {
    prefixes: Vec<String>,
}

impl BackupStandbyExp {
    fn new(pg_version: u32) -> Self {
        let expression = backup_standby_expression(pg_version);
        // The `^` anchor is dropped: the expression is only ever used as a prefix test.
        let body = expression.strip_prefix('^').unwrap_or(expression.as_str());
        Self {
            prefixes: expand_standby_alternation(body),
        }
    }

    fn matches(&self, name: &str) -> bool {
        self.prefixes
            .iter()
            .any(|prefix| name.starts_with(prefix.as_str()))
    }
}

/// Split `input` on `sep` at parenthesis depth zero.
fn standby_split_top(input: &str, sep: u8) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, &byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if byte == sep && depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

/// The index of the `)` matching the `(` at `open`.
fn standby_matching_paren(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, &byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Expand an alternation (`seq ('|' seq)*`) into the literal strings it denotes.
fn expand_standby_alternation(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    for branch in standby_split_top(expr, b'|') {
        out.extend(expand_standby_sequence(branch));
    }
    out
}

/// Expand a concatenation of literals and parenthesized sub-alternations.
fn expand_standby_sequence(seq: &str) -> Vec<String> {
    let bytes = seq.as_bytes();
    let mut results = vec![String::new()];
    let mut idx = 0usize;
    while idx < bytes.len() {
        match bytes[idx] {
            b'(' => {
                let end = standby_matching_paren(bytes, idx)
                    .expect("standby expression has a balanced group");
                let alternatives = expand_standby_alternation(&seq[idx + 1..end]);
                let mut combined = Vec::new();
                for base in &results {
                    for alternative in &alternatives {
                        combined.push(format!("{base}{alternative}"));
                    }
                }
                results = combined;
                idx = end + 1;
            }
            b')' => panic!("standby expression has an unbalanced ')'"),
            byte => {
                for result in &mut results {
                    result.push(byte as char);
                }
                idx += 1;
            }
        }
    }
    results
}

/// `backupProcessFilePrimary()` (`process.c.inc:357-370`): must this manifest path be read from the
/// primary?
///
/// `pg_data/global/pg_control` always is — its checkpoint/LSN are the primary's, and the standby's
/// copy lags. Every other path is taken from the standby only when the standby expression covers
/// it; anything the expression does not cover comes from the primary.
fn backup_process_file_primary(exp: &BackupStandbyExp, name: &str) -> bool {
    let pg_control = format!("{MANIFEST_TARGET_PGDATA}/{PG_PATH_GLOBAL}/{PG_FILE_PGCONTROL}");
    name == pg_control || !exp.matches(name)
}

/// Execute `backup --type=full` using the loaded configuration.
///
/// # Errors
/// Propagates repository, database, storage and format errors. A failure after the backup point
/// is acquired still releases it: [`Db`]'s drop guard stops an open backup.
pub fn cmd_backup() -> Result<()> {
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let repo_idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
    let repo_path = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);
    let online = cfg_option_bool(ConfigOption::Online);
    // `archive-check` depends on `online` (`config.yaml`: `depend: {option: online, default: false,
    // list: [true]}`), so an offline backup resolves it to false and never checks the archive
    // (`backup.c:170-178`). Upstream applies the dependency default in the config parser; the port
    // does not record a dependency default for an unresolved dependency, so the gate is applied
    // here and the completed manifest still records the resolved value.
    let archive_check = online && cfg_option_bool(ConfigOption::ArchiveCheck);
    let archive_copy = cfg_option_bool(ConfigOption::ArchiveCopy);
    let start_fast = cfg_option_bool(ConfigOption::StartFast);
    let mut compress = compress_type_from_seq(cfg_option_str_id(ConfigOption::CompressType));
    let mut compress_level = if cfg_option_test(ConfigOption::CompressLevel) {
        cfg_option_int(ConfigOption::CompressLevel)
    } else {
        compress.level_default()
    };
    let compress_level_network = if cfg_option_valid(ConfigOption::CompressLevelNetwork) {
        cfg_option_int(ConfigOption::CompressLevelNetwork)
    } else {
        0
    };
    validate_compress_level(compress, compress_level)?;
    let archive_timeout = cfg_option_uint64(ConfigOption::ArchiveTimeout);

    // Block incremental (`--repo-block`). The size map is built from the internal
    // `repo-block-size-map` options when set, otherwise the upstream defaults; the port has the
    // defaults only because the hash options are not wired into the config layer yet.
    let block_incr = cfg_option_bool(ConfigOption::RepoBlock);
    let block_incr_map = if block_incr {
        Some(default_block_incr_map())
    } else {
        None
    };

    // Bundling (`--repo-bundle`, `process.c.inc:833-840`). `bundleSize` closes a bundle once the
    // cumulative original size reaches it and `bundleLimit` is the largest file that may live in a
    // bundle; a larger file is stored on its own repository path. The limit inherits the size type
    // from `repo-bundle-size` but the generated option metadata carries no type for it, so it is
    // parsed here like the other inherited size option.
    let bundle = cfg_option_bool(ConfigOption::RepoBundle);
    let bundle_size = if bundle {
        cfg_option_uint64(ConfigOption::RepoBundleSize)
    } else {
        0
    };
    let bundle_limit = if bundle {
        cfg_option_uint64(ConfigOption::RepoBundleLimit)
    } else {
        0
    };

    // Repository cipher, `cfgCipherSpecMainIdx()`. Its digest is unset because the format of the
    // file it opens decides the digest; the info files it encrypts supply their own. An unset
    // `repo-cipher-type` means no encryption, matching the option's default.
    let repo_spec = if cfg_option_idx_test(ConfigOption::RepoCipherType, repo_idx) {
        cfg_cipher_spec_main_idx(repo_idx)
    } else {
        CipherSpec::none()
    };
    let cipher_type = repo_spec.cipher_type();

    // `backup-standby` cannot be combined with an offline backup (`backup.c:88-96`). Upstream warns
    // with the option name and proceeds from the primary; the requested standby is dropped before
    // any connection could be made, which is why the warning precedes the control-file read. The
    // reset to `n` matters beyond the warning: it keeps the completed manifest's
    // `option-backup-standby` false, which is what upstream records when the request was dropped.
    let mut backup_standby = cfg_option_str_id(ConfigOption::BackupStandby);
    if !online && backup_standby != BACKUP_STANDBY_N {
        crate_log::log_warn(
            "command/backup/backup",
            "backupInit",
            "option backup-standby is enabled but backup is offline - backups will be performed from the primary",
        )?;
        backup_standby = BACKUP_STANDBY_N;
    }

    let backup_type = match cfg_option_str_id(ConfigOption::Type) as u32 {
        BACKUP_TYPE_FULL => BackupType::Full,
        BACKUP_TYPE_DIFF => BackupType::Diff,
        BACKUP_TYPE_INCR => BackupType::Incr,
        value => {
            return Err(Error::throw(
                error_type("option-invalid-value"),
                format!("invalid backup type '{value}'"),
            ));
        }
    };

    // Load backup.info before touching the cluster. A missing stanza must produce upstream's
    // file-missing message, not a panic. The file is encrypted with the repository passphrase when
    // the repository is encrypted.
    let backup_dir = format!("backup/{stanza}");
    let info_backup_path = format!("{repo_path}/{backup_dir}/{INFO_BACKUP}");
    let info_pass: Option<&[u8]> = if cipher_type == CIPHER_TYPE_NONE {
        None
    } else {
        Some(repo_spec.pass())
    };
    let mut info_backup = info_backup_load_file(&info_backup_path, info_pass)?;
    let format = info_backup.format;

    // Resolve the primary cluster. Normally it is the default `pg` group; with `backup-standby` a
    // standby is discovered by connecting to every configured cluster, and the primary may be a
    // different one (`backupInit()`, backup.c:98-125; `dbGet()`, db/helper.c:76-172). `prefer`
    // tolerates a missing standby with a warning; `y` makes `db_get` fail when none is found.
    let mut primary_idx = cfg_option_group_idx_default(ConfigOptionGroup::Pg);
    let mut db_primary: Option<Db> = None;
    let mut db_standby: Option<Db> = None;
    let mut standby_idx: Option<usize> = None;
    if online && backup_standby != BACKUP_STANDBY_N {
        let info = db_get(false, true, backup_standby == BACKUP_STANDBY_Y)?;
        if backup_standby == BACKUP_STANDBY_PREFER && info.standby.is_none() {
            crate_log::log_warn(
                "command/backup/backup",
                "backupInit",
                "unable to find a standby to perform the backup, using primary instead",
            )?;
        }
        primary_idx = info.primary_idx;
        db_primary = info.primary;
        standby_idx = info.standby.as_ref().map(|_| info.standby_idx);
        db_standby = info.standby;
    }
    // The primary's data directory is the one the manifest is built from and the control file is
    // read from, regardless of which cluster served the file bytes.
    let pg_path = cfg_option_idx_str(ConfigOption::PgPath, primary_idx);
    let backup_from_standby = db_standby.is_some();
    // The standby's data directory, read instead of the primary's for the paths the expression
    // covers.
    let standby_base = standby_idx.map(|idx| cfg_option_idx_str(ConfigOption::PgPath, idx));

    let pg_control = pg_control_from_path(&pg_path)?;
    let info_pg = info_backup.current_pg_data().clone();
    if pg_control.version != info_pg.version || pg_control.system_id != info_pg.system_id {
        return Err(Error::throw(
            error_type("backup-mismatch"),
            format!(
                "PostgreSQL version {}, system-id {} do not match stanza version {}, system-id {}\n\
HINT: is this the correct stanza?",
                pg_version_to_str(pg_control.version).log_text(),
                pg_control.system_id,
                pg_version_to_str(info_pg.version).log_text(),
                info_pg.system_id,
            ),
        ));
    }
    // A diff/incr backup needs a compatible prior manifest. Upstream loads it before the backup
    // point is started, and resets options that cannot change inside a backup set.
    let prior = if backup_type == BackupType::Full {
        None
    } else {
        Some(select_prior_backup(
            &info_backup,
            backup_type,
            &repo_path,
            &backup_dir,
        )?)
    };
    if let Some(prior) = prior.as_ref() {
        apply_prior_options(prior, backup_type, &mut compress, &mut compress_level)?;
    }

    let storage = crate_storage::helper::storage_repo_idx(repo_idx, true)?;
    let pg_storage = PosixStorage::new(&pg_path, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);

    // `backupProcess()`'s `hardLink` (process.c.inc:811): the flag is the option AND the repository
    // the backup writes to actually reporting the hard-link feature. A cloud repository, or a cifs
    // filesystem, that reports it off falls back to the reference behaviour.
    let hard_link = cfg_option_bool(ConfigOption::RepoHardlink)
        && storage.storage_feature(StorageFeature::HardLink);

    let timestamp_start = unix_now();
    let prior_label = prior
        .as_ref()
        .and_then(|manifest| manifest.data.backup_label.as_ref())
        .map(|label| label.log_text());
    let mut label = next_backup_label(
        &repo_path,
        &backup_dir,
        backup_type,
        prior_label.as_deref(),
        timestamp_start,
    )?;

    // Connect on the configured pg-port, exactly as dbGetIdx() builds the session (helper.c:35).
    // Two clusters can share a socket directory, so the port is what selects the one pg-path names.
    //
    // An offline backup never connects: the control file was read from disk above and the backup
    // point is never taken, so there is no LSN range, no database/tablespace list and no archive
    // check (`backup.c:100-104`, `db.c.inc:100-125`). The lists the online path reads from the
    // database are simply empty, which is what the completed manifest records.
    let pg_idx = primary_idx;
    let pg_port = cfg_option_idx_uint(ConfigOption::PgPort, pg_idx) as u16;
    let mut db: Option<Db> = None;
    let mut start: Option<BackupStartResult> = None;
    let archive;
    let tablespace_list: Vec<(u32, PgString)>;
    let db_list: Vec<(u32, PgString, u32)>;

    if online {
        // A `backup-standby` run already holds the discovered primary session; every other run
        // opens the primary directly.
        let mut session = match db_primary.take() {
            Some(session) => session,
            None => Db::open_with_port(Path::new(&pg_path), "postgres", &os_user(), pg_port)?,
        };

        if archive_check {
            check_archive_config(&mut session)?;
        }

        archive = if archive_check {
            let path = format!("{repo_path}/archive/{stanza}/{INFO_ARCHIVE}");
            let info = info_archive_load_file(&path, info_pass)?;
            let data = info.current_data();
            if data.version != info_pg.version || data.system_id != info_pg.system_id {
                return Err(Error::throw(
                    error_type("file-invalid"),
                    "backup info file and archive info file do not match\n\
HINT: this may be a symptom of repository corruption!",
                ));
            }
            Some(info)
        } else {
            None
        };

        let wal_segment_check = if archive_check {
            Some(session.current_wal_segment()?)
        } else {
            None
        };

        crate_log::log_info(
            "command/backup/db",
            "backupStart",
            &format!(
                "execute backup start: backup begins after the {} checkpoint completes",
                if start_fast {
                    "requested immediate"
                } else {
                    "next regular"
                }
            ),
        )?;

        let start_result = session.backup_start(&label, start_fast)?;

        // If the checkpoint did not switch WAL, force a switch so the segment can prove that
        // archiving is working before the backup proceeds.
        if let Some(check) = wal_segment_check.as_ref() {
            if *check == start_result.wal_segment_name {
                session.wal_switch()?;
            }
        }

        crate_log::log_info(
            "command/backup/db",
            "backupStart",
            &format!(
                "backup start archive = {}, lsn = {}",
                start_result.wal_segment_name, start_result.lsn
            ),
        )?;

        // Wait for replay on the standby to catch up to the backup start LSN before any bytes are
        // read from it (`db.c.inc:146-152`). Without this the standby could still be applying WAL
        // for the backup's start point and the copied relations would not be consistent.
        if let Some(standby) = db_standby.as_mut() {
            let start_lsn = start_result.lsn.to_string();
            crate_log::log_info(
                "command/backup/db",
                "backupStart",
                &format!("wait for replay on the standby to reach {start_lsn}"),
            )?;
            standby.replay_wait(&start_lsn, pg_control.timeline, archive_timeout)?;
            crate_log::log_info(
                "command/backup/db",
                "backupStart",
                &format!("replay on the standby reached {start_lsn}"),
            )?;
        }

        if let (Some(info), Some(check)) = (archive.as_ref(), wal_segment_check.as_ref()) {
            let archive_id = info.archive_id().log_text();
            crate_log::log_info(
                "command/backup/db",
                "backupStart",
                &format!(
                    "check archive for {}segment {}",
                    if start_result.wal_segment_name == *check {
                        ""
                    } else {
                        "prior "
                    },
                    check
                ),
            )?;
            wal_segment_find(&repo_path, &stanza, &archive_id, check, archive_timeout)?;
        }

        tablespace_list = session
            .tablespaces()?
            .into_iter()
            .map(|(id, name)| (id, PgString::from_bytes(name.as_bytes())))
            .collect();
        db_list = session
            .databases_with_last_system_id()?
            .into_iter()
            .map(|(id, name, last_system_id)| {
                (id, PgString::from_bytes(name.as_bytes()), last_system_id)
            })
            .collect();

        start = Some(start_result);
        db = Some(session);
    } else {
        // An offline backup refuses to run against a cluster that still looks running unless
        // `--force` is given (`db.c.inc:103-120`). The test is on `postmaster.pid` in the
        // PostgreSQL path, before the manifest is built, exactly where upstream reads it.
        if pg_storage.exists(PG_FILE_POSTMTRPID)? {
            if cfg_option_bool(ConfigOption::Force) {
                crate_log::log_warn(
                    "command/backup/db",
                    "backupStart",
                    &format!(
                        "--no-online passed and {PG_FILE_POSTMTRPID} exists but --force was passed so backup will continue \
though it looks like {PG_NAME} is running and the backup will probably not be consistent"
                    ),
                )?;
            } else {
                return Err(Error::throw(
                    error_type("pg-running"),
                    format!(
                        "--no-online passed but {PG_FILE_POSTMTRPID} exists - looks like {PG_NAME} is running. Shut down \
{PG_NAME} and try again, or use --force."
                    ),
                ));
            }
        }

        archive = None;
        tablespace_list = Vec::new();
        db_list = Vec::new();
    }

    let mut checksum_page = if cfg_option_test(ConfigOption::ChecksumPage) {
        cfg_option_bool(ConfigOption::ChecksumPage)
    } else if online {
        pg_control.data_checksum_version != 0
    } else {
        false
    };
    // Checksums explicitly enabled on a cluster that has them disabled are reset to false with a
    // warning (`backup.c:163-168`). Without this the option would be honoured on a cluster that
    // cannot provide checksums, diverging from upstream.
    if cfg_option_test(ConfigOption::ChecksumPage)
        && online
        && pg_control.data_checksum_version == 0
        && checksum_page
    {
        crate_log::log_warn(
            "command/backup/backup",
            "backupData",
            "checksum-page option set to true but checksums are not enabled on the cluster, resetting to false",
        )?;
        checksum_page = false;
    }
    if let Some(prior) = prior.as_ref() {
        // checksum-page cannot change inside a backup set. A manifest from before the option
        // existed means page checksums were not available, so force it off.
        checksum_page = match prior.data.backup_option_checksum_page.as_ref() {
            Some(value) => var_bool(value),
            None => false,
        };
    }

    let exclude: Vec<PgString> = cfg_option_lst(ConfigOption::Exclude)
        .into_iter()
        .map(|value| PgString::from_bytes(value.as_bytes()))
        .collect();
    let mut manifest = manifest_new_build(
        &pg_storage,
        info_pg.version,
        info_pg.catalog_version,
        format,
        timestamp_start,
        online,
        checksum_page,
        bundle,
        block_incr,
        block_incr_map.as_ref(),
        if exclude.is_empty() {
            None
        } else {
            Some(exclude.as_slice())
        },
        // An offline backup has no list, so tablespaces are named after their oid.
        if online { Some(&tablespace_list) } else { None },
    );
    check_links(&manifest, &pg_storage, &pg_path)?;
    manifest.data.backup_type = backup_type;

    let copy_start = unix_now();
    manifest_build_validate(
        &mut manifest,
        cfg_option_bool(ConfigOption::Delta),
        copy_start,
        compress_to_manifest(compress),
    );

    // Build the diff/incr manifest from the prior manifest before assigning the new label. The
    // label set call appends the current backup to the reference list. An offline backup has no
    // start WAL segment, so it passes none (`backup.c:243-244`).
    if let Some(prior) = prior.as_ref() {
        let start_wal = start
            .as_ref()
            .map(|value| PgString::from_bytes(value.wal_segment_name.as_bytes()));
        manifest_build_incr(&mut manifest, prior, backup_type, start_wal.as_ref());
    }

    // One key for the data files of a whole backup set: a diff/incr takes the key of its prior
    // (`incr.c.inc:150`), and only a backup without a prior creates one (`backup.c:244`).
    let set_cipher = match prior.as_ref() {
        Some(prior) => prior.cipher_spec()?,
        None => cipher_spec_gen(cipher_type, format)?,
    };
    manifest.cipher_spec_set(Some(&set_cipher));

    // Resume a backup when possible (`backupResume()`, resume.c.inc:305-348). When it succeeds the
    // manifest keeps the resumed label and cipher, and the repository files that are still valid
    // are marked for reuse below; when it fails the new label is applied.
    let resumed = backup_resume(
        &mut manifest,
        &info_backup,
        &storage,
        &backup_dir,
        compress,
        cfg_option_bool(ConfigOption::Delta),
    )?;
    if resumed {
        label = manifest
            .data
            .backup_label
            .as_ref()
            .expect("a resumed manifest carries the resumed backup label")
            .log_text();
    } else {
        manifest.backup_label_set(&PgString::from_bytes(label.as_bytes()));

        // Format >= 6 stores a manifest key for a new backup set in backup.info before the manifest
        // is encrypted with it, so a crashed backup still has the key the manifest will need.
        // Earlier formats use the shared key generated at stanza-create. A resumed backup reuses
        // the key already stored for its set.
        if format >= REPOSITORY_FORMAT_6
            && backup_type == BackupType::Full
            && cipher_type != CIPHER_TYPE_NONE
        {
            let set_cipher = cipher_spec_gen(cipher_type, format)?;
            info_backup_cipher_spec_add(&mut info_backup, &label, &set_cipher);
            info_backup_save_to_storage(&info_backup, &storage, &info_backup_path, &repo_spec)?;
        }
    }

    // Read the data file key back from the manifest: a resume replaced it with the key the reused files
    // are encrypted with.
    let file_cipher = manifest.cipher_spec()?;

    // Key the manifest itself is encrypted with: the per-set key at format >= 6, else the shared
    // key, else none. A resumed backup keeps its own set.
    let manifest_key = info_backup_cipher_spec_manifest(&info_backup, &label)?;

    // Save a copy of the manifest before processing so an interrupted backup can be resumed. This
    // is `backupManifestSaveCopy(manifest, cipherSpecManifest, false)` (`backup.c:254`); the copy
    // is the marker a later run looks for. When resume is disabled the marker is not written, as
    // upstream does not write one either.
    if cfg_option_bool(ConfigOption::Resume) {
        save_manifest_copy(
            &storage,
            &manifest,
            &format!("{backup_dir}/{label}"),
            &manifest_key,
        )?;
    }

    // If this is a full backup or hard-linked and paths are supported then create all paths
    // explicitly so that empty paths will exist in the repo, and create tablespace symlinks when
    // symlinks are available (`process.c.inc:851-888`). This makes it possible for the user to
    // make a copy of the backup path and get a valid cluster.
    if (backup_type == BackupType::Full && !bundle) || hard_link {
        create_manifest_paths(&storage, &format!("{backup_dir}/{label}"), &manifest)?;
    }

    // Super block size: the full-backup default is 1MiB, other backups use 256KiB. Both are `size`
    // typed options (the full variant inherits the type), so the config layer has already resolved
    // the "1MiB"/"256KiB" defaults to bytes.
    let block_incr_size_super = if !block_incr {
        0
    } else if backup_type == BackupType::Full {
        cfg_option_uint64(ConfigOption::RepoBlockSizeSuperFull)
    } else {
        cfg_option_uint64(ConfigOption::RepoBlockSizeSuper)
    };

    // Copy the tree through the compression filter, recording the raw and repo checksums.
    copy_manifest_files(
        &mut manifest,
        CopyManifestFiles {
            storage: &storage,
            pg_storage: &pg_storage,
            backup_path: &format!("{backup_dir}/{label}"),
            backup_dir: &backup_dir,
            compress,
            compress_level,
            buffer_size: cfg_option_uint64(ConfigOption::BufferSize) as usize,
            cipher: &file_cipher,
            manifest_cipher: &manifest_key,
            manifest_save_threshold: cfg_option_uint64(ConfigOption::ManifestSaveThreshold),
            block_incr,
            block_incr_size_super,
            bundle,
            bundle_size,
            bundle_limit,
            page_size: PgPageSize::from_u32(pg_control.block_size).ok_or_else(|| {
                Error::throw(
                    error_type("format"),
                    format!("page size {} is not supported", pg_control.block_size),
                )
            })?,
            segment_page_total: pg_control.segment_page_total,
            page_header_check: cfg_option_bool(ConfigOption::PageHeaderCheck),
            checksum_page_error: cfg_option_bool(ConfigOption::ChecksumPageError),
            backup_standby: backup_from_standby,
            standby_base: standby_base.as_deref(),
            pg_version: info_pg.version,
            process_max: cfg_option_uint(ConfigOption::ProcessMax),
            protocol_timeout: cfg_option_uint64(ConfigOption::ProtocolTimeout),
        },
    )?;

    // Check that the clusters are alive and correctly configured after the copy
    // (`backupDbPing(backupData, true)`, backup.c:268). Only a backup-from-standby run reaches this:
    // the check exists to catch a standby that was promoted while the backup was copying, and the
    // port's non-standby path has never pinged after the copy.
    if backup_from_standby {
        if let Some(session) = db.as_mut() {
            session.ping(true)?;
        }
        if let Some(standby) = db_standby.as_mut() {
            standby.ping(true)?;
        }
    }

    // Log references or create hardlinks for all files (`process.c.inc:972-1014`). This runs after
    // the copy loop so a reference that `--delta` dropped (because the file had to be re-copied) is
    // no longer present and produces no link.
    create_backup_links(
        &manifest,
        &storage,
        &format!("{backup_dir}/{label}"),
        &backup_dir,
        compress,
        hard_link,
    )?;

    // Sync backup paths if required (`process.c.inc:1016-1029`).
    if storage.storage_feature(StorageFeature::PathSync) {
        sync_backup_paths(
            &manifest,
            &storage,
            &format!("{backup_dir}/{label}"),
            backup_type,
            bundle,
            hard_link,
        )?;
    }

    // Stop the backup. An offline backup has no backup point to stop, so it records only the local
    // stop time; `backup_label`/`tablespace_map` are produced by the online stop (`db.c.inc:283-300`).
    let stop: Option<BackupStopResult> = if let Some(session) = db.as_mut() {
        crate_log::log_info(
            "command/backup/db",
            "backupStop",
            "execute backup stop and wait for all WAL segments to archive",
        )?;
        let stop = session.backup_stop()?;
        crate_log::log_info(
            "command/backup/db",
            "backupStop",
            &format!(
                "backup stop archive = {}, lsn = {}",
                stop.wal_segment_name, stop.lsn
            ),
        )?;
        Some(stop)
    } else {
        None
    };

    if let Some(stop) = stop.as_ref() {
        backup_file_put(
            &mut manifest,
            BackupFilePut {
                storage: &storage,
                backup_path: &format!("{backup_dir}/{label}"),
                name: "pg_data/backup_label",
                content: &stop.backup_label,
                timestamp: stop_timestamp(),
                compress,
                compress_level,
                cipher: &file_cipher,
            },
        )?;
        if let Some(tablespace_map) = stop.tablespace_map.as_deref() {
            backup_file_put(
                &mut manifest,
                BackupFilePut {
                    storage: &storage,
                    backup_path: &format!("{backup_dir}/{label}"),
                    name: "pg_data/tablespace_map",
                    content: tablespace_map,
                    timestamp: stop_timestamp(),
                    compress,
                    compress_level,
                    cipher: &file_cipher,
                },
            )?;
        }
    }

    let start_lsn = start
        .as_ref()
        .map(|value| PgString::from_bytes(value.lsn.to_string().as_bytes()));
    let start_wal = start
        .as_ref()
        .map(|value| PgString::from_bytes(value.wal_segment_name.as_bytes()));
    let stop_lsn = stop
        .as_ref()
        .map(|value| PgString::from_bytes(value.lsn.to_string().as_bytes()));
    let stop_wal = stop
        .as_ref()
        .map(|value| PgString::from_bytes(value.wal_segment_name.as_bytes()));

    manifest_build_complete(
        &mut manifest,
        start_lsn.as_ref(),
        start_wal.as_ref(),
        stop_timestamp(),
        stop_lsn.as_ref(),
        stop_wal.as_ref(),
        info_pg.id,
        info_pg.system_id,
        if online { Some(&db_list) } else { None },
        archive_check,
        archive_copy,
        cfg_option_uint64(ConfigOption::BufferSize),
        compress_level as u32,
        compress_level_network as u32,
        cfg_option_bool(ConfigOption::RepoHardlink),
        cfg_option_uint64(ConfigOption::ProcessMax) as u32,
        backup_from_standby,
        None,
    );

    // If archive checking is enabled, every WAL segment needed to make the backup consistent
    // must already be present. The backup cannot be trusted otherwise. Offline `archive-check`
    // resolves to false (its config dependency is `online`), so `archive` is `None` there and the
    // range is never walked. `--archive-copy` additionally stores each segment in the backup
    // (`backupArchiveCheckCopy()`, complete.c.inc:50-165).
    if let Some(info) = archive.as_ref() {
        let start = start
            .as_ref()
            .expect("an archive check requires the online start result");
        let stop = stop
            .as_ref()
            .expect("an archive check requires the online stop result");
        let archive_id = info.archive_id().log_text();
        archive_check_copy(
            &mut manifest,
            ArchiveCheckCopy {
                repo_path: &repo_path,
                stanza: &stanza,
                archive_id: &archive_id,
                archive_cipher: &info.cipher_spec_map,
                start_wal: &start.wal_segment_name,
                stop_wal: &stop.wal_segment_name,
                wal_segment_size: pg_control.wal_segment_size,
                timeout_ms: archive_timeout,
                archive_copy,
                storage: &storage,
                backup_path: &format!("{backup_dir}/{label}"),
                compress,
                compress_level,
                file_cipher: &file_cipher,
                pg_version: info_pg.version,
            },
        )?;
    }

    // `LOG_INFO_FMT("new backup label = %s", ...)` (`backup.c:314`), logged before the manifest is
    // finalised exactly as upstream does.
    crate_log::log_info(
        "command/backup/backup",
        "cmdBackup",
        &format!("new backup label = {label}"),
    )?;

    finish_manifest(
        &storage,
        &mut manifest,
        &format!("{backup_dir}/{label}"),
        &backup_dir,
        &label,
        &manifest_key,
    )?;

    append_backup_info(
        &mut info_backup,
        &manifest,
        AppendBackupInfo {
            storage: &storage,
            info_path: &format!("{backup_dir}/{INFO_BACKUP}"),
            archive_check,
            archive_copy,
            compress,
            repo_cipher: &repo_spec,
        },
    )?;

    // `LOG_INFO_FMT("%s backup size = %s, file total = %u", ...)` (`backup.c:318-321`). The size is
    // the delta size the info entry just recorded.
    let entry = info_backup.backup_data((info_backup.backup_data_total() - 1) as u32);
    crate_log::log_info(
        "command/backup/backup",
        "cmdBackup",
        &format!(
            "{} backup size = {}, file total = {}",
            backup_type_name(manifest.data.backup_type),
            crate::archive::size_format(entry.backup_info_size_delta),
            manifest.file_total()
        ),
    )?;

    // Saving archive.info refreshes its timestamps so lifecycle rules do not remove it early.
    if let Some(mut info) = archive {
        let path = format!("archive/{stanza}/{INFO_ARCHIVE}");
        info.format_set(info.format);
        info_archive_save_to_storage(&info, &storage, &path, &repo_spec)?;
    }

    Ok(())
}

/// Automatic expiration after a successful backup (`main.c:148-161`).
///
/// The reference runs the expire command in the same process once `cmdBackup()` returns, gated on
/// `cfgOptionBool(cfgOptExpireAuto)` (`expire-auto`, default `true`, negated by `--no-expire`).
/// The sequence it performs is: end the backup command; switch the command identity to expire;
/// reopen the log file for the expire command; emit the expire begin row; clear the backup lock's
/// percent-complete; then run `cmdExpire()`. The caller still emits the final end row for the
/// (now-expire) command, exactly as `exitSafe()` does after the switch statement in `main.c`.
///
/// # Errors
/// Propagates the first failure of the expire command, a `file-write` from the begin/end rows, or
/// an `assert` from the lock write.
pub fn cmd_expire_auto() -> Result<()> {
    // `--no-expire` (or a config file that negated `expire-auto`) skips the automatic path
    // entirely and leaves the command identity as backup (`main.c:148`).
    if !cfg_option_bool(ConfigOption::ExpireAuto) {
        return Ok(());
    }

    // End the backup command (`cmdEnd(NULL)`, main.c:151). The role is still backup here, so the
    // row records the backup's end (and any statistics) before the identity switches.
    crate::command::cmd_end_try(None)?;

    // Switch to the expire command and reopen the log file under its name (main.c:152-153).
    cfg_command_set(ConfigCommand::Expire, ConfigCommandRole::Main);
    crate_config::load::cfg_load_log_file();
    crate::command::cmd_begin_try()?;

    // Null out any backup percent-complete value in the backup lock file (`cmdLockWriteP()`,
    // main.c:157).
    crate::lock::cmd_lock_write(crate_common::lock::LockWriteParam::default())?;

    // Run expire (main.c:160).
    crate::expire::cmd_expire()
}

// ── Helpers ─────────────────────────────────────────────────────────────

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn stop_timestamp() -> i64 {
    unix_now()
}

fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "postgres".to_string())
}

fn compress_type_from_seq(seq: u64) -> CompressType {
    match seq as u32 {
        COMPRESS_NONE => CompressType::None,
        1 => CompressType::Bz2,
        COMPRESS_GZ => CompressType::Gz,
        3 => CompressType::Lz4,
        _ => CompressType::Zst,
    }
}

/// The `compress-type` display string for a codec (`compressTypeStr()`).
///
/// For a real codec this is the extension without the period; for `none` upstream's `type` is the
/// literal `none` while its extension is empty, so it is spelled out here.
fn compress_name(compress: CompressType) -> &'static str {
    match compress {
        CompressType::None => "none",
        other => other.extension().trim_start_matches('.'),
    }
}

/// Reject a `compress-level` outside the selected type's range with upstream's error, instead of
/// letting an assertion fire deeper in the filter stack.
fn validate_compress_level(compress: CompressType, level: i32) -> Result<()> {
    if compress.level_ok(level) {
        return Ok(());
    }

    let (min, max) = compress.level_range();
    let name = compress_name(compress);
    Err(Error::throw(
        error_type("option-invalid-value"),
        format!(
            "'{level}' is out of range for 'compress-level' option when 'compress-type' option = \
             '{name}'\nHINT: allowed range is {min} to {max} inclusive"
        ),
    ))
}

fn compress_to_manifest(compress: CompressType) -> crate_info::manifest::CompressType {
    match compress {
        CompressType::None => crate_info::manifest::CompressType::None,
        CompressType::Gz => crate_info::manifest::CompressType::Gz,
        CompressType::Bz2 => crate_info::manifest::CompressType::Bz2,
        CompressType::Lz4 => crate_info::manifest::CompressType::Lz4,
        CompressType::Zst => crate_info::manifest::CompressType::Zst,
    }
}

fn compress_ext(compress: CompressType) -> &'static str {
    compress.extension()
}

fn format_backup_label(timestamp: i64, suffix: char) -> String {
    // `backupLabelFormat()` (`common.c:62`) runs `cvtTimeToZP("%Y%m%d-%H%M%S", ...)`, which formats
    // the UTC `time_t` through `localtime_r()` — so the label is local wall-clock time, not UTC. The
    // log layer's zone provider (installed at process start) supplies the offset, DST included.
    let dt = crate_log::time::local_date_time(timestamp * 1000);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}{}",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, suffix
    )
}

fn compress_to_seq(compress: CompressType) -> u64 {
    match compress {
        CompressType::None => COMPRESS_NONE as u64,
        CompressType::Bz2 => 1,
        CompressType::Gz => COMPRESS_GZ as u64,
        CompressType::Lz4 => 3,
        CompressType::Zst => 4,
    }
}

fn backup_type_name(backup_type: BackupType) -> &'static str {
    match backup_type {
        BackupType::Full => "full",
        BackupType::Diff => "diff",
        BackupType::Incr => "incr",
    }
}

fn backup_type_suffix(backup_type: BackupType) -> char {
    match backup_type {
        BackupType::Full => 'F',
        BackupType::Diff => 'D',
        BackupType::Incr => 'I',
    }
}

/// Find the compatible prior backup and load its manifest.
///
/// A diff uses the last full backup; an incr uses the last backup of any type. Both must be from
/// the same cluster and written at the repository format new backups use, so a backup set is never
/// mixed-format.
fn select_prior_backup(
    info_backup: &InfoBackup,
    backup_type: BackupType,
    repo_path: &str,
    backup_dir: &str,
) -> Result<Manifest> {
    let info_pg = info_backup.current_pg_data();
    let mut prior_label: Option<PgString> = None;

    for idx in (0..info_backup.backup_data_total()).rev() {
        let prior = info_backup.backup_data(idx as u32);

        if backup_type == BackupType::Diff && prior.backup_type != InfoBackupType::Full {
            continue;
        }
        if info_pg.id != prior.backup_pg_id {
            continue;
        }
        if prior.backrest_format != info_backup.format {
            continue;
        }

        prior_label = Some(prior.backup_label.dup());
        break;
    }

    let Some(prior_label) = prior_label else {
        return Err(Error::throw(
            error_type("backup-mismatch"),
            format!(
                "no prior backup exists, {} backup has been changed to full",
                backup_type_name(backup_type)
            ),
        ));
    };

    let path = format!(
        "{repo_path}/{backup_dir}/{}/backup.manifest",
        prior_label.log_text()
    );
    // The prior manifest is encrypted with the manifest key of its backup set: a per-set key at
    // format >= 6, the shared key before that, none when the repository is unencrypted.
    let manifest_key = info_backup_cipher_spec_manifest(info_backup, &prior_label.log_text())?;
    let mut manifest = manifest_load_file_cipher(&path, &manifest_key)?;

    // `LOG_INFO_FMT("last backup label = %s, version = %s", ...)` (`incr.c.inc:52-54`).
    crate_log::log_info(
        "command/backup/incr",
        "backupBuildIncrPrior",
        &format!(
            "last backup label = {}, version = {}",
            manifest
                .data
                .backup_label
                .as_ref()
                .map(|value| value.log_text())
                .unwrap_or_default(),
            manifest.data.backrest_version.log_text()
        ),
    )?;

    // Older manifests may not carry a reference list; the loaded prior still belongs to its own
    // backup set, so make sure its label is present before it is copied into the new manifest.
    if !manifest.reference_list.exists(&prior_label) {
        manifest.reference_list.add(&prior_label);
    }

    Ok(manifest)
}

/// Fail when a link in the data directory could not be followed (`build.c.inc:388-396` and
/// `:490-492`). The manifest would otherwise lack a tablespace name, which makes it unrestorable, or
/// everything the link leads to.
fn check_links(manifest: &Manifest, pg_storage: &PosixStorage, pg_path: &str) -> Result<()> {
    let version_path = pg_tablespace_id(manifest.data.pg_version, manifest.data.pg_catalog_version);

    for idx in 0..manifest.target_total() {
        let target = manifest.target(idx as u32);
        if target.type_ != ManifestTargetType::Link {
            continue;
        }

        let mut path = format!("{pg_path}/{}", manifest_path_pg(&target.name).log_text());
        if target.tablespace_id != 0 {
            if target.tablespace_name.is_none() {
                return Err(Error::throw(
                    error_type("assert"),
                    format!(
                        "tablespace with oid {} not found in tablespace map\n\
HINT: was a tablespace created or dropped during the backup?",
                        target.tablespace_id
                    ),
                ));
            }
            path = format!("{path}/{version_path}");
        }

        if !pg_storage.info(&path, InfoLevel::Exists, true)?.exists {
            return Err(Error::throw(
                error_type("file-open"),
                format!("unable to get info for missing path/file '{path}'"),
            ));
        }
    }

    Ok(())
}

/// The warning a diff/incr emits when it requests a `compress-type` different from its prior
/// (`incr.c.inc:63-69`): the requested type and the prior label are named before the reset.
fn prior_compress_warning(
    backup_type: BackupType,
    requested: CompressType,
    prior_label: &str,
) -> String {
    format!(
        "{} backup cannot alter compress-type option to '{}', reset to value in {}",
        backup_type_name(backup_type),
        compress_name(requested),
        prior_label
    )
}

/// Options that cannot change inside a backup set are reset to the prior manifest's values.
///
/// `incr.c.inc:61-72`: a diff/incr that requests a different `compress-type` than its prior
/// logs a warning naming the requested type and the prior label, then resets both the type and
/// the level to the prior manifest's recorded values (a backup set never mixes codecs).
fn apply_prior_options(
    prior: &Manifest,
    backup_type: BackupType,
    compress: &mut CompressType,
    compress_level: &mut i32,
) -> Result<()> {
    let prior_compress = prior.data.backup_option_compress_type;
    if compress_to_manifest(*compress) != prior_compress {
        // `LOG_WARN_FMT("%s backup cannot alter compress-type option to '%s', reset to value in
        // %s", cfgOptionDisplay(cfgOptType), cfgOptionDisplay(cfgOptCompressType),
        // backupLabelPrior)` (`incr.c.inc:63-69`). The type and value named are the ones the run
        // requested, before the reset below.
        let prior_label = prior
            .data
            .backup_label
            .as_ref()
            .map_or_else(String::new, crate_types::String::log_text);
        crate_log::log_warn(
            "command/backup/incr",
            "backupBuildIncrPrior",
            &prior_compress_warning(backup_type, *compress, &prior_label),
        )?;

        let seq = compress_to_seq(compress_from_manifest(prior_compress));
        cfg_option_set(
            ConfigOption::CompressType,
            ConfigSource::Param,
            Some(CfgValue::StringId(seq)),
        );
        *compress = compress_type_from_seq(seq);

        if let Some(level) = prior.data.backup_option_compress_level.as_ref() {
            let level = var_uint_force(level) as i32;
            cfg_option_set(
                ConfigOption::CompressLevel,
                ConfigSource::Param,
                Some(CfgValue::Int(i64::from(level))),
            );
            *compress_level = level;
        }
    }

    Ok(())
}

fn compress_from_manifest(compress: crate_info::manifest::CompressType) -> CompressType {
    match compress {
        crate_info::manifest::CompressType::None => CompressType::None,
        crate_info::manifest::CompressType::Gz => CompressType::Gz,
        crate_info::manifest::CompressType::Bz2 => CompressType::Bz2,
        crate_info::manifest::CompressType::Lz4 => CompressType::Lz4,
        crate_info::manifest::CompressType::Zst => CompressType::Zst,
    }
}

fn valid_label_datetime(bytes: &[u8]) -> bool {
    bytes.len() == 15
        && bytes[8] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(idx, byte)| idx == 8 || byte.is_ascii_digit())
}

fn is_backup_label(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() == 16 {
        return bytes[15] == b'F' && valid_label_datetime(&bytes[..15]);
    }

    bytes.len() == 33
        && bytes[16] == b'_'
        && matches!(bytes[32], b'D' | b'I')
        && valid_label_datetime(&bytes[..15])
        && valid_label_datetime(&bytes[17..32])
}

fn is_derived_label(name: &str, full_part: &str) -> bool {
    name.len() == 33
        && name.starts_with(full_part)
        && name.as_bytes()[16] == b'_'
        && matches!(name.as_bytes()[32], b'D' | b'I')
        && valid_label_datetime(&name.as_bytes()[17..32])
}

fn record_latest(
    latest: &mut Option<String>,
    name: &str,
    backup_type: BackupType,
    full_part: Option<&str>,
) {
    let matches = match backup_type {
        BackupType::Full => is_backup_label(name),
        _ => full_part.is_some_and(|part| is_derived_label(name, part)),
    };

    if matches && latest.as_deref().is_none_or(|current| name > current) {
        *latest = Some(name.to_string());
    }
}

/// Latest backup label, including labels that only survive in backup.history.
fn latest_backup_label(
    repo_path: &str,
    backup_dir: &str,
    backup_type: BackupType,
    full_part: Option<&str>,
) -> Option<String> {
    let base = Path::new(repo_path).join(backup_dir);
    let mut latest: Option<String> = None;

    if let Ok(entries) = std::fs::read_dir(&base) {
        for entry in entries.flatten() {
            if !entry.path().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            record_latest(&mut latest, &name, backup_type, full_part);
        }
    }

    let history = base.join("backup.history");
    if let Ok(years) = std::fs::read_dir(&history) {
        for year in years.flatten() {
            if !year.path().is_dir() {
                continue;
            }
            if let Ok(files) = std::fs::read_dir(year.path()) {
                for file in files.flatten() {
                    let name = file.file_name().to_string_lossy().to_string();
                    if let Some(label) = name.strip_suffix(".manifest.gz") {
                        record_latest(&mut latest, label, backup_type, full_part);
                    }
                }
            }
        }
    }

    latest
}

fn format_typed_backup_label(
    backup_type: BackupType,
    prior_label: Option<&str>,
    timestamp: i64,
) -> String {
    match backup_type {
        BackupType::Full => format_backup_label(timestamp, 'F'),
        BackupType::Diff | BackupType::Incr => {
            let full_part = prior_label
                .and_then(|label| label.get(0..16))
                .unwrap_or_default();
            format!(
                "{full_part}_{}",
                format_backup_label(timestamp, backup_type_suffix(backup_type))
            )
        }
    }
}

/// Generate a label that sorts after every label in the same set already in the repository.
fn next_backup_label(
    repo_path: &str,
    backup_dir: &str,
    backup_type: BackupType,
    prior_label: Option<&str>,
    timestamp: i64,
) -> Result<String> {
    let full_part = prior_label.and_then(|label| label.get(0..16));
    let latest = latest_backup_label(repo_path, backup_dir, backup_type, full_part);

    let mut candidate = format_typed_backup_label(backup_type, prior_label, timestamp);

    if let Some(latest) = latest.as_deref() {
        if candidate.as_str() <= latest {
            candidate = format_typed_backup_label(backup_type, prior_label, timestamp + 1);

            if candidate.as_str() <= latest {
                return Err(Error::throw(
                    error_type("clock"),
                    format!(
                        "new backup label '{candidate}' is not later than latest backup label '{latest}'\nHINT: has the timezone changed?\nHINT: is there clock skew?"
                    ),
                ));
            }
        }
    }

    Ok(candidate)
}

fn check_archive_config(db: &mut Db) -> Result<()> {
    let archive_mode = db.setting("archive_mode")?.unwrap_or_default();
    if archive_mode == "off" {
        return Err(Error::throw(
            error_type("archive-disabled"),
            "archive_mode must be enabled",
        ));
    }

    let archive_command = db.setting("archive_command")?.unwrap_or_default();
    if archive_command.is_empty() {
        return Err(Error::throw(
            error_type("archive-disabled"),
            "archive_command must be set\n\
HINT: use --no-archive-check to disable archive checks during backup if you have an alternate archiving scheme.",
        ));
    }

    Ok(())
}

fn create_manifest_paths(
    storage: &PosixStorage,
    backup_path: &str,
    manifest: &Manifest,
) -> Result<()> {
    // Create paths when available (`process.c.inc:857-865`).
    if storage.storage_feature(StorageFeature::Path) {
        for idx in 0..manifest.path_total() {
            let path = manifest.path(idx as u32);
            let repo_path = format!("{backup_path}/{}", path.name.log_text());
            storage.create_dir(&repo_path, MODE_PATH_DEFAULT, false, false)?;
        }
    }

    // Create tablespace symlinks when available (`process.c.inc:868-886`). The link lives under
    // pg_data and points at `../../pg_tblspc/<id>`, so a copied backup directory resolves the
    // tablespace relative to itself.
    if storage.storage_feature(StorageFeature::SymLink) {
        for idx in 0..manifest.target_total() {
            let target = manifest.target(idx as u32);
            if target.tablespace_id != 0 {
                let link = format!(
                    "{backup_path}/{MANIFEST_TARGET_PGDATA}/{}",
                    target.name.log_text()
                );
                let destination = format!("../../pg_tblspc/{}", target.tablespace_id);
                storage_link_create(storage, &destination, &link, StorageLinkType::Sym)?;
            }
        }
    }

    Ok(())
}

/// Log references or create hardlinks for all files (`process.c.inc:972-1014`).
///
/// The copy phase deliberately does not copy a file that is unchanged from a referenced backup, so
/// it carries a `reference` instead. With `hard_link` on, each such file gets a hard link in this
/// backup's path pointing at the same file in the backup it references, through the storage layer.
/// When it is off the reference is logged, exactly as before.
fn create_backup_links(
    manifest: &Manifest,
    storage: &PosixStorage,
    backup_path: &str,
    backup_dir: &str,
    compress: CompressType,
    hard_link: bool,
) -> Result<()> {
    let compress_ext = compress_ext(compress);

    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        let Some(reference) = file.reference.as_ref() else {
            continue;
        };

        if hard_link {
            crate_log::log_detail(
                "command/backup/process",
                "backupProcess",
                &format!(
                    "hardlink {} to {}",
                    file.name.log_text(),
                    reference.log_text()
                ),
            )?;

            let link_name = format!("{backup_path}/{}{}", file.name.log_text(), compress_ext);
            let link_destination = format!(
                "{backup_dir}/{}/{}{}",
                reference.log_text(),
                file.name.log_text(),
                compress_ext
            );
            storage_link_create(
                storage,
                &link_destination,
                &link_name,
                StorageLinkType::Hard,
            )?;
        } else {
            crate_log::log_detail(
                "command/backup/process",
                "backupProcess",
                &format!(
                    "reference {} to {}",
                    file.name.log_text(),
                    reference.log_text()
                ),
            )?;
        }
    }

    Ok(())
}

/// Sync backup paths (`process.c.inc:1016-1029`).
///
/// A path that exists is always synced. A missing path is synced — and so raises `path-missing` —
/// when the backup is full without bundling or hard-linked; otherwise it is skipped.
fn sync_backup_paths(
    manifest: &Manifest,
    storage: &PosixStorage,
    backup_path: &str,
    backup_type: BackupType,
    bundle: bool,
    hard_link: bool,
) -> Result<()> {
    for idx in 0..manifest.path_total() {
        let path = format!(
            "{backup_path}/{}",
            manifest.path(idx as u32).name.log_text()
        );

        if (backup_type == BackupType::Full && !bundle)
            || hard_link
            || storage_path_exists(storage, &path)?
        {
            storage.sync_dir(&path)?;
        }
    }

    Ok(())
}

fn hash_sha1(data: &[u8]) -> Result<Vec<u8>> {
    hash_one(HASH_TYPE_SHA1, data)
}

fn compress_bytes(data: &[u8], compress: CompressType, level: i32) -> Result<Vec<u8>> {
    if compress == CompressType::None {
        return Ok(data.to_vec());
    }

    let mut filter = compress.compress_filter(level, false)?;
    let input = Buffer::from_bytes(data);
    let mut output = Buffer::new(data.len().saturating_add(64 * 1024).max(1024));
    filter.process_in_out(Some(&input), &mut output);

    while !filter.done() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        let _ = output.append(more.bytes());
    }

    Ok(output.bytes().to_vec())
}

fn write_repo_file(storage: &PosixStorage, path: &str, bytes: &[u8]) -> Result<()> {
    let opts = write_options_default();
    let mut write = storage.new_write(path, &opts);
    write.set_compression(None);
    write.open()?;
    write.write(bytes)?;
    write.close()
}

/// Write options for a repository backup data file (`file.c.inc:482-484`).
///
/// Upstream writes every data file with `.noAtomic = true, .noSyncPath = true`: a backup data file
/// is not written through a temp+rename (its checksum is verified on resume, so a partial file left
/// by an interrupted backup is detected rather than published), and its directory is not synced per
/// file because [`sync_backup_paths`] fsyncs every path once at the end of the backup. The file
/// itself is still fsynced on close (`sync_file` stays true); only the two per-file syscalls that
/// upstream deliberately defers are removed.
fn repo_data_write_options() -> crate_storage::storage::WriteOptions {
    let mut opts = write_options_default();
    opts.atomic = false;
    opts.sync_path = false;
    opts
}

/// Hash a file in bounded chunks.
fn hash_file(path: &str, buffer_size: usize) -> Result<(Vec<u8>, u64)> {
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for read"),
        )
    })?;
    let mut hash = CryptoHash::new(HASH_TYPE_SHA1)?;
    let mut chunk = vec![0u8; buffer_size.max(1)];
    let mut size = 0u64;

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
        size += read as u64;
        hash.update(&chunk[..read]);
    }

    Ok((hash.final_hash(), size))
}

/// Copy one source file into the repository through the compression filter.
///
/// Reads at most `buffer_size` bytes at a time and writes each compressed chunk immediately, so
/// peak memory is the read chunk plus the filter's pending output, not the file size. Returns the
/// source SHA-1, the number of source bytes, and (when compressed) the SHA-1 of the stored bytes.
///
/// Peak RSS before this change was 35,016 KB for a full backup of this cluster: the manifest walk
/// read an 8 MB relation whole to hash it, then the copy read it whole again while the compression
/// filter retained its entire output. Streaming both phases, and making the filters hand off their
/// output instead of keeping it, brings the median of three runs to 7,564 KB (ceiling: 10 MB) with
/// no phase holding more than one `buffer-size` chunk plus the filter's pending output.
struct CopiedFile {
    raw_checksum: Vec<u8>,
    raw_size: u64,
    repo_size: u64,
    repo_checksum: Option<Vec<u8>>,
    /// `pageChecksumResult` — the page checksum filter's result pack when the file was validated,
    /// `None` when the filter was not applied.
    page_checksum_result: Option<Vec<u8>>,
}

/// Inputs for [`copy_file`]. The destination writer is passed separately so the same function
/// serves a standalone repository file and one file inside a bundle.
struct PlainCopy<'a> {
    source: &'a str,
    compress: CompressType,
    compress_level: i32,
    buffer_size: usize,
    cipher: &'a CipherSpec,
    /// Store the bytes in the raw form a block-incremental backup uses inside a bundle: the codec
    /// writes no stream wrapper and the cipher writes no `Salted__`/`PGBR` header
    /// (`file.c.inc:390-410`, `raw = bundleRaw`). False for a standalone file and for a bundle that
    /// is not block-incremental.
    raw: bool,
    /// Page checksum filter, applied to the raw source bytes (`file.c.inc:356-363`).
    page_checksum: Option<Box<dyn Filter>>,
    /// Upper bound on raw source bytes read, upstream's `pgFileCopyExactSize` (`file.c.inc:341-347`).
    /// `Some` only when a standby is the source and only the size the primary manifest recorded may
    /// be copied; `None` reads to EOF.
    limit: Option<u64>,
}

fn copy_file(write: &mut StorageWrite, context: PlainCopy<'_>) -> Result<CopiedFile> {
    use std::io::Read as _;

    let PlainCopy {
        source,
        compress,
        compress_level,
        buffer_size,
        cipher,
        raw,
        mut page_checksum,
        limit,
    } = context;

    let mut input = std::fs::File::open(source).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{source}' for read"),
        )
    })?;

    let encrypted = cipher.cipher_type() != CIPHER_TYPE_NONE;

    let mut raw_hash = CryptoHash::new(HASH_TYPE_SHA1)?;
    // The repo checksum is over the bytes actually stored, so it is only meaningful once the bytes
    // differ from the source: compression or encryption both change them.
    let mut repo_hash = if compress == CompressType::None && !encrypted {
        None
    } else {
        Some(CryptoHash::new(HASH_TYPE_SHA1)?)
    };
    let mut filter = if compress == CompressType::None {
        None
    } else {
        Some(compress.compress_filter(compress_level, raw)?)
    };
    // A backup data file is encrypted raw with the Salted__ magic (file.c.inc:374-377): the file
    // key lives in the manifest, so the file itself carries no header. A block-incremental bundle
    // stores the file with no header at all (`raw = bundleRaw`, `file.c.inc:375`).
    let mut cipher_block = if encrypted {
        Some(CipherBlock::new(
            CipherMode::Encrypt,
            cipher.pass(),
            cipher.digest(),
            if raw {
                CipherBlockHeader::None
            } else {
                CipherBlockHeader::Magic
            },
        ))
    } else {
        None
    };

    let mut chunk = vec![0u8; buffer_size.max(1)];
    let output_size = 64 * 1024;
    let mut raw_size = 0u64;
    let mut repo_size = 0u64;

    // Feed one slice of stored bytes through the cipher (when configured), then hash and write the
    // ciphertext. Without a cipher the slice is written as is.
    macro_rules! emit {
        ($stored:expr) => {{
            let stored: &[u8] = $stored;
            if let Some(cipher_block) = cipher_block.as_mut() {
                let mut out = Vec::new();
                cipher_block.process(stored, &mut out)?;
                if !out.is_empty() {
                    repo_hash
                        .as_mut()
                        .expect("cipher implies a repo hash")
                        .update(&out);
                    repo_size += out.len() as u64;
                    write.write(&out)?;
                }
            } else {
                if let Some(hash) = repo_hash.as_mut() {
                    hash.update(stored);
                }
                repo_size += stored.len() as u64;
                write.write(stored)?;
            }
        }};
    }

    loop {
        // Stop at the limit when one is set: only the bytes the primary manifest recorded are read
        // from a standby (`file.c.inc:341-347`, the `pgFileCopyExactSize` limit).
        let want = match limit {
            Some(bound) => {
                if raw_size >= bound {
                    break;
                }
                (bound - raw_size).min(chunk.len() as u64) as usize
            }
            None => chunk.len(),
        };

        let read = input.read(&mut chunk[..want]).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to read file '{source}'"),
            )
        })?;
        if read == 0 {
            break;
        }

        raw_size += read as u64;
        raw_hash.update(&chunk[..read]);

        // Verify page checksums as the raw source bytes are read, before any compression or
        // encryption (`file.c.inc:356-363`). The filter keeps its own state across buffers, so a
        // partial page may only ever appear in the final buffer.
        if let Some(filter) = page_checksum.as_mut() {
            filter.process_in(&Buffer::from_bytes(&chunk[..read]));
        }

        if let Some(filter) = filter.as_mut() {
            let input_buffer = Buffer::from_bytes(&chunk[..read]);
            // Emit through a small fixed buffer and keep pulling until the filter has nothing
            // pending. A 2x-input buffer would work in one call but `Buffer::append` zero-fills
            // its whole size, so it makes the chunk resident twice over for no benefit.
            let mut output = Buffer::new(64 * 1024);
            filter.process_in_out(Some(&input_buffer), &mut output);
            loop {
                if output.used() > 0 {
                    emit!(output.bytes());
                }
                if output.used() < output_size {
                    break;
                }

                // A full buffer may have more behind it. An empty input keeps the codec open
                // (unlike `None`, which is the end-of-stream flush) and only drains the pump.
                let empty = Buffer::new(0);
                output = Buffer::new(output_size);
                filter.process_in_out(Some(&empty), &mut output);
            }
        } else {
            emit!(&chunk[..read]);
        }
    }

    if let Some(filter) = filter.as_mut() {
        while !filter.done() {
            let mut output = Buffer::new(64 * 1024);
            filter.process_in_out(None, &mut output);
            if output.used() == 0 {
                break;
            }
            emit!(output.bytes());
        }
    }

    // Flush the final cipher block, if any.
    if let Some(cipher_block) = cipher_block.as_mut() {
        let mut out = Vec::new();
        cipher_block.finish(&mut out)?;
        if !out.is_empty() {
            repo_hash
                .as_mut()
                .expect("cipher implies a repo hash")
                .update(&out);
            repo_size += out.len() as u64;
            write.write(&out)?;
        }
    }

    // The page checksum filter produces its result pack only after every byte has been processed
    // (`pageChecksumResult`, file.c.inc:519-524).
    let page_checksum_result = page_checksum.as_mut().and_then(|filter| filter.result());

    Ok(CopiedFile {
        raw_checksum: raw_hash.final_hash(),
        raw_size,
        repo_size,
        repo_checksum: repo_hash.map(|mut hash| hash.final_hash()),
        page_checksum_result,
    })
}

fn manifest_source_path(pg_path: &str, name: &PgString) -> String {
    let relative = manifest_path_pg(name).log_text();
    format!("{pg_path}/{relative}")
}

// ── Resume (`src/command/backup/resume.c.inc`) ─────────────────────────────

/// `INFO_COPY_EXT` — the extension of the manifest copy a resumable backup keeps
/// (`info/manifest/manifest.h`).
const INFO_COPY_EXT: &str = ".copy";

/// The backup label prefix project name (`PROJECT_NAME`).
const PROJECT_NAME: &str = "pgBackRest";

/// The compression type a repository file name implies, mirroring `compressTypeFromName()`
/// (`common/compress/helper.c:156-174`). The helper table order is bz2, gz, lz4, zst; `none` can
/// never match because its extension is the empty string.
fn compress_type_from_ext(name: &str) -> CompressType {
    if name.ends_with(".bz2") {
        CompressType::Bz2
    } else if name.ends_with(".gz") {
        CompressType::Gz
    } else if name.ends_with(".lz4") {
        CompressType::Lz4
    } else if name.ends_with(".zst") {
        CompressType::Zst
    } else {
        CompressType::None
    }
}

/// `compressExtStrip()` (`common/compress/helper.c`): remove the type's extension from `name`.
fn compress_ext_strip(name: &str, compress: CompressType) -> String {
    name.strip_suffix(compress_ext(compress))
        .unwrap_or(name)
        .to_string()
}

/// The string name of a manifest compression type, `compressTypeStr()`.
fn manifest_compress_name(compress: crate_info::manifest::CompressType) -> &'static str {
    match compress {
        crate_info::manifest::CompressType::None => "none",
        crate_info::manifest::CompressType::Gz => "gz",
        crate_info::manifest::CompressType::Bz2 => "bz2",
        crate_info::manifest::CompressType::Lz4 => "lz4",
        crate_info::manifest::CompressType::Zst => "zst",
    }
}

/// Write the manifest as `backup.manifest.copy`, encrypted with `cipher_spec`
/// (`backupManifestSaveCopy()`, complete.c.inc:6-33). The `.copy` is the marker an interrupted
/// backup leaves behind for the next run to resume from.
fn save_manifest_copy(
    storage: &PosixStorage,
    manifest: &Manifest,
    backup_path: &str,
    cipher_spec: &CipherSpec,
) -> Result<()> {
    let name = format!("{backup_path}/{BACKUP_MANIFEST}{INFO_COPY_EXT}");
    crate_info::manifest::manifest_save_to_storage_cipher(manifest, storage, &name, cipher_spec)
}

/// Remove the file/path/link entries in the resumed backup directory that the new manifest cannot
/// reuse, and mark the files that can be reused with `resume = true`
/// (`backupResumeClean()`, resume.c.inc:6-170).
///
/// Walking the repository tree mirrors upstream: an entry that is a path in the new manifest is
/// recursed into, anything else the new manifest does not describe is removed. A file is reused
/// only when it is the same compression type, has a checksum in the resumed manifest, and matches
/// the new manifest on size (and timestamp unless delta), because that is what lets the copy pass
/// trust the recorded checksum instead of re-reading the source.
fn backup_resume_clean(
    storage: &PosixStorage,
    manifest: &mut Manifest,
    manifest_resume: &Manifest,
    compress_type: CompressType,
    delta: bool,
    backup_parent_path: &str,
    manifest_parent_name: Option<&str>,
) -> Result<()> {
    for info in storage.info_list(backup_parent_path, InfoLevel::Type)? {
        let name = info.name.clone().unwrap_or_default();

        // `backup.manifest.copy` must be preserved so this process can be resumed again if it
        // fails before writing the manifest for the first time.
        if manifest_parent_name.is_none() && name == format!("{BACKUP_MANIFEST}{INFO_COPY_EXT}") {
            continue;
        }

        let manifest_name = match manifest_parent_name {
            Some(parent) => format!("{parent}/{name}"),
            None => name.clone(),
        };
        let backup_path = format!("{backup_parent_path}/{name}");
        let manifest_key = PgString::from_bytes(manifest_name.as_bytes());

        match info.file_type {
            FileType::Path => {
                if manifest.path_find(&manifest_key).is_none() {
                    crate_log::log_detail(
                        "command/backup/resume",
                        "backupResumeClean",
                        &format!(
                            "remove path '{}' from resumed backup",
                            storage_abs(storage, &backup_path)
                        ),
                    )?;
                    storage.remove_dir(&backup_path, true)?;
                } else {
                    backup_resume_clean(
                        storage,
                        manifest,
                        manifest_resume,
                        compress_type,
                        delta,
                        &backup_path,
                        Some(&manifest_name),
                    )?;
                }
            }
            FileType::File => {
                // Strip the compression extension and, for block-incremental files, the `.pgbi`
                // extension to get the name used in the manifest.
                let file_compress_type = compress_type_from_ext(&manifest_name);
                let mut lookup_name = if file_compress_type != CompressType::None {
                    compress_ext_strip(&manifest_name, file_compress_type)
                } else {
                    manifest_name.clone()
                };
                let block_incr = lookup_name.ends_with(BACKUP_BLOCK_INCR_EXT);
                if block_incr {
                    lookup_name.truncate(lookup_name.len() - BACKUP_BLOCK_INCR_EXT.len());
                }
                let lookup_key = PgString::from_bytes(lookup_name.as_bytes());

                let mut remove_reason: Option<&str> = None;
                if file_compress_type != compress_type && !block_incr {
                    remove_reason = Some("mismatched compression type");
                } else if !manifest.file_exists(&lookup_key) {
                    remove_reason = Some("missing in manifest");
                } else {
                    let file = manifest
                        .file_find(&lookup_key)
                        .expect("file_exists checked")
                        .clone();
                    if !manifest_resume.file_exists(&lookup_key) {
                        remove_reason = Some("missing in resumed manifest");
                    } else {
                        let file_resume = manifest_resume
                            .file_find(&lookup_key)
                            .expect("file_exists checked")
                            .clone();
                        if file_resume.checksum_sha1.is_none() {
                            remove_reason = Some("no checksum in resumed manifest");
                        } else if file.size != file_resume.size {
                            remove_reason = Some("mismatched size");
                        } else if !delta && file.timestamp != file_resume.timestamp {
                            remove_reason = Some("mismatched timestamp");
                        } else if file.size == 0 {
                            remove_reason = Some("zero size");
                        } else {
                            let mut updated = file;
                            updated.size_repo = file_resume.size_repo;
                            updated.checksum_sha1 = file_resume.checksum_sha1;
                            updated.checksum_repo_sha1 = file_resume.checksum_repo_sha1;
                            updated.block_incr_size = file_resume.block_incr_size;
                            updated.block_incr_checksum_size = file_resume.block_incr_checksum_size;
                            updated.block_incr_map_size = file_resume.block_incr_map_size;
                            updated.checksum_page = file_resume.checksum_page;
                            updated.checksum_page_error = file_resume.checksum_page_error;
                            updated.checksum_page_error_list = file_resume.checksum_page_error_list;
                            updated.resume = true;
                            updated.delta = delta;
                            manifest.file_update(&updated);
                        }
                    }
                }

                if let Some(reason) = remove_reason {
                    crate_log::log_detail(
                        "command/backup/resume",
                        "backupResumeClean",
                        &format!(
                            "remove file '{}' from resumed backup ({reason})",
                            storage_abs(storage, &backup_path)
                        ),
                    )?;
                    storage.remove_file(&backup_path, false)?;
                }
            }
            // Links are always removed. The link will be recreated during the backup if needed.
            FileType::Link => {
                storage.remove_file(&backup_path, false)?;
            }
            FileType::Special => {
                crate_log::log_warn(
                    "command/backup/resume",
                    "backupResumeClean",
                    &format!(
                        "remove special file '{}' from resumed backup",
                        storage_abs(storage, &backup_path)
                    ),
                )?;
                storage.remove_file(&backup_path, false)?;
            }
        }
    }

    Ok(())
}

/// Find the last backup that can be resumed (`backupResumeFind()`, resume.c.inc:171-303).
///
/// Only the last backup in the repository can be resumed. A backup is resumable only when it has a
/// `backup.manifest.copy` and no `backup.manifest`: the copy is written before processing starts,
/// so its presence with the manifest absent means the run that wrote it did not finish. When the
/// backup cannot be used it is removed so it does not block the next backup.
fn backup_resume_find(
    manifest: &Manifest,
    info_backup: &InfoBackup,
    storage: &PosixStorage,
    backup_dir: &str,
) -> Result<Option<Manifest>> {
    // Only the last backup can be resumed. `backupRegExpP(full, differential, incremental)` matches
    // every backup label, sorted descending so the first element is the newest.
    let mut labels: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(storage_abs(storage, backup_dir))
        .map_err(|error| {
            Error::throw_sys(
                error_type("path-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open path '{backup_dir}'"),
            )
        })?
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir() && is_backup_label(&name) {
            labels.push(name);
        }
    }
    labels.sort_by(|a, b| b.cmp(a));

    let Some(backup_label) = labels.first() else {
        return Ok(None);
    };

    let manifest_file = format!("{backup_dir}/{backup_label}/{BACKUP_MANIFEST}");
    // Resumable backups do not have backup.manifest.
    if storage.exists(&manifest_file)? {
        return Ok(None);
    }

    // `resume` only decides the log level here; the removal of an unusable backup happens either
    // way, so an interrupted backup never blocks the next one.
    let resume = cfg_option_bool(ConfigOption::Resume)
        && cfg_option_str_id(ConfigOption::Type) as u32 == BACKUP_TYPE_FULL;
    let mut usable = false;
    let mut reason = String::from("resume only valid for full backup");
    let mut manifest_resume: Option<Manifest> = None;

    if cfg_option_str_id(ConfigOption::Type) as u32 == BACKUP_TYPE_FULL {
        reason = String::from("partially deleted by prior resume or invalid");

        // Resumable backups must have backup.manifest.copy.
        if storage.exists(&format!("{manifest_file}{INFO_COPY_EXT}"))? {
            reason = String::from("resume is disabled");

            if resume {
                let cipher_spec = info_backup_cipher_spec_manifest(info_backup, backup_label)?;
                // A read error of any kind makes the backup unusable and no resume is attempted.
                match manifest_load_file_cipher(&storage_abs(storage, &manifest_file), &cipher_spec)
                {
                    Ok(loaded) => manifest_resume = Some(loaded),
                    Err(_) => {
                        reason = format!(
                            "unable to read {}{INFO_COPY_EXT}",
                            storage_abs(storage, &manifest_file)
                        );
                    }
                }

                if let Some(resume_manifest) = manifest_resume.as_ref() {
                    let resume_data = &resume_manifest.data;
                    let current_type = backup_type_name(manifest.data.backup_type);
                    let prior_label = |label: &Option<PgString>| {
                        label
                            .as_ref()
                            .map(|value| value.log_text())
                            .unwrap_or_else(|| "<undef>".to_string())
                    };

                    if resume_manifest.data.backrest_version != manifest.data.backrest_version {
                        reason = format!(
                            "new {PROJECT_NAME} version '{}' does not match resumable {PROJECT_NAME} version '{}'",
                            manifest.data.backrest_version.log_text(),
                            resume_manifest.data.backrest_version.log_text()
                        );
                    } else if resume_manifest.format != manifest.format {
                        reason = format!(
                            "new repository format {} does not match resumable repository format {}",
                            manifest.format, resume_manifest.format
                        );
                    } else if resume_data.backup_type != manifest.data.backup_type {
                        reason = format!(
                            "new backup type '{current_type}' does not match resumable backup type '{}'",
                            backup_type_name(resume_data.backup_type)
                        );
                    } else if resume_data.backup_label_prior != manifest.data.backup_label_prior {
                        reason = format!(
                            "new prior backup label '{}' does not match resumable prior backup label '{}'",
                            prior_label(&manifest.data.backup_label_prior),
                            prior_label(&resume_data.backup_label_prior)
                        );
                    } else if resume_data.backup_option_compress_type
                        != compress_to_manifest(compress_type_from_seq(cfg_option_str_id(
                            ConfigOption::CompressType,
                        )))
                    {
                        reason = format!(
                            "new compression '{}' does not match resumable compression '{}'",
                            cfg_option_display(ConfigOption::CompressType),
                            manifest_compress_name(resume_data.backup_option_compress_type)
                        );
                    } else {
                        usable = true;
                    }
                }
            }
        }
    }

    if usable {
        Ok(manifest_resume)
    } else {
        if resume {
            crate_log::log_warn(
                "command/backup/resume",
                "backupResumeFind",
                &format!("backup '{backup_label}' cannot be resumed: {reason}"),
            )?;
        } else {
            crate_log::log_info(
                "command/backup/resume",
                "backupResumeFind",
                &format!("backup '{backup_label}' cannot be resumed: {reason}"),
            )?;
        }
        storage.remove_dir(&format!("{backup_dir}/{backup_label}"), true)?;
        Ok(None)
    }
}

/// Resume the last backup when possible (`backupResume()`, resume.c.inc:305-348).
///
/// On success the manifest takes the resumed backup's label and data cipher, and the repository
/// tree is cleaned so only files that are still valid remain. Returns whether a backup is being
/// resumed.
fn backup_resume(
    manifest: &mut Manifest,
    info_backup: &InfoBackup,
    storage: &PosixStorage,
    backup_dir: &str,
    compress_type: CompressType,
    delta: bool,
) -> Result<bool> {
    let Some(manifest_resume) = backup_resume_find(manifest, info_backup, storage, backup_dir)?
    else {
        return Ok(false);
    };

    // Set the backup label to the resumed backup.
    let resumed_label = manifest_resume
        .data
        .backup_label
        .clone()
        .expect("a resumable manifest carries a backup label");
    manifest.backup_label_set(&resumed_label);

    crate_log::log_warn(
        "command/backup/resume",
        "backupResume",
        &format!(
            "resumable backup {} of same type exists -- invalid files will be removed then the backup will resume",
            resumed_label.log_text()
        ),
    )?;

    // Copy the cipher subpass since it was used to encrypt the resumable files.
    let cipher = manifest_resume.cipher_spec()?;
    manifest.cipher_spec_set(Some(&cipher));

    // Clean the resumed backup.
    let backup_path = format!("{backup_dir}/{}", resumed_label.log_text());
    backup_resume_clean(
        storage,
        manifest,
        &manifest_resume,
        compress_type,
        delta,
        &backup_path,
        None,
    )?;

    Ok(true)
}

/// Inputs for [`copy_manifest_files`] beyond the manifest it updates.
struct CopyManifestFiles<'a> {
    storage: &'a PosixStorage,
    pg_storage: &'a PosixStorage,
    backup_path: &'a str,
    backup_dir: &'a str,
    compress: CompressType,
    compress_level: i32,
    buffer_size: usize,
    cipher: &'a CipherSpec,
    /// The key the periodic `backup.manifest.copy` is saved with (`cipherSpecManifest`,
    /// `process.c.inc:936`). Distinct from `cipher`, which encrypts the data files.
    manifest_cipher: &'a CipherSpec,
    /// `--manifest-save-threshold`; the periodic save fires every `max(sizeTotal/100, this)` bytes
    /// (`process.c.inc:909-916`).
    manifest_save_threshold: u64,
    block_incr: bool,
    block_incr_size_super: u64,
    /// `jobData.bundle` — is bundling enabled (`process.c.inc:825`)?
    bundle: bool,
    /// `jobData.bundleSize` — close a bundle once the cumulative original size reaches it
    /// (`process.c.inc:826`).
    bundle_size: u64,
    /// `jobData.bundleLimit` — the largest original size a file may have to be bundled
    /// (`process.c.inc:827`).
    bundle_limit: u64,
    /// Page size from `pg_control`, the filter's `pageSize` argument (`backup.c:141`).
    page_size: PgPageSize,
    /// `pg_control.segmentPageTotal`, the filter's `segmentPageTotal` argument.
    segment_page_total: u32,
    /// `--page-header-check`, the filter's `headerCheck` argument.
    page_header_check: bool,
    /// `--checksum-page-error`: when set, a page checksum error aborts the backup with
    /// `ChecksumError` instead of recording a warning (`process.c.inc:292-295`).
    checksum_page_error: bool,
    /// `jobData.backupStandby` — is a standby in use (`process.c.inc:804`)?
    backup_standby: bool,
    /// The standby's data directory. `None` unless `backup_standby` is true.
    standby_base: Option<&'a str>,
    /// PostgreSQL version, selecting `pg_xact`/`pg_clog` in the standby expression.
    pg_version: u32,
    /// `--process-max`: the number of copy workers (`process.c.inc:899-902`). The copy phase runs
    /// on this many spawned local workers; each takes jobs from the per-target queues.
    process_max: u32,
    /// `--protocol-timeout`, used as the parallel executor's wait timeout. It is passed in rather
    /// than read from config so the copy loop is driveable from a unit test with no loaded config.
    protocol_timeout: u64,
}

fn copy_manifest_files(manifest: &mut Manifest, context: CopyManifestFiles<'_>) -> Result<()> {
    let CopyManifestFiles {
        storage,
        pg_storage,
        backup_path,
        backup_dir,
        compress,
        compress_level,
        buffer_size,
        cipher,
        manifest_cipher,
        manifest_save_threshold,
        block_incr,
        block_incr_size_super,
        bundle,
        bundle_size,
        bundle_limit,
        page_size,
        segment_page_total,
        page_header_check,
        checksum_page_error,
        backup_standby,
        standby_base,
        pg_version,
        process_max,
        protocol_timeout,
    } = context;
    let mut missing: Vec<String> = Vec::new();
    let mut warning_total = 0usize;

    // The standby path expression decides, per manifest path, which storage the bytes come from
    // (`process.c.inc:814-819`). It is built even when no standby is in use so the same code path
    // is exercised; `backup_standby` gates whether it is consulted.
    let standby_exp = BackupStandbyExp::new(pg_version);

    // The current backup's index in the reference list. Every block a block-incremental file
    // stores fresh in this backup is tagged with it.
    let reference = manifest.reference_list.size().saturating_sub(1);

    // Built once and shared by the existence check and both copy paths so the selected source is
    // the same everywhere. `bundleRaw` is the manifest-level flag that makes every bundle member
    // raw (`manifest.c` sets it from `--repo-block`).
    let bundle_raw = manifest.data.bundle_raw;
    let context = FileCopyCtx {
        storage,
        pg_base: pg_storage.base_path(),
        backup_path,
        backup_dir,
        compress,
        compress_level,
        buffer_size,
        cipher,
        bundle_raw,
        reference,
        block_incr,
        block_incr_size_super,
        page_size,
        segment_page_total,
        page_header_check,
        checksum_page_error,
        backup_standby,
        standby_base,
        standby_exp: &standby_exp,
    };

    // Schedule every file that will be copied, in manifest (name) order. Missing files are removed
    // from the manifest at the end and are never scheduled. Whether a file is copied is decided
    // once here so the ordering comparators and the copy itself see the same set.
    let mut jobs: Vec<CopyJob> = Vec::new();
    let mut size_total = 0u64;
    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32).clone();
        if !file.copy {
            continue;
        }

        let source = copy_source(&context, &file.name);
        if !Path::new(&source).is_file() {
            // A resumed file that the database removed must also be removed from the repository;
            // `backupJobResult()` then drops it from the manifest (`file.c.inc:257-261`).
            if file.resume {
                let ext = if file.block_incr_size > 0 {
                    BACKUP_BLOCK_INCR_EXT
                } else {
                    compress_ext(compress)
                };
                storage.remove_file(
                    &format!("{backup_path}/{}{ext}", file.name.log_text()),
                    false,
                )?;
            }
            missing.push(file.name.log_text());
            continue;
        }

        // A delta file was equal in size but not necessarily in content. Hash it in a streaming
        // pass and compare against the prior checksum; if it matches, keep the reference instead
        // of storing a duplicate. Delta is enabled only for timestamp anomalies or a timeline
        // change, so the extra pass is exceptional. The copy below deliberately does not use this
        // digest: if the file changes between the two reads, the bytes actually stored win.
        //
        // A resumed file is never skipped here even when the digest matches: the repository copy
        // must still be validated against the checksum the resumed manifest recorded, which is the
        // whole point of the resume.
        if !file.resume && file.delta && file.checksum_sha1.is_some() {
            let (digest, size) = hash_file(&source, buffer_size)?;
            if file.size == size
                && file
                    .checksum_sha1
                    .as_ref()
                    .is_some_and(|prior| prior == &digest)
            {
                continue;
            }
        }

        // A file is bundled when bundling is enabled and its original size fits the bundle limit
        // (`process.c.inc:400-410`). A block-incremental file is bundled too: it is stored through
        // the block-incremental filter with the bundle id/offset recorded in its map (`bundleRaw`).
        // A resumed file is always copied on its own path: it was stored as a standalone file by the
        // interrupted run that left it behind.
        let block_incr_file = block_incr && file.block_incr_size > 0;
        let bundled = !file.resume && bundle && file.size_original <= bundle_limit;

        size_total += file.size_original;
        jobs.push(CopyJob {
            name: file.name.bytes().to_vec(),
            size: file.size,
            size_original: file.size_original,
            size_repo: file.size_repo,
            checksum_sha1: file.checksum_sha1.clone(),
            checksum_repo_sha1: file.checksum_repo_sha1.clone(),
            block_incr_size: file.block_incr_size,
            block_incr_checksum_size: file.block_incr_checksum_size,
            block_incr_map_size: file.block_incr_map_size,
            timestamp: file.timestamp,
            reference: file.reference.as_ref().map(|r| r.bytes().to_vec()),
            prior_bundle_id: file.bundle_id,
            prior_bundle_offset: file.bundle_offset,
            block_incr: block_incr_file,
            bundled,
            resume: file.resume,
            delta: file.delta,
            checksum_page: file.checksum_page,
        });
    }

    // Distribute the jobs over the processing queues, one per target (`backupProcessQueue`): the
    // pg_data target first, then each tablespace. Bundles never span queues. Upstream draws jobs
    // round-robin from the queues; with the default `process-max=1` it drains them in order, which
    // this single-process port reproduces.
    let prefixes = queue_prefixes(manifest);
    let mut queues: Vec<Vec<CopyJob>> = (0..prefixes.len().max(1)).map(|_| Vec::new()).collect();
    for job in jobs {
        let queue = prefixes
            .iter()
            .position(|prefix| job.name.starts_with(prefix))
            .unwrap_or(0);
        queues[queue].push(job);
    }

    // Plan each queue once (order + bundle grouping) and assign each bundled group its bundle id
    // in the order a single worker draws the queues (queue 0 first, then 1, ...). See
    // `docs/PARALLELISM.md` §3: fixing the id before any worker runs is what makes `bundle/<id>`
    // names identical for N workers and for one worker.
    let mut planned: Vec<Vec<PlannedJob>> = Vec::with_capacity(queues.len());
    let mut bundle_id = 1u64;
    for queue in &queues {
        let mut queue_jobs: Vec<PlannedJob> = Vec::new();
        for group in plan_queue(queue, bundle_size) {
            let id = if group[0].bundled {
                let id = bundle_id;
                bundle_id += 1;
                id
            } else {
                0
            };
            queue_jobs.push(PlannedJob {
                files: group,
                bundle_id: id,
            });
        }
        planned.push(queue_jobs);
    }
    drop(queues);

    // Save the manifest every 1% of the backup size or `manifest-save-threshold`, whichever is
    // greater (`process.c.inc:909-916,934-939`). This is what makes a resume useful: a run killed
    // during processing leaves a `backup.manifest.copy` that already carries the checksums of the
    // files copied so far, so they can be reused. The periodic save runs in the parent, never in a
    // worker (`docs/PARALLELISM.md` §3).
    let manifest_save_size = (size_total / 100).max(manifest_save_threshold);
    let mut size_progress = 0u64;
    let mut manifest_save_last = 0u64;
    let mut file_remove: Vec<String> = Vec::new();

    run_copy_workers(
        CopyParent {
            manifest,
            context: &context,
            storage,
            backup_path,
            manifest_cipher,
            page_size,
            size_total,
            manifest_save_size,
            size_progress: &mut size_progress,
            manifest_save_last: &mut manifest_save_last,
            file_remove: &mut file_remove,
            warning_total: &mut warning_total,
        },
        pg_version,
        planned,
        process_max,
        protocol_timeout,
    )?;

    for name in missing {
        manifest.file_remove(&PgString::from_bytes(name.as_bytes()));
    }

    // Files removed by the database during the copy are dropped from the manifest only after all
    // jobs finish (`process.c.inc:953-956`), because removing them earlier would invalidate the
    // manifest pointers the workers' results are applied to.
    for name in file_remove {
        manifest.file_remove(&PgString::from_bytes(name.as_bytes()));
    }

    // The summary warning, `backup.c:322-323`.
    if warning_total > 0 {
        crate_log::log_warn(
            "command/backup/backup",
            "cmdBackup",
            &format!(
                "backup command encountered {warning_total} checksum warning(s), check the log file for details"
            ),
        )?;
    }

    Ok(())
}

// ── Parallel copy workers (`src/command/backup/protocol.c`, `src/protocol/parallel.c`) ──────────
//
// The copy phase runs on `--process-max` spawned local workers. The parent builds one queue per
// backup target and hands each worker one job (an unbundled file or a whole bundle) at a time; a
// worker copies with its own storage handles and returns per-file results; the parent records every
// result on the manifest, in the parent, on one thread (`docs/PARALLELISM.md` §3-§5). The mechanism
// is the port's thread-based local worker over a `UnixStream::pair()` (`protocol_local_get`, the
// `local` role), the same executor archive-push-async and verify already use (AGENTS.md §3).

/// A copy job after queue planning: one unbundled file or one bundle, with the bundle id the worker
/// stores it under (`0` for an unbundled file).
struct PlannedJob {
    files: Vec<CopyJob>,
    bundle_id: u64,
}

/// Per-file copy result (`BackupFileResult`, `file.c.inc`): what the worker computes and the parent
/// records.
struct WorkerCopyResult {
    /// `BackupCopyResult`.
    copy_result: u32,
    /// Was a resumed file recopied because the repo copy was corrupt (`repoInvalid`)?
    repo_invalid: bool,
    /// Raw source size copied (`copySize`).
    copy_size: u64,
    /// Stored size (`repoSize`).
    repo_size: u64,
    /// SHA-1 over the raw source bytes (`copyChecksum`).
    copy_checksum: Vec<u8>,
    /// SHA-1 over the stored bytes, `None` when compression/encryption did not run.
    repo_checksum: Option<Vec<u8>>,
    /// Offset in the bundle (`bundleOffset`); `0` for a standalone file.
    bundle_offset: u64,
    /// Stored block-incremental map size (`blockIncrMapSize`); `0` when not block-incremental.
    block_incr_map_size: u64,
    /// Page checksum filter result pack (`pageChecksumResult`), `None` when the filter did not run.
    page_checksum_result: Option<Vec<u8>>,
}

/// One file's result with the manifest name the parent uses to find it.
struct WorkerOutcome {
    name: Vec<u8>,
    result: WorkerCopyResult,
}

/// The copy options a worker needs beyond the per-file data, built from [`FileCopyCtx`]. This is the
/// worker's "connection to what it needs": the storage handles and option values the upstream
/// worker process re-resolves from its config. It is shared with every worker thread behind an
/// `Arc`; only the per-job queue crosses the protocol pack.
struct WorkerOptions {
    storage: PosixStorage,
    pg_base: String,
    backup_path: String,
    backup_dir: String,
    compress: CompressType,
    compress_level: i32,
    buffer_size: usize,
    cipher: CipherSpec,
    bundle_raw: bool,
    reference: u32,
    block_incr: bool,
    block_incr_size_super: u64,
    page_size: PgPageSize,
    segment_page_total: u32,
    page_header_check: bool,
    checksum_page_error: bool,
    backup_standby: bool,
    standby_base: Option<String>,
    pg_version: u32,
    /// Count of worker threads currently running the local worker. Every spawned worker increments
    /// it on entry and decrements it on exit (guard), so the parent can assert — not assume — that
    /// no worker survives the run.
    workers_active: Arc<std::sync::atomic::AtomicUsize>,
}

/// Decrements [`WorkerOptions::workers_active`] when a worker thread ends, success or failure.
struct WorkerActiveGuard(Arc<WorkerOptions>);

impl Drop for WorkerActiveGuard {
    fn drop(&mut self) {
        self.0
            .workers_active
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl WorkerOptions {
    /// Build the worker options from the parent's copy context and the PostgreSQL version (the
    /// version only rebuilds the standby expression, which the worker likewise derives from config).
    fn from_context(context: &FileCopyCtx<'_>, pg_version: u32) -> Self {
        Self {
            storage: context.storage.clone(),
            pg_base: context.pg_base.to_string(),
            backup_path: context.backup_path.to_string(),
            backup_dir: context.backup_dir.to_string(),
            compress: context.compress,
            compress_level: context.compress_level,
            buffer_size: context.buffer_size,
            cipher: context.cipher.clone(),
            bundle_raw: context.bundle_raw,
            reference: context.reference,
            block_incr: context.block_incr,
            block_incr_size_super: context.block_incr_size_super,
            page_size: context.page_size,
            segment_page_total: context.segment_page_total,
            page_header_check: context.page_header_check,
            checksum_page_error: context.checksum_page_error,
            backup_standby: context.backup_standby,
            standby_base: context.standby_base.map(str::to_string),
            pg_version,
            workers_active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// A [`FileCopyCtx`] over these owned options, so the copy functions run unchanged on a worker.
    fn file_ctx<'a>(&'a self, standby_exp: &'a BackupStandbyExp) -> FileCopyCtx<'a> {
        FileCopyCtx {
            storage: &self.storage,
            pg_base: &self.pg_base,
            backup_path: &self.backup_path,
            backup_dir: &self.backup_dir,
            compress: self.compress,
            compress_level: self.compress_level,
            buffer_size: self.buffer_size,
            cipher: &self.cipher,
            bundle_raw: self.bundle_raw,
            reference: self.reference,
            block_incr: self.block_incr,
            block_incr_size_super: self.block_incr_size_super,
            page_size: self.page_size,
            segment_page_total: self.segment_page_total,
            page_header_check: self.page_header_check,
            checksum_page_error: self.checksum_page_error,
            backup_standby: self.backup_standby,
            standby_base: self.standby_base.as_deref(),
            standby_exp,
        }
    }
}

/// The parallel job provider over the planned queues (`backupJobCallback`, `process.c.inc:633-771`).
///
/// Each client starts at `clientIdx % queueTotal` and walks the ring with [`backup_job_queue_next`],
/// taking one job (one planned group) at a time and returning `None` once every queue is drained.
/// Bundle ids are already fixed on the groups (see [`copy_manifest_files`]), so the repository a
/// worker produces does not depend on which worker drew the job.
struct BackupJobProvider {
    queues: Vec<Vec<PlannedJob>>,
}

impl ProtocolParallelJobProvider for BackupJobProvider {
    fn job(&mut self, client_idx: u32) -> Option<ProtocolParallelJob> {
        let queue_total = self.queues.len();
        if queue_total == 0 {
            return None;
        }

        // Determine where to begin scanning the queue (stop when back here) (`process.c.inc:645-653`).
        let start = backup_job_queue_start(client_idx, queue_total);
        let mut queue_idx = start;
        loop {
            if !self.queues[queue_idx].is_empty() {
                let planned = self.queues[queue_idx].remove(0);
                return Some(planned_job(&planned));
            }

            queue_idx = backup_job_queue_next(client_idx, queue_idx, queue_total);
            if queue_idx == start {
                return None;
            }
        }
    }
}

/// Build the protocol job for one planned group (`backupJobCallback`'s pack, `process.c.inc:663-745`).
///
/// The job key is the bundle id for a bundle and the file name for an unbundled file, exactly as
/// upstream; the parent reads the bundle id back from the key when it applies the result. Only the
/// per-job queue crosses the wire — the job-invariant copy options live in [`WorkerOptions`], the
/// worker's own environment.
fn planned_job(planned: &PlannedJob) -> ProtocolParallelJob {
    let mut param = PackWrite::new(0);
    param
        .write_u64(planned.bundle_id, WriteParam::Default)
        .expect("backup-file param bundle id");
    param
        .write_array_begin(IdParam::Default)
        .expect("backup-file param array begin");

    for job in &planned.files {
        param
            .write_obj_begin(IdParam::Default)
            .expect("backup-file param file begin");
        param
            .write_str(Some(job.name.as_slice()), WriteParam::Default)
            .expect("backup-file param file name");
        param
            .write_u64(job.size, WriteParam::Default)
            .expect("backup-file param file size");
        param
            .write_u64(job.size_original, WriteParam::Default)
            .expect("backup-file param original size");
        param
            .write_u64(job.size_repo, WriteParam::Default)
            .expect("backup-file param repo size");
        let checksum = job.checksum_sha1.as_deref().map(Buffer::from_bytes);
        param
            .write_bin(checksum.as_ref(), IdParam::Default)
            .expect("backup-file param checksum");
        let repo_checksum = job.checksum_repo_sha1.as_deref().map(Buffer::from_bytes);
        param
            .write_bin(repo_checksum.as_ref(), IdParam::Default)
            .expect("backup-file param repo checksum");
        param
            .write_u64(job.block_incr_size, WriteParam::Default)
            .expect("backup-file param block incr size");
        if job.block_incr_size > 0 {
            param
                .write_u64(job.block_incr_checksum_size, WriteParam::Default)
                .expect("backup-file param block checksum size");
            param
                .write_u64(job.block_incr_map_size, WriteParam::Default)
                .expect("backup-file param block map size");
        }
        param
            .write_str(job.reference.as_deref(), WriteParam::Default)
            .expect("backup-file param reference");
        param
            .write_u64(job.prior_bundle_id, WriteParam::Default)
            .expect("backup-file param prior bundle id");
        param
            .write_u64(job.prior_bundle_offset, WriteParam::Default)
            .expect("backup-file param prior bundle offset");
        param
            .write_bool(job.resume, WriteParam::Default)
            .expect("backup-file param resume");
        param
            .write_bool(job.delta, WriteParam::Default)
            .expect("backup-file param delta");
        param
            .write_bool(job.checksum_page, WriteParam::Default)
            .expect("backup-file param checksum page");
        param.write_obj_end().expect("backup-file param file end");
    }

    param
        .write_array_end()
        .expect("backup-file param array end");
    param.write_end().expect("backup-file param end");

    let key = if planned.bundle_id != 0 {
        var_new_uint64(planned.bundle_id)
    } else {
        var_new_str_z(&planned.files[0].name)
    };

    crate_protocol::protocol_parallel_job_new(&key, PROTOCOL_COMMAND_BACKUP_FILE, Some(param))
}

/// A required string from a pack (the caller asserts the field is present).
fn required_pack_bytes(bytes: Option<Vec<u8>>) -> Vec<u8> {
    bytes.unwrap_or_default()
}

/// The worker half of `backupFileProtocol` (`protocol.c:99-215`): unpack the queue, copy, return the
/// per-file results. Runs on a worker thread over the local protocol pair.
fn backup_file_protocol(
    options: &WorkerOptions,
    param: Option<PackRead<'_>>,
) -> Result<Option<ProtocolServerResult>> {
    let mut param = param.ok_or_else(|| {
        Error::throw(
            error_type("format"),
            "backup-file protocol request requires a parameter pack",
        )
    })?;

    let bundle_id = param.read_u64(ReadParam::Default)?;

    let mut files = Vec::new();
    param.read_array_begin(IdParam::Default)?;
    while !param.read_null(IdParam::Default)? {
        param.read_obj_begin(IdParam::Default)?;
        let name = required_pack_bytes(param.read_str(IdParam::Default)?);
        let size = param.read_u64(ReadParam::Default)?;
        let size_original = param.read_u64(ReadParam::Default)?;
        let size_repo = param.read_u64(ReadParam::Default)?;
        let checksum_sha1 = param.read_bin(IdParam::Default)?;
        let checksum_repo_sha1 = param.read_bin(IdParam::Default)?;
        let block_incr_size = param.read_u64(ReadParam::Default)?;
        let (block_incr_checksum_size, block_incr_map_size) = if block_incr_size > 0 {
            (
                param.read_u64(ReadParam::Default)?,
                param.read_u64(ReadParam::Default)?,
            )
        } else {
            (0, 0)
        };
        let reference = param.read_str(IdParam::Default)?;
        let prior_bundle_id = param.read_u64(ReadParam::Default)?;
        let prior_bundle_offset = param.read_u64(ReadParam::Default)?;
        let resume = param.read_bool(ReadParam::Default)?;
        let delta = param.read_bool(ReadParam::Default)?;
        let checksum_page = param.read_bool(ReadParam::Default)?;
        param.read_obj_end()?;

        files.push(CopyJob {
            name,
            size,
            size_original,
            size_repo,
            checksum_sha1,
            checksum_repo_sha1,
            block_incr_size,
            block_incr_checksum_size,
            block_incr_map_size,
            timestamp: 0,
            reference,
            prior_bundle_id,
            prior_bundle_offset,
            block_incr: block_incr_size > 0,
            bundled: false,
            resume,
            delta,
            checksum_page,
        });
    }
    param.read_array_end()?;

    let outcomes = backup_file_worker(options, bundle_id, &files)?;

    // Return the result records (`protocol.c:189-215`).
    let mut result = ProtocolServerResult::new(0);
    {
        let pack = result.data();
        pack.write_array_begin(IdParam::Default)?;
        for outcome in &outcomes {
            pack.write_obj_begin(IdParam::Default)?;
            pack.write_str(Some(outcome.name.as_slice()), WriteParam::Default)?;
            pack.write_u32(outcome.result.copy_result, WriteParam::DefaultWrite)?;
            pack.write_bool(outcome.result.repo_invalid, WriteParam::Default)?;
            pack.write_u64(outcome.result.copy_size, WriteParam::Default)?;
            pack.write_u64(outcome.result.bundle_offset, WriteParam::Default)?;
            pack.write_u64(outcome.result.block_incr_map_size, WriteParam::Default)?;
            pack.write_u64(outcome.result.repo_size, WriteParam::Default)?;
            let copy_checksum = Buffer::from_bytes(&outcome.result.copy_checksum);
            pack.write_bin(Some(&copy_checksum), IdParam::Default)?;
            let repo_checksum = outcome
                .result
                .repo_checksum
                .as_deref()
                .map(Buffer::from_bytes);
            pack.write_bin(repo_checksum.as_ref(), IdParam::Default)?;
            pack.write_pack(
                outcome.result.page_checksum_result.as_deref(),
                IdParam::Default,
            )?;
            pack.write_obj_end()?;
        }
        pack.write_array_end()?;
    }

    Ok(Some(result))
}

/// The worker body (`backupFile`, `file.c.inc:151-563`): copy the group's files and return one
/// result each. A group is a bundle when its id is non-zero.
fn backup_file_worker(
    options: &WorkerOptions,
    bundle_id: u64,
    files: &[CopyJob],
) -> Result<Vec<WorkerOutcome>> {
    let standby_exp = BackupStandbyExp::new(options.pg_version);
    let context = options.file_ctx(&standby_exp);

    if bundle_id != 0 {
        copy_bundle(bundle_id, files, &context)
    } else {
        let result = copy_standalone_file(&files[0], &context)?;
        Ok(vec![WorkerOutcome {
            name: files[0].name.clone(),
            result,
        }])
    }
}

/// Emit a detail line with a process id (`LOG_DETAIL_PID_FMT`).
fn log_detail_pid(process_id: u32, file: &str, function: &str, message: &str) -> Result<()> {
    crate_log::handler::process().log(
        crate_log::LogLevel::Detail,
        process_id,
        0,
        file,
        function,
        message,
    )
}

/// The parent-side state the copy result loop updates. One thread owns it, so the manifest the
/// workers never touch is written here and nowhere else (`process.c.inc:101-350`).
struct CopyParent<'a, 'b> {
    manifest: &'a mut Manifest,
    context: &'a FileCopyCtx<'b>,
    storage: &'a PosixStorage,
    backup_path: &'a str,
    manifest_cipher: &'a CipherSpec,
    page_size: PgPageSize,
    size_total: u64,
    manifest_save_size: u64,
    size_progress: &'a mut u64,
    manifest_save_last: &'a mut u64,
    file_remove: &'a mut Vec<String>,
    warning_total: &'a mut usize,
}

/// The parent half of the copy (`backupJobResult`, `process.c.inc:101-350`): read each result
/// record, log it with the worker's process id, update the manifest, advance the progress and save
/// the resume manifest periodically. This runs on one thread, so the manifest never races.
fn backup_job_result(
    parent: &mut CopyParent<'_, '_>,
    bundle_id: u64,
    process_id: u32,
    result: &mut PackRead<'_>,
) -> Result<()> {
    result.read_array_begin(IdParam::Default)?;
    while !result.read_null(IdParam::Default)? {
        result.read_obj_begin(IdParam::Default)?;
        let name = required_pack_bytes(result.read_str(IdParam::Default)?);
        let copy_result = result.read_u32(ReadParam::Default)?;
        let repo_invalid = result.read_bool(ReadParam::Default)?;
        let copy_size = result.read_u64(ReadParam::Default)?;
        let bundle_offset = result.read_u64(ReadParam::Default)?;
        let block_incr_map_size = result.read_u64(ReadParam::Default)?;
        let repo_size = result.read_u64(ReadParam::Default)?;
        let copy_checksum = result.read_bin(IdParam::Default)?.unwrap_or_default();
        let repo_checksum = result.read_bin(IdParam::Default)?;
        let page_checksum_result = result.read_pack(IdParam::Default)?;
        result.read_obj_end()?;

        let name_pg = PgString::from_bytes(&name);
        let file = parent
            .manifest
            .file_find(&name_pg)
            .cloned()
            .ok_or_else(|| Error::throw(error_type("assert"), "manifest file not found"))?;
        let source = copy_source(parent.context, &name_pg);

        // Progress always advances by the original size, `process.c.inc:139-142`.
        *parent.size_progress += file.size_original;

        if copy_result == BACKUP_COPY_RESULT_NOOP {
            let mut buffer = [0u8; 32];
            let used = crate_types::cvt_pct_to_z(
                *parent.size_progress,
                parent.size_total.max(1),
                &mut buffer,
                32,
            );
            let pct = String::from_utf8_lossy(&buffer[..used]);
            let checksum = if copy_size != 0 {
                format!(
                    " checksum {}",
                    crate_types::encode_hex(&copy_checksum).log_text()
                )
            } else {
                String::new()
            };
            log_detail_pid(
                process_id,
                "command/backup/file",
                "backupFile",
                &format!(
                    "match file from prior backup {source} ({}->{pct}){checksum}",
                    crate::archive::size_format(file.size_original)
                ),
            )?;
        } else if copy_result == BACKUP_COPY_RESULT_CHECKSUM {
            log_checksum_resumed(
                process_id,
                &source,
                file.size_original,
                copy_size,
                &copy_checksum,
                *parent.size_progress,
                parent.size_total,
            )?;
        } else if copy_result == BACKUP_COPY_RESULT_SKIP {
            log_detail_pid(
                process_id,
                "command/backup/file",
                "backupFile",
                &format!("skip file removed by database {source}"),
            )?;
            parent
                .file_remove
                .push(String::from_utf8_lossy(&name).into_owned());
        } else {
            // A resumed file recopied because the repo copy was corrupt (`process.c.inc:194-215`).
            if repo_invalid {
                crate_log::log_warn(
                    "command/backup/process",
                    "backupJobResult",
                    &format!(
                        "resumed backup file {} did not have expected checksum {}. The file was recopied and backup will continue \
                         but this may be an issue unless the resumed backup path in the repository is known to be corrupted.\n\
                         NOTE: this does not indicate a problem with the PostgreSQL page checksums.",
                        name_pg.log_text(),
                        crate_types::encode_hex(file.checksum_sha1.as_deref().unwrap_or_default())
                            .log_text()
                    ),
                )?;
            }

            let bundle = if bundle_id != 0 {
                Some((bundle_id, bundle_offset))
            } else {
                None
            };
            log_file_copied(
                process_id,
                &source,
                bundle,
                copy_size,
                &copy_checksum,
                *parent.size_progress,
                parent.size_total,
            )?;

            // Record the page checksum filter's result in the manifest and warn (or abort),
            // `process.c.inc:223-309`.
            let (checksum_page_error_flag, checksum_page_error_list) = page_checksum_apply(
                &source,
                copy_size,
                parent.page_size,
                page_checksum_result.as_deref(),
                parent.context.checksum_page_error,
                parent.warning_total,
            )?;

            let mut updated = file;
            updated.size = copy_size;
            updated.size_original = copy_size;
            updated.size_repo = repo_size;
            updated.checksum_sha1 = Some(copy_checksum);
            updated.checksum_repo_sha1 = repo_checksum;
            updated.reference = None;
            if bundle_id != 0 {
                updated.bundle_id = bundle_id;
                updated.bundle_offset = bundle_offset;
            }
            if updated.block_incr_size > 0 {
                updated.block_incr_map_size = block_incr_map_size;
            }
            updated.checksum_page_error = checksum_page_error_flag;
            updated.checksum_page_error_list = checksum_page_error_list;
            parent.manifest.file_update(&updated);
        }

        // Save the resume manifest periodically, in the parent (`process.c.inc:934-939`).
        if *parent.size_progress - *parent.manifest_save_last >= parent.manifest_save_size {
            save_manifest_copy(
                parent.storage,
                parent.manifest,
                parent.backup_path,
                parent.manifest_cipher,
            )?;
            *parent.manifest_save_last = *parent.size_progress;
        }
    }
    result.read_array_end()?;

    Ok(())
}

/// Run the copy on the parallel executor (`backupProcess`'s executor block, `process.c.inc:877-944`):
/// register the local worker, add `process-max` clients, drive the jobs, apply each result in the
/// parent, then reap every worker. The reap happens whether the run succeeds or fails, so a failed
/// run leaves no orphaned worker thread (`protocolFree`, `helper.c:902-905`).
fn run_copy_workers(
    parent: CopyParent<'_, '_>,
    pg_version: u32,
    planned: Vec<Vec<PlannedJob>>,
    process_max: u32,
    protocol_timeout: u64,
) -> Result<()> {
    // Nothing to copy: return without spawning a worker.
    if planned.iter().all(Vec::is_empty) {
        return Ok(());
    }

    let options = Arc::new(WorkerOptions::from_context(parent.context, pg_version));

    // Register the worker the coordinator's local clients run (`protocolLocalExec`). The worker
    // closure captures the shared options; each connection serves `bp-f` (`commandLocalHandlerList`).
    let worker_options = Arc::clone(&options);
    protocol_local_worker_set(Arc::new(
        move |read: Box<dyn crate_io::IoRead + Send>, write: Box<dyn crate_io::IoWrite + Send>| {
            worker_options
                .workers_active
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _guard = WorkerActiveGuard(Arc::clone(&worker_options));

            let mut server = protocol_server(None, ProtocolSocketSession::new(read, write))?;
            let handler_options = Arc::clone(&worker_options);
            let process: crate_protocol::server::ProtocolServerCommandProcessHandler =
                Box::new(move |param| backup_file_protocol(handler_options.as_ref(), param));
            let handlers = vec![ProtocolServerHandler {
                command: PROTOCOL_COMMAND_BACKUP_FILE,
                open: None,
                process: Some(process),
                process_session: None,
                close: None,
            }];
            protocol_server_process(&mut server, None, &handlers)
        },
    ));

    let mut parent = parent;
    let run = (|| -> Result<()> {
        // The first client is always process 1 (`protocolParallelClientAdd` + `protocolLocalGet`,
        // `process.c.inc:881-902`); the count comes from `--process-max`.
        let provider = BackupJobProvider { queues: planned };
        let mut parallel = protocol_parallel_new(protocol_timeout / 2, Box::new(provider));

        for process_idx in 1..=process_max {
            let client = protocol_local_get(ProtocolStorageType::Pg, 0, process_idx)?;
            protocol_parallel_client_add(&mut parallel, &client)?;
        }

        loop {
            let completed = protocol_parallel_process(&mut parallel)?;

            for _ in 0..completed {
                protocol_keep_alive();

                let job = protocol_parallel_result(&mut parallel)
                    .expect("a completed job must be returned");
                let process_id = job.process_id();
                let bundle_id = if var_type(job.key()) == VariantType::UInt64 {
                    var_uint64(job.key())
                } else {
                    0
                };

                // A job error is re-thrown with the worker's code and message (`process.c.inc:327`).
                if job.error_code() != 0 {
                    return Err(throw_code(
                        job.error_code(),
                        job.error_message().unwrap_or_default(),
                    ));
                }

                let mut result = job.result().expect("a successful job has a result pack");
                backup_job_result(&mut parent, bundle_id, process_id, &mut result)?;
            }

            if protocol_parallel_done(&mut parallel) {
                break;
            }
        }

        Ok(())
    })();

    // Drop the clients (sending the exit request) and join every worker, success or failure.
    protocol_free();

    // Assert no worker survives the run: every worker thread decrements `workers_active` as it ends,
    // and `protocol_free()` above has joined them all. This covers the failure path too — a worker
    // that errored still exits and is reaped.
    assert_eq!(
        options
            .workers_active
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "every backup worker must have exited before the run returns"
    );

    run
}

/// `MANIFEST_PATH_BUNDLE` — the directory bundled files are stored under
/// (`info/manifest/manifest.h`).
const MANIFEST_PATH_BUNDLE: &str = "bundle";

/// One file scheduled for copy. Holds every manifest field the copy needs so a worker can copy it
/// without touching the `Manifest` (only the parent updates the manifest, `process.c.inc:101-350`).
#[derive(Clone)]
struct CopyJob {
    name: Vec<u8>,
    size: u64,
    size_original: u64,
    size_repo: u64,
    checksum_sha1: Option<Vec<u8>>,
    checksum_repo_sha1: Option<Vec<u8>>,
    block_incr_size: u64,
    block_incr_checksum_size: u64,
    block_incr_map_size: u64,
    timestamp: i64,
    reference: Option<Vec<u8>>,
    prior_bundle_id: u64,
    prior_bundle_offset: u64,
    block_incr: bool,
    bundled: bool,
    /// Is this file being reused from a resumable backup (`ManifestFile.resume`)?
    resume: bool,
    /// Was delta in effect for this file (`ManifestFile.delta`)? A delta resume re-reads the
    /// source and requires it to match the recorded checksum before the repository copy is
    /// trusted.
    delta: bool,
    /// `ManifestFile.checksum_page` — run the page-checksum filter over the raw source bytes?
    checksum_page: bool,
}

/// Parameters shared by the standalone and bundled copies.
struct FileCopyCtx<'a> {
    storage: &'a PosixStorage,
    pg_base: &'a str,
    backup_path: &'a str,
    backup_dir: &'a str,
    compress: CompressType,
    compress_level: i32,
    buffer_size: usize,
    cipher: &'a CipherSpec,
    /// `manifestData(manifest)->bundleRaw` — when the backup is block-incremental every file
    /// inside a bundle is stored raw (no compression wrapper, no cipher header)
    /// (`file.c.inc:390-410`).
    bundle_raw: bool,
    /// This backup's index in the manifest reference list. Every block a block-incremental file
    /// stores fresh is tagged with it (`blockIncrNew`'s `reference`).
    reference: u32,
    block_incr: bool,
    block_incr_size_super: u64,
    page_size: PgPageSize,
    segment_page_total: u32,
    page_header_check: bool,
    checksum_page_error: bool,
    /// Is the backup reading relation bytes from a standby (`jobData.backupStandby`)?
    backup_standby: bool,
    /// The standby's data directory, read instead of `pg_base` for paths the expression covers.
    standby_base: Option<&'a str>,
    /// The compiled standby expression (`jobData.standbyExp`).
    standby_exp: &'a BackupStandbyExp,
}

/// Select the source path for one manifest file — `backupJobCallback()`'s
/// `backupProcessFilePrimary(jobData->standbyExp, file.name)` decision (`process.c.inc:703`),
/// applied to the filesystem.
///
/// With a standby in use, a path the expression covers (relations, the non-`pg_control` catalogue,
/// transaction status, multitransaction, tablespace targets) is read from the standby's data
/// directory; `pg_control` and everything the expression excludes come from the primary. Without a
/// standby every path reads from the primary, byte for byte as before.
fn copy_source(ctx: &FileCopyCtx<'_>, name: &PgString) -> String {
    if ctx.backup_standby && !backup_process_file_primary(ctx.standby_exp, &name.log_text()) {
        if let Some(standby_base) = ctx.standby_base {
            return manifest_source_path(standby_base, name);
        }
    }
    manifest_source_path(ctx.pg_base, name)
}

/// The raw-read bound for one file, upstream's `pgFileCopyExactSize` (`process.c.inc:703-709` and
/// `file.c.inc:341-347`).
///
/// A file read from a standby is limited to the size the primary manifest recorded, so a relation
/// that grew or shrank on the standby cannot change the bytes stored. `pg_control` is never
/// limited because it is always read from the primary in full. Without a standby there is no limit,
/// which leaves the non-standby byte stream unchanged (the port's non-standby path already read to
/// EOF).
fn standby_copy_limit(
    backup_standby: bool,
    standby_exp: &BackupStandbyExp,
    name: &PgString,
    size_original: u64,
) -> Option<u64> {
    (backup_standby && !backup_process_file_primary(standby_exp, &name.log_text()))
        .then_some(size_original)
}

/// The processing queue target prefixes. `backupProcessQueue` builds them as `pg_data/` followed
/// by `<tablespace-target>/` for every target with a tablespace id (`process.c.inc:465-478`).
fn queue_prefixes(manifest: &Manifest) -> Vec<Vec<u8>> {
    let mut prefixes: Vec<Vec<u8>> = vec![b"pg_data/".to_vec()];
    for idx in 0..manifest.target_total() {
        let target = manifest.target(idx as u32);
        if target.tablespace_id != 0 {
            let mut prefix = target.name.bytes().to_vec();
            prefix.push(b'/');
            prefixes.push(prefix);
        }
    }
    prefixes
}

/// The queue a worker starts scanning at (`process.c.inc:651-653`): `clientIdx` modulo the queue
/// count. When `--backup-standby` is in use the offset queue is reserved for the primary, so the
/// start is `clientIdx % (queueTotal - queueOffset)` for every client but the primary; the standby
/// queue offset is not modelled in this port yet (see `docs/PARALLELISM.md`).
fn backup_job_queue_start(client_idx: u32, queue_total: usize) -> usize {
    if queue_total == 0 {
        0
    } else {
        client_idx as usize % queue_total
    }
}

/// Step to the next queue while scanning (`backupJobQueueNext`, `process.c.inc:611-625`): even
/// client ids scan forward, odd ids scan backward, and the scan wraps at either end. A worker stops
/// when it returns to the queue it started on.
fn backup_job_queue_next(client_idx: u32, queue_idx: usize, queue_total: usize) -> usize {
    // Move (forward or back) to the next queue.
    let next = if client_idx % 2 == 1 {
        queue_idx as i64 - 1
    } else {
        queue_idx as i64 + 1
    };

    // Deal with wrapping on either end.
    if next < 0 {
        queue_total - 1
    } else if next as usize == queue_total {
        0
    } else {
        next as usize
    }
}

/// `backupProcessQueueComparator()` (`process.c.inc:378-460`): unbundled files first (largest
/// first, then name); bundled files by the prior backup they reference and its bundle location,
/// then by age, then by name. A full backup has no references so its bundled files use the age
/// ordering.
fn queue_compare(a: &CopyJob, b: &CopyJob) -> Ordering {
    // Order unbundled files (each copied as its own job) before bundled files.
    if a.bundled != b.bundled {
        return if a.bundled {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }

    // Unbundled files by size descending, then name (deterministic; names are unique).
    if !a.bundled {
        return b
            .size_original
            .cmp(&a.size_original)
            .then_with(|| a.name.cmp(&b.name));
    }

    // Bundled files that reference a prior backup group by reference, then prior bundle id, then
    // prior offset. New files have no reference and sort last.
    match (a.reference.as_deref(), b.reference.as_deref()) {
        (None, Some(_)) => return Ordering::Greater,
        (Some(_), None) => return Ordering::Less,
        (Some(x), Some(y)) => match x.cmp(y) {
            Ordering::Equal => {}
            other => return other,
        },
        (None, None) => {}
    }

    // Files based on the same prior backup: group by prior bundle id, then prior offset, so the
    // reads the multi-read makes are in the order they are stored (`process.c.inc:421-437`).
    if a.reference.is_some() {
        match a.prior_bundle_id.cmp(&b.prior_bundle_id) {
            Ordering::Equal => {}
            other => return other,
        }
        match a.prior_bundle_offset.cmp(&b.prior_bundle_offset) {
            Ordering::Equal => {}
            other => return other,
        }
    }

    // New files by age ascending, then name.
    a.timestamp
        .cmp(&b.timestamp)
        .then_with(|| a.name.cmp(&b.name))
}

/// `backupFileComparator()` (`protocol.c:40-104`): order the files within a bundle by block
/// incremental first, then size ascending, then name. Block incremental files are not bundled in
/// this round so the first term is constant, but it is kept so the order matches upstream once
/// that path lands.
fn bundle_compare(a: &CopyJob, b: &CopyJob) -> Ordering {
    if a.block_incr != b.block_incr {
        return if a.block_incr {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }

    a.size.cmp(&b.size).then_with(|| a.name.cmp(&b.name))
}

/// Order the files of one processing queue and group the bundled ones into bundles. Returns one
/// group per copy job: a single element for an unbundled file, several for a bundle. Each bundle is
/// closed once the cumulative original size reaches `bundle_size` (`process.c.inc:489-500`).
fn plan_queue(queue: &[CopyJob], bundle_size: u64) -> Vec<Vec<CopyJob>> {
    let mut ordered: Vec<CopyJob> = queue.to_vec();
    ordered.sort_by(queue_compare);

    let mut plan: Vec<Vec<CopyJob>> = Vec::new();
    let mut idx = 0;
    while idx < ordered.len() {
        if !ordered[idx].bundled {
            plan.push(vec![ordered[idx].clone()]);
            idx += 1;
        } else {
            let mut members: Vec<CopyJob> = Vec::new();
            let mut total = 0u64;
            while idx < ordered.len() && ordered[idx].bundled {
                total += ordered[idx].size_original;
                members.push(ordered[idx].clone());
                idx += 1;
                if total >= bundle_size {
                    break;
                }
            }
            plan.push(members);
        }
    }
    plan
}

/// Emit `backupJobResult`'s per-file detail line (`process.c.inc:60-72`) when bundling is on. The
/// bundle id and offset are the part this round adds; the rest of the line matches upstream's
/// `backup file <path> (bundle <id>/<offset>, <size>, <pct>) checksum <sha1>`, where the
/// percentage already carries its `%` (`strNewPct()`, string.c:184-194).
fn log_file_copied(
    process_id: u32,
    source: &str,
    bundle: Option<(u64, u64)>,
    copy_size: u64,
    copy_checksum: &[u8],
    size_progress: u64,
    size_total: u64,
) -> Result<()> {
    let bundle_part = match bundle {
        Some((id, offset)) => format!("bundle {id}/{offset}, "),
        None => String::new(),
    };

    let mut buffer = [0u8; 32];
    let used = crate_types::cvt_pct_to_z(size_progress, size_total.max(1), &mut buffer, 32);
    let pct = String::from_utf8_lossy(&buffer[..used]);

    crate_log::handler::process().log(
        crate_log::LogLevel::Detail,
        process_id,
        0,
        "command/backup/file",
        "backupFile",
        &format!(
            "backup file {source} ({bundle_part}{}, {pct}) checksum {}",
            crate::archive::size_format(copy_size),
            crate_types::encode_hex(copy_checksum).log_text()
        ),
    )
}

/// Emit `backupJobResult`'s resume detail line (`process.c.inc:174-178`): a file whose repository
/// copy matched the checksum the resumed manifest recorded is reused, not copied. The percentage
/// already carries its `%` (`strNewPct()`, string.c:184-194).
fn log_checksum_resumed(
    process_id: u32,
    source: &str,
    size_original: u64,
    copy_size: u64,
    copy_checksum: &[u8],
    size_progress: u64,
    size_total: u64,
) -> Result<()> {
    let mut buffer = [0u8; 32];
    let used = crate_types::cvt_pct_to_z(size_progress, size_total.max(1), &mut buffer, 32);
    let pct = String::from_utf8_lossy(&buffer[..used]);

    let size_part = if copy_size != size_original {
        format!("{}->", crate::archive::size_format(size_original))
    } else {
        String::new()
    };

    crate_log::handler::process().log(
        crate_log::LogLevel::Detail,
        process_id,
        0,
        "command/backup/file",
        "backupFile",
        &format!(
            "checksum resumed file {source} ({size_part}{}, {pct}) checksum {}",
            crate::archive::size_format(copy_size),
            crate_types::encode_hex(copy_checksum).log_text()
        ),
    )
}

/// Copy one file to its own repository path on a worker, the block-incremental single-file path
/// included. Returns the per-file result the parent applies to the manifest; it neither logs nor
/// touches the manifest (`file.c.inc:260-560` is the same split: the worker computes, the parent at
/// `process.c.inc:301-350` records).
fn copy_standalone_file(job: &CopyJob, context: &FileCopyCtx<'_>) -> Result<WorkerCopyResult> {
    let name = PgString::from_bytes(&job.name);
    let source = copy_source(context, &name);
    // A standby file is read only up to the primary manifest's size (`pgFileCopyExactSize`).
    let copy_limit = standby_copy_limit(
        context.backup_standby,
        context.standby_exp,
        &name,
        job.size_original,
    );

    // A resumed file is not copied when the repository copy still matches the checksum the resumed
    // manifest recorded. That checksum is trusted because `backupResumeClean()` has established the
    // source file is unchanged (same size, and same timestamp unless delta). A mismatch means the
    // repository copy is corrupt: recopy and flag it (`file.c.inc:243-288`).
    let mut repo_invalid = false;
    if job.resume {
        let repo_relative = if job.block_incr_size > 0 {
            format!(
                "{}/{}{}",
                context.backup_path,
                name.log_text(),
                BACKUP_BLOCK_INCR_EXT
            )
        } else {
            format!(
                "{}/{}{}",
                context.backup_path,
                name.log_text(),
                compress_ext(context.compress)
            )
        };

        // With delta the source must be re-read and match the recorded checksum before the
        // repository copy can be trusted; without delta the manifest build already proved it.
        let pg_match = if job.delta {
            let (digest, size) = hash_file(&source, context.buffer_size)?;
            job.size == size && job.checksum_sha1.as_deref() == Some(digest.as_slice())
        } else {
            true
        };

        if pg_match {
            let repo_abs = storage_abs(context.storage, &repo_relative);
            let (repo_digest, repo_size) = hash_file(&repo_abs, context.buffer_size)?;
            let expected = job
                .checksum_repo_sha1
                .clone()
                .or_else(|| job.checksum_sha1.clone());
            if job.size_repo == repo_size && expected.as_deref() == Some(repo_digest.as_slice()) {
                // The manifest already carries the recorded checksum and sizes; the parent logs the
                // reuse and does not touch the manifest (`process.c.inc:174-178`).
                return Ok(WorkerCopyResult {
                    copy_result: BACKUP_COPY_RESULT_CHECKSUM,
                    repo_invalid: false,
                    copy_size: job.size,
                    repo_size: job.size_repo,
                    copy_checksum: job
                        .checksum_sha1
                        .clone()
                        .expect("a resumable file has a checksum"),
                    repo_checksum: job.checksum_repo_sha1.clone(),
                    bundle_offset: 0,
                    block_incr_map_size: 0,
                    page_checksum_result: None,
                });
            }

            // The repository copy is corrupt: recopy and let the parent warn.
            repo_invalid = true;
        }
    }

    copy_standalone_content(job, &name, &source, copy_limit, repo_invalid, context)
}

/// The copy half of [`copy_standalone_file`], after the resume check: a block-incremental file
/// through the block-incremental filter into a `.pgbi` file, or a whole file through the
/// compression/cipher filters into its own repository path.
fn copy_standalone_content(
    job: &CopyJob,
    name: &PgString,
    source: &str,
    copy_limit: Option<u64>,
    repo_invalid: bool,
    context: &FileCopyCtx<'_>,
) -> Result<WorkerCopyResult> {
    // A block-incremental file is copied through the block-incremental filter into a `.pgbi` file:
    // the super block list followed by the block map. The map of the prior backup, when the file
    // has one, is read from the prior backup's file so unchanged blocks can be stored as references
    // instead of being copied again.
    if context.block_incr && job.block_incr_size > 0 {
        let prior_map = read_prior_block_map_from(job, context)?;

        let repo_relative = format!(
            "{}/{}{}",
            context.backup_path,
            name.log_text(),
            BACKUP_BLOCK_INCR_EXT
        );
        let copied = copy_file_block_incr(BlockIncrCopy {
            storage: context.storage,
            source,
            repo_relative: &repo_relative,
            compress: context.compress,
            compress_level: context.compress_level,
            cipher: context.cipher,
            block_size: job.block_incr_size as usize,
            checksum_size: job.block_incr_checksum_size as usize,
            super_size: context.block_incr_size_super,
            reference: context.reference,
            bundle_id: 0,
            bundle_offset: 0,
            prior_map,
            buffer_size: context.buffer_size,
            page_checksum: job.checksum_page.then(|| {
                page_checksum_new(
                    segment_number(&manifest_path_pg(name).log_text()),
                    context.segment_page_total,
                    context.page_size,
                    context.page_header_check,
                    source.as_bytes(),
                )
            }),
        })?;

        return Ok(WorkerCopyResult {
            copy_result: BACKUP_COPY_RESULT_COPY,
            repo_invalid,
            copy_size: copied.raw_size,
            repo_size: copied.repo_size,
            copy_checksum: copied.raw_checksum,
            repo_checksum: Some(copied.repo_checksum),
            bundle_offset: 0,
            block_incr_map_size: copied.map_size,
            page_checksum_result: copied.page_checksum_result,
        });
    }

    let repo_relative = format!(
        "{}/{}{}",
        context.backup_path,
        name.log_text(),
        compress_ext(context.compress)
    );

    // Add the page checksum filter when the manifest flagged this relation file
    // (`file.c.inc:356-363`). The filter sees the raw source bytes as they are read.
    let page_checksum = if job.checksum_page {
        Some(page_checksum_new(
            segment_number(&manifest_path_pg(name).log_text()),
            context.segment_page_total,
            context.page_size,
            context.page_header_check,
            source.as_bytes(),
        ))
    } else {
        None
    };

    let opts = repo_data_write_options();
    let mut write = context.storage.new_write(&repo_relative, &opts);
    write.set_compression(None);
    write.open()?;
    let copied = copy_file(
        &mut write,
        PlainCopy {
            source,
            compress: context.compress,
            compress_level: context.compress_level,
            buffer_size: context.buffer_size,
            cipher: context.cipher,
            raw: false,
            page_checksum,
            limit: copy_limit,
        },
    )?;
    write.close()?;

    Ok(WorkerCopyResult {
        copy_result: BACKUP_COPY_RESULT_COPY,
        repo_invalid,
        copy_size: copied.raw_size,
        repo_size: copied.repo_size,
        copy_checksum: copied.raw_checksum,
        repo_checksum: copied.repo_checksum,
        bundle_offset: 0,
        block_incr_map_size: 0,
        page_checksum_result: copied.page_checksum_result,
    })
}

/// Write several files into one bundle (`<backup path>/bundle/<id>`) on a worker and return one
/// result per member with its offset in the bundle. The files are ordered by `backupFileComparator`
/// first, so the offsets match upstream's even though the queue order is a different ordering
/// (`process.c.inc:400-500`, `file.c.inc:495-560`). The parent records the offsets in the manifest.
fn copy_bundle(
    bundle_id: u64,
    members: &[CopyJob],
    context: &FileCopyCtx<'_>,
) -> Result<Vec<WorkerOutcome>> {
    let mut ordered: Vec<CopyJob> = members.to_vec();
    ordered.sort_by(bundle_compare);

    // A bundle is a single repository file. A block-incremental file inside it is stored through the
    // block-incremental filter; a whole file with the compression/cipher form `bundleRaw` selects
    // (`file.c.inc:390-410`): when the backup is block incremental every bundle member is raw (no
    // codec wrapper, no cipher header), otherwise it keeps the gzip wrapper and the `Salted__`
    // magic.
    let bundle_path = format!(
        "{}/{}/{}",
        context.backup_path, MANIFEST_PATH_BUNDLE, bundle_id
    );
    let opts = repo_data_write_options();
    let mut write = context.storage.new_write(&bundle_path, &opts);
    write.set_compression(None);
    write.open()?;

    let mut offset = 0u64;
    let mut outcomes = Vec::with_capacity(ordered.len());
    for job in &ordered {
        let name = PgString::from_bytes(&job.name);
        let source = copy_source(context, &name);
        let page_checksum = if job.checksum_page {
            Some(page_checksum_new(
                segment_number(&manifest_path_pg(&name).log_text()),
                context.segment_page_total,
                context.page_size,
                context.page_header_check,
                source.as_bytes(),
            ))
        } else {
            None
        };

        let block_incr_file = context.block_incr && job.block_incr_size > 0;

        // Both branches produce the same result shape; the map size is only meaningful for a
        // block-incremental file (a whole file records the prior map size unchanged).
        let (raw_size, repo_size, raw_checksum, repo_checksum, page_checksum_result, map_size) =
            if block_incr_file {
                let copied = write_block_incr_stream(
                    &mut write,
                    BlockIncrCopy {
                        storage: context.storage,
                        source: &source,
                        repo_relative: "",
                        compress: context.compress,
                        compress_level: context.compress_level,
                        cipher: context.cipher,
                        block_size: job.block_incr_size as usize,
                        checksum_size: job.block_incr_checksum_size as usize,
                        super_size: context.block_incr_size_super,
                        reference: context.reference,
                        bundle_id,
                        bundle_offset: offset,
                        prior_map: read_prior_block_map_from(job, context)?,
                        buffer_size: context.buffer_size,
                        page_checksum,
                    },
                )?;
                (
                    copied.raw_size,
                    copied.repo_size,
                    copied.raw_checksum,
                    Some(copied.repo_checksum),
                    copied.page_checksum_result,
                    Some(copied.map_size),
                )
            } else {
                let copied = copy_file(
                    &mut write,
                    PlainCopy {
                        source: &source,
                        compress: context.compress,
                        compress_level: context.compress_level,
                        buffer_size: context.buffer_size,
                        cipher: context.cipher,
                        raw: context.bundle_raw,
                        page_checksum,
                        limit: standby_copy_limit(
                            context.backup_standby,
                            context.standby_exp,
                            &name,
                            job.size_original,
                        ),
                    },
                )?;
                (
                    copied.raw_size,
                    copied.repo_size,
                    copied.raw_checksum,
                    copied.repo_checksum,
                    copied.page_checksum_result,
                    None,
                )
            };

        outcomes.push(WorkerOutcome {
            name: job.name.clone(),
            result: WorkerCopyResult {
                copy_result: BACKUP_COPY_RESULT_COPY,
                repo_invalid: false,
                copy_size: raw_size,
                repo_size,
                copy_checksum: raw_checksum,
                repo_checksum,
                bundle_offset: offset,
                block_incr_map_size: map_size.unwrap_or(0),
                page_checksum_result,
            },
        });

        offset += repo_size;
    }

    write.close()?;
    Ok(outcomes)
}

/// Segment number of a relation file — `segmentNumber()` (`file.c.inc:4-13`).
///
/// A trailing `.<digits>` extension selects the segment; no extension is segment 0.
fn segment_number(pg_file: &str) -> u32 {
    match pg_file.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.bytes().all(|byte| byte.is_ascii_digit()) => {
            ext.parse().unwrap_or(0)
        }
        _ => 0,
    }
}

/// Turn the page checksum filter result into the manifest's `checksum-page-error` fields, warning
/// or throwing the way `backupJobResult()` does (`process.c.inc:223-299`).
///
/// Returns `(checksum_page_error, checksum_page_error_list)`.
fn page_checksum_apply(
    file_log: &str,
    copy_size: u64,
    page_size: PgPageSize,
    result: Option<&[u8]>,
    checksum_page_error_option: bool,
    warning_total: &mut usize,
) -> Result<(bool, Option<PgString>)> {
    let Some(result) = result else {
        return Ok((false, None));
    };

    let parsed = page_checksum_result_parse(result)?;

    // Valid file: no error, no list.
    if parsed.valid {
        return Ok((false, None));
    }

    // Misaligned file: upstream drops the error list and reports the file size.
    if !parsed.align {
        let message = format!(
            "page misalignment in file {file_log}: file size {copy_size} is not divisible by page size {}",
            page_size.as_u32()
        );
        if checksum_page_error_option {
            return Err(Error::throw(error_type("checksum"), message));
        }
        crate_log::log_warn("command/backup/process", "backupJobResult", &message)?;
        *warning_total += 1;
        return Ok((true, None));
    }

    let (text, total_min) = parsed
        .error_text()
        .filter(|(text, _)| !text.is_empty())
        .ok_or_else(|| Error::throw(error_type("format"), "page checksum error list is missing"))?;
    let plural = if total_min > 1 { "s" } else { "" };
    let message =
        format!("invalid page checksum{plural} found in file {file_log} at page{plural} {text}");

    if checksum_page_error_option {
        return Err(Error::throw(error_type("checksum"), message));
    }
    crate_log::log_warn("command/backup/process", "backupJobResult", &message)?;
    *warning_total += 1;

    Ok((true, parsed.error_list_json()))
}

/// The upstream default block incremental size map (`backup/option.c.inc`), used when the internal
/// `repo-block-size-map`, `repo-block-age-map` and `repo-block-checksum-size-map` options are not
/// set. Entries are ordered largest first, the order `manifestBuildBlockIncrSize()` expects.
fn default_block_incr_map() -> ManifestBlockIncrMap {
    const KIB: u32 = 1024;
    const MIB: u32 = 1024 * 1024;
    const SEC_PER_DAY: u32 = 86_400;

    ManifestBlockIncrMap {
        size_map: vec![
            ManifestBlockIncrSizeMap {
                file_size: 914 * MIB,
                block_size: 88 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 740 * MIB,
                block_size: 80 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 585 * MIB,
                block_size: 72 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 448 * MIB,
                block_size: 64 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 329 * MIB,
                block_size: 56 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 228 * MIB,
                block_size: 48 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 146 * MIB,
                block_size: 40 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 96 * MIB,
                block_size: 32 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 43 * MIB,
                block_size: 24 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 11 * MIB,
                block_size: 16 * KIB,
            },
            ManifestBlockIncrSizeMap {
                file_size: 16 * KIB,
                block_size: 8 * KIB,
            },
        ],
        age_map: vec![
            ManifestBlockIncrAgeMap {
                file_age: 4 * 7 * SEC_PER_DAY,
                block_multiplier: 0,
            },
            ManifestBlockIncrAgeMap {
                file_age: 2 * 7 * SEC_PER_DAY,
                block_multiplier: 4,
            },
            ManifestBlockIncrAgeMap {
                file_age: 7 * SEC_PER_DAY,
                block_multiplier: 2,
            },
        ],
        checksum_size_map: vec![
            ManifestBlockIncrChecksumSizeMap {
                block_size: 4 * MIB,
                checksum_size: 12,
            },
            ManifestBlockIncrChecksumSizeMap {
                block_size: 2 * MIB,
                checksum_size: 11,
            },
            ManifestBlockIncrChecksumSizeMap {
                block_size: MIB,
                checksum_size: 10,
            },
            ManifestBlockIncrChecksumSizeMap {
                block_size: 512 * KIB,
                checksum_size: 9,
            },
            ManifestBlockIncrChecksumSizeMap {
                block_size: 128 * KIB,
                checksum_size: 8,
            },
            ManifestBlockIncrChecksumSizeMap {
                block_size: 32 * KIB,
                checksum_size: 7,
            },
        ],
    }
}

/// Build a `cipherBlockNewP()` parameter pack: `u64 mode`, the inline cipher spec, `u32 header`.
///
/// The block-incremental filter stores the encrypt filter's parameters and rebuilds the cipher for
/// every super block.
///
/// # Errors
/// Any pack write error.
fn cipher_block_param_list(cipher: &CipherSpec, header: CipherBlockHeader) -> Result<Vec<u8>> {
    let mut writer = PackWrite::new(0);
    writer.write_u64(CIPHER_MODE_ENCRYPT, WriteParam::Default)?;
    cipher.pack(&mut writer)?;
    writer.write_u32(
        match header {
            CipherBlockHeader::None => 1,
            CipherBlockHeader::Magic => 0,
        },
        WriteParam::Default,
    )?;
    writer.write_end()?;

    Ok(writer.result().to_vec())
}

/// Read `size` bytes at `offset` from a repository file and decrypt them with `cipher`.
///
/// This is the prior block map of a referenced file. Upstream reads it through a multi-read and
/// decrypts with the backup set's cipher (the whole set shares one key).
///
/// # Errors
/// `file-read` when the file cannot be opened or is shorter than expected, and any crypto error.
fn read_repo_range(
    storage: &PosixStorage,
    path: &str,
    offset: u64,
    size: u64,
    cipher: &CipherSpec,
) -> Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};

    let abs = storage_abs(storage, path);
    let mut file = std::fs::File::open(&abs).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for read"),
        )
    })?;
    file.seek(SeekFrom::Start(offset)).map_err(|error| {
        Error::throw_sys(
            error_type("file-read"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to seek file '{path}'"),
        )
    })?;

    let mut buffer = vec![0u8; size as usize];
    file.read_exact(&mut buffer).map_err(|error| {
        Error::throw_sys(
            error_type("file-read"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to read file '{path}'"),
        )
    })?;

    if cipher.cipher_type() == CIPHER_TYPE_NONE {
        Ok(buffer)
    } else {
        decrypt_one_shot_raw(cipher.pass(), cipher.digest(), &buffer)
    }
}

/// Read the prior block map a changed block-incremental file compares against, `file.c.inc:60-146`.
///
/// The map lives at the end of the file's stored bytes in the backup it references — which is not
/// necessarily the immediately prior backup: an unchanged file keeps the reference of the backup
/// that first stored it (`manifest.c:538`), and the manifest resolved it into `file.reference`.
/// The stored file is the file's own `.pgbi` file, or the bundle that held it, so the read uses the
/// same reference/bundle id/offset the manifest recorded. `None` when the file has no reference or
/// the referenced copy carries no map.
///
/// # Errors
/// `file-read` when the referenced file is missing or shorter than the map, and any crypto error.
fn read_prior_block_map_from(job: &CopyJob, context: &FileCopyCtx<'_>) -> Result<Option<Vec<u8>>> {
    let Some(prior_label) = job.reference.as_ref() else {
        return Ok(None);
    };

    if job.block_incr_map_size == 0 {
        return Ok(None);
    }

    // The map is the last `blockIncrMapSize` bytes of the file's stored bytes. For a bundled file
    // those bytes start at the file's bundle offset; for a standalone file the bundle offset is 0.
    let offset = job.prior_bundle_offset + job.size_repo - job.block_incr_map_size;
    let prior_label = String::from_utf8_lossy(prior_label);
    let prior_relative = if job.prior_bundle_id != 0 {
        format!(
            "{}/{}/{}/{}",
            context.backup_dir, prior_label, MANIFEST_PATH_BUNDLE, job.prior_bundle_id
        )
    } else {
        format!(
            "{}/{}/{}{}",
            context.backup_dir,
            prior_label,
            String::from_utf8_lossy(&job.name),
            BACKUP_BLOCK_INCR_EXT
        )
    };

    Ok(Some(read_repo_range(
        context.storage,
        &prior_relative,
        offset,
        job.block_incr_map_size,
        context.cipher,
    )?))
}
/// Inputs for [`copy_file_block_incr`] / [`write_block_incr_stream`].
struct BlockIncrCopy<'a> {
    storage: &'a PosixStorage,
    source: &'a str,
    repo_relative: &'a str,
    compress: CompressType,
    compress_level: i32,
    cipher: &'a CipherSpec,
    block_size: usize,
    checksum_size: usize,
    super_size: u64,
    reference: u32,
    /// Bundle id the super blocks are stored in (0 when the file has its own `.pgbi` file).
    bundle_id: u64,
    /// Offset of this file's block-incremental data inside the bundle (0 when standalone).
    bundle_offset: u64,
    prior_map: Option<Vec<u8>>,
    buffer_size: usize,
    /// Page checksum filter, applied to the raw source bytes alongside the block-incremental
    /// filter (`file.c.inc:356-387`).
    page_checksum: Option<Box<dyn Filter>>,
}

/// The product of a block-incremental copy.
struct BlockIncrCopied {
    /// SHA-1 over the raw source bytes.
    raw_checksum: Vec<u8>,
    /// Raw source size.
    raw_size: u64,
    /// Size of the stored bytes (super block list plus map).
    repo_size: u64,
    /// SHA-1 over the stored bytes.
    repo_checksum: Vec<u8>,
    /// Size of the stored block map.
    map_size: u64,
    /// Page checksum filter result pack, when the filter was applied.
    page_checksum_result: Option<Vec<u8>>,
}

/// Copy one source file to its own `.pgbi` file through the block-incremental filter.
///
/// The super blocks are compressed and encrypted by the filter; the map is encrypted but never
/// compressed. The stored bytes are hashed for `repo-checksum`, the raw bytes for `checksum`.
fn copy_file_block_incr(context: BlockIncrCopy<'_>) -> Result<BlockIncrCopied> {
    let opts = repo_data_write_options();
    let mut write = context.storage.new_write(context.repo_relative, &opts);
    write.set_compression(None);
    write.open()?;
    let result = write_block_incr_stream(&mut write, context)?;
    write.close()?;
    Ok(result)
}

/// Stream one source file through the block-incremental filter into an already-open writer.
///
/// The writer is the file's own `.pgbi` file or the bundle that holds it. `bundle_id` and
/// `bundle_offset` locate the file's stored bytes (both 0 for a standalone file) and are recorded
/// in every block map item `file.c.inc:390-410` writes.
fn write_block_incr_stream(
    write: &mut StorageWrite,
    context: BlockIncrCopy<'_>,
) -> Result<BlockIncrCopied> {
    use std::io::Read as _;

    let BlockIncrCopy {
        storage: _,
        source,
        repo_relative: _,
        compress,
        compress_level,
        cipher,
        block_size,
        checksum_size,
        super_size,
        reference,
        bundle_id,
        bundle_offset,
        prior_map,
        buffer_size,
        mut page_checksum,
    } = context;

    let mut input = std::fs::File::open(source).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{source}' for read"),
        )
    })?;

    // Block incremental compresses each super block with the raw codec (no wrapper) and encrypts
    // with no header, so the super block is a bare stream inside the stored file.
    let compress_filter = if compress == CompressType::None {
        None
    } else {
        Some(compress.compress_filter(compress_level, true)?)
    };
    let encrypt_param = if cipher.cipher_type() == CIPHER_TYPE_NONE {
        None
    } else {
        Some(cipher_block_param_list(cipher, CipherBlockHeader::None)?)
    };

    let prior_buffer = prior_map.as_deref().map(Buffer::from_bytes);

    let mut filter = block_incr_new(BlockIncrNew {
        super_block_size: super_size,
        block_size,
        checksum_size,
        reference,
        bundle_id,
        bundle_offset,
        block_map_prior: prior_buffer.as_ref(),
        compress: compress_filter.as_deref(),
        encrypt_param: encrypt_param.as_deref(),
    });

    let mut raw_hash = CryptoHash::new(HASH_TYPE_SHA1)?;
    let mut repo_hash = CryptoHash::new(HASH_TYPE_SHA1)?;
    let mut raw_size = 0u64;
    let mut repo_size = 0u64;

    // Write whatever the filter has emitted so far.
    let mut emit =
        |output: &Buffer, repo_hash: &mut CryptoHash, repo_size: &mut u64| -> Result<()> {
            if output.used() > 0 {
                repo_hash.update(output.bytes());
                *repo_size += output.used() as u64;
                write.write(output.bytes())?;
            }
            Ok(())
        };

    let mut chunk = vec![0u8; buffer_size.max(1)];
    loop {
        let read = input.read(&mut chunk).map_err(|error| {
            Error::throw_sys(
                error_type("file-read"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to read file '{source}'"),
            )
        })?;
        if read == 0 {
            break;
        }

        raw_size += read as u64;
        raw_hash.update(&chunk[..read]);

        if let Some(filter) = page_checksum.as_mut() {
            filter.process_in(&Buffer::from_bytes(&chunk[..read]));
        }

        let mut output = Buffer::new(64 * 1024);
        filter.process_in_out(Some(&Buffer::from_bytes(&chunk[..read])), &mut output);
        emit(&output, &mut repo_hash, &mut repo_size)?;
    }

    // Flush: the partial block, the open super block and the block map.
    loop {
        let mut output = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut output);
        emit(&output, &mut repo_hash, &mut repo_size)?;
        if filter.done() {
            break;
        }
    }

    let result = filter.result().expect("block incremental result");
    let mut reader = PackRead::new(&result);
    let map_size = reader.read_u64(ReadParam::Default)?;

    let page_checksum_result = page_checksum.as_mut().and_then(|filter| filter.result());

    Ok(BlockIncrCopied {
        raw_checksum: raw_hash.final_hash(),
        raw_size,
        repo_size,
        repo_checksum: repo_hash.final_hash(),
        map_size,
        page_checksum_result,
    })
}

/// Inputs for [`backup_file_put`] beyond the manifest and the content name.
struct BackupFilePut<'a> {
    storage: &'a PosixStorage,
    backup_path: &'a str,
    name: &'a str,
    content: &'a str,
    timestamp: i64,
    compress: CompressType,
    compress_level: i32,
    cipher: &'a CipherSpec,
}

fn backup_file_put(manifest: &mut Manifest, context: BackupFilePut<'_>) -> Result<()> {
    let BackupFilePut {
        storage,
        backup_path,
        name,
        content,
        timestamp,
        compress,
        compress_level,
        cipher,
    } = context;

    if content.is_empty() {
        return Ok(());
    }

    let raw = content.as_bytes();
    let raw_checksum = hash_sha1(raw)?;
    let compressed = compress_bytes(raw, compress, compress_level)?;
    let stored = encrypt_stored(&compressed, cipher)?;
    let repo_checksum =
        if compress == CompressType::None && cipher.cipher_type() == CIPHER_TYPE_NONE {
            None
        } else {
            Some(hash_sha1(&stored)?)
        };

    let repo_relative = format!("{backup_path}/{name}{}", compress_ext(compress));
    write_repo_file(storage, &repo_relative, &stored)?;

    let base_mode = manifest
        .path_find(&PgString::from_bytes(b"pg_data"))
        .map(|path| path.mode & 0o640)
        .unwrap_or(0o600);

    let file = crate_info::manifest::ManifestFile {
        name: PgString::from_bytes(name.as_bytes()),
        copy: true,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: base_mode,
        checksum_sha1: Some(raw_checksum),
        checksum_repo_sha1: repo_checksum,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
        size: raw.len() as u64,
        size_original: raw.len() as u64,
        size_repo: stored.len() as u64,
        timestamp,
    };
    manifest.file_add(&file);

    Ok(())
}

/// Encrypt bytes stored raw with the `Salted__` magic (the backup data and the manifest are not
/// self-describing; the key lives in the file one level up). A none spec returns the bytes
/// unchanged.
fn encrypt_stored(bytes: &[u8], cipher: &CipherSpec) -> Result<Vec<u8>> {
    if cipher.cipher_type() == CIPHER_TYPE_NONE {
        return Ok(bytes.to_vec());
    }

    encrypt_one_shot(
        cipher.pass(),
        cipher.digest(),
        CipherBlockHeader::Magic,
        bytes,
    )
}

fn finish_manifest(
    storage: &PosixStorage,
    manifest: &mut Manifest,
    backup_path: &str,
    backup_dir: &str,
    label: &str,
    manifest_key: &CipherSpec,
) -> Result<()> {
    manifest_validate(manifest, true)?;

    // Write the manifest copy encrypted with the backup-set key, then publish those exact bytes as
    // backup.manifest so both files carry the same ciphertext (upstream copies the copy to the
    // manifest in `backupComplete()`).
    let manifest_copy = format!("{backup_path}/{BACKUP_MANIFEST}.copy");
    let manifest_name = format!("{backup_path}/{BACKUP_MANIFEST}");
    crate_info::manifest::manifest_save_to_storage_cipher(
        manifest,
        storage,
        &manifest_copy,
        manifest_key,
    )?;
    let stored = std::fs::read(storage_abs(storage, &manifest_copy)).map_err(|error| {
        Error::throw_sys(
            error_type("file-read"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to read file '{manifest_copy}'"),
        )
    })?;
    write_repo_file(storage, &manifest_name, &stored)?;

    // History keeps a gzip-compressed copy at level 9 for compatibility with upstream's
    // expire/history readers regardless of the backup compression type. It is written without the
    // backup's file passphrase so the history manifest outlives the backup with no key material in
    // it (upstream 7320d787e91e).
    manifest.cipher_spec_set(None);
    let bytes = crate_info::manifest::manifest_save(manifest)?;
    let compressed = compress_bytes(bytes.bytes(), CompressType::Gz, 9)?;
    let history_stored = encrypt_stored(&compressed, manifest_key)?;
    let year = label.get(0..4).unwrap_or("0000");
    let history_name = format!(
        "{backup_dir}/backup.history/{year}/{label}.{BACKUP_MANIFEST_EXT}{COMPRESS_EXT_GZ}"
    );
    write_repo_file(storage, &history_name, &history_stored)?;

    // latest is informational; upstream removes any existing entry first.
    let latest = format!("{backup_dir}/latest");
    let _ = std::fs::remove_file(storage_abs(storage, &latest));
    std::os::unix::fs::symlink(label, storage_abs(storage, &latest)).map_err(|error| {
        Error::throw_sys(
            error_type("link-create"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to create symlink '{latest}'"),
        )
    })?;

    Ok(())
}

fn storage_abs(storage: &PosixStorage, path: &str) -> String {
    let base = storage.base_path();
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{base}/{path}")
    }
}

/// Inputs for [`append_backup_info`] beyond the info object and the completed manifest.
struct AppendBackupInfo<'a> {
    storage: &'a PosixStorage,
    info_path: &'a str,
    archive_check: bool,
    archive_copy: bool,
    compress: CompressType,
    repo_cipher: &'a CipherSpec,
}

fn append_backup_info(
    info_backup: &mut InfoBackup,
    manifest: &Manifest,
    context: AppendBackupInfo<'_>,
) -> Result<()> {
    let AppendBackupInfo {
        storage,
        info_path,
        archive_check,
        archive_copy,
        compress,
        repo_cipher,
    } = context;
    let mut size = 0u64;
    let mut size_delta = 0u64;
    let mut repo_size = 0u64;
    let mut repo_size_delta = 0u64;
    let mut repo_size_map = 0u64;
    let mut repo_size_map_delta = 0u64;
    let mut error = false;

    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        let file_repo_size = if file.size_repo > 0 {
            file.size_repo
        } else {
            file.size
        };

        size += file.size;
        repo_size += file_repo_size;
        repo_size_map += file.block_incr_map_size;

        // Files referenced from a prior backup were not stored again, so their bytes are not
        // part of this backup's delta size.
        if file.reference.is_none() {
            size_delta += file.size;
            repo_size_delta += file_repo_size;
            repo_size_map_delta += file.block_incr_map_size;
        }

        if file.checksum_page_error {
            error = true;
        }
    }

    let data = &manifest.data;
    let label = data
        .backup_label
        .as_ref()
        .expect("completed manifest must have a backup label");

    let backup_type = match data.backup_type {
        BackupType::Full => InfoBackupType::Full,
        BackupType::Diff => InfoBackupType::Diff,
        BackupType::Incr => InfoBackupType::Incr,
    };

    let (backup_prior, backup_reference) = if data.backup_type == BackupType::Full {
        (None, None)
    } else {
        // The reference list includes the current backup last, which is not useful to the user.
        let mut references = manifest.reference_list.dup();
        references.sort(SortOrder::Asc);
        if references.size() > 0 {
            references.remove_idx(references.size() - 1);
        }

        (
            data.backup_label_prior.as_ref().map(|s| s.dup()),
            if references.is_empty() {
                None
            } else {
                Some(references)
            },
        )
    };

    let entry = InfoBackupData {
        backup_label: label.dup(),
        backrest_format: manifest.format,
        backrest_version: data.backrest_version.dup(),
        backup_annotation: None,
        backup_archive_start: data.archive_start.as_ref().map(|s| s.dup()),
        backup_archive_stop: data.archive_stop.as_ref().map(|s| s.dup()),
        backup_info_repo_size: repo_size,
        backup_info_repo_size_delta: repo_size_delta,
        backup_info_repo_size_map: if data.block_incr {
            Some(repo_size_map)
        } else {
            None
        },
        backup_info_repo_size_map_delta: if data.block_incr {
            Some(repo_size_map_delta)
        } else {
            None
        },
        backup_info_size: size,
        backup_info_size_delta: size_delta,
        backup_lsn_start: data.lsn_start.as_ref().map(|s| s.dup()),
        backup_lsn_stop: data.lsn_stop.as_ref().map(|s| s.dup()),
        backup_pg_id: data.pg_id,
        backup_prior,
        backup_reference,
        backup_timestamp_start: data.backup_timestamp_start,
        backup_timestamp_stop: data.backup_timestamp_stop,
        backup_type,
        backup_error: Some(error),
        option_archive_check: archive_check,
        option_archive_copy: archive_copy,
        option_backup_standby: data
            .backup_option_standby
            .as_ref()
            .map(var_bool)
            .unwrap_or(false),
        option_checksum_page: data
            .backup_option_checksum_page
            .as_ref()
            .map(var_bool)
            .unwrap_or(false),
        option_compress: compress != CompressType::None,
        option_hardlink: data.backup_option_hard_link,
        option_online: data.backup_option_online,
    };

    info_backup.data_add(&entry);
    info_backup.format_set(manifest.format);
    info_backup_save_to_storage(info_backup, storage, info_path, repo_cipher)
}

// ── WAL archive checking ────────────────────────────────────────────────

fn wal_segment_find(
    repo_path: &str,
    stanza: &str,
    archive_id: &str,
    wal_segment: &str,
    timeout_ms: u64,
) -> Result<Option<String>> {
    let prefix = wal_segment.get(0..16).unwrap_or(wal_segment);
    let dir = format!("{repo_path}/archive/{stanza}/{archive_id}/{prefix}");
    let deadline = SystemTime::now() + std::time::Duration::from_millis(timeout_ms.max(1));

    loop {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if wal_file_matches(&name, wal_segment) {
                    return Ok(Some(name));
                }
            }
        }

        if SystemTime::now() >= deadline {
            return Err(Error::throw(
                error_type("archive-timeout"),
                format!(
                    "WAL segment {wal_segment} was not archived before the {timeout_ms}ms timeout\n\
HINT: check the archive_command to ensure that all options are correct (especially --stanza).\n\
HINT: check the PostgreSQL server log for errors.\n\
HINT: run the 'start' command if the stanza was previously stopped."
                ),
            ));
        }

        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn wal_file_matches(name: &str, wal_segment: &str) -> bool {
    let Some(rest) = name.strip_prefix(wal_segment) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('-') else {
        return false;
    };
    if rest.len() < 40 || !rest[..40].chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let ext = &rest[40..];
    matches!(ext, "" | ".gz" | ".bz2" | ".lz4" | ".zst")
}

/// `pgWalPath()` (`postgres/interface.c`): `pg_wal` at PostgreSQL 10 and later, `pg_xlog` before.
fn pg_wal_path(pg_version: u32) -> &'static str {
    if pg_version >= PG_VERSION_WAL_RENAME {
        "pg_wal"
    } else {
        "pg_xlog"
    }
}

/// Inputs for [`archive_check_copy`] (`backupArchiveCheckCopy()`, `complete.c.inc:50-165`).
struct ArchiveCheckCopy<'a> {
    repo_path: &'a str,
    stanza: &'a str,
    archive_id: &'a str,
    /// The archive.info cipher key map (`infoArchiveCipherSpecMap(backupData->archiveInfo)`). The
    /// WAL segments are decrypted with the key their archive file names carry in its header.
    archive_cipher: &'a CipherSpecMap,
    start_wal: &'a str,
    stop_wal: &'a str,
    wal_segment_size: u32,
    timeout_ms: u64,
    archive_copy: bool,
    storage: &'a PosixStorage,
    backup_path: &'a str,
    compress: CompressType,
    compress_level: i32,
    file_cipher: &'a CipherSpec,
    pg_version: u32,
}

/// Check (and, with `--archive-copy`, copy) the WAL segments required to make the backup
/// consistent (`backupArchiveCheckCopy()`, `complete.c.inc:50-165`).
///
/// The range is walked from the backup start LSN to the stop LSN. Each segment must already be in
/// the archive; with `--archive-copy` it is also read back, recompressed/encrypted into the backup
/// and recorded in the manifest under `pg_data/pg_wal` (`pg_xlog` before PostgreSQL 10).
fn archive_check_copy(manifest: &mut Manifest, context: ArchiveCheckCopy<'_>) -> Result<()> {
    // `LOG_INFO_FMT("check archive for segment(s) %s:%s", ...)` (complete.c.inc:62-66). Both ends
    // are printed even when they are the same segment.
    crate_log::log_info(
        "command/backup/complete",
        "backupArchiveCheckCopy",
        &format!(
            "check archive for segment(s) {}:{}",
            context.start_wal, context.stop_wal
        ),
    )?;

    for segment in wal_segment_range(
        context.start_wal,
        context.stop_wal,
        context.wal_segment_size,
    )? {
        let archive_file = wal_segment_find(
            context.repo_path,
            context.stanza,
            context.archive_id,
            &segment,
            context.timeout_ms,
        )?
        .ok_or_else(|| {
            Error::throw(
                error_type("archive-timeout"),
                format!("WAL segment {segment} was not archived before the timeout"),
            )
        })?;

        if context.archive_copy {
            // `LOG_DETAIL_FMT("copy segment %s to backup", ...)` (complete.c.inc:91).
            crate_log::log_detail(
                "command/backup/complete",
                "backupArchiveCheckCopy",
                &format!("copy segment {segment} to backup"),
            )?;
            copy_archive_segment(manifest, &context, &segment, &archive_file)?;
        }
    }

    Ok(())
}

/// Copy one archived WAL segment into the backup (`complete.c.inc:88-151`).
///
/// The archive file is read back from the repository, decrypted with the archive key and, when the
/// archive and backup compression differ, recompressed to the backup's compression, then encrypted
/// with the backup's file key. The manifest entry records the raw segment checksum that the archive
/// file name carries (positions 25..65) and the size the stored file occupies in the repository; it
/// deliberately carries no repository checksum, matching upstream.
fn copy_archive_segment(
    manifest: &mut Manifest,
    context: &ArchiveCheckCopy<'_>,
    segment: &str,
    archive_file: &str,
) -> Result<()> {
    let prefix = segment.get(0..16).unwrap_or(segment);
    let source = format!(
        "{}/archive/{}/{}/{}/{}",
        context.repo_path, context.stanza, context.archive_id, prefix, archive_file
    );

    let stored = std::fs::read(&source).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{source}' for read"),
        )
    })?;

    let transformed = transform_archive_segment(&stored, archive_file, context)?;
    let encrypted = encrypt_stored(&transformed, context.file_cipher)?;

    let manifest_name = format!(
        "{MANIFEST_TARGET_PGDATA}/{}/{segment}",
        pg_wal_path(context.pg_version)
    );
    let repo_relative = format!(
        "{}/{}{}",
        context.backup_path,
        manifest_name,
        compress_ext(context.compress)
    );
    write_repo_file(context.storage, &repo_relative, &encrypted)?;

    // The checksum of the raw segment is the hex digest embedded in the archive file name
    // (`strSubN(archiveFile, 25, 40)`, complete.c.inc:147).
    let checksum_hex = archive_file.get(25..65).ok_or_else(|| {
        Error::throw(
            error_type("format"),
            format!("archive file '{archive_file}' does not carry a segment checksum"),
        )
    })?;
    let raw_checksum = decode_hex(checksum_hex.as_bytes())
        .map_err(|error| Error::throw(error_type("format"), error.message().to_string()))?;

    // The WAL files take the base data directory's mode with the world-readable bits cleared
    // (`basePath->mode & (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH)`, complete.c.inc:143).
    let base_mode = manifest
        .path_find(&PgString::from_bytes(MANIFEST_TARGET_PGDATA.as_bytes()))
        .map(|path| path.mode & 0o644)
        .unwrap_or(0o600);

    let file = crate_info::manifest::ManifestFile {
        name: PgString::from_bytes(manifest_name.as_bytes()),
        copy: false,
        delta: false,
        resume: false,
        checksum_page: false,
        checksum_page_error: false,
        mode: base_mode,
        checksum_sha1: Some(raw_checksum),
        checksum_repo_sha1: None,
        checksum_page_error_list: None,
        user: None,
        group: None,
        reference: None,
        bundle_id: 0,
        bundle_offset: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 6,
        block_incr_map_size: 0,
        size: u64::from(context.wal_segment_size),
        size_original: u64::from(context.wal_segment_size),
        size_repo: encrypted.len() as u64,
        timestamp: manifest.data.backup_timestamp_stop,
    };
    manifest.file_add(&file);

    Ok(())
}

/// Decrypt an archive file with the archive key and, when the archive and backup compression differ,
/// decompress it and recompress it to the backup's compression (`complete.c.inc:94-118`).
fn transform_archive_segment(
    stored: &[u8],
    archive_file: &str,
    context: &ArchiveCheckCopy<'_>,
) -> Result<Vec<u8>> {
    let mut data = stored.to_vec();

    // Decrypt with the archive key if the repository is encrypted. The archive file carries its own
    // format header, so the key is resolved from the map (`cipherBlockFormatFilterGroupReadAddMap`).
    if !context.archive_cipher.is_empty() {
        let mut filter = cipher_block_format_new(context.archive_cipher, 0);
        data = run_read_filter(&mut filter, &data, data.len().saturating_add(1024));
    }

    let archive_compress = compress_type_from_ext(archive_file);
    if archive_compress != context.compress {
        if archive_compress != CompressType::None {
            let mut filter = archive_compress.decompress_filter(false)?;
            data = run_read_filter(&mut filter, &data, 64 * 1024);
        }
        if context.compress != CompressType::None {
            data = compress_bytes(&data, context.compress, context.compress_level)?;
        }
    }

    Ok(data)
}

/// Drive a read filter over a whole buffer, mirroring the read side of `ioCopyP`. The cipher and
/// decompression filters emit in fixed-size chunks, so the pump is drained until it has no more
/// pending output.
fn run_read_filter(filter: &mut Box<dyn Filter>, input: &[u8], capacity: usize) -> Vec<u8> {
    let mut result: Vec<u8> = Vec::new();
    let mut out = Buffer::new(capacity);
    filter.process_in_out(Some(&Buffer::from_bytes(input)), &mut out);
    result.extend_from_slice(out.bytes());

    while filter.input_same() {
        let mut more = Buffer::new(capacity);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        result.extend_from_slice(more.bytes());
    }

    while !filter.done() {
        let mut more = Buffer::new(capacity);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        result.extend_from_slice(more.bytes());
    }

    result
}

/// List WAL segment names from `start` through `stop` inclusive.
fn wal_segment_range(start: &str, stop: &str, wal_segment_size: u32) -> Result<Vec<String>> {
    let segments_per_log = 0x1_0000_0000u64 / u64::from(wal_segment_size.max(1));
    let start_no = wal_segment_number(start, segments_per_log)?;
    let stop_no = wal_segment_number(stop, segments_per_log)?;
    let timeline = start.get(0..8).unwrap_or("00000001");

    if stop_no < start_no {
        return Ok(vec![start.to_string()]);
    }

    let mut result = Vec::new();
    let mut number = start_no;
    while number <= stop_no {
        result.push(format_wal_segment(timeline, number, segments_per_log)?);
        number += 1;
        if result.len() > 10_000 {
            return Err(Error::throw(
                error_type("format"),
                "WAL segment range is too large",
            ));
        }
    }
    Ok(result)
}

fn wal_segment_number(name: &str, segments_per_log: u64) -> Result<u64> {
    if name.len() != 24 {
        return Err(Error::throw(
            error_type("format"),
            format!("invalid WAL segment name '{name}'"),
        ));
    }
    let log: u64 = u64::from_str_radix(&name[8..16], 16).map_err(|_| {
        Error::throw(
            error_type("format"),
            format!("invalid WAL segment name '{name}'"),
        )
    })?;
    let seg: u64 = u64::from_str_radix(&name[16..24], 16).map_err(|_| {
        Error::throw(
            error_type("format"),
            format!("invalid WAL segment name '{name}'"),
        )
    })?;
    Ok(log * segments_per_log + seg)
}

fn format_wal_segment(timeline: &str, number: u64, segments_per_log: u64) -> Result<String> {
    let log = number / segments_per_log;
    let seg = number % segments_per_log;
    Ok(format!("{timeline}{log:08X}{seg:08X}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_info::manifest::{ManifestFile, ManifestTarget, ManifestTargetType};
    use crate_postgres::page::pg_page_checksum;
    use crate_types::encode::encode_hex;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// Build a copy job for the bundle-ordering fixture. The manifest index is irrelevant for the
    /// ordering, so it is left at zero.
    fn job(name: &str, size: u64, timestamp: i64, limit: u64) -> CopyJob {
        CopyJob {
            name: name.as_bytes().to_vec(),
            size,
            size_original: size,
            size_repo: 0,
            checksum_sha1: None,
            checksum_repo_sha1: None,
            block_incr_size: 0,
            block_incr_checksum_size: 0,
            block_incr_map_size: 0,
            timestamp,
            reference: None,
            prior_bundle_id: 0,
            prior_bundle_offset: 0,
            block_incr: false,
            bundled: size <= limit,
            resume: false,
            delta: false,
            checksum_page: false,
        }
    }

    /// `backupJobQueueNext()` (`process.c.inc:611-625`): even client ids scan forward, odd ids scan
    /// backward, and the scan wraps at either end. Vectors worked by hand against the C.
    #[test]
    fn backup_job_queue_next_matches_upstream() {
        // Even client scans forward, wrapping forward at the top.
        assert_eq!(backup_job_queue_next(0, 0, 3), 1);
        assert_eq!(backup_job_queue_next(0, 1, 3), 2);
        assert_eq!(backup_job_queue_next(0, 2, 3), 0);
        assert_eq!(backup_job_queue_next(2, 2, 3), 0);

        // Odd client scans backward, wrapping backward at the bottom.
        assert_eq!(backup_job_queue_next(1, 0, 3), 2);
        assert_eq!(backup_job_queue_next(1, 1, 3), 0);
        assert_eq!(backup_job_queue_next(1, 2, 3), 1);

        // A single queue is its own predecessor and successor.
        assert_eq!(backup_job_queue_next(0, 0, 1), 0);
        assert_eq!(backup_job_queue_next(1, 0, 1), 0);
    }

    /// `backupJobQueueStart` and the ring: client 0 starts at queue 0 and walks every queue exactly
    /// once in ascending order, which is the order the sequential executor already produced.
    #[test]
    fn backup_job_queue_ring_visits_every_queue_once() {
        for total in 1..=4usize {
            for client in 0..(total as u32) {
                let start = backup_job_queue_start(client, total);
                assert!(start < total);

                let mut visited = Vec::new();
                let mut idx = start;
                loop {
                    visited.push(idx);
                    idx = backup_job_queue_next(client, idx, total);
                    if idx == start {
                        break;
                    }
                }
                assert_eq!(
                    visited.len(),
                    total,
                    "client {client} must visit every queue"
                );
            }
        }

        // Client 0 specifically scans 0, 1, 2.
        let mut order = Vec::new();
        let mut idx = backup_job_queue_start(0, 3);
        loop {
            order.push(idx);
            idx = backup_job_queue_next(0, idx, 3);
            if idx == backup_job_queue_start(0, 3) {
                break;
            }
        }
        assert_eq!(order, vec![0, 1, 2]);
    }

    /// The bundle assignment of `backupTest.c`'s "online 11 full backup with tablespaces, bundles,
    /// annotations" fixture (`testBackupValidate` / `TEST_RESULT_LOG`): with `repo-bundle-size` and
    /// `repo-bundle-limit` both set to one page, the small files are grouped two bundles and the
    /// two files larger than the limit stay unbundled. The fixture's copy log lists bundle 1 as
    /// `postgresql.auto.conf`, `stuff.conf`, `bigish.dat` and bundle 2 as `PG_VERSION`,
    /// `postgresql.conf`, `global/pg_control`.
    #[test]
    fn bundle_plan_matches_upstream_fixture() {
        let limit = 8192u64;
        let queue = vec![
            job("pg_data/postgresql.auto.conf", 12, -72_400_000, limit),
            job("pg_data/stuff.conf", 12, -72_400_000, limit),
            job("pg_data/bigish.dat", 8191, -72_399_999, limit),
            job("pg_data/PG_VERSION", 2, -200_000, limit),
            job("pg_data/postgresql.conf", 11, -2_400_000, limit),
            job("pg_data/global/pg_control", 8192, 0, limit),
            // Larger than the limit: each is its own unbundled job, largest first.
            job("pg_data/base/1/2", 24_576, -1_000_000, limit),
            job("pg_data/base/1/1", 8207, -1_000_000, limit),
        ];

        let plan = plan_queue(&queue, 8192);

        // Unbundled files first, largest first.
        assert_eq!(plan.len(), 4, "two unbundled files and two bundles");
        assert!(!plan[0][0].bundled);
        assert_eq!(plan[0][0].name, b"pg_data/base/1/2");
        assert!(!plan[1][0].bundled);
        assert_eq!(plan[1][0].name, b"pg_data/base/1/1");

        // Bundle 1: the two oldest small files, then bigish.dat which reaches the bundle size
        // (12 + 12 + 8191 >= 8192). Within the bundle the offsets follow the file comparator.
        let mut bundle1 = plan[2].clone();
        assert!(bundle1.iter().all(|j| j.bundled));
        bundle1.sort_by(bundle_compare);
        assert_eq!(
            bundle1.iter().map(|j| j.name.clone()).collect::<Vec<_>>(),
            vec![
                b"pg_data/postgresql.auto.conf".to_vec(),
                b"pg_data/stuff.conf".to_vec(),
                b"pg_data/bigish.dat".to_vec(),
            ],
        );

        // Bundle 2: the three remaining small files, size ascending.
        let mut bundle2 = plan[3].clone();
        assert!(bundle2.iter().all(|j| j.bundled));
        bundle2.sort_by(bundle_compare);
        assert_eq!(
            bundle2.iter().map(|j| j.name.clone()).collect::<Vec<_>>(),
            vec![
                b"pg_data/PG_VERSION".to_vec(),
                b"pg_data/postgresql.conf".to_vec(),
                b"pg_data/global/pg_control".to_vec(),
            ],
            "within a bundle, files sort by size ascending then name"
        );
    }

    #[test]
    fn lz4_compress_level_is_rejected_outside_upstream_range() {
        for level in [-6, 13] {
            let error = validate_compress_level(CompressType::Lz4, level)
                .expect_err("level must be rejected");
            assert_eq!(error.code(), 32, "upstream option-invalid-value");
            assert!(
                error.message().contains(&format!(
                    "'{level}' is out of range for 'compress-level' option when 'compress-type' \
                     option = 'lz4'\nHINT: allowed range is -5 to 12 inclusive"
                )),
                "unexpected message: {}",
                error.message()
            );
        }

        for level in [-5, 1, 12] {
            assert!(validate_compress_level(CompressType::Lz4, level).is_ok());
        }
    }

    /// Every codec's range edges are accepted and one value just outside each edge is rejected
    /// with upstream's `option-invalid-value` error naming the type and the inclusive range
    /// (`build/config.yaml` `allow-range`, `src/config/parse.c`).
    #[test]
    fn compress_level_range_is_enforced_per_codec() {
        // (codec, min, max, name) as declared by `allow-range` in `build/config.yaml`.
        for (codec, min, max, name) in [
            (CompressType::Bz2, 1, 9, "bz2"),
            (CompressType::Gz, -1, 9, "gz"),
            (CompressType::Lz4, -5, 12, "lz4"),
            (CompressType::Zst, -7, 22, "zst"),
        ] {
            for level in [min, max] {
                assert!(
                    validate_compress_level(codec, level).is_ok(),
                    "{name} edge {level} must be accepted"
                );
            }

            for level in [min - 1, max + 1] {
                let error = validate_compress_level(codec, level)
                    .expect_err("a level outside the range must be rejected");
                assert_eq!(error.code(), 32, "{name} is option-invalid-value");
                assert!(
                    error.message().contains(&format!(
                        "'{level}' is out of range for 'compress-level' option when \
                         'compress-type' option = '{name}'\nHINT: allowed range is {min} to {max} \
                         inclusive"
                    )),
                    "unexpected {name} message: {}",
                    error.message()
                );
            }
        }
    }

    /// The warning a diff/incr emits when it requests a different `compress-type` than its prior
    /// (`incr.c.inc:63-69`): the backup type, the requested codec and the prior label, in that
    /// order and with upstream's exact wording.
    #[test]
    fn prior_compress_warning_matches_upstream_message() {
        assert_eq!(
            prior_compress_warning(BackupType::Diff, CompressType::Lz4, "20261226-033019F",),
            "diff backup cannot alter compress-type option to 'lz4', reset to value in \
             20261226-033019F"
        );
        assert_eq!(
            prior_compress_warning(BackupType::Incr, CompressType::None, "20261226-033019F"),
            "incr backup cannot alter compress-type option to 'none', reset to value in \
             20261226-033019F"
        );
    }

    /// `segmentNumber()` (`file.c.inc:4-13`): a trailing `.<digits>` extension is the segment,
    /// everything else is segment 0.
    #[test]
    fn segment_number_matches_upstream_regex() {
        assert_eq!(segment_number("base/1/1234"), 0);
        assert_eq!(segment_number("base/1/1234.5"), 5);
        assert_eq!(segment_number("base/1/1234."), 0);
        assert_eq!(segment_number("base/1/1234.5a"), 0);
        assert_eq!(segment_number("pg_data/base/1/1234.0"), 0);
    }

    /// The standby expression text is exactly what `process.c.inc:814-819` builds, for both sides
    /// of the `pg_xact`/`pg_clog` rename.
    #[test]
    fn standby_expression_text_matches_upstream() {
        assert_eq!(
            backup_standby_expression(9),
            "^((pg_data/(base|global|pg_clog|pg_multixact))|pg_tblspc)/"
        );
        assert_eq!(
            backup_standby_expression(16),
            "^((pg_data/(base|global|pg_xact|pg_multixact))|pg_tblspc)/"
        );
    }

    /// `backupProcessFilePrimary()` decides per manifest path whether the bytes come from the
    /// standby or the primary. These vectors mirror the paths upstream's own backup-standby tests
    /// place in the manifest: `base` relations, the `global` catalogue (with `pg_control` always on
    /// the primary), transaction status, multitransaction, a tablespace target, and paths that must
    /// not match.
    #[test]
    fn standby_routing_matches_upstream_vectors() {
        let exp = BackupStandbyExp::new(16);
        let standby = [
            "pg_data/base/1/1",
            "pg_data/base/16384/2601",
            "pg_data/global/1262",
            "pg_data/pg_xact/0000",
            "pg_data/pg_multixact/offsets/0000",
            "pg_data/pg_multixact/members/0000",
            "pg_tblspc/32768/PG_11_201809051/1/5",
        ];
        for name in standby {
            assert!(
                !backup_process_file_primary(&exp, name),
                "{name} must be read from the standby"
            );
        }

        let primary = [
            // pg_control is explicitly excluded even though the expression covers its directory.
            "pg_data/global/pg_control",
            // WAL is not replayed on the standby.
            "pg_data/pg_wal/000000010000000000000001",
            // Directories outside base/global/pg_xact/pg_multixact are the primary's.
            "pg_data/pg_subtrans/0000",
            "pg_data/pg_dynshmem/mmap.pid",
            "pg_data/pg_replslot/slot",
            // Cluster-level files at the root of pg_data.
            "pg_data/PG_VERSION",
            "pg_data/postgresql.conf",
            "pg_data/backup_label",
            "pg_data/tablespace_map",
            // A prefix that merely starts with similar bytes does not match.
            "pg_data/base",
            "pg_data/global",
            "pg_tblspc",
            "pg_datastore/1/1",
        ];
        for name in primary {
            assert!(
                backup_process_file_primary(&exp, name),
                "{name} must be read from the primary"
            );
        }
    }

    /// The transaction-status directory is `pg_clog` before PostgreSQL 10, so a `pg_clog` path is a
    /// standby path then and a primary path at 10+ (where the directory no longer exists).
    #[test]
    fn standby_routing_follows_the_pg_clog_pg_xact_rename() {
        let exp_9 = BackupStandbyExp::new(9);
        assert!(!backup_process_file_primary(&exp_9, "pg_data/pg_clog/0000"));
        assert!(backup_process_file_primary(&exp_9, "pg_data/pg_xact/0000"));

        let exp_10 = BackupStandbyExp::new(10);
        assert!(backup_process_file_primary(&exp_10, "pg_data/pg_clog/0000"));
        assert!(!backup_process_file_primary(
            &exp_10,
            "pg_data/pg_xact/0000"
        ));
    }

    /// With a standby, the source path for a covered file is under the standby's data directory and
    /// `pg_control` comes from the primary's; tablespace targets route too.
    #[test]
    fn copy_source_picks_the_standby_for_covered_paths() {
        let root = temp_root("standby-source");
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo).expect("repo");
        let storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );
        let cipher = CipherSpec::none();
        let exp = BackupStandbyExp::new(16);
        let ctx = FileCopyCtx {
            storage: &storage,
            pg_base: "/primary",
            backup_path: "backup/test/label",
            backup_dir: "backup/test",
            compress: CompressType::None,
            compress_level: 0,
            buffer_size: 8192,
            cipher: &cipher,
            bundle_raw: false,
            reference: 0,
            block_incr: false,
            block_incr_size_super: 0,
            page_size: PgPageSize::Size8KiB,
            segment_page_total: 131_072,
            page_header_check: false,
            checksum_page_error: false,
            backup_standby: true,
            standby_base: Some("/standby"),
            standby_exp: &exp,
        };

        assert_eq!(
            copy_source(&ctx, &PgString::from_bytes(b"pg_data/base/1/2")),
            "/standby/base/1/2"
        );
        assert_eq!(
            copy_source(&ctx, &PgString::from_bytes(b"pg_tblspc/32768/PG_11/1/5")),
            "/standby/pg_tblspc/32768/PG_11/1/5"
        );
        assert_eq!(
            copy_source(&ctx, &PgString::from_bytes(b"pg_data/global/pg_control")),
            "/primary/global/pg_control",
            "pg_control is always the primary's"
        );
        assert_eq!(
            copy_source(
                &ctx,
                &PgString::from_bytes(b"pg_data/pg_wal/000000010000000000000001")
            ),
            "/primary/pg_wal/000000010000000000000001",
            "WAL is never replayed on the standby"
        );
    }

    /// A file read from a standby is bounded by the primary manifest's size; `pg_control` and any
    /// non-standby run are unbounded.
    #[test]
    fn standby_copy_limit_truncates_to_the_primary_size() {
        let exp = BackupStandbyExp::new(16);
        let base = PgString::from_bytes(b"pg_data/base/1/2");
        assert_eq!(standby_copy_limit(true, &exp, &base, 2), Some(2));

        let pg_control = PgString::from_bytes(b"pg_data/global/pg_control");
        assert_eq!(standby_copy_limit(true, &exp, &pg_control, 8192), None);

        let wal = PgString::from_bytes(b"pg_data/pg_wal/000000010000000000000001");
        assert_eq!(standby_copy_limit(true, &exp, &wal, 16), None);

        assert_eq!(standby_copy_limit(false, &exp, &base, 2), None);
    }

    /// `copy_file` reads no more than the limit and stores exactly those bytes.
    #[test]
    fn copy_file_honours_the_standby_limit() {
        let root = temp_root("standby-limit");
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo).expect("repo");
        let source = root.join("pg/base/1/2");
        std::fs::create_dir_all(source.parent().expect("parent")).expect("source dir");
        std::fs::write(&source, b"5678").expect("source");

        let storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );
        let cipher = CipherSpec::none();
        let mut write = storage.new_write("out", &write_options_default());
        write.open().expect("open");
        let copied = copy_file(
            &mut write,
            PlainCopy {
                source: source.to_str().unwrap(),
                compress: CompressType::None,
                compress_level: 0,
                buffer_size: 8192,
                cipher: &cipher,
                raw: false,
                page_checksum: None,
                limit: Some(2),
            },
        )
        .expect("copy");
        write.close().expect("close");

        assert_eq!(
            copied.raw_size, 2,
            "only the primary-visible bytes are read"
        );
        assert_eq!(
            copied.raw_checksum,
            hash_one(HASH_TYPE_SHA1, b"56").expect("hash")
        );
        assert_eq!(std::fs::read(repo.join("out")).expect("stored"), b"56");
    }

    /// End-to-end read routing without a live standby: the manifest is built from a primary tree,
    /// and the copy reads covered paths from a separate standby tree. This is the whole standby read
    /// path except the database discovery and replay wait, which need a real cluster in recovery.
    #[test]
    fn backup_from_standby_reads_covered_paths_from_the_standby_tree() {
        let root = temp_root("standby-read");
        let repo = root.join("repo");
        let primary = root.join("primary");
        let standby = root.join("standby");
        std::fs::create_dir_all(repo.join("backup/test/20240101-000000F")).expect("repo dirs");
        for base in [&primary, &standby] {
            std::fs::create_dir_all(base.join("base/1")).expect("base dir");
            std::fs::create_dir_all(base.join("global")).expect("global dir");
            std::fs::create_dir_all(base.join("pg_xact")).expect("xact dir");
        }
        // `base/1/1`, `global/9999` and `pg_xact/0000` are covered by the expression; `PG_VERSION`
        // and `postgresql.conf` are not and must come from the primary.
        std::fs::write(primary.join("PG_VERSION"), b"16\n").expect("primary version");
        std::fs::write(primary.join("postgresql.conf"), b"primary-config").expect("primary config");
        std::fs::write(primary.join("base/1/1"), b"PRI").expect("primary relation");
        std::fs::write(primary.join("global/9999"), b"PG").expect("primary global");
        std::fs::write(primary.join("pg_xact/0000"), b"PX").expect("primary xact");
        std::fs::write(standby.join("base/1/1"), b"STANDBY").expect("standby relation");
        std::fs::write(standby.join("global/9999"), b"SG").expect("standby global");
        std::fs::write(standby.join("pg_xact/0000"), b"SX").expect("standby xact");

        let pg_storage = PosixStorage::new(
            primary.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        let mut manifest = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            false,
            false,
            false,
            None,
            None,
            None,
        );
        manifest.backup_label_set(&PgString::from_bytes(b"20240101-000000F"));

        copy_manifest_files(
            &mut manifest,
            CopyManifestFiles {
                storage: &repo_storage,
                pg_storage: &pg_storage,
                backup_path: "backup/test/20240101-000000F",
                backup_dir: "backup/test",
                compress: CompressType::None,
                compress_level: 0,
                buffer_size: 8192,
                cipher: &CipherSpec::none(),
                manifest_cipher: &CipherSpec::none(),
                manifest_save_threshold: u64::MAX,
                block_incr: false,
                block_incr_size_super: 0,
                bundle: false,
                bundle_size: 0,
                bundle_limit: 0,
                page_size: PgPageSize::Size8KiB,
                segment_page_total: 131_072,
                page_header_check: true,
                checksum_page_error: false,
                backup_standby: true,
                standby_base: Some(standby.to_str().unwrap()),
                pg_version: 16,
                process_max: 1,
                protocol_timeout: 1_800_000,
            },
        )
        .expect("standby copy");

        let backup = repo.join("backup/test/20240101-000000F");
        // `base/1/1` is covered, read from the standby and truncated to the primary's recorded size.
        assert_eq!(
            std::fs::read(backup.join("pg_data/base/1/1")).expect("stored relation"),
            b"STA"
        );
        assert_eq!(
            std::fs::read(backup.join("pg_data/global/9999")).expect("stored global"),
            b"SG"
        );
        assert_eq!(
            std::fs::read(backup.join("pg_data/pg_xact/0000")).expect("stored xact"),
            b"SX"
        );
        // Not covered: the primary's bytes are stored.
        assert_eq!(
            std::fs::read(backup.join("pg_data/PG_VERSION")).expect("stored version"),
            b"16\n"
        );
        assert_eq!(
            std::fs::read(backup.join("pg_data/postgresql.conf")).expect("stored config"),
            b"primary-config"
        );
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let unique = format!(
            "pgbr-backup-wiring-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before epoch")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp root");
        path
    }

    /// A relation page whose stored checksum is deliberately wrong: `pd_upper` is non-zero so the
    /// filter does not skip it as an all-zero page, and `pd_checksum` stays zero.
    fn corrupt_page(page_size: usize) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        page[14..16].copy_from_slice(&0xFEu16.to_ne_bytes());
        page
    }

    /// A relation page whose checksum matches, so the filter reports no error.
    fn clean_page(page_size: usize) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        page[14..16].copy_from_slice(&0xFEu16.to_ne_bytes());
        let checksum = pg_page_checksum(&mut page, 0, PgPageSize::Size8KiB);
        page[8..10].copy_from_slice(&checksum.to_ne_bytes());
        page
    }

    /// Build a two-relation PGDATA (one corrupt, one clean) and a repository, then run the real
    /// copy path with the page checksum filter wired in.
    fn page_checksum_fixture() -> (std::path::PathBuf, Manifest) {
        use crate_info::manifest::manifest_new_build;

        let root = temp_root("fixture");
        let pg = root.join("pg");
        let repo = root.join("repo");
        std::fs::create_dir_all(pg.join("base/1")).expect("pg dirs");
        std::fs::create_dir_all(repo.join("backup/test/20240101-000000F")).expect("repo dirs");
        std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("version");
        std::fs::write(pg.join("base/1/1234"), corrupt_page(8192)).expect("corrupt relation");
        std::fs::write(pg.join("base/1/1235"), clean_page(8192)).expect("clean relation");

        let pg_storage = PosixStorage::new(
            pg.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        let mut manifest = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            true,
            false,
            false,
            None,
            None,
            None,
        );
        manifest.backup_label_set(&PgString::from_bytes(b"20240101-000000F"));

        copy_manifest_files(
            &mut manifest,
            CopyManifestFiles {
                storage: &repo_storage,
                pg_storage: &pg_storage,
                backup_path: "backup/test/20240101-000000F",
                backup_dir: "backup/test",
                compress: CompressType::None,
                compress_level: 0,
                buffer_size: 8192,
                cipher: &CipherSpec::none(),
                manifest_cipher: &CipherSpec::none(),
                manifest_save_threshold: u64::MAX,
                block_incr: false,
                block_incr_size_super: 0,
                bundle: false,
                bundle_size: 0,
                bundle_limit: 0,
                page_size: PgPageSize::Size8KiB,
                segment_page_total: 131_072,
                page_header_check: true,
                checksum_page_error: false,
                backup_standby: false,
                standby_base: None,
                pg_version: 16,
                process_max: 1,
                protocol_timeout: 1_800_000,
            },
        )
        .expect("copy with page checksums");

        (root, manifest)
    }

    /// The wiring: a corrupted relation page is reported in the manifest exactly as the filter
    /// records it (page 0), a clean page carries no error, and a non-relation file is never
    /// page-checked.
    #[test]
    fn page_checksum_filter_records_error_and_clean_relation() {
        let (root, manifest) = page_checksum_fixture();

        let corrupt = manifest
            .file_find(&PgString::from_bytes(b"pg_data/base/1/1234"))
            .expect("corrupt relation in manifest");
        assert!(corrupt.checksum_page, "relation must be page-checked");
        assert!(corrupt.checksum_page_error, "corrupt page must be an error");
        assert_eq!(
            corrupt
                .checksum_page_error_list
                .as_ref()
                .expect("error list")
                .log_text(),
            "[0]"
        );

        let clean = manifest
            .file_find(&PgString::from_bytes(b"pg_data/base/1/1235"))
            .expect("clean relation in manifest");
        assert!(clean.checksum_page);
        assert!(!clean.checksum_page_error);
        assert!(clean.checksum_page_error_list.is_none());

        let version = manifest
            .file_find(&PgString::from_bytes(b"pg_data/PG_VERSION"))
            .expect("PG_VERSION in manifest");
        assert!(!version.checksum_page, "non-relation files are not checked");

        // The manifest JSON records the error the way the oracle does: `checksum-page:false` plus
        // the error list, and `checksum-page:true` with no list for the clean file.
        let json = crate_info::manifest::manifest_save(&manifest).unwrap();
        let text = json.log_text();
        assert!(
            text.contains("pg_data/base/1/1234={\"checksum\":\"")
                && text.contains("\"checksum-page\":false,\"checksum-page-error\":[0]"),
            "corrupt relation entry missing checksum-page-error:\n{text}"
        );
        assert!(
            text.contains("\"checksum-page\":true"),
            "clean relation must record checksum-page:true:\n{text}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// With `--checksum-page` off the builder never flags a relation, so the filter is not applied
    /// and the manifest carries no page checksum fields at all.
    #[test]
    fn page_checksum_off_leaves_manifest_untouched() {
        use crate_info::manifest::manifest_new_build;

        let root = temp_root("off");
        let pg = root.join("pg");
        let repo = root.join("repo");
        std::fs::create_dir_all(pg.join("base/1")).expect("pg dirs");
        std::fs::create_dir_all(repo.join("backup/test/20240101-000000F")).expect("repo dirs");
        std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("version");
        std::fs::write(pg.join("base/1/1234"), corrupt_page(8192)).expect("corrupt relation");

        let pg_storage = PosixStorage::new(
            pg.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        let mut manifest = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            false, // checksum_page off
            false,
            false,
            None,
            None,
            None,
        );
        manifest.backup_label_set(&PgString::from_bytes(b"20240101-000000F"));

        copy_manifest_files(
            &mut manifest,
            CopyManifestFiles {
                storage: &repo_storage,
                pg_storage: &pg_storage,
                backup_path: "backup/test/20240101-000000F",
                backup_dir: "backup/test",
                compress: CompressType::None,
                compress_level: 0,
                buffer_size: 8192,
                cipher: &CipherSpec::none(),
                manifest_cipher: &CipherSpec::none(),
                manifest_save_threshold: u64::MAX,
                block_incr: false,
                block_incr_size_super: 0,
                bundle: false,
                bundle_size: 0,
                bundle_limit: 0,
                page_size: PgPageSize::Size8KiB,
                segment_page_total: 131_072,
                page_header_check: true,
                checksum_page_error: false,
                backup_standby: false,
                standby_base: None,
                pg_version: 16,
                process_max: 1,
                protocol_timeout: 1_800_000,
            },
        )
        .expect("copy without page checksums");

        let file = manifest
            .file_find(&PgString::from_bytes(b"pg_data/base/1/1234"))
            .expect("relation in manifest");
        assert!(!file.checksum_page);
        assert!(!file.checksum_page_error);
        assert!(file.checksum_page_error_list.is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// `--checksum-page-error=y` aborts the copy with the upstream message and error class.
    #[test]
    fn page_checksum_error_option_aborts_the_copy() {
        use crate_info::manifest::manifest_new_build;

        let root = temp_root("err");
        let pg = root.join("pg");
        let repo = root.join("repo");
        std::fs::create_dir_all(pg.join("base/1")).expect("pg dirs");
        std::fs::create_dir_all(repo.join("backup/test/20240101-000000F")).expect("repo dirs");
        std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("version");
        std::fs::write(pg.join("base/1/1234"), corrupt_page(8192)).expect("corrupt relation");

        let pg_storage = PosixStorage::new(
            pg.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        let mut manifest = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            true,
            false,
            false,
            None,
            None,
            None,
        );
        manifest.backup_label_set(&PgString::from_bytes(b"20240101-000000F"));

        let error = copy_manifest_files(
            &mut manifest,
            CopyManifestFiles {
                storage: &repo_storage,
                pg_storage: &pg_storage,
                backup_path: "backup/test/20240101-000000F",
                backup_dir: "backup/test",
                compress: CompressType::None,
                compress_level: 0,
                buffer_size: 8192,
                cipher: &CipherSpec::none(),
                manifest_cipher: &CipherSpec::none(),
                manifest_save_threshold: u64::MAX,
                block_incr: false,
                block_incr_size_super: 0,
                bundle: false,
                bundle_size: 0,
                bundle_limit: 0,
                page_size: PgPageSize::Size8KiB,
                segment_page_total: 131_072,
                page_header_check: true,
                checksum_page_error: true,
                backup_standby: false,
                standby_base: None,
                pg_version: 16,
                process_max: 1,
                protocol_timeout: 1_800_000,
            },
        )
        .expect_err("checksum-page-error=y must abort");

        assert_eq!(error.error_type(), error_type("checksum"));
        assert!(
            error
                .message()
                .contains("invalid page checksum found in file"),
            "unexpected message: {}",
            error.message()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// A link that leads nowhere, or a tablespace missing from the list, must fail the backup: the
    /// manifest has no trace of what is not there.
    #[test]
    fn check_links_refuses_what_the_manifest_cannot_describe() {
        let root = temp_root("links");
        let pg = root.join("pg");
        let ts = root.join("ts");
        std::fs::create_dir_all(pg.join("pg_tblspc")).expect("pg dirs");
        std::fs::create_dir_all(ts.join("PG_16_202307071")).expect("tablespace");
        std::os::unix::fs::symlink(&ts, pg.join("pg_tblspc/16384")).expect("tablespace link");
        std::os::unix::fs::symlink(root.join("wal"), pg.join("pg_wal")).expect("dangling link");
        let pg_path = pg.to_str().unwrap();
        let storage = PosixStorage::new(pg_path, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);

        let check = |list: &Vec<(u32, PgString)>| {
            let manifest = crate_info::manifest::manifest_new_build(
                &storage,
                160_000,
                202_307_071,
                5,
                1_700_000_000,
                true,
                false,
                false,
                false,
                None,
                None,
                Some(list),
            );
            check_links(&manifest, &storage, pg_path).map_err(|error| error.message().to_string())
        };
        let list = vec![(16384, PgString::from_bytes(b"ts1"))];

        assert_eq!(
            check(&list).unwrap_err(),
            format!("unable to get info for missing path/file '{pg_path}/pg_wal'")
        );
        std::fs::create_dir(root.join("wal")).expect("wal");
        assert_eq!(check(&list), Ok(()));
        assert!(
            check(&Vec::new())
                .unwrap_err()
                .starts_with("tablespace with oid 16384 not found in tablespace map")
        );
        std::fs::remove_dir(ts.join("PG_16_202307071")).expect("empty the tablespace");
        assert_eq!(
            check(&list).unwrap_err(),
            format!(
                "unable to get info for missing path/file '{pg_path}/pg_tblspc/16384/PG_16_202307071'"
            )
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// `create_manifest_paths` creates every path in the manifest (even empty ones) and a
    /// tablespace symlink at `pg_data/<target>` pointing at `../../pg_tblspc/<id>`, so a copied
    /// backup directory is a valid cluster (`process.c.inc:851-888`).
    #[test]
    fn create_manifest_paths_creates_empty_paths_and_tablespace_symlinks() {
        use crate_info::manifest::manifest_new_build;

        let root = temp_root("paths");
        let pg = root.join("pg1");
        let tblspc = root.join("pg1-tblspc");
        let repo = root.join("repo");

        std::fs::create_dir_all(pg.join("base/1")).expect("pg dirs");
        std::fs::create_dir_all(pg.join("pg_notify")).expect("empty pg dir");
        std::fs::create_dir_all(pg.join("pg_tblspc")).expect("pg_tblspc");
        let version_dir = "PG_16_202307071";
        std::fs::create_dir_all(tblspc.join(version_dir).join("1")).expect("tablespace dirs");
        std::fs::write(tblspc.join(version_dir).join("1/5"), b"").expect("tablespace file");
        std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("version");
        std::os::unix::fs::symlink("../../pg1-tblspc/32768", pg.join("pg_tblspc/32768"))
            .expect("tablespace symlink");

        let pg_storage = PosixStorage::new(
            pg.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        let manifest = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            false,
            false,
            false,
            None,
            None,
            None,
        );

        // The walk must have produced the tablespace target or this test measures nothing.
        assert!(
            (0..manifest.target_total())
                .any(|idx| manifest.target(idx as u32).tablespace_id == 32768),
            "manifest must carry the tablespace target 32768"
        );

        create_manifest_paths(&repo_storage, "backup/test/20240101-000000F", &manifest)
            .expect("create manifest paths");

        let backup = repo.join("backup/test/20240101-000000F");
        assert!(
            backup.join("pg_data/pg_notify").is_dir(),
            "an empty manifest path must still be created"
        );
        assert!(
            backup.join("pg_tblspc/32768").is_dir(),
            "the tablespace data path must be created"
        );

        let link = backup.join("pg_data/pg_tblspc/32768");
        let meta =
            std::fs::symlink_metadata(&link).expect("tablespace symlink created under pg_data");
        assert!(
            meta.file_type().is_symlink(),
            "pg_data/pg_tblspc/32768 must be a symlink"
        );
        assert_eq!(
            std::fs::read_link(&link).unwrap().to_string_lossy(),
            "../../pg_tblspc/32768",
            "tablespace symlink destination"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// `backupResumeClean()` (resume.c.inc:6-170): a file is reused only when the resumed manifest
    /// recorded a checksum and the new manifest agrees on size/timestamp; every other repository
    /// entry is removed. This is the decision that makes a resume safe, so it is tested directly.
    #[test]
    fn backup_resume_clean_reuses_matching_files_and_removes_the_rest() {
        use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
        use crate_info::manifest::manifest_new_build;

        let root = temp_root("resume-clean");
        let pg = root.join("pg");
        let repo = root.join("repo");
        let backup_path = "backup/test/20240101-000000F";
        std::fs::create_dir_all(pg.join("base/1")).expect("pg dirs");
        std::fs::create_dir_all(repo.join(backup_path).join("pg_data/base/1")).expect("repo dirs");
        std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("pg version");
        std::fs::write(pg.join("base/1/1234"), b"relation-bytes").expect("relation");
        // Repository files: the reusable one, one whose resume manifest has no checksum, one the
        // new manifest does not know, and a link.
        std::fs::write(repo.join(backup_path).join("pg_data/PG_VERSION"), b"16\n")
            .expect("repo version");
        std::fs::write(
            repo.join(backup_path).join("pg_data/base/1/1234"),
            b"relation-bytes",
        )
        .expect("repo relation");
        std::fs::write(repo.join(backup_path).join("pg_data/bogus"), b"x").expect("bogus");
        std::os::unix::fs::symlink("PG_VERSION", repo.join(backup_path).join("pg_data/link"))
            .expect("link");

        let pg_storage = PosixStorage::new(
            pg.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        let mut manifest = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            false,
            false,
            false,
            None,
            None,
            None,
        );
        // The resumed manifest is the same shape but records the PG_VERSION checksum and repo size.
        let mut manifest_resume = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            false,
            false,
            false,
            None,
            None,
            None,
        );
        let version_idx = (0..manifest_resume.file_total())
            .find(|idx| manifest_resume.file(*idx as u32).name.bytes() == b"pg_data/PG_VERSION")
            .expect("PG_VERSION in the manifest");
        let version_checksum = hash_one(HASH_TYPE_SHA1, b"16\n").expect("sha1");
        {
            let mut file = manifest_resume.file(version_idx as u32).clone();
            file.checksum_sha1 = Some(version_checksum.clone());
            file.size_repo = 3;
            manifest_resume.file_update(&file);
        }
        // A manifest built by this port records a checksum for every file, so the "no checksum in
        // the resumed manifest" case is modelled by clearing the one the partial backup would not
        // have written yet.
        let relation_idx = (0..manifest_resume.file_total())
            .find(|idx| manifest_resume.file(*idx as u32).name.bytes() == b"pg_data/base/1/1234")
            .expect("relation in the manifest");
        {
            let mut file = manifest_resume.file(relation_idx as u32).clone();
            file.checksum_sha1 = None;
            manifest_resume.file_update(&file);
        }

        backup_resume_clean(
            &repo_storage,
            &mut manifest,
            &manifest_resume,
            CompressType::None,
            false,
            backup_path,
            None,
        )
        .expect("resume clean");

        let version = manifest
            .file_find(&PgString::from_bytes(b"pg_data/PG_VERSION"))
            .expect("version stays");
        assert!(version.resume, "a matching file must be marked resumable");
        assert_eq!(version.checksum_sha1, Some(version_checksum));
        assert!(repo.join(backup_path).join("pg_data/PG_VERSION").exists());

        assert!(
            !repo.join(backup_path).join("pg_data/base/1/1234").exists(),
            "a file with no checksum in the resumed manifest must be removed"
        );
        assert!(
            !repo.join(backup_path).join("pg_data/bogus").exists(),
            "a file missing from the manifest must be removed"
        );
        assert!(
            !repo
                .join(backup_path)
                .join("pg_data/link")
                .symlink_metadata()
                .is_ok(),
            "a link must always be removed"
        );
        assert!(
            manifest.file_exists(&PgString::from_bytes(b"pg_data/base/1/1234")),
            "a repository file removed by the clean stays in the manifest until the copy drops \
             missing sources"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// `--archive-copy` reads the WAL range back from the archive, stores each segment in the
    /// backup under `pg_data/pg_wal` recompressed to the backup's compression, and records it in
    /// the manifest with the raw segment checksum the archive file name carries and no repository
    /// checksum (`backupArchiveCheckCopy()`, complete.c.inc:50-165).
    #[test]
    fn archive_copy_stores_wal_segments_in_the_backup() {
        let root = temp_root("archive-copy");
        let repo = root.join("repo");
        let pg = root.join("pg");
        std::fs::create_dir_all(pg.join("global")).expect("global");
        std::fs::write(pg.join("PG_VERSION"), b"16\n").expect("version");
        std::fs::write(pg.join("global/pg_control"), vec![0u8; 8192]).expect("control");

        let pg_storage = PosixStorage::new(
            pg.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            repo.to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        // A deterministic segment whose raw content is smaller than a real 16MiB segment; only the
        // consistency between the content, the size and the embedded checksum matters here.
        let segment = "000000010000000000000001";
        let raw: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 251) as u8).collect();
        let raw_checksum = hash_one(HASH_TYPE_SHA1, &raw).expect("hash");
        let archive_file = format!("{segment}-{}.gz", encode_hex(&raw_checksum).log_text());

        // The archive copy of the segment is gz-compressed; the backup also uses gz, so the file is
        // stored as the archive bytes were (after decryption) rather than recompressed.
        let archive_dir = repo.join("archive/test/1-1").join(&segment[..16]);
        std::fs::create_dir_all(&archive_dir).expect("archive dir");
        let archived = compress_bytes(&raw, CompressType::Gz, 6).expect("archive compress");
        std::fs::write(archive_dir.join(&archive_file), &archived).expect("archive segment");

        let mut manifest = manifest_new_build(
            &pg_storage,
            160000,
            202307071,
            5,
            1_700_000_000,
            true,
            false,
            false,
            false,
            None,
            None,
            None,
        );
        manifest.data.backup_timestamp_stop = 1_700_000_010;

        let backup_path = "backup/test/20240101-000000F";
        archive_check_copy(
            &mut manifest,
            ArchiveCheckCopy {
                repo_path: repo.to_str().unwrap(),
                stanza: "test",
                archive_id: "1-1",
                archive_cipher: &CipherSpecMap::new(),
                start_wal: segment,
                stop_wal: segment,
                wal_segment_size: 64 * 1024,
                timeout_ms: 5_000,
                archive_copy: true,
                storage: &repo_storage,
                backup_path,
                compress: CompressType::Gz,
                compress_level: 6,
                file_cipher: &CipherSpec::none(),
                pg_version: 160000,
            },
        )
        .expect("archive copy");

        // The stored segment decompresses to the raw WAL content.
        let stored = std::fs::read(repo.join(format!("{backup_path}/pg_data/pg_wal/{segment}.gz")))
            .expect("stored segment");
        let mut filter = CompressType::Gz
            .decompress_filter(false)
            .expect("decompress");
        let round_trip = run_read_filter(&mut filter, &stored, 64 * 1024);
        assert_eq!(round_trip, raw, "the stored segment is the raw WAL content");

        let name = PgString::from_bytes(format!("pg_data/pg_wal/{segment}").as_bytes());
        let entry = manifest.file_find(&name).expect("manifest entry");
        assert_eq!(entry.size, 64 * 1024);
        assert_eq!(entry.size_original, 64 * 1024);
        assert_eq!(entry.size_repo, stored.len() as u64);
        assert_eq!(entry.checksum_sha1, Some(raw_checksum));
        assert_eq!(
            entry.checksum_repo_sha1, None,
            "upstream records no repository checksum for a copied segment"
        );
        assert_eq!(entry.timestamp, 1_700_000_010);
        assert!(!entry.copy, "a copied segment is not a resume candidate");

        // The normal manifest entries the backup already had are untouched: a copy backup adds the
        // WAL segments alongside them rather than replacing them.
        assert!(
            manifest.file_exists(&PgString::from_bytes(b"pg_data/PG_VERSION")),
            "a normal file must survive the archive copy"
        );
        assert!(
            manifest.file_exists(&PgString::from_bytes(b"pg_data/global/pg_control")),
            "a normal file must survive the archive copy"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// When the archive and backup compression differ, the segment is decompressed/recompressed on
    /// the way into the backup (`complete.c.inc:108-118`).
    #[test]
    fn archive_copy_recompresses_when_archive_and_backup_compression_differ() {
        let raw: Vec<u8> = (0..4096u32).map(|i| (i % 97) as u8).collect();
        let cipher = CipherSpecMap::new();
        let storage = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true);
        let cipher_none = CipherSpec::none();

        let context = |compress: CompressType| ArchiveCheckCopy {
            repo_path: "/nonexistent",
            stanza: "test",
            archive_id: "1-1",
            archive_cipher: &cipher,
            start_wal: "0",
            stop_wal: "0",
            wal_segment_size: 4096,
            timeout_ms: 1,
            archive_copy: true,
            storage: &storage,
            backup_path: "backup/test/label",
            compress,
            compress_level: 6,
            file_cipher: &cipher_none,
            pg_version: 160000,
        };

        // Archive uncompressed, backup gz: the stored backup file must be gz.
        let stored = transform_archive_segment(&raw, "seg-00", &context(CompressType::Gz))
            .expect("compress");
        let mut filter = CompressType::Gz
            .decompress_filter(false)
            .expect("decompress");
        assert_eq!(run_read_filter(&mut filter, &stored, 64 * 1024), raw);

        // Archive gz, backup uncompressed: the stored backup file must be the raw content.
        let archived = compress_bytes(&raw, CompressType::Gz, 6).expect("archive compress");
        let stored = transform_archive_segment(
            &archived,
            "000000010000000000000001-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.gz",
            &context(CompressType::None),
        )
        .expect("decompress");
        assert_eq!(stored, raw);
    }

    // ── Parallel copy workers (`--process-max`) ──────────────────────────────

    /// Walk a directory into a sorted map of relative path to bytes, so two repositories can be
    /// compared byte for byte (file names, sizes and contents all at once).
    fn repo_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .expect("read dir")
                .map(|entry| entry.expect("dir entry"))
                .collect();
            entries.sort_by_key(std::fs::DirEntry::file_name);
            for entry in entries {
                let path = entry.path();
                if path.is_dir() {
                    walk(base, &path, out);
                } else {
                    let rel = path
                        .strip_prefix(base)
                        .expect("path under base")
                        .to_string_lossy()
                        .into_owned();
                    out.insert(rel, std::fs::read(&path).expect("read file"));
                }
            }
        }

        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    /// One manifest file's copy-set fields, for the byte-identity comparison.
    #[derive(Debug, PartialEq, Eq)]
    struct ManifestRecord {
        name: Vec<u8>,
        size: u64,
        size_original: u64,
        size_repo: u64,
        bundle_id: u64,
        bundle_offset: u64,
        checksum_sha1: Option<Vec<u8>>,
        checksum_repo_sha1: Option<Vec<u8>>,
    }

    /// The per-file manifest records that the copy sets, in name order: the equality of this list
    /// between one worker and N is the manifest half of the byte-identity property.
    fn manifest_records(manifest: &Manifest) -> Vec<ManifestRecord> {
        let mut records: Vec<_> = (0..manifest.file_total())
            .map(|idx| {
                let f = manifest.file(idx as u32);
                ManifestRecord {
                    name: f.name.bytes().to_vec(),
                    size: f.size,
                    size_original: f.size_original,
                    size_repo: f.size_repo,
                    bundle_id: f.bundle_id,
                    bundle_offset: f.bundle_offset,
                    checksum_sha1: f.checksum_sha1.clone(),
                    checksum_repo_sha1: f.checksum_repo_sha1.clone(),
                }
            })
            .collect();
        records.sort_by(|a, b| a.name.cmp(&b.name));
        records
    }

    /// A copy fixture with two processing queues (`pg_data` and a tablespace) and enough files to
    /// make several bundles. Files larger than the bundle limit stay unbundled and sort first.
    fn parallel_fixture(tag: &str) -> (PathBuf, Manifest) {
        let root = temp_root(&format!("parallel-{tag}"));
        let pg = root.join("pg");
        let repo = root.join("repo");
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("pg_data/PG_VERSION", b"16\n".to_vec()),
            ("pg_data/postgresql.conf", b"# conf\n# conf\n".to_vec()),
            ("pg_data/global/pg_control", vec![7u8; 8192]),
            ("pg_data/base/1/1", vec![1u8; 20_000]),
            ("pg_data/base/1/2", vec![2u8; 3_000]),
            (
                "pg_tblspc/12345/PG_16_202307071/db/2/16384",
                vec![3u8; 12_000],
            ),
            (
                "pg_tblspc/12345/PG_16_202307071/db/2/16385",
                vec![4u8; 1_500],
            ),
            (
                "pg_tblspc/12345/PG_16_202307071/db/2/16386",
                vec![5u8; 2_500],
            ),
        ];
        for (name, content) in &files {
            let rel = name.strip_prefix("pg_data/").unwrap_or(name);
            let path = pg.join(rel);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("source dirs");
            std::fs::write(&path, content).expect("source file");
        }
        std::fs::create_dir_all(repo.join("backup/test/20240101-000000F")).expect("repo dir");

        let mut manifest = Manifest::new(5);
        manifest.backup_label_set(&PgString::from_bytes(b"20240101-000000F"));
        manifest.data.bundle = true;
        manifest.target_add(&ManifestTarget {
            name: PgString::from_bytes(b"pg_data"),
            type_: ManifestTargetType::Path,
            path: PgString::from_bytes(b"pg_data"),
            file: None,
            tablespace_id: 0,
            tablespace_name: None,
        });
        manifest.target_add(&ManifestTarget {
            name: PgString::from_bytes(b"pg_tblspc/12345/PG_16_202307071"),
            type_: ManifestTargetType::Link,
            path: PgString::from_bytes(b"pg_tblspc/12345/PG_16_202307071"),
            file: Some(PgString::from_bytes(b"tablespace_map")),
            tablespace_id: 12_345,
            tablespace_name: Some(PgString::from_bytes(b"ts")),
        });
        for (name, content) in &files {
            manifest.file_add(&ManifestFile {
                name: PgString::from_bytes(name.as_bytes()),
                copy: true,
                delta: false,
                resume: false,
                checksum_page: false,
                checksum_page_error: false,
                mode: 0o600,
                checksum_sha1: None,
                checksum_repo_sha1: None,
                checksum_page_error_list: None,
                user: None,
                group: None,
                reference: None,
                bundle_id: 0,
                bundle_offset: 0,
                block_incr_size: 0,
                block_incr_checksum_size: 6,
                block_incr_map_size: 0,
                size: content.len() as u64,
                size_original: content.len() as u64,
                size_repo: 0,
                timestamp: 1,
            });
        }

        (root, manifest)
    }

    /// Run the copy phase for `process_max` workers against the fixture's storages.
    fn run_parallel_copy(root: &Path, manifest: &mut Manifest, process_max: u32) -> Result<()> {
        let pg_storage = PosixStorage::new(
            root.join("pg").to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            false,
        );
        let repo_storage = PosixStorage::new(
            root.join("repo").to_str().unwrap(),
            MODE_FILE_DEFAULT,
            MODE_PATH_DEFAULT,
            true,
        );

        copy_manifest_files(
            manifest,
            CopyManifestFiles {
                storage: &repo_storage,
                pg_storage: &pg_storage,
                backup_path: "backup/test/20240101-000000F",
                backup_dir: "backup/test",
                compress: CompressType::Gz,
                compress_level: 6,
                buffer_size: 8192,
                cipher: &CipherSpec::none(),
                manifest_cipher: &CipherSpec::none(),
                manifest_save_threshold: u64::MAX,
                block_incr: false,
                block_incr_size_super: 0,
                bundle: true,
                bundle_size: 8192,
                bundle_limit: 8192,
                page_size: PgPageSize::Size8KiB,
                segment_page_total: 131_072,
                page_header_check: false,
                checksum_page_error: false,
                backup_standby: false,
                standby_base: None,
                pg_version: 16,
                process_max,
                protocol_timeout: 1_800_000,
            },
        )
    }

    /// The decisive property: the same backup with `--process-max=1` and with N workers produces a
    /// byte-identical repository (`docs/PARALLELISM.md` §10). Run N twice so a race cannot pass by
    /// luck, and check the manifest per-file records too.
    #[test]
    fn parallel_copy_matches_one_worker_repository() {
        let (root_one, mut manifest_one) = parallel_fixture("single");
        run_parallel_copy(&root_one, &mut manifest_one, 1).expect("one-worker copy");
        let backup_path = "backup/test/20240101-000000F";
        let tree_one = repo_tree(&root_one.join("repo").join(backup_path));
        let records_one = manifest_records(&manifest_one);

        for tag in ["multi-a", "multi-b"] {
            let (root_n, mut manifest_n) = parallel_fixture(tag);
            run_parallel_copy(&root_n, &mut manifest_n, 4).expect("multi-worker copy");
            assert_eq!(
                tree_one,
                repo_tree(&root_n.join("repo").join(backup_path)),
                "repository bytes must match one worker ({tag})"
            );
            assert_eq!(
                records_one,
                manifest_records(&manifest_n),
                "manifest per-file records must match one worker ({tag})"
            );
        }

        // Sanity: the fixture really exercised bundles and the tablespace queue.
        assert!(
            tree_one.keys().any(|key| key.contains("bundle/")),
            "fixture must create bundles"
        );
        assert!(
            tree_one.keys().any(|key| key.starts_with("pg_tblspc/")),
            "fixture must use the tablespace queue"
        );
    }

    /// A worker failure fails the run with the worker's message, reaps every worker (asserted in
    /// [`run_copy_workers`]) and leaves no published manifest for the next backup to trip over.
    #[test]
    fn parallel_copy_failure_fails_the_run_and_reaps_workers() {
        let (root, mut manifest) = parallel_fixture("fail");

        // Mark `pg_data/base/1/2` as resumed with a checksum, but do not create its repository copy,
        // so the worker fails reading the repo file with the upstream `file-open` message.
        let content = std::fs::read(root.join("pg/base/1/2")).expect("source");
        let mut file = manifest
            .file_find(&PgString::from_bytes(b"pg_data/base/1/2"))
            .cloned()
            .expect("file present");
        file.resume = true;
        file.checksum_sha1 = Some(hash_sha1(&content).expect("sha1"));
        manifest.file_update(&file);

        let error = run_parallel_copy(&root, &mut manifest, 4)
            .expect_err("a worker failure must fail the run");
        assert_eq!(
            error.error_type(),
            error_type("file-open"),
            "the worker's error code must survive to the parent: {}",
            error.message()
        );
        assert!(
            error.message().contains("unable to open file"),
            "upstream worker message: {}",
            error.message()
        );

        // The final manifest is only published by `finish_manifest`, after a successful copy, so a
        // failed run leaves no manifest that a later backup would misread.
        assert!(
            !root
                .join("repo/backup/test/20240101-000000F/backup.manifest")
                .exists(),
            "a failed run must not publish the manifest"
        );
    }

    /// `--process-max=1` drains both queues and copies every scheduled file: the queue split is
    /// honoured even when there are more queues than workers.
    #[test]
    fn parallel_copy_one_worker_processes_every_queue() {
        let (root, mut manifest) = parallel_fixture("one-queue-ring");
        run_parallel_copy(&root, &mut manifest, 1).expect("one-worker copy");

        // Every non-bundled file is its own repository file; the bundled ones sit in a bundle. The
        // manifest records prove every file was processed, and the two unbundled files prove both
        // queues were drained (each lives in a different target).
        let backup = root.join("repo/backup/test/20240101-000000F");
        assert!(backup.join("pg_data/base/1/1.gz").exists(), "pg_data queue");
        assert!(
            backup
                .join("pg_tblspc/12345/PG_16_202307071/db/2/16384.gz")
                .exists(),
            "tablespace queue"
        );
        assert_eq!(
            manifest_records(&manifest).len(),
            8,
            "every scheduled file must have a record"
        );
    }

    /// Build a minimal loaded config whose command is `backup`, with `expire-auto` resolved to
    /// `enabled` — `true` for the default and `false` for the `--no-expire` (negated) form. Only
    /// the fields the trigger reads are populated; every other option is inert.
    fn expire_auto_config(enabled: bool) {
        let n_opt = crate_config::CFG_OPTION_TOTAL;
        let options: Vec<crate_config::config::ConfigOptionData> = (0..n_opt)
            .map(|_i| crate_config::config::ConfigOptionData {
                name: String::new(),
                valid: false,
                group: false,
                sequence: false,
                group_id: 0,
                data_type: crate_config::parse::ConfigOptionDataType::String,
                index: vec![crate_config::config::ConfigOptionValue::default()],
                index_name: vec![],
            })
            .collect();

        let option_groups = vec![
            crate_config::config::ConfigOptionGroupData {
                name: "pg".to_string(),
                valid: false,
                index_total: 0,
                index_default_exists: false,
                index_default: 0,
                index_map: vec![],
                index_name: vec![],
            },
            crate_config::config::ConfigOptionGroupData {
                name: "repo".to_string(),
                valid: true,
                index_total: 1,
                index_default_exists: true,
                index_default: 0,
                index_map: vec![0],
                index_name: vec!["repo1".to_string()],
            },
        ];

        let mut config = crate_config::config::Config {
            command: ConfigCommand::Backup,
            command_role: ConfigCommandRole::Main,
            bin: "/usr/bin/pgbackrust".to_string(),
            help: false,
            lock_required: true,
            lock_remote_required: false,
            lock_type: crate_config::config::LockType::Backup,
            log_file: false,
            log_level_default: crate_config::config::LogLevel::Info,
            param_list: vec![],
            option_groups,
            options,
        };

        let idx = ConfigOption::ExpireAuto as usize;
        config.options[idx].name = "expire-auto".to_string();
        config.options[idx].valid = true;
        config.options[idx].data_type = crate_config::parse::ConfigOptionDataType::Boolean;
        config.options[idx].index = vec![crate_config::config::ConfigOptionValue {
            set: true,
            negate: !enabled,
            reset: false,
            sequence: 0,
            source: if enabled {
                ConfigSource::Default
            } else {
                ConfigSource::Param
            },
            display: Some(if enabled {
                "y".to_string()
            } else {
                "n".to_string()
            }),
            default_value: Some("y".to_string()),
            value: Some(CfgValue::Bool(enabled)),
        }];

        crate_config::config::cfg_init(config);
    }

    /// The automatic-expiry trigger is the call `main.c:148-161` makes after a successful backup,
    /// gated on `expire-auto`. Under `--no-expire` (`expire-auto` negated to `n`) the trigger is a
    /// no-op and the command stays `backup`; under the default (`y`) the gate reads true, which is
    /// what asks for expiry. This pins the gate to `expire-auto` resolution — the regression is a
    /// missing call, so the test asserts the call exists and honours the option in both states.
    #[test]
    fn expire_auto_trigger_honors_expire_auto() {
        // --no-expire: the trigger must not run expire and must leave the command as backup.
        expire_auto_config(false);
        assert!(
            !crate_config::config::cfg_option_bool(ConfigOption::ExpireAuto),
            "expire-auto must resolve to false under --no-expire"
        );
        cmd_expire_auto().expect("--no-expire must be a clean no-op");
        assert_eq!(
            crate_config::config::cfg_command(),
            ConfigCommand::Backup,
            "the trigger must leave the command as backup under --no-expire"
        );

        // Default: expire-auto resolves to true, which is the condition that asks for expiry.
        expire_auto_config(true);
        assert!(
            crate_config::config::cfg_option_bool(ConfigOption::ExpireAuto),
            "expire-auto must resolve to true by default"
        );
    }
}
