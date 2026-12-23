//! PgBackRust port of pgBackRest `src/command/manifest/manifest.c` and `manifest.h`.
//!
//! # Parity
//! - `cmdManifest` — loads the selected backup set's manifest from the repository and writes a
//!   JSON or text rendering to stdout (`manifest.c:449-572`).
//! - `manifestRender` — the version header, backup label/type/prior, timestamps, reference list,
//!   bundle/block flags and the per-file entries (`manifest.c:344-446`).
//! - `manifestFileRender` — one file entry with its checksum, sizes, bundle and block fields
//!   (`manifest.c:242-341`).
//! - `manifestBlockDelta` / `manifestBlockDeltaRender` — the changed-block report for a
//!   block-incremental file, read from the block map at the end of the stored file
//!   (`manifest.c:32-240`). With `--pg` set the file in the PostgreSQL data directory is hashed
//!   and an up-to-date file renders `null` / ` file is up-to-date` instead.
//!
//! The set is selected with `--set` (default `latest`) and `--repo`; `--filter` narrows the output
//! to one file (rendering its block delta) and `--reference` filters by the backup a file comes
//! from.

use std::fmt::Write as _;

use crate_config::config::{
    ConfigSource, cfg_option_group_idx_default, cfg_option_idx_source, cfg_option_idx_str,
    cfg_option_seq, cfg_option_str, cfg_option_str_null, cfg_option_test, cfg_option_valid,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_crypto::cipher_block::decrypt_one_shot_raw;
use crate_crypto::hash::{CryptoHash, HASH_TYPE_SHA1};
use crate_crypto::spec::CIPHER_TYPE_NONE;
use crate_error::{Error, Result, error_type};
use crate_info::info_backup::{info_backup_cipher_spec_manifest, info_backup_load_file};
use crate_info::manifest::{Manifest, ManifestFile, manifest_load_file_cipher, manifest_path_pg};
use crate_types::String as PgString;
use crate_types::encode::encode_hex;
use crate_types::json::json_from_var;
use crate_types::string_list::StringList;
use crate_types::variant::var_new_str_z;

use crate::block_checksum::block_checksum_data;
use crate::block_map::{BlockMap, block_map_new_read};
use crate::check::common::repo_cipher;
use crate::info::{epoch_to_calendar, str_size_format};

/// `backup` repository directory, matching `STORAGE_REPO_BACKUP`.
const BACKUP_PATH: &str = "backup";
/// The manifest file name, matching `BACKUP_MANIFEST_FILE`.
const BACKUP_MANIFEST_FILE: &str = "backup.manifest";
/// The `latest` backup link, matching `BACKUP_LINK_LATEST`.
const BACKUP_LINK_LATEST: &str = "latest";
/// The bundle directory, matching `MANIFEST_PATH_BUNDLE`.
const BUNDLE_DIR: &str = "bundle";
/// The block-incremental extension, matching `BACKUP_BLOCK_INCR_EXT`.
const BLOCK_INCR_EXT: &str = "pgbi";
/// `CFGOPTVAL_OUTPUT_JSON` (the `output` allow-list position for `json`).
const CFGOPTVAL_OUTPUT_JSON: u32 = 1;

/// Render the selected manifest to stdout (`cmdManifest`, `manifest.c:560-572`).
///
/// # Errors
/// `backup-set-invalid` for a missing or invalid set, plus any info/manifest load error.
pub fn cmd_manifest() -> Result<()> {
    let output = manifest_render()?;

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = std::io::Write::write_all(&mut handle, output.as_bytes());
    let _ = std::io::Write::flush(&mut handle);

    Ok(())
}

/// Render the selected manifest (`manifestRender`, `manifest.c:344-446`).
///
/// # Errors
/// `backup-set-invalid` for a missing or invalid set, plus any info/manifest load error.
pub fn manifest_render() -> Result<String> {
    let repo_idx = cfg_option_group_idx_default(ConfigOptionGroup::Repo);
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let repo_root = cfg_option_idx_str(ConfigOption::RepoPath, repo_idx);

    // Load backup.info to resolve `latest` and the manifest key.
    let (_cipher_type, pass) = repo_cipher(repo_idx);
    let cipher_pass: Option<Vec<u8>> = pass.map(std::string::String::into_bytes);
    let info_backup = info_backup_load_file(
        &format!("{repo_root}/{BACKUP_PATH}/{stanza}/backup.info"),
        cipher_pass.as_deref(),
    )?;

    // The latest backup is the newest in backup.info.
    let mut backup_label = cfg_option_str(ConfigOption::Set);

    if backup_label == BACKUP_LINK_LATEST {
        let total = info_backup.backup_data_total();
        if total == 0 {
            return Err(Error::throw(
                error_type("backup-set-invalid"),
                "no backup set found",
            ));
        }
        backup_label = info_backup
            .backup_data((total - 1) as u32)
            .backup_label
            .log_text();
    } else if !backup_label_matches(&backup_label, true, true, true) {
        return Err(Error::throw(
            error_type("backup-set-invalid"),
            format!("backup set {backup_label} is not valid"),
        ));
    }

    // Load the manifest with the key backup.info records for this set.
    let manifest_cipher = info_backup_cipher_spec_manifest(&info_backup, &backup_label)?;
    let manifest = manifest_load_file_cipher(
        &format!("{repo_root}/{BACKUP_PATH}/{stanza}/{backup_label}/{BACKUP_MANIFEST_FILE}"),
        &manifest_cipher,
    )?;

    let data = &manifest.data;
    let json = manifest_output_json();

    let mut result = String::new();

    if json {
        let label = data
            .backup_label
            .as_ref()
            .map(PgString::log_text)
            .unwrap_or_default();
        let _ = write!(result, "{{\"label\":\"{label}\"");
        let _ = write!(
            result,
            ",\"reference\":[{}]",
            join_quote(&manifest.reference_list)
        );
        let _ = write!(
            result,
            ",\"type\":\"{}\"",
            backup_type_name(data.backup_type)
        );
        let _ = write!(
            result,
            ",\"time\":{{\"start\":{},\"copy\":{},\"stop\":{}}}",
            data.backup_timestamp_start,
            data.backup_timestamp_copy_start,
            data.backup_timestamp_stop
        );
        let _ = write!(
            result,
            ",\"bundle\":{{\"bundle\":{},\"raw\":{}}}",
            bool_str(data.bundle),
            bool_str(data.bundle_raw)
        );
        let _ = write!(
            result,
            ",\"block\":{{\"block\":{}}}",
            bool_str(data.block_incr)
        );
    } else {
        let label = data
            .backup_label
            .as_ref()
            .map(PgString::log_text)
            .unwrap_or_default();
        let _ = writeln!(result, "label: {label}");
        let _ = writeln!(result, "reference: {}", join(&manifest.reference_list));
        let _ = writeln!(result, "type: {}", backup_type_name(data.backup_type));

        let duration = data.backup_timestamp_stop - data.backup_timestamp_start;
        let _ = writeln!(
            result,
            "time: start: {}, stop: {}, duration: {}:{:02}:{:02}",
            format_time(data.backup_timestamp_start),
            format_time(data.backup_timestamp_stop),
            duration / 3600,
            duration % 3600 / 60,
            duration % 60
        );
        let _ = writeln!(result, "bundle: {}", bool_str(data.bundle));
        let _ = writeln!(result, "block: {}", bool_str(data.block_incr));
        result.push('\n');
    }

    // File list.
    if json {
        result.push_str(",\"fileList\":[");
    } else {
        result.push_str("file list:\n");
    }

    let filter = if cfg_option_valid(ConfigOption::Filter) && cfg_option_test(ConfigOption::Filter)
    {
        cfg_option_str_null(ConfigOption::Filter)
    } else {
        None
    };

    if let Some(filter) = filter {
        // Single file.
        let file = manifest
            .file_find(&PgString::from_bytes(filter.as_bytes()))
            .ok_or_else(|| {
                Error::throw(
                    error_type("assert"),
                    format!("unable to find '{filter}' in manifest file list"),
                )
            })?;
        result.push_str(&render_file(&manifest, file, true, json)?);
    } else {
        let reference = if cfg_option_valid(ConfigOption::Reference)
            && cfg_option_test(ConfigOption::Reference)
        {
            Some(cfg_option_str(ConfigOption::Reference))
        } else {
            None
        };

        let mut first = true;
        for file_idx in 0..manifest.file_total() {
            let file = manifest.file(file_idx as u32);

            if let Some(reference) = &reference {
                if reference == BACKUP_LINK_LATEST {
                    if file.reference.is_some() {
                        continue;
                    }
                } else if file.reference.as_ref().map(PgString::log_text).as_deref()
                    != Some(reference.as_str())
                {
                    continue;
                }
            }

            if first {
                first = false;
            } else if json {
                result.push(',');
            } else {
                result.push('\n');
            }

            result.push_str(&render_file(&manifest, file, false, json)?);
        }
    }

    if json {
        result.push_str("]}");
    }

    Ok(result)
}

/// Render one manifest file entry (`cmdManifestFileRender`, `manifest.c:242-341`).
fn render_file(
    manifest: &Manifest,
    file: &ManifestFile,
    block_delta: bool,
    json: bool,
) -> Result<String> {
    let name = file.name.log_text();
    let checksum = file
        .checksum_sha1
        .as_ref()
        .map(|value| encode_hex(value).log_text())
        .unwrap_or_default();

    let mut result = String::new();

    if json {
        let _ = write!(
            result,
            "{{\"name\":{}",
            json_from_var(Some(&var_new_str_z(file.name.bytes()))).log_text()
        );

        if let Some(reference) = &file.reference {
            let _ = write!(result, ",\"reference\":\"{}\"", reference.log_text());
        }

        let _ = write!(result, ",\"size\":{}", file.size);
        let _ = write!(result, ",\"checksum\":\"{checksum}\"");
        let _ = write!(result, ",\"repo\":{{\"size\":{}}}", file.size_repo);

        if file.bundle_id != 0 {
            let _ = write!(
                result,
                ",\"bundle\":{{\"id\":{},\"offset\":{}}}",
                file.bundle_id, file.bundle_offset
            );
        }

        if file.block_incr_map_size != 0 {
            let _ = write!(
                result,
                ",\"block\":{{\"size\":{},\"map\":{{\"size\":{}",
                file.block_incr_size, file.block_incr_map_size
            );
            if block_delta {
                let _ = write!(
                    result,
                    ",\"delta\":{}",
                    render_block_delta(manifest, file, true)?
                );
            }
            let _ = write!(
                result,
                "}},\"checksum\":{{\"size\":{}}}}}",
                file.block_incr_checksum_size
            );
        }

        result.push('}');
    } else {
        let _ = writeln!(result, "  - {name}");

        if let Some(reference) = &file.reference {
            let _ = writeln!(result, "      reference: {}", reference.log_text());
        }

        let _ = writeln!(
            result,
            "      size: {}, repo {}",
            str_size_format(file.size),
            str_size_format(file.size_repo)
        );
        let _ = writeln!(result, "      checksum: {checksum}");

        if file.bundle_id != 0 {
            let _ = writeln!(result, "      bundle: {}", file.bundle_id);
        }

        if file.block_incr_map_size != 0 {
            let _ = writeln!(
                result,
                "      block: size {}, map size {}, checksum size {}",
                str_size_format(file.block_incr_size),
                str_size_format(file.block_incr_map_size),
                str_size_format(file.block_incr_checksum_size)
            );
            if block_delta {
                result.push_str("      block delta:");
                result.push_str(&render_block_delta(manifest, file, false)?);
            }
        }
    }

    Ok(result)
}

// ── Block delta ──────────────────────────────────────────────────────────────────────────────

/// One read required to extract changed blocks (`ManifestBlockDeltaRead`).
struct BlockDeltaRead {
    reference: u32,
    bundle_id: u64,
    size: u64,
    super_blocks: Vec<BlockDeltaSuperBlock>,
}

/// One super block in a read (`ManifestBlockDeltaSuperBlock`).
struct BlockDeltaSuperBlock {
    super_block_size: u64,
    block_total: u32,
}

/// Render the changed-block report for a block-incremental file
/// (`cmdManifestBlockDeltaRender`, `manifest.c:139-239`).
///
/// With `--pg` set the PostgreSQL copy of the file is hashed first; a file whose checksum matches
/// the manifest is reported as up-to-date (`null` or ` file is up-to-date`).
fn render_block_delta(manifest: &Manifest, file: &ManifestFile, json: bool) -> Result<String> {
    let (checksum, block_checksum) = pg_file_checksums(file)?;

    if let (Some(checksum), Some(file_checksum)) = (checksum.as_ref(), file.checksum_sha1.as_ref())
    {
        if checksum == file_checksum {
            return Ok(if json {
                "null".to_string()
            } else {
                " file is up-to-date\n".to_string()
            });
        }
    }

    // Read the block map from the end of the stored file.
    let block_map = block_map_read(manifest, file)?;
    let block_delta = block_delta_build(
        &block_map,
        file.block_incr_checksum_size as usize,
        block_checksum.as_deref(),
    );

    let block_size = file.block_incr_size;
    let mut result = String::new();

    if json {
        result.push('[');
    } else {
        result.push('\n');
    }

    let mut reference_read = 0u32;
    let mut reference_read_size = 0u64;
    let mut reference_super_block = 0u32;
    let mut reference_super_block_size = 0u64;
    let mut reference_block = 0u32;

    let mut total_read = 0u32;
    let mut total_read_size = 0u64;
    let mut total_super_block = 0u32;
    let mut total_super_block_size = 0u64;
    let mut total_block = 0u32;

    let mut first = true;

    for read_idx in 0..block_delta.len() {
        let read = &block_delta[read_idx];

        reference_read += 1;
        reference_read_size += read.size;
        reference_super_block += read.super_blocks.len() as u32;

        for super_block in &read.super_blocks {
            reference_super_block_size += super_block.super_block_size;
            reference_block += super_block.block_total;
        }

        if read_idx == block_delta.len() - 1
            || read.reference != block_delta[read_idx + 1].reference
        {
            if json {
                if first {
                    first = false;
                } else {
                    result.push(',');
                }
                let _ = write!(
                    result,
                    "{{\"reference\":{},\"read\":{{\"total\":{},\"size\":{}}},\"superBlock\":{{\"total\":{},\"size\":{}}},\"block\":{{\"total\":{}}}}}",
                    read.reference,
                    reference_read,
                    reference_read_size,
                    reference_super_block,
                    reference_super_block_size,
                    reference_block
                );
            } else {
                let reference =
                    block_delta_reference_path(manifest, file, read.reference, read.bundle_id);
                let _ = writeln!(
                    result,
                    "        reference: {reference}, read: {reference_read}/{}, superBlock: {reference_super_block}/{}, block: {reference_block}/{}",
                    str_size_format(reference_read_size),
                    str_size_format(reference_super_block_size),
                    str_size_format(reference_block as u64 * block_size)
                );
            }

            total_read += reference_read;
            total_read_size += reference_read_size;
            total_super_block += reference_super_block;
            total_super_block_size += reference_super_block_size;
            total_block += reference_block;

            reference_read = 0;
            reference_read_size = 0;
            reference_super_block = 0;
            reference_super_block_size = 0;
            reference_block = 0;
        }
    }

    if json {
        result.push(']');
    } else {
        let _ = writeln!(
            result,
            "        total read: {total_read}/{}, superBlock: {total_super_block}/{}, block: {total_block}/{}",
            str_size_format(total_read_size),
            str_size_format(total_super_block_size),
            str_size_format(total_block as u64 * block_size)
        );
    }

    Ok(result)
}

/// The reference path in the block delta text output, e.g. `<label>/bundle/<id>`
/// (`backupFileRepoPathP` minus `STORAGE_REPO_BACKUP`).
fn block_delta_reference_path(
    manifest: &Manifest,
    file: &ManifestFile,
    reference: u32,
    bundle_id: u64,
) -> String {
    let label = manifest.reference_list.get(reference).log_text();
    if bundle_id != 0 {
        format!("{label}/{BUNDLE_DIR}/{bundle_id}")
    } else {
        format!("{label}/{}.{BLOCK_INCR_EXT}", file.name.log_text())
    }
}

/// The PostgreSQL file's SHA-1 checksum and its per-block checksums, absent when `--pg` is not set.
type PgFileChecksums = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Hash the PostgreSQL copy of a file and its blocks when `--pg` is explicitly set
/// (`cmdManifestBlockDeltaRender`, `manifest.c:155-168`).
fn pg_file_checksums(file: &ManifestFile) -> Result<PgFileChecksums> {
    if !pg_source_set() {
        return Ok((None, None));
    }

    let pg_idx = cfg_option_group_idx_default(ConfigOptionGroup::Pg);
    let pg_path = cfg_option_idx_str(ConfigOption::PgPath, pg_idx);
    let relative = manifest_path_pg(&file.name).log_text();
    let path = format!("{pg_path}/{relative}");

    let data = std::fs::read(&path).map_err(|error| {
        Error::throw_sys(
            error_type("file-open"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to open file '{path}' for read"),
        )
    })?;

    let mut hash = CryptoHash::new(HASH_TYPE_SHA1)?;
    hash.update(&data);
    let checksum = Some(hash.final_hash());

    let block_checksum = Some(block_checksum_data(
        file.block_incr_size as usize,
        file.block_incr_checksum_size as usize,
        &data,
    ));

    Ok((checksum, block_checksum))
}

/// True when `--pg` was explicitly set (`cfgOptionSource(cfgOptPg) != cfgSourceDefault`).
fn pg_source_set() -> bool {
    cfg_option_valid(ConfigOption::Pg)
        && cfg_option_idx_source(ConfigOption::Pg, 0) != ConfigSource::Default
}

/// Read and decode the block map at the end of a file's stored bytes
/// (`cmdManifestBlockDeltaRender`, `manifest.c:170-185`).
fn block_map_read(manifest: &Manifest, file: &ManifestFile) -> Result<BlockMap> {
    let manifest_cipher = manifest.cipher_spec()?;
    let path = block_map_source(manifest, file);

    let offset = file.bundle_offset + file.size_repo - file.block_incr_map_size;
    let stored = read_file_range(&path, offset, file.block_incr_map_size)?;

    let plain = if manifest_cipher.cipher_type() != CIPHER_TYPE_NONE {
        decrypt_one_shot_raw(manifest_cipher.pass(), manifest_cipher.digest(), &stored)?
    } else {
        stored
    };

    let buffer = crate_io::Buffer::from_bytes(&plain);
    let mut read = crate_io::Read::new_open(crate_io::buffer_read::BufferRead::new(&buffer))?;
    block_map_new_read(
        &mut read,
        file.block_incr_size as usize,
        file.block_incr_checksum_size as usize,
    )
}

/// The stored-file path holding a file's block map (`backupFileRepoPathP`, `.blockIncr = true`).
fn block_map_source(manifest: &Manifest, file: &ManifestFile) -> String {
    let backup_label = file
        .reference
        .as_ref()
        .or(manifest.data.backup_label.as_ref())
        .map(PgString::log_text)
        .unwrap_or_default();
    let stanza = cfg_option_str(ConfigOption::Stanza);
    let repo_root = cfg_option_idx_str(
        ConfigOption::RepoPath,
        cfg_option_group_idx_default(ConfigOptionGroup::Repo),
    );

    let relative = if file.bundle_id != 0 {
        format!(
            "{BACKUP_PATH}/{stanza}/{backup_label}/{BUNDLE_DIR}/{}",
            file.bundle_id
        )
    } else {
        format!(
            "{BACKUP_PATH}/{stanza}/{backup_label}/{}.{BLOCK_INCR_EXT}",
            file.name.log_text()
        )
    };

    format!("{repo_root}/{relative}")
}

/// Build the delta reads from the changed-block list (`cmdManifestBlockDelta`, `manifest.c:49-136`).
fn block_delta_build(
    block_map: &BlockMap,
    checksum_size: usize,
    block_checksum: Option<&[u8]>,
) -> Vec<BlockDeltaRead> {
    let block_checksum_size = block_checksum.map_or(0, |value| value.len() / checksum_size);

    // Group the changed block indexes by the reference that holds them.
    let mut references: Vec<(u32, Vec<usize>)> = Vec::new();

    for block_map_idx in 0..block_map.size() {
        let item = block_map.get(block_map_idx);

        let changed = block_map_idx >= block_checksum_size || {
            let stored = &block_checksum.expect("checksum list present")
                [block_map_idx * checksum_size..(block_map_idx + 1) * checksum_size];
            item.checksum[..checksum_size] != *stored
        };

        if changed {
            match references
                .iter_mut()
                .find(|(reference, _)| *reference == item.reference)
            {
                Some((_, list)) => list.push(block_map_idx),
                None => references.push((item.reference, vec![block_map_idx])),
            }
        }
    }

    // Sort the reference list ascending. The order is arbitrary but must be stable.
    references.sort_by_key(|(reference, _)| *reference);

    let mut reads: Vec<BlockDeltaRead> = Vec::new();

    for (_, block_list) in &references {
        let mut prior: Option<(u64, u64)> = None;
        let mut super_block_present = false;

        for &block_map_idx in block_list {
            let item = block_map.get(block_map_idx);

            let new_read = prior
                .is_none_or(|(offset, size)| offset != item.offset && offset + size != item.offset);

            if new_read {
                reads.push(BlockDeltaRead {
                    reference: item.reference,
                    bundle_id: item.bundle_id,
                    size: 0,
                    super_blocks: Vec::new(),
                });
                super_block_present = false;
            }

            let read = reads.last_mut().expect("a read is present");

            let new_super_block =
                !super_block_present || prior.is_some_and(|(offset, _)| offset != item.offset);

            if new_super_block {
                read.super_blocks.push(BlockDeltaSuperBlock {
                    super_block_size: item.super_block_size,
                    block_total: 0,
                });
                read.size += item.size;
            }

            read.super_blocks
                .last_mut()
                .expect("a super block is present")
                .block_total += 1;

            super_block_present = true;
            prior = Some((item.offset, item.size));
        }
    }

    reads
}

// ── Helpers ──────────────────────────────────────────────────────────────────────────────────

fn manifest_output_json() -> bool {
    cfg_option_valid(ConfigOption::Output)
        && cfg_option_test(ConfigOption::Output)
        && cfg_option_seq(ConfigOption::Output) == CFGOPTVAL_OUTPUT_JSON
}

fn backup_type_name(backup_type: crate_info::manifest::BackupType) -> &'static str {
    match backup_type {
        crate_info::manifest::BackupType::Full => "full",
        crate_info::manifest::BackupType::Diff => "diff",
        crate_info::manifest::BackupType::Incr => "incr",
    }
}

fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// Format an epoch as `YYYY-MM-DD HH:MM:SS` in UTC (`strNewTimeP("%Y-%m-%d %H:%M:%S")`).
fn format_time(epoch: i64) -> String {
    let (year, month, day, hour, minute, second) = epoch_to_calendar(epoch as u64);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// Join a reference list with `, ` (`strLstJoin(..., ", ")`).
fn join(list: &StringList) -> String {
    let mut result = String::new();
    for idx in 0..list.size() {
        if idx > 0 {
            result.push_str(", ");
        }
        result.push_str(&list.get(idx).log_text());
    }
    result
}

/// Join a reference list with `,` and wrap each entry in double quotes (`strLstJoinQuote`).
fn join_quote(list: &StringList) -> String {
    let mut result = String::new();
    for idx in 0..list.size() {
        if idx > 0 {
            result.push(',');
        }
        let _ = write!(result, "\"{}\"", list.get(idx).log_text());
    }
    result
}

/// Read `limit` bytes at `offset` from a file (`storageRead` with `.offset`/`.limit`).
fn read_file_range(path: &str, offset: u64, limit: u64) -> Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};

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

    let mut out = vec![0u8; limit as usize];
    input.read_exact(&mut out).map_err(|error| {
        Error::throw_sys(
            error_type("file-read"),
            error.raw_os_error().unwrap_or(0),
            format!("unable to read file '{path}'"),
        )
    })?;

    Ok(out)
}

// ── Backup-label matching (`backupRegExpP`, `src/command/backup/common.c:78-135`) ────────────────

fn date_time_at(bytes: &[u8], pos: usize) -> bool {
    if bytes.len() < pos + 15 {
        return false;
    }
    bytes[pos..pos + 8].iter().all(u8::is_ascii_digit)
        && bytes[pos + 8] == b'-'
        && bytes[pos + 9..pos + 15].iter().all(u8::is_ascii_digit)
}

fn backup_label_matches(label: &str, full: bool, diff: bool, incr: bool) -> bool {
    let b = label.as_bytes();
    if !date_time_at(b, 0) || b.get(15) != Some(&b'F') {
        return false;
    }

    if !diff && !incr {
        return full && b.len() == 16;
    }

    if b.len() == 16 {
        return full;
    }

    if b.get(16) != Some(&b'_') || !date_time_at(b, 17) {
        return false;
    }
    let type_byte = match b.get(32) {
        Some(c) => *c,
        None => return false,
    };
    let type_ok = (diff && type_byte == b'D') || (incr && type_byte == b'I');
    type_ok && b.len() == 33
}
