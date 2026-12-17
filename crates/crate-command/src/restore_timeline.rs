//! Timeline verification for restore — port of `src/command/restore/timeline.c`.
//!
//! Validates that a target timeline is reachable from a backup timeline by reading PostgreSQL
//! history files from the WAL archive. Returns `true` when the target timeline string is a
//! number equal to the backup timeline (so the caller can rewrite the option to `current`).
//!
//! # Parity
//! - `timelineVerify` — `src/command/restore/timeline.c`.
//! - `historyParse` / `historyLoad` / `timelineLatest` — internal helpers.

use std::fs;
use std::path::Path;

use crate_crypto::cipher_block::decrypt_one_shot;
use crate_crypto::spec::CIPHER_TYPE_NONE;
use crate_error::{Error, Result, error_type};
use crate_format::cipher_spec_map::CipherSpecMap;
use crate_postgres::version::PG_VERSION_11;

#[cfg(test)]
use crate_postgres::version::PG_VERSION_12;

use crate::restore_recovery::RECOVERY_TYPE_IMMEDIATE;

const TIMELINE_CURRENT_STR: &str = "current";
const TIMELINE_LATEST_STR: &str = "latest";

// ──── History item ────────────────────────────────────────────────────

/// One entry from a PostgreSQL timeline history file: `(timeline, lsn)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HistoryItem {
    timeline: u32,
    lsn: u64,
}

// ──── History parsing ─────────────────────────────────────────────────

/// Parse a PostgreSQL history file into a list of `(timeline, lsn)` pairs.
///
/// Parity: `historyParse()` in `timeline.c:24-68`.
fn history_parse(history: &str) -> Result<Vec<HistoryItem>> {
    let mut result = Vec::new();

    for line in history.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut parts = line.split('\t');
        let timeline_str = parts.next().ok_or_else(|| {
            Error::throw(
                error_type("format"),
                format!("invalid history line format '{line}'"),
            )
        })?;
        let lsn_str = parts.next().ok_or_else(|| {
            Error::throw(
                error_type("format"),
                format!("invalid history line format '{line}'"),
            )
        })?;

        let timeline: u32 = timeline_str.parse().map_err(|_| {
            Error::throw(
                error_type("format"),
                format!("invalid history line format '{line}'"),
            )
        })?;

        let lsn = parse_lsn(lsn_str)?;
        if lsn == 0 || timeline == 0 {
            return Err(Error::throw(
                error_type("format"),
                format!("invalid history line format '{line}'"),
            ));
        }

        result.push(HistoryItem { timeline, lsn });
    }

    Ok(result)
}

/// Parse a PostgreSQL LSN in `X/Y` hex format. Parity: `pgLsnFromStr()`.
fn parse_lsn(lsn: &str) -> Result<u64> {
    let parts: Vec<&str> = lsn.split('/').collect();
    if parts.len() != 2 {
        return Err(Error::throw(
            error_type("format"),
            format!("invalid lsn '{lsn}'"),
        ));
    }

    let major = u32::from_str_radix(parts[0], 16)
        .map_err(|_| Error::throw(error_type("format"), format!("invalid lsn '{lsn}'")))?;
    let minor = u32::from_str_radix(parts[1], 16)
        .map_err(|_| Error::throw(error_type("format"), format!("invalid lsn '{lsn}'")))?;

    Ok((u64::from(major) << 32) | u64::from(minor))
}

/// Format a u64 LSN as `X/Y` hex. Parity: `pgLsnToStr()`.
fn format_lsn(lsn: u64) -> String {
    format!("{:X}/{:X}", lsn >> 32, lsn & 0xFFFF_FFFF)
}

// ──── History loading ─────────────────────────────────────────────────

/// Load a timeline history file from the repository archive, optionally decrypting.
///
/// Parity: `historyLoad()` in `timeline.c:72-104`.
fn history_load(
    repo_path: &str,
    archive_id: &str,
    timeline: u32,
    cipher_spec_map: Option<&CipherSpecMap>,
) -> Result<Vec<HistoryItem>> {
    let history_file = format!("{repo_path}/archive/{archive_id}/{timeline:08X}.history");
    let path = Path::new(&history_file);

    let raw = fs::read(path).map_err(|error| {
        let err_no = error.raw_os_error().unwrap_or(0);
        if err_no == 2 {
            Error::throw(
                error_type("file-missing"),
                format!("unable to open missing file '{history_file}' for read"),
            )
        } else {
            Error::throw(
                error_type("file-open"),
                format!("unable to open file '{history_file}' for read"),
            )
        }
    })?;

    let plain = if let Some(map) = cipher_spec_map {
        if map.is_empty() {
            raw
        } else {
            // Find the current cipher key
            let spec = map
                .get(map.id_current().unwrap_or("0"))
                .map_err(|e| Error::throw(e.error_type(), e.message().to_string()))?;
            if spec.cipher_type() == CIPHER_TYPE_NONE {
                raw
            } else {
                decrypt_one_shot(spec.pass(), spec.digest(), &raw)?
            }
        }
    } else {
        raw
    };

    let history_str = String::from_utf8(plain).map_err(|_| {
        Error::throw(
            error_type("format"),
            format!("invalid timeline '{timeline:X}' at '{history_file}': invalid UTF-8"),
        )
    })?;

    history_parse(&history_str).map_err(|err| {
        Error::throw(
            error_type("format"),
            format!(
                "invalid timeline '{timeline:X}' at '{history_file}': {}",
                err.message()
            ),
        )
    })
}

// ──── Timeline latest ─────────────────────────────────────────────────

/// Find the latest timeline by scanning the archive directory for `.history` files.
///
/// Parity: `timelineLatest()` in `timeline.c:108-135`.
fn timeline_latest(repo_path: &str, archive_id: &str, timeline_current: u32) -> Result<u32> {
    let archive_dir = format!("{repo_path}/archive/{archive_id}");
    let dir_path = Path::new(&archive_dir);

    let mut latest = timeline_current;

    if dir_path.is_dir() {
        let mut max_timeline = timeline_current;
        for entry in fs::read_dir(dir_path).map_err(|error| {
            Error::throw_sys(
                error_type("path-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open path '{archive_dir}'"),
            )
        })? {
            let entry = entry.map_err(|error| {
                Error::throw_sys(
                    error_type("path-open"),
                    error.raw_os_error().unwrap_or(0),
                    "unable to list archive directory",
                )
            })?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();

            // Match `[0-F]{8}\.history`
            if name_str.len() == 16
                && name_str.ends_with(".history")
                && name_str[..8].chars().all(|c| c.is_ascii_hexdigit())
            {
                let tl = u32::from_str_radix(&name_str[..8], 16).unwrap_or(0);
                if tl > max_timeline {
                    max_timeline = tl;
                }
            }
        }

        if max_timeline > latest {
            latest = max_timeline;
        }
    }

    Ok(latest)
}

// ──── Timeline verification ───────────────────────────────────────────

/// Parameters for `timeline_verify`, matching the upstream `timelineVerify()` signature.
///
/// Upstream idiom: upstream pass these as individual args but groups conceptually.
/// This struct follows the `CipherSpecMapAddParam` pattern from `cipherSpecMap.h`.
#[derive(Debug, Clone)]
pub struct TimelineVerifyParams<'a> {
    pub repo_path: &'a str,
    pub archive_id: &'a str,
    pub pg_version: u32,
    pub timeline_backup: u32,
    pub lsn_backup: u64,
    pub timeline_target_str: Option<&'a str>,
    pub recovery_type: u32,
    pub cipher_spec_map: Option<&'a CipherSpecMap>,
}

/// Verify that a target timeline is valid for a backup.
///
/// Returns `true` when the target timeline string is a **number equal to the backup timeline**.
/// In that case the caller should rewrite the `--target-timeline` option to `current` because
/// PostgreSQL needs a history file for any numeric `recovery_target_timeline` other than 1.
///
/// Parity: `timelineVerify()` in `timeline.c:138-291`.
pub fn timeline_verify(params: &TimelineVerifyParams<'_>) -> Result<bool> {
    let mut result = false;

    // Default timeline target based on pg_version and recovery type
    let timeline_target_str = match params.timeline_target_str {
        Some(s) => s,
        None => {
            if params.pg_version <= PG_VERSION_11 || params.recovery_type == RECOVERY_TYPE_IMMEDIATE
            {
                TIMELINE_CURRENT_STR
            } else {
                TIMELINE_LATEST_STR
            }
        }
    };

    // If not current, verify the timeline is valid
    if timeline_target_str != TIMELINE_CURRENT_STR {
        // Determine the numeric timeline target
        let timeline_target: u32;

        if timeline_target_str == TIMELINE_LATEST_STR {
            timeline_target =
                timeline_latest(params.repo_path, params.archive_id, params.timeline_backup)?;
        } else {
            // Parse the target timeline string (support hex 0x prefix and decimal)
            timeline_target = if let Some(hex) = timeline_target_str.strip_prefix("0x") {
                u32::from_str_radix(hex, 16)
            } else if let Some(hex) = timeline_target_str.strip_prefix("0X") {
                u32::from_str_radix(hex, 16)
            } else {
                timeline_target_str.parse::<u32>()
            }
            .map_err(|_| {
                Error::throw(
                    error_type("db-mismatch"),
                    format!("invalid target timeline '{timeline_target_str}'"),
                )
            })?;

            result = timeline_target == params.timeline_backup;
        }

        // Only proceed if target timeline is not the backup timeline
        if timeline_target != params.timeline_backup {
            let history_list = history_load(
                params.repo_path,
                params.archive_id,
                timeline_target,
                params.cipher_spec_map,
            )?;

            // Search through the history for the target timeline to make sure it includes
            // the backup timeline.
            let mut timeline_found: u32 = 0;

            for item in &history_list {
                if item.timeline == params.timeline_backup && params.lsn_backup < item.lsn {
                    timeline_found = params.timeline_backup;
                    break;
                }
            }

            if timeline_found == 0 {
                let mut lsn_found: u64 = 0;

                // Check if timeline exists but didn't fork when expected
                for item in &history_list {
                    if item.timeline == params.timeline_backup {
                        timeline_found = params.timeline_backup;
                        lsn_found = item.lsn;
                    }
                }

                if timeline_found != 0 {
                    let tl_backup = params.timeline_backup;
                    let lsn_back = params.lsn_backup;
                    return Err(Error::throw(
                        error_type("db-mismatch"),
                        format!(
                            "target timeline {timeline_target:X} forked from backup timeline {tl_backup:X} \
                             at {} which is before backup lsn of {}\n\
                             HINT: was the target timeline created by accidentally promoting a standby?\n\
                             HINT: was the target timeline created by testing a restore without --archive-mode=off?\n\
                             HINT: was the backup made after the target timeline was created?",
                            format_lsn(lsn_found),
                            format_lsn(lsn_back),
                        ),
                    ));
                }

                let tl_backup = params.timeline_backup;
                let lsn_back = params.lsn_backup;
                return Err(Error::throw(
                    error_type("db-mismatch"),
                    format!(
                        "backup timeline {tl_backup:X}, lsn {} is not in the history of target timeline {timeline_target:X}\n\
                         HINT: was the target timeline created by promoting from a timeline < latest?",
                        format_lsn(lsn_back),
                    ),
                ));
            }
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::restore_recovery::RECOVERY_TYPE_DEFAULT;

    /// Helper to create a temp directory for history files.
    fn temp_dir(prefix: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pgbr-timeline-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn write_history(dir: &std::path::Path, archive_id: &str, timeline: u32, content: &str) {
        let archive_dir = dir.join("archive").join(archive_id);
        std::fs::create_dir_all(&archive_dir).unwrap();
        let file = archive_dir.join(format!("{timeline:08X}.history"));
        std::fs::write(&file, content).unwrap();
    }

    #[test]
    fn history_parse_valid() {
        let items = history_parse("1\t0/100\tcomment\n2\t0/200\tcomment\n").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].timeline, 1);
        assert_eq!(items[0].lsn, 0x100);
        assert_eq!(items[1].timeline, 2);
        assert_eq!(items[1].lsn, 0x200);
    }

    #[test]
    fn history_parse_empty_and_comments() {
        let items = history_parse("# comment\n\n1\t0/A\tx\n").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].timeline, 1);
        assert_eq!(items[0].lsn, 0xA);
    }

    #[test]
    fn history_parse_invalid() {
        assert!(history_parse("bogus").is_err());
        assert!(history_parse("1").is_err());
    }

    #[test]
    fn timeline_verify_target_equals_backup() {
        let dir = temp_dir("eq");
        write_history(&dir, "17-1", 1, "1\t0/A\n");

        // Target "1" equals backup timeline 1 -> returns true
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 1,
            lsn_backup: 0xA1,
            timeline_target_str: Some("1"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(result, "timeline target equals backup should return true");
    }

    #[test]
    fn timeline_verify_target_current() {
        let dir = temp_dir("cur");
        // current always returns false (no rewrite needed)
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 1,
            lsn_backup: 0xA1,
            timeline_target_str: Some("current"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(!result, "current target should return false");
    }

    #[test]
    fn timeline_verify_null_defaults_current_for_pg11() {
        let dir = temp_dir("null11");
        // PG <= 11 defaults to "current" when target timeline is null
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_11,
            timeline_backup: 1,
            lsn_backup: 0xA1,
            timeline_target_str: None,
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(!result);
    }

    #[test]
    fn timeline_verify_null_defaults_latest_for_pg12() {
        let dir = temp_dir("null12");
        // PG >= 12 defaults to "latest" when target timeline is null
        // No history files, so latest = backup timeline = 1
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 1,
            lsn_backup: 0xA1,
            timeline_target_str: None,
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(!result);
    }

    #[test]
    fn timeline_verify_immediate_forces_current() {
        let dir = temp_dir("imm");
        // Type=immediate forces current even for PG >= 12
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 1,
            lsn_backup: 0xA1,
            timeline_target_str: None,
            recovery_type: RECOVERY_TYPE_IMMEDIATE,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(!result);
    }

    #[test]
    fn timeline_verify_invalid_target() {
        let dir = temp_dir("inv");
        let err = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 0x10,
            lsn_backup: 0xA1,
            timeline_target_str: Some("bogus"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap_err();
        assert!(
            err.message().contains("invalid target timeline 'bogus'"),
            "unexpected error: {}",
            err.message()
        );
    }

    #[test]
    fn timeline_verify_hex_target() {
        let dir = temp_dir("hex");
        write_history(&dir, "17-1", 0x10, "1\t0/A\n");
        // 0x10 (hex) = 16 (decimal) target, backup timeline = 16 -> true
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 0x10,
            lsn_backup: 0xA1,
            timeline_target_str: Some("0x10"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(result);
    }

    #[test]
    fn timeline_verify_fork_before_backup_lsn() {
        let dir = temp_dir("fork");
        write_history(
            &dir,
            "17-1",
            0xA,
            "# comment\n8\t0/4000000\tcomment\n9\t0/5000000\tcomment\n",
        );

        // Target timeline 10 (0xA), backup timeline 9, lsn 0x6000000.
        // Timeline 9 appears in timeline 10's history at 0/5000000, which is before backup lsn 0/6000000.
        let err = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 9,
            lsn_backup: 0x6000000,
            timeline_target_str: Some("10"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap_err();
        assert!(err.message().contains("forked from backup timeline"));
        assert!(err.message().contains(
            "HINT: was the target timeline created by accidentally promoting a standby?"
        ));
    }

    #[test]
    fn timeline_verify_backup_not_in_history() {
        let dir = temp_dir("nohist");
        write_history(
            &dir,
            "17-1",
            0xB,
            "7\t0/4000000\tcomment\n8\t0/5000000\tcomment\n",
        );

        // Backup timeline 6 is not in target timeline 11's history at all.
        let err = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 6,
            lsn_backup: 0x4FFFFFF,
            timeline_target_str: Some("11"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap_err();
        assert!(
            err.message()
                .contains("is not in the history of target timeline")
        );
        assert!(err.message().contains(
            "HINT: was the target timeline created by promoting from a timeline < latest?"
        ));
    }

    #[test]
    fn timeline_verify_latest_scans_history_files() {
        let dir = temp_dir("latest");
        write_history(&dir, "17-1", 0xA, "8\t0/4000000\n9\t0/5000000\n");

        // No target timeline specified, PG >= 12 defaults to "latest".
        // Latest history file found is 0xA (10), backup is 9.
        // timeline_target (10) != timeline_backup (9), so we load history file for timeline 10.
        // In timeline 10's history, timeline 9 appears at lsn 0/5000000.
        // Backup lsn is 0x4FFFFFF (< 0x5000000), so it's found before the fork.
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 9,
            lsn_backup: 0x4FFFFFF,
            timeline_target_str: None,
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(!result);
    }

    #[test]
    fn timeline_verify_valid_history() {
        let dir = temp_dir("valid");
        write_history(&dir, "17-1", 0xA, "8\t0/4000000\n9\t0/5000000\n");

        // Target timeline 10, backup timeline 9, lsn 0x4FFFFFF.
        // Timeline 9 found in timeline 10's history at 0/5000000, backup lsn 0x4FFFFFF < 0x5000000 -> found.
        let result = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 9,
            lsn_backup: 0x4FFFFFF,
            timeline_target_str: Some("10"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap();
        assert!(!result);
    }

    #[test]
    fn timeline_verify_invalid_history_format() {
        let dir = temp_dir("baddata");
        write_history(&dir, "17-1", 9, "8");

        let err = timeline_verify(&TimelineVerifyParams {
            repo_path: dir.to_str().unwrap(),
            archive_id: "17-1",
            pg_version: PG_VERSION_12,
            timeline_backup: 8,
            lsn_backup: 0xA1,
            timeline_target_str: Some("9"),
            recovery_type: RECOVERY_TYPE_DEFAULT,
            cipher_spec_map: None,
        })
        .unwrap_err();
        assert!(
            err.message().contains("invalid timeline '9'"),
            "unexpected error: {}",
            err.message()
        );
        assert!(
            err.message().contains("invalid history line format"),
            "unexpected error: {}",
            err.message()
        );
    }
}
