//! Recovery file generation — port of `src/command/restore/config.c.inc`.
//!
//! Generates `postgresql.auto.conf` / `recovery.conf` / `recovery.signal` / `standby.signal`
//! for PostgreSQL restore. The output must match upstream byte-for-byte (header comment,
//! `restore_command`, per-type target keys, `--recovery-option` sort/dash-underscore rule,
//! signal files, and the `< PG 12` error).
//!
//! # Parity
//! - `restoreRecoveryOption` / `restoreRecoveryConf` — `src/command/restore/config.c.inc:27-120`.
//! - `restoreRecoveryWriteConf` / `restoreRecoveryWriteAutoConf` — `src/command/restore/config.c.inc:122-269`.
//! - `restoreRecoveryWrite` — `src/command/restore/config.c.inc:270-303`.

use std::fs;
use std::path::Path;

use crate_error::{Error, Result, error_type};
use crate_postgres::version::{PG_VERSION_12, PG_VERSION_RECOVERY_GUC};
use crate_types::String as PgString;
use crate_types::key_value::KeyValue;

// Recovery constants
const RESTORE_COMMAND: &str = "restore_command";
const RECOVERY_TARGET: &str = "recovery_target";
const RECOVERY_TARGET_LSN: &str = "recovery_target_lsn";
const RECOVERY_TARGET_NAME: &str = "recovery_target_name";
const RECOVERY_TARGET_TIME: &str = "recovery_target_time";
const RECOVERY_TARGET_XID: &str = "recovery_target_xid";
const RECOVERY_TARGET_ACTION: &str = "recovery_target_action";
const RECOVERY_TARGET_INCLUSIVE: &str = "recovery_target_inclusive";
const RECOVERY_TARGET_TIMELINE: &str = "recovery_target_timeline";
const RECOVERY_TARGET_TIMELINE_CURRENT: &str = "current";
const STANDBY_MODE: &str = "standby_mode";
const ARCHIVE_MODE: &str = "archive_mode";

pub const RECOVERY_TYPE_DEFAULT: u32 = 0;
pub const RECOVERY_TYPE_PRESERVE: u32 = 1;
pub const RECOVERY_TYPE_IMMEDIATE: u32 = 2;
pub const RECOVERY_TYPE_STANDBY: u32 = 3;
pub const RECOVERY_TYPE_NONE: u32 = 4;
pub const RECOVERY_TYPE_NAME: u32 = 5;
pub const RECOVERY_TYPE_TIME: u32 = 6;
pub const RECOVERY_TYPE_LSN: u32 = 7;
pub const RECOVERY_TYPE_XID: u32 = 8;

pub const ARCHIVE_MODE_PRESERVE: u32 = 0;
pub const ARCHIVE_MODE_OFF: u32 = 1;

const RECOVERY_SETTING_NAMES: &[&str] = &[
    RECOVERY_TARGET,
    RECOVERY_TARGET_ACTION,
    RECOVERY_TARGET_INCLUSIVE,
    RECOVERY_TARGET_LSN,
    RECOVERY_TARGET_NAME,
    RECOVERY_TARGET_TIME,
    RECOVERY_TARGET_TIMELINE,
    RECOVERY_TARGET_XID,
];

#[inline]
fn pg(s: &str) -> PgString {
    PgString::from_bytes(s.as_bytes())
}
#[inline]
fn pg_owned(s: &str) -> PgString {
    PgString::from_bytes(s.as_bytes())
}

// ──── RecoveryConfig ──────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct RecoveryConfig {
    pub pg_version: u32,
    pub backup_online: bool,
    pub recovery_type: u32,
    pub target: Option<String>,
    pub target_action: Option<String>,
    pub target_exclusive: bool,
    pub target_timeline: Option<String>,
    pub archive_mode: u32,
    pub recovery_options: Vec<(String, String)>,
    pub restore_command: Option<String>,
    pub cmd: String,
    pub archive_get_params: String,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            pg_version: PG_VERSION_12,
            backup_online: true,
            recovery_type: RECOVERY_TYPE_DEFAULT,
            target: None,
            target_action: None,
            target_exclusive: false,
            target_timeline: None,
            archive_mode: ARCHIVE_MODE_PRESERVE,
            recovery_options: Vec::new(),
            restore_command: None,
            cmd: String::new(),
            archive_get_params: String::new(),
        }
    }
}

// ──── Option generation ───────────────────────────────────────────────

fn build_recovery_option_kv(pg_version: u32, config: &RecoveryConfig) -> Result<KeyValue> {
    let mut kv = KeyValue::new();
    let recovery_type = config.recovery_type;

    let recovery_option_keys: Vec<String> = config
        .recovery_options
        .iter()
        .map(|(k, _)| k.replace('-', "_"))
        .collect();

    for (key, value) in &config.recovery_options {
        kv.put(&pg_owned(&key.replace('-', "_")), &Some(pg_owned(value)));
    }

    if config.archive_mode != ARCHIVE_MODE_PRESERVE {
        if pg_version < PG_VERSION_12 {
            return Err(Error::throw(
                error_type("option-invalid-value"),
                "option 'archive-mode' is not supported on PostgreSQL < 12\n\
                 HINT: 'archive_mode' should be manually set to 'off' in postgresql.conf.",
            ));
        }
        kv.put(&pg(ARCHIVE_MODE), &Some(pg("off")));
    }

    if !recovery_option_keys.contains(&RESTORE_COMMAND.to_string()) {
        let rc = config.restore_command.as_ref().map_or_else(
            || {
                // `"%s %s %%f \"%%p\""` (config.c.inc:103-105): the binary, a space, the joined
                // archive-get parameters (which always end in `archive-get`), a space, then the
                // `%f \"%p\"` PostgreSQL substitutes. When the params are empty (never in a real
                // restore, where `cfgExecParam` always appends the command role name) fall back to
                // the bare binary so no stray doubled space is written.
                let params = config.archive_get_params.trim();
                if params.is_empty() {
                    pg_owned(&format!("{} %f \"%p\"", config.cmd))
                } else {
                    pg_owned(&format!("{} {} %f \"%p\"", config.cmd, params))
                }
            },
            |s| pg_owned(s),
        );
        kv.put(&pg(RESTORE_COMMAND), &Some(rc));
    }

    if recovery_type == RECOVERY_TYPE_IMMEDIATE {
        kv.put(&pg(RECOVERY_TARGET), &Some(pg("immediate")));
    } else if recovery_type == RECOVERY_TYPE_STANDBY {
        if pg_version < PG_VERSION_RECOVERY_GUC {
            kv.put(&pg(STANDBY_MODE), &Some(pg("on")));
        }
    } else if recovery_type != RECOVERY_TYPE_DEFAULT && recovery_type != RECOVERY_TYPE_NONE {
        let suffix = match recovery_type {
            RECOVERY_TYPE_LSN => "lsn",
            RECOVERY_TYPE_NAME => "name",
            RECOVERY_TYPE_TIME => "time",
            RECOVERY_TYPE_XID => "xid",
            _ => "unknown",
        };
        kv.put(
            &pg_owned(&format!("{RECOVERY_TARGET}_{suffix}")),
            &Some(
                config
                    .target
                    .as_ref()
                    .map_or_else(|| pg(""), |t| pg_owned(t)),
            ),
        );
        if config.target_exclusive {
            kv.put(&pg(RECOVERY_TARGET_INCLUSIVE), &Some(pg("false")));
        }
    }

    if let Some(ref action) = config.target_action {
        if action != "pause" {
            kv.put(&pg(RECOVERY_TARGET_ACTION), &Some(pg_owned(action)));
        }
    }

    if let Some(ref tl) = config.target_timeline {
        if pg_version >= PG_VERSION_12 || tl != RECOVERY_TARGET_TIMELINE_CURRENT {
            kv.put(&pg(RECOVERY_TARGET_TIMELINE), &Some(pg_owned(tl)));
        }
    } else if recovery_type == RECOVERY_TYPE_IMMEDIATE && pg_version >= PG_VERSION_12 {
        kv.put(
            &pg(RECOVERY_TARGET_TIMELINE),
            &Some(pg(RECOVERY_TARGET_TIMELINE_CURRENT)),
        );
    }

    Ok(kv)
}

pub fn restore_recovery_conf(
    pg_version: u32,
    restore_label: &str,
    config: &RecoveryConfig,
) -> Result<String> {
    let mut result =
        format!("# Recovery settings generated by pgBackRest restore on {restore_label}\n");
    let option_kv = build_recovery_option_kv(pg_version, config)?;
    let mut keys: Vec<String> = option_kv.key_list().iter().map(|k| k.log_text()).collect();
    keys.sort();
    for key_str in &keys {
        let key = pg_owned(key_str);
        if let Some(value) = option_kv.get(&key) {
            result.push_str(&format!("{} = '{}'\n", key_str, value.log_text()));
        }
    }
    Ok(result)
}

// ──── Writers ─────────────────────────────────────────────────────────

pub fn restore_recovery_write_conf(
    pg_path: &str,
    config: &RecoveryConfig,
    restore_label: &str,
    mode: u32,
) -> Result<()> {
    if config.recovery_type == RECOVERY_TYPE_NONE {
        return Ok(());
    }
    let content = restore_recovery_conf(config.pg_version, restore_label, config)?;
    let path = format!("{pg_path}/recovery.conf");
    fs::write(&path, content.as_bytes()).map_err(|e| {
        Error::throw_sys(
            error_type("file-write"),
            e.raw_os_error().unwrap_or(0),
            format!("unable to write file '{path}'"),
        )
    })?;
    set_mode(&path, mode)
}

pub fn restore_recovery_write_auto_conf(
    pg_path: &str,
    config: &RecoveryConfig,
    restore_label: &str,
    mode: u32,
) -> Result<()> {
    let auto_conf_path = format!("{pg_path}/postgresql.auto.conf");
    let mut content = String::new();
    let existing = fs::read(&auto_conf_path).ok();
    let existed = existing.is_some();

    if !existed {
        let _ = crate_log::log_warn(
            "command/restore",
            "restoreRecoveryWriteAutoConf",
            "postgresql.auto.conf does not exist -- creating to contain recovery settings",
        );
    } else {
        let bytes = existing.unwrap();
        let s = String::from_utf8_lossy(&bytes);
        // Rebuild the file byte for byte. `lines()` drops the final newline, which changed a
        // 350-byte postgresql.auto.conf into 349 on a `--type=none` restore; split_inclusive keeps
        // every terminator, so a file with no recovery setting comes back exactly as it was.
        for line in s.split_inclusive('\n') {
            let body = line.strip_suffix('\n').unwrap_or(line);
            if is_recovery_setting(body.trim_start()) {
                content.push_str(&format!(
                    "# Removed by pgBackRest restore on {restore_label} # "
                ));
            }
            content.push_str(line);
        }
        if config.recovery_type != RECOVERY_TYPE_NONE {
            content = content.trim_end().to_string();
            content.push_str("\n\n");
        }
    }

    if config.recovery_type != RECOVERY_TYPE_NONE {
        for (key, _) in &config.recovery_options {
            if key == STANDBY_MODE {
                return Err(Error::throw(
                    error_type("option-invalid-value"),
                    "'standby_mode' setting is not valid for PostgreSQL >= 12\n\
                     HINT: use --type=standby instead of --recovery-option=standby_mode=on.",
                ));
            }
        }
        content.push_str(&restore_recovery_conf(
            config.pg_version,
            restore_label,
            config,
        )?);
    }

    let _ = crate_log::log_info(
        "command/restore",
        "restoreRecoveryWriteAutoConf",
        &format!(
            "write {}{}",
            if existed { "updated " } else { "" },
            auto_conf_path
        ),
    );
    fs::write(&auto_conf_path, content.as_bytes()).map_err(|e| {
        Error::throw_sys(
            error_type("file-write"),
            e.raw_os_error().unwrap_or(0),
            format!("unable to write file '{auto_conf_path}'"),
        )
    })?;
    set_mode(&auto_conf_path, mode)?;

    if config.recovery_type == RECOVERY_TYPE_STANDBY {
        let p = format!("{pg_path}/standby.signal");
        fs::write(&p, []).map_err(|e| {
            Error::throw_sys(
                error_type("file-write"),
                e.raw_os_error().unwrap_or(0),
                format!("unable to write file '{p}'"),
            )
        })?;
        set_mode(&p, mode)?;
    } else if config.recovery_type != RECOVERY_TYPE_NONE {
        let p = format!("{pg_path}/recovery.signal");
        fs::write(&p, []).map_err(|e| {
            Error::throw_sys(
                error_type("file-write"),
                e.raw_os_error().unwrap_or(0),
                format!("unable to write file '{p}'"),
            )
        })?;
        set_mode(&p, mode)?;
    }
    Ok(())
}

pub fn restore_recovery_write(
    pg_path: &str,
    pg_version: u32,
    _backup_online: bool,
    config: &RecoveryConfig,
    mode: u32,
) -> Result<()> {
    if config.recovery_type == RECOVERY_TYPE_PRESERVE {
        let f = if pg_version >= PG_VERSION_RECOVERY_GUC {
            "postgresql.auto.conf"
        } else {
            "recovery.conf"
        };
        let p = format!("{pg_path}/{f}");
        if !Path::new(&p).exists() {
            let _ = crate_log::log_warn(
                "command/restore",
                "restoreRecoveryWrite",
                &format!("recovery type is preserve but recovery file does not exist at '{p}'"),
            );
        }
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let label = format_time(now);
    if pg_version >= PG_VERSION_RECOVERY_GUC {
        restore_recovery_write_auto_conf(pg_path, config, &label, mode)
    } else {
        restore_recovery_write_conf(pg_path, config, &label, mode)
    }
}

// ──── Helpers ─────────────────────────────────────────────────────────

fn is_recovery_setting(line: &str) -> bool {
    let s = line.trim_start_matches([' ', '\t']);
    for name in RECOVERY_SETTING_NAMES {
        if s.starts_with(name) && s[name.len()..].trim_start().starts_with('=') {
            return true;
        }
    }
    false
}

fn set_mode(path: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| {
        Error::throw_sys(
            error_type("file-mode"),
            e.raw_os_error().unwrap_or(0),
            format!("unable to set mode for '{path}'"),
        )
    })
}

fn format_time(t: u64) -> String {
    let secs = t % 60;
    let total_mins = t / 60;
    let mins = total_mins % 60;
    let total_hours = total_mins / 60;
    let hours = total_hours % 24;
    let total_days = total_hours / 24;
    let (y, m, d) = days_to_date(total_days as i64);
    format!("{y:04}-{m:02}-{d:02} {hours:02}:{mins:02}:{secs:02}")
}

fn days_to_date(days: i64) -> (i64, u32, u32) {
    let mut d = days;
    let mut y = 1970;
    loop {
        let diy = if is_leap(y) { 366 } else { 365 };
        if d < diy {
            break;
        }
        d -= diy;
        y += 1;
    }
    let mdays: &[i64] = if is_leap(y) {
        &[31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        &[31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut m = 1;
    for &md in mdays {
        if d < md {
            break;
        }
        d -= md;
        m += 1;
    }
    (y, m as u32, (d + 1) as u32)
}
fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_postgres::version::PG_VERSION_11;
    const PG_VERSION_18: u32 = 180000;
    const PG_VERSION_10: u32 = 100000;

    /// Parameters for building a `RecoveryConfig` in tests.
    /// Follows upstream's param-struct idiom (`CipherSpecMapAddParam`).
    struct MkCfgParams<'a> {
        pg_ver: u32,
        rec_type: u32,
        target: Option<&'a str>,
        action: Option<&'a str>,
        exclusive: bool,
        timeline: Option<&'a str>,
        archive: u32,
        rec_opts: &'a [(&'a str, &'a str)],
        rc: Option<&'a str>,
    }

    impl Default for MkCfgParams<'_> {
        fn default() -> Self {
            Self {
                pg_ver: PG_VERSION_12,
                rec_type: RECOVERY_TYPE_DEFAULT,
                target: None,
                action: None,
                exclusive: false,
                timeline: None,
                archive: ARCHIVE_MODE_PRESERVE,
                rec_opts: &[],
                rc: None,
            }
        }
    }

    fn mkcfg(p: &MkCfgParams<'_>) -> RecoveryConfig {
        RecoveryConfig {
            pg_version: p.pg_ver,
            backup_online: true,
            recovery_type: p.rec_type,
            target: p.target.map(|s| s.to_string()),
            target_action: p.action.map(|s| s.to_string()),
            target_exclusive: p.exclusive,
            target_timeline: p.timeline.map(|s| s.to_string()),
            archive_mode: p.archive,
            recovery_options: p
                .rec_opts
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            restore_command: p.rc.map(|s| s.to_string()),
            cmd: "pgbackrest".to_string(),
            archive_get_params: "--stanza=test archive-get".to_string(),
        }
    }

    #[test]
    fn type_none_has_header_and_rc() {
        let c = RecoveryConfig {
            recovery_type: RECOVERY_TYPE_NONE,
            ..Default::default()
        };
        let conf = restore_recovery_conf(PG_VERSION_12, "LABEL", &c).unwrap();
        assert!(conf.starts_with("# Recovery settings generated by pgBackRest restore on LABEL\n"));
        assert!(conf.contains("restore_command"));
    }

    #[test]
    fn user_opts_sorted() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_18,
            rec_opts: &[("b_setting", "b"), ("a-setting", "a")],
            rc: Some("my_restore_command"),
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_18, "LABEL", &c).unwrap();
        assert!(conf.contains("a_setting = 'a'\n") && conf.contains("b_setting = 'b'\n"));
        assert!(conf.contains("restore_command = 'my_restore_command'\n"));
    }

    #[test]
    fn immediate_pg_lt12() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_11,
            rec_type: RECOVERY_TYPE_IMMEDIATE,
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_11, "LABEL", &c).unwrap();
        assert!(conf.contains("restore_command = 'my_restore_command'\n"));
        assert!(conf.contains("recovery_target = 'immediate'\n"));
        assert!(!conf.contains("recovery_target_timeline"));
    }

    #[test]
    fn immediate_pg_ge12() {
        let c = mkcfg(&MkCfgParams {
            rec_type: RECOVERY_TYPE_IMMEDIATE,
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_12, "LABEL", &c).unwrap();
        assert!(conf.contains("restore_command = 'my_restore_command'\n"));
        assert!(conf.contains("recovery_target = 'immediate'\n"));
        assert!(conf.contains("recovery_target_timeline = 'current'\n"));
    }

    #[test]
    fn time_with_timeline() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_11,
            rec_type: RECOVERY_TYPE_TIME,
            target: Some("TIME"),
            timeline: Some("3"),
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_11, "LABEL", &c).unwrap();
        assert!(conf.contains("restore_command = 'my_restore_command'\n"));
        assert!(conf.contains("recovery_target_time = 'TIME'\n"));
        assert!(conf.contains("recovery_target_timeline = '3'\n"));
    }

    #[test]
    fn target_inclusive() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_18,
            rec_type: RECOVERY_TYPE_TIME,
            target: Some("TIME"),
            exclusive: true,
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_18, "LABEL", &c).unwrap();
        assert!(conf.contains("recovery_target_time = 'TIME'\n"));
        assert!(conf.contains("recovery_target_inclusive = 'false'\n"));
    }

    #[test]
    fn name_no_inclusive() {
        // upstream test "no recovery_target_inclusive for target=name" does NOT set --target-exclusive
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_18,
            rec_type: RECOVERY_TYPE_NAME,
            target: Some("NAME"),
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_18, "LABEL", &c).unwrap();
        assert!(conf.contains("recovery_target_name = 'NAME'\n"));
        assert!(!conf.contains("recovery_target_inclusive"));
    }

    #[test]
    fn target_lsn() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_10,
            rec_type: RECOVERY_TYPE_LSN,
            target: Some("5218/5E35BBA8"),
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_10, "LABEL", &c).unwrap();
        assert!(conf.contains("recovery_target_lsn = '5218/5E35BBA8'\n"));
    }

    #[test]
    fn action_promote() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_11,
            rec_type: RECOVERY_TYPE_IMMEDIATE,
            action: Some("promote"),
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_11, "LABEL", &c).unwrap();
        assert!(conf.contains("recovery_target = 'immediate'\n"));
        assert!(conf.contains("recovery_target_action = 'promote'\n"));
    }

    #[test]
    fn action_pause_omitted() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_11,
            rec_type: RECOVERY_TYPE_IMMEDIATE,
            action: Some("pause"),
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_11, "LABEL", &c).unwrap();
        assert!(!conf.contains("recovery_target_action"));
    }

    #[test]
    fn standby_pg_lt12() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_11,
            rec_type: RECOVERY_TYPE_STANDBY,
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_11, "LABEL", &c).unwrap();
        assert!(conf.contains("restore_command = 'my_restore_command'\n"));
        assert!(conf.contains("standby_mode = 'on'\n"));
    }

    #[test]
    fn standby_pg_ge12() {
        let c = mkcfg(&MkCfgParams {
            rec_type: RECOVERY_TYPE_STANDBY,
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_12, "LABEL", &c).unwrap();
        assert!(conf.contains("restore_command = 'my_restore_command'\n"));
        assert!(!conf.contains("standby_mode"));
    }

    #[test]
    fn standby_current_tl11_omitted() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_11,
            rec_type: RECOVERY_TYPE_STANDBY,
            timeline: Some("current"),
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_11, "LABEL", &c).unwrap();
        assert!(!conf.contains("recovery_target_timeline"));
        assert!(conf.contains("standby_mode = 'on'\n"));
    }

    #[test]
    fn standby_current_tl12() {
        let c = mkcfg(&MkCfgParams {
            rec_type: RECOVERY_TYPE_STANDBY,
            timeline: Some("current"),
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_12, "LABEL", &c).unwrap();
        assert!(conf.contains("recovery_target_timeline = 'current'\n"));
    }

    #[test]
    fn archive_off_lt12_error() {
        let c = mkcfg(&MkCfgParams {
            pg_ver: PG_VERSION_11,
            archive: ARCHIVE_MODE_OFF,
            rc: Some("my_restore_command"),
            ..Default::default()
        });
        let err = restore_recovery_conf(PG_VERSION_11, "LABEL", &c).unwrap_err();
        assert!(
            err.message()
                .contains("option 'archive-mode' is not supported on PostgreSQL < 12")
        );
        assert!(
            err.message().contains(
                "HINT: 'archive_mode' should be manually set to 'off' in postgresql.conf."
            )
        );
    }

    #[test]
    fn archive_off_ge12() {
        let c = mkcfg(&MkCfgParams {
            rec_type: RECOVERY_TYPE_STANDBY,
            archive: ARCHIVE_MODE_OFF,
            rec_opts: &[("restore-command", "my_restore_command")],
            ..Default::default()
        });
        let conf = restore_recovery_conf(PG_VERSION_12, "LABEL", &c).unwrap();
        assert!(conf.contains("restore_command = 'my_restore_command'\n"));
        assert!(conf.contains("archive_mode = 'off'\n"));
    }

    #[test]
    fn is_setting_matches() {
        assert!(is_recovery_setting("recovery_target='immediate'"));
        assert!(is_recovery_setting("recovery_target = 'immediate'"));
        assert!(is_recovery_setting("\trecovery_target_action='promote'"));
        assert!(is_recovery_setting(" recovery_target_inclusive = false"));
    }
    #[test]
    fn is_setting_no_match() {
        assert!(!is_recovery_setting("primary_conninfo"));
        assert!(!is_recovery_setting("restore_command = 'x'"));
        assert!(!is_recovery_setting("# Removed..."));
    }
    #[test]
    fn time_epoch() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00");
    }
    #[test]
    fn date_epoch() {
        assert_eq!(days_to_date(0), (1970, 1, 1));
    }
    #[test]
    fn date_2024() {
        let y = 2024i64;
        let d = (y - 1970) * 365 + (y - 1970) / 4 - (y - 1970) / 100 + (y - 1970) / 400;
        assert_eq!(days_to_date(d), (2024, 1, 1));
    }

    /// The `restore_command` must be composed from the binary path and the full `archive-get`
    /// command the caller built (`config.c.inc:103-105`): `<bin> <options> archive-get %f "%p"`.
    /// Bug 4 wrote a bare `pgbackrest %f "%p"`, so the path, config, `pg1-path` and stanza are all
    /// asserted verbatim, together with the literal `%f "%p"` PostgreSQL substitutes.
    #[test]
    fn restore_command_composes_bin_config_pg_path_stanza() {
        let mut c = mkcfg(&MkCfgParams {
            rec_opts: &[],
            ..Default::default()
        });
        c.cmd = "/usr/lib/pgbackrest/pgbackrest".to_string();
        c.archive_get_params =
            "--config=/etc/pgbackrest/pgbackrest.conf --pg1-path=/var/lib/postgresql --stanza=db archive-get"
                .to_string();

        let conf = restore_recovery_conf(PG_VERSION_12, "LABEL", &c).unwrap();
        assert_eq!(
            conf,
            "# Recovery settings generated by pgBackRest restore on LABEL\n\
             restore_command = '/usr/lib/pgbackrest/pgbackrest --config=/etc/pgbackrest/pgbackrest.conf \
             --pg1-path=/var/lib/postgresql --stanza=db archive-get %f \"%p\"'\n",
            "composed restore_command must carry the binary path, config, pg1-path and stanza"
        );
    }

    /// The whole line is single-quoted, and a value the caller already double-quoted (because it
    /// contains a space, as `cfgExecParam(…, quote=true)` does) keeps its inner double quotes. This
    /// is the quoting contract the harness reading the file relies on.
    #[test]
    fn restore_command_preserves_inner_and_outer_quoting() {
        let mut c = mkcfg(&MkCfgParams {
            rec_opts: &[],
            ..Default::default()
        });
        c.cmd = "/opt/pgbackrest/pgbackrest".to_string();
        c.archive_get_params =
            "--config=\"/opt/pg backrest/pgbackrest.conf\" --stanza=demo archive-get".to_string();

        let conf = restore_recovery_conf(PG_VERSION_12, "LABEL", &c).unwrap();
        assert!(
            conf.contains(
                "restore_command = '/opt/pgbackrest/pgbackrest --config=\"/opt/pg backrest/pgbackrest.conf\" \
                 --stanza=demo archive-get %f \"%p\"'\n"
            ),
            "the outer single quotes, the inner double quotes around a spaced value, and the %f \"%p\" \
             substitution must all survive composition: {conf}"
        );
    }
}
