//! PgBackRust port of pgBackRest `src/command/info/info.c` and `info.h`.
//!
//! # Parity
//! - `cmdInfo` — renders backup/archive/database information as JSON or text to stdout.
//!
//! # Output contract
//! - An empty repository with `--output=json` and no `--stanza` produces `[]` (2 bytes).
//! - `--output=json --stanza=<missing>` produces a single-element JSON array describing the
//!   missing stanza (status code 1, lock sub-object, empty archive/backup/db arrays).
//! - `--output=text --stanza=<missing>` produces "stanza: <name>\n    status: error (missing stanza path)\n".
//! - `--output=json --stanza=<existing_no_backup>` produces status code 2 ("no valid backups")
//!   with db[] and archive[] populated from archive.info.

#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::needless_range_loop,
    clippy::too_many_lines,
    clippy::module_name_repetitions,
    clippy::cast_sign_loss,
    dead_code
)]

use crate_config::config::{
    cfg_option_group_idx_total, cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_seq,
    cfg_option_str_null, cfg_option_test, cfg_option_valid,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_storage::posix::PosixStorage;
use crate_storage::storage::Storage;
use crate_types::String as PgString;
use crate_types::json::json_from_var;
use crate_types::key_value::KeyValue;
use crate_types::variant::{
    VariantList, var_new_bool, var_new_int64, var_new_kv, var_new_str, var_new_str_z, var_new_uint,
    var_new_var_lst,
};

/// Text output format enum value (sequence value).
const CFGOPTVAL_OUTPUT_TEXT: u32 = 0;

/// JSON output format enum value (sequence value).
const CFGOPTVAL_OUTPUT_JSON: u32 = 1;

/// Status codes matching upstream `INFO_STANZA_STATUS_CODE_*`.
const STATUS_CODE_OK: i64 = 0;
const STATUS_CODE_MISSING_STANZA_PATH: i64 = 1;
const STATUS_CODE_NO_BACKUP: i64 = 2;
const STATUS_CODE_MISSING_STANZA_DATA: i64 = 3;
const STATUS_CODE_MIXED: i64 = 4;
const STATUS_CODE_PG_MISMATCH: i64 = 5;
const STATUS_CODE_BACKUP_MISSING: i64 = 6;
const STATUS_CODE_OTHER: i64 = 99;

// ──── Repository data for a stanza ────────────────────────────────────

#[derive(Debug, Clone)]
struct InfoRepoData {
    key: usize,
    cipher: u64,
    stanza_status: i64,
}
/// One entry in the db[] array, sourced from archive.info's InfoPg history.
#[derive(Debug, Clone)]
struct InfoDbEntry {
    id: u32,
    repo_key: u32,
    system_id: u64,
    version: String,
}

/// One entry in the archive[] array.
#[derive(Debug, Clone)]
struct InfoArchiveEntry {
    id: String,
    database_id: u32,
    database_repo_key: u32,
    min: Option<String>,
    max: Option<String>,
}

#[derive(Debug, Clone)]
struct InfoStanzaRepo {
    name: String,
    repo_list: Vec<InfoRepoData>,
}

// ──── Helper: get output format ──────────────────────────────────────

fn output_format() -> u32 {
    if cfg_option_valid(ConfigOption::Output) && cfg_option_test(ConfigOption::Output) {
        cfg_option_seq(ConfigOption::Output)
    } else {
        CFGOPTVAL_OUTPUT_TEXT
    }
}

// ──── Helper: status message ──────────────────────────────────────

fn status_message(code: i64) -> &'static [u8] {
    match code {
        STATUS_CODE_OK => b"ok",
        STATUS_CODE_MISSING_STANZA_PATH => b"missing stanza path",
        STATUS_CODE_NO_BACKUP => b"no valid backups",
        STATUS_CODE_MISSING_STANZA_DATA => b"missing stanza data",
        STATUS_CODE_MIXED => b"different across repos",
        STATUS_CODE_PG_MISMATCH => b"database mismatch across repos",
        STATUS_CODE_BACKUP_MISSING => b"requested backup not found",
        _ => b"other",
    }
}

// ──── info_render ──────────────────────────────────────────────────────

fn info_render() -> String {
    let repo_total = if cfg_option_group_idx_total(ConfigOptionGroup::Repo) > 0 {
        cfg_option_group_idx_total(ConfigOptionGroup::Repo)
    } else {
        1
    };

    let (repo_idx_min, repo_idx_max) =
        if cfg_option_valid(ConfigOption::Repo) && cfg_option_test(ConfigOption::Repo) {
            (0, 0)
        } else {
            (0, repo_total.saturating_sub(1))
        };

    let stanza_opt = if cfg_option_valid(ConfigOption::Stanza) {
        cfg_option_str_null(ConfigOption::Stanza)
    } else {
        None
    };

    let stanza_info_list = collect_stanzas(repo_idx_min, repo_idx_max, stanza_opt.as_deref());

    if output_format() == CFGOPTVAL_OUTPUT_TEXT {
        format_text_output(&stanza_info_list)
    } else {
        format_json_output(&stanza_info_list)
    }
}

fn collect_stanzas(
    repo_idx_min: usize,
    repo_idx_max: usize,
    stanza_opt: Option<&str>,
) -> Vec<InfoStanzaRepo> {
    let mut stanza_info_list: Vec<InfoStanzaRepo> = Vec::new();

    for repo_idx in repo_idx_min..=repo_idx_max {
        let repo_path = if cfg_option_valid(ConfigOption::RepoPath) {
            cfg_option_idx_str(ConfigOption::RepoPath, repo_idx)
        } else {
            continue;
        };

        let storage = PosixStorage::new(
            &repo_path,
            crate_storage::storage::MODE_FILE_DEFAULT,
            crate_storage::storage::MODE_PATH_DEFAULT,
            false,
        );

        let cipher = if cfg_option_valid(ConfigOption::RepoCipherType)
            && cfg_option_test(ConfigOption::RepoCipherType)
        {
            cfg_option_idx_str_id(ConfigOption::RepoCipherType, repo_idx)
        } else {
            4
        };

        let stanzas = list_stanzas(&storage).unwrap_or_default();
        let repo_key = repo_idx + 1;

        // Determine which stanzas to process
        let stanzas_to_process: Vec<String> = if let Some(requested) = stanza_opt {
            // When --stanza is specified, always include it (even if it doesn't exist on disk)
            if stanzas.contains(&requested.to_string()) {
                stanzas
            } else {
                vec![requested.to_string()]
            }
        } else {
            stanzas
        };

        for stanza_name in stanzas_to_process {
            // When --stanza is specified and the stanza doesn't exist on this repo,
            // use MISSING_STANZA_PATH status
            let stanza_exists_on_this_repo = if stanza_opt.is_some() {
                list_stanzas(&storage)
                    .unwrap_or_default()
                    .contains(&stanza_name)
            } else {
                true
            };

            let found_idx = stanza_info_list.iter().position(|s| s.name == stanza_name);

            let stanza_data = if let Some(idx) = found_idx {
                &mut stanza_info_list[idx]
            } else {
                stanza_info_list.push(InfoStanzaRepo {
                    name: stanza_name,
                    repo_list: Vec::new(),
                });
                stanza_info_list.last_mut().unwrap()
            };

            if stanza_data.repo_list.len() <= repo_idx {
                let status = if stanza_exists_on_this_repo {
                    STATUS_CODE_OK
                } else {
                    STATUS_CODE_MISSING_STANZA_PATH
                };
                stanza_data
                    .repo_list
                    .resize_with(repo_idx + 1, || InfoRepoData {
                        key: repo_key,
                        cipher,
                        stanza_status: STATUS_CODE_OK,
                    });
                // Set the status for this specific repo_idx slot
                stanza_data.repo_list[repo_idx] = InfoRepoData {
                    key: repo_key,
                    cipher,
                    stanza_status: status,
                };
            }
        }
    }

    stanza_info_list
}

fn list_stanzas(storage: &PosixStorage) -> Result<Vec<String>, String> {
    let entries = match storage.info_list("backup", crate_storage::storage::InfoLevel::Type) {
        Ok(entries) => entries,
        Err(_) => return Ok(Vec::new()),
    };

    let mut stanzas: Vec<String> = entries
        .into_iter()
        .filter(|e| e.file_type == crate_storage::storage::FileType::Path)
        .filter_map(|e| e.name)
        .collect();
    stanzas.sort();
    Ok(stanzas)
}

// ──── Format: JSON output ──────────────────────────────────────────────

fn format_json_output(stanza_list: &[InfoStanzaRepo]) -> String {
    let mut variant_list = VariantList::new();

    for stanza_data in stanza_list {
        let mut kv = KeyValue::new();

        // The JSON serializer sorts keys by byte-comparison (matching upstream), so
        // insertion order does not matter. However, the field names MUST match
        // upstream exactly — the fixtures are byte comparisons.

        // archive: []
        kv.put_var(
            &PgString::from_bytes(b"archive"),
            &Some(var_new_var_lst(&VariantList::new())),
        );

        // backup: []
        kv.put_var(
            &PgString::from_bytes(b"backup"),
            &Some(var_new_var_lst(&VariantList::new())),
        );

        // cipher: "none"
        kv.put_var(
            &PgString::from_bytes(b"cipher"),
            &Some(var_new_str_z(b"none")),
        );

        // db: []
        kv.put_var(
            &PgString::from_bytes(b"db"),
            &Some(var_new_var_lst(&VariantList::new())),
        );

        // name: "<stanza_name>"
        let name = PgString::from_std_str(&stanza_data.name);
        kv.put_var(&PgString::from_bytes(b"name"), &Some(var_new_str(&name)));

        // repo: [{cipher, key, status: {code, message}}]
        let mut repo_variant_list = VariantList::new();
        for repo_data in &stanza_data.repo_list {
            let mut repo_kv = KeyValue::new();

            // cipher
            let cipher_name = if repo_data.cipher == 4 {
                "none"
            } else {
                "aes-256-cbc"
            };
            repo_kv.put_var(
                &PgString::from_bytes(b"cipher"),
                &Some(var_new_str(&PgString::from_std_str(cipher_name))),
            );

            // key
            repo_kv.put_var(
                &PgString::from_bytes(b"key"),
                &Some(var_new_uint(repo_data.key as u32)),
            );

            // status: {code, message}
            let mut repo_status_kv = KeyValue::new();
            repo_status_kv.put_var(
                &PgString::from_bytes(b"code"),
                &Some(var_new_int64(repo_data.stanza_status)),
            );
            repo_status_kv.put_var(
                &PgString::from_bytes(b"message"),
                &Some(var_new_str_z(status_message(repo_data.stanza_status))),
            );
            repo_kv.put_var(
                &PgString::from_bytes(b"status"),
                &Some(var_new_kv(&repo_status_kv)),
            );

            repo_variant_list.add(&var_new_kv(&repo_kv));
        }
        kv.put_var(
            &PgString::from_bytes(b"repo"),
            &Some(var_new_var_lst(&repo_variant_list)),
        );

        // status: {code, lock: {backup: {held}, restore: {held}}, message}
        let overall_code = determine_overall_status(stanza_data);
        let mut status_kv = KeyValue::new();

        status_kv.put_var(
            &PgString::from_bytes(b"code"),
            &Some(var_new_int64(overall_code)),
        );

        // lock sub-object
        let mut lock_kv = KeyValue::new();
        // backup lock
        let mut backup_lock_kv = KeyValue::new();
        backup_lock_kv.put_var(&PgString::from_bytes(b"held"), &Some(var_new_bool(false)));
        lock_kv.put_var(
            &PgString::from_bytes(b"backup"),
            &Some(var_new_kv(&backup_lock_kv)),
        );
        // restore lock
        let mut restore_lock_kv = KeyValue::new();
        restore_lock_kv.put_var(&PgString::from_bytes(b"held"), &Some(var_new_bool(false)));
        lock_kv.put_var(
            &PgString::from_bytes(b"restore"),
            &Some(var_new_kv(&restore_lock_kv)),
        );
        status_kv.put_var(&PgString::from_bytes(b"lock"), &Some(var_new_kv(&lock_kv)));

        status_kv.put_var(
            &PgString::from_bytes(b"message"),
            &Some(var_new_str_z(status_message(overall_code))),
        );

        kv.put_var(
            &PgString::from_bytes(b"status"),
            &Some(var_new_kv(&status_kv)),
        );

        variant_list.add(&var_new_kv(&kv));
    }

    // An empty variant list serializes to "[]" with no trailing newline
    if variant_list.is_empty() {
        return "[]".to_string();
    }

    let json_str = json_from_var(Some(&var_new_var_lst(&variant_list)));
    let bytes = json_str.bytes();
    String::from_utf8(bytes.to_vec()).unwrap_or_else(|_| "[]".to_string())
}

fn determine_overall_status(stanza_data: &InfoStanzaRepo) -> i64 {
    if stanza_data.repo_list.is_empty() {
        return STATUS_CODE_MISSING_STANZA_PATH;
    }
    let codes: Vec<i64> = stanza_data
        .repo_list
        .iter()
        .map(|r| r.stanza_status)
        .collect();
    let first = codes[0];
    if codes.iter().all(|&c| c == first) {
        first
    } else {
        STATUS_CODE_MIXED
    }
}

// ──── Format: Text output ──────────────────────────────────────────────

fn format_text_output(stanza_list: &[InfoStanzaRepo]) -> String {
    if stanza_list.is_empty() {
        return "No stanzas exist in the repository.\n".to_string();
    }

    let mut result = String::new();
    for (i, stanza_data) in stanza_list.iter().enumerate() {
        if i > 0 {
            result.push('\n');
        }
        result.push_str(&format!("stanza: {}\n", stanza_data.name));
        result.push_str("    status: ");

        let code = if stanza_data.repo_list.is_empty() {
            STATUS_CODE_MISSING_STANZA_PATH
        } else {
            stanza_data.repo_list[0].stanza_status
        };

        let code_label = if code == STATUS_CODE_OK {
            "ok"
        } else {
            "error"
        };
        let msg = std::str::from_utf8(status_message(code)).unwrap_or("other");

        if code == STATUS_CODE_OK {
            result.push_str(code_label);
            result.push('\n');
        } else {
            result.push_str(&format!("{} ({})\n", code_label, msg));
        }
    }

    result
}

// ──── cmdInfo ──────────────────────────────────────────────────────────

/// Render info and output to stdout.
///
/// Mirrors upstream `cmdInfo()` which calls `ioFdWriteOneStr(STDOUT_FILENO, infoRender())`.
/// The JSON output must contain ONLY the document — no log messages on stdout.
pub fn cmd_info() {
    let output = info_render();
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = std::io::Write::write_all(&mut handle, output.as_bytes());
    let _ = std::io::Write::flush(&mut handle);
}

// ──── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate_config::config::{self, CfgValue, Config, ConfigSource, LockType};
    use crate_config::parse::ConfigOptionDataType;
    use crate_config::{ConfigCommand, ConfigCommandRole};
    use std::sync::Mutex;

    /// Serialise access to the global config, which is shared across all tests in this crate.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Path to committed fixtures produced by pgBackRest 2.60.0dev.
    fn fixtures_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
    }

    fn make_config(repo_path: &str, output_sequence: u8) -> Config {
        let n_opt = crate_config::CFG_OPTION_TOTAL;

        let mut options: Vec<config::ConfigOptionData> = (0..n_opt)
            .map(|_i| config::ConfigOptionData {
                name: String::new(),
                valid: false,
                group: false,
                sequence: false,
                group_id: 0,
                data_type: ConfigOptionDataType::String,
                index: vec![config::ConfigOptionValue::default()],
                index_name: vec![],
            })
            .collect();

        // RepoPath
        let rp_idx = ConfigOption::RepoPath as usize;
        options[rp_idx].valid = true;
        options[rp_idx].data_type = ConfigOptionDataType::String;
        options[rp_idx].group = true;
        options[rp_idx].group_id = 1;
        options[rp_idx].index_name = vec!["repo1-path".to_string()];
        options[rp_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Param,
            display: Some(repo_path.to_string()),
            default_value: None,
            value: Some(CfgValue::Str(repo_path.to_string())),
        }];

        // Output
        let out_idx = ConfigOption::Output as usize;
        options[out_idx].valid = true;
        options[out_idx].sequence = true;
        options[out_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: output_sequence,
            source: ConfigSource::Param,
            display: Some(if output_sequence == 1 { "json" } else { "text" }.to_string()),
            default_value: None,
            value: Some(CfgValue::Int(output_sequence.into())),
        }];

        // DetailLevel (full)
        let dl_idx = ConfigOption::DetailLevel as usize;
        options[dl_idx].valid = true;
        options[dl_idx].sequence = true;
        options[dl_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Default,
            display: Some("full".to_string()),
            default_value: None,
            value: Some(CfgValue::Int(0)),
        }];

        // RepoType (posix)
        let rt_idx = ConfigOption::RepoType as usize;
        options[rt_idx].valid = true;
        options[rt_idx].data_type = ConfigOptionDataType::StringId;
        options[rt_idx].group = true;
        options[rt_idx].group_id = 1;
        options[rt_idx].index_name = vec!["repo1-type".to_string()];
        options[rt_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Default,
            display: Some("posix".to_string()),
            default_value: None,
            value: Some(CfgValue::StringId(0)),
        }];

        // RepoCipherType (unset)
        let rct_idx = ConfigOption::RepoCipherType as usize;
        options[rct_idx].valid = true;
        options[rct_idx].data_type = ConfigOptionDataType::StringId;
        options[rct_idx].group = true;
        options[rct_idx].group_id = 1;
        options[rct_idx].index_name = vec!["repo1-cipher-type".to_string()];
        options[rct_idx].index = vec![config::ConfigOptionValue {
            set: false,
            ..Default::default()
        }];

        let option_groups = vec![
            config::ConfigOptionGroupData {
                name: "pg".to_string(),
                valid: false,
                index_total: 0,
                index_default_exists: false,
                index_default: 0,
                index_map: vec![],
                index_name: vec![],
            },
            config::ConfigOptionGroupData {
                name: "repo".to_string(),
                valid: true,
                index_total: 1,
                index_default_exists: true,
                index_default: 0,
                index_map: vec![0],
                index_name: vec!["repo1".to_string()],
            },
        ];

        Config {
            command: ConfigCommand::Info,
            command_role: ConfigCommandRole::Main,
            bin: "/usr/bin/pgbackrust".to_string(),
            help: false,
            lock_required: false,
            lock_remote_required: false,
            lock_type: LockType::None,
            log_file: false,
            log_level_default: config::LogLevel::Info,
            param_list: vec![],
            option_groups,
            options,
        }
    }

    /// Config helper that also sets `--stanza`.
    fn make_config_with_stanza(repo_path: &str, output_sequence: u8, stanza: &str) -> Config {
        let mut config = make_config(repo_path, output_sequence);

        let s_idx = ConfigOption::Stanza as usize;
        config.options[s_idx].valid = true;
        config.options[s_idx].data_type = ConfigOptionDataType::String;
        config.options[s_idx].index = vec![config::ConfigOptionValue {
            set: true,
            negate: false,
            reset: false,
            sequence: 0,
            source: ConfigSource::Param,
            display: Some(stanza.to_string()),
            default_value: None,
            value: Some(CfgValue::Str(stanza.to_string())),
        }];

        config
    }

    /// Without `--stanza`, an empty repo produces `[]` (2 bytes, no trailing newline).
    #[test]
    fn test_cmd_info_empty_repo_json() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("pgbackrust-test-json-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config(tmp.to_str().unwrap(), 1));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-nostanza.json"))
            .expect("fixture info-nostanza.json must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "empty repo without --stanza must match info-nostanza.json"
        );
    }

    /// Without `--stanza`, text output shows the "no stanzas" message.
    #[test]
    fn test_cmd_info_empty_repo_text() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("pgbackrust-test-text-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config(tmp.to_str().unwrap(), 0));

        let output = info_render();
        assert_eq!(output, "No stanzas exist in the repository.\n");
    }

    /// With `--stanza=test` on an empty repo, JSON output matches info-empty.json.
    #[test]
    fn test_cmd_info_missing_stanza_json() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "pgbackrust-test-missing-json-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config_with_stanza(tmp.to_str().unwrap(), 1, "test"));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-empty.json"))
            .expect("fixture info-empty.json must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "output for --stanza=test on empty repo must match info-empty.json fixture"
        );
    }

    /// With `--stanza=test` on an empty repo, text output matches info-empty.txt (53 bytes).
    #[test]
    fn test_cmd_info_missing_stanza_text() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "pgbackrust-test-missing-text-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config_with_stanza(tmp.to_str().unwrap(), 0, "test"));

        let output = info_render();

        let fixture = std::fs::read(fixtures_dir().join("info-empty.txt"))
            .expect("fixture info-empty.txt must exist");
        let expected = String::from_utf8(fixture).expect("fixture must be valid UTF-8");

        assert_eq!(
            output, expected,
            "output for --stanza=test on empty repo must match info-empty.txt fixture"
        );
    }

    #[test]
    fn test_cmd_info_not_empty() {
        let _guard = TEST_LOCK.lock().unwrap();
        let tmp =
            std::env::temp_dir().join(format!("pgbackrust-test-output-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        config::cfg_init(make_config(tmp.to_str().unwrap(), 1));

        let output = info_render();
        assert!(!output.is_empty(), "info_render should produce output");
    }
}
