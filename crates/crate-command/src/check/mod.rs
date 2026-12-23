//! PgBackRust port of pgBackRest `src/command/check/`.
//!
//! # Modules
//! - [`common`] — the info-file and database-config checks (`command/check/common.c`).
//! - [`report`] — the `check --report` document (`command/check/report.c`).
//!
//! # Parity
//! - `cmd_check` — the `check` command entry point (`cmdCheck()`, check.c:189-260): with `--report`
//!   it writes the report document to stdout; otherwise it resolves the stanzas and runs the
//!   repository checks for each one.

pub mod common;
pub mod report;

use std::io::Write;

use crate_config::ConfigOption;
use crate_config::ConfigOptionGroup;
use crate_config::config::{
    cfg_option_bool, cfg_option_group_idx_total, cfg_option_group_name, cfg_option_idx_name,
    cfg_option_idx_test, cfg_option_str, cfg_option_test,
};
use crate_config::load::cfg_load_stanza;
use crate_config::parse::cfg_parse_stanza_list;
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_log::{log_info, log_warn};

use crate::stanza::stanza_cipher_pass_check;
use common::{check_stanza_info, load_stanza_info_pair, repo_cipher};
use report::check_report;

/// Perform standard checks, mirroring `cmdCheck()` (check.c:189-260).
///
/// With `--report` the report document is written to stdout and nothing else runs. Otherwise the
/// stanza list is built from `--stanza` or parsed from the config file (warning when a parsed list
/// is empty) and each stanza's repositories are checked: for every repository `archive.info` and
/// `backup.info` are loaded and required to describe the same database at the same repository
/// format, then the cipher passphrase is validated.
///
/// # Errors
/// A detected repository problem (`file-missing`, `file-invalid`, a checksum or crypto error), the
/// `no stanzas` case is a warning rather than an error, and any error a check raises.
pub fn cmd_check() -> Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    cmd_check_output(&mut out)
}

/// `cmdCheck()` with the report destination injected so the stdout branch is testable.
fn cmd_check_output(out: &mut dyn Write) -> Result<()> {
    if cfg_option_bool(ConfigOption::Report) {
        out.write_all(check_report().bytes()).map_err(|err| {
            Error::throw(
                error_type("file-write"),
                format!("unable to write report to stdout: {err}"),
            )
        })?;
        return Ok(());
    }

    // Build stanza list based on whether a stanza was specified or not
    let stanza_specified = cfg_option_test(ConfigOption::Stanza);
    let stanza_list: Vec<std::string::String> = if stanza_specified {
        vec![cfg_option_str(ConfigOption::Stanza)]
    } else {
        cfg_parse_stanza_list()
    };

    if !stanza_specified && stanza_list.is_empty() {
        log_warn(
            "command/check/check",
            "cmdCheck",
            "no stanzas found to check\nHINT: are there non-empty stanza sections in the configuration?",
        )?;
    }

    for stanza in &stanza_list {
        // Switch stanza if required
        if !stanza_specified {
            log_info(
                "command/check/check",
                "cmdCheck",
                &format!("check stanza '{stanza}'"),
            )?;

            let args: Vec<std::string::String> = std::env::args().collect();
            cfg_load_stanza(stanza, &args);
        }

        let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);

        for repo_idx in 0..repo_total {
            let repo_name = cfg_option_group_name(ConfigOptionGroup::Repo, repo_idx);
            log_info(
                "command/check/check",
                "cmdCheck",
                &format!("check {repo_name} configuration"),
            )?;

            let (archive, backup) = load_stanza_info_pair(repo_idx)?;
            check_stanza_info(
                repo_idx,
                &archive.info_pg,
                archive.format,
                &backup.info_pg,
                backup.format,
            )?;
        }

        check_cipher_pass()?;
    }

    Ok(())
}

/// Warn about the old passphrase when it is set and otherwise about the passphrase, mirroring
/// `checkCipherPass()` (check.c:170-186).
///
/// When `repo-cipher-pass-old` is set the stanza must be rekeyed: if the info files still carry a
/// prior key the warning says so, otherwise it says the stanza has been rekeyed. Otherwise the
/// configured passphrase is validated with the shared [`stanza_cipher_pass_check`].
///
/// # Errors
/// Any error loading the info files, or the `option-invalid-value` error the passphrase check
/// raises when the action is an error rather than a warning.
fn check_cipher_pass() -> Result<()> {
    let repo_total = cfg_option_group_idx_total(ConfigOptionGroup::Repo);

    for repo_idx in 0..repo_total {
        if cfg_option_idx_test(ConfigOption::RepoCipherPassOld, repo_idx) {
            let option_name = cfg_option_idx_name(ConfigOption::RepoCipherPassOld, repo_idx);
            let message = if info_cipher_prior(repo_idx)? {
                format!(
                    "option '{option_name}' is set and the stanza has been rekeyed\n\
                     HINT: remove the option."
                )
            } else {
                format!(
                    "option '{option_name}' is set and the stanza has not been rekeyed\n\
                     HINT: run stanza-rekey and then remove the option."
                )
            };

            log_warn("command/check/check", "checkCipherPass", &message)?;
        } else {
            let (_archive, backup) = load_stanza_info_pair(repo_idx)?;
            let (cipher_type, pass) = repo_cipher(repo_idx);
            let pass = pass.unwrap_or_default();
            let option_name = cfg_option_idx_name(ConfigOption::RepoCipherPass, repo_idx);
            let spec = if cipher_type == CIPHER_TYPE_NONE {
                None
            } else {
                Some(
                    CipherSpec::new(cipher_type, 0, pass.as_bytes())
                        .expect("configured cipher must build"),
                )
            };

            stanza_cipher_pass_check(
                cipher_type,
                backup.format,
                None,
                &pass,
                &option_name,
                spec.as_ref(),
            )?;
        }
    }

    Ok(())
}

/// Whether either info file still holds a cipher key other than the current one.
///
/// This is the state `infoArchiveCipherPrior()`/`infoBackupCipherPrior()` report after a load: a
/// rekey keeps the old key in the map alongside the new one, so more than one entry means the
/// stanza was written with the prior passphrase.
fn info_cipher_prior(repo_idx: usize) -> Result<bool> {
    let (archive, backup) = load_stanza_info_pair(repo_idx)?;
    Ok(archive.cipher_spec_map.len() > 1 || backup.cipher_spec_map.len() > 1)
}
