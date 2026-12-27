//! PgBackRust port of pgBackRest `src/command/lock.c` — the command lock handler.
//!
//! `cmdLockList` builds the lock file names for the current command's lock type and repository
//! selection; `cmdLockAcquireP` takes those locks through the [`LockOps`] seam the archive-push
//! async branch already uses. The real backend (`common/lock.c`'s `flock` on a persistent lock
//! file) is not ported, so [`CmdLockFileOps`] is the same documented `O_CREAT|O_EXCL` stand-in as
//! [`crate::archive`]'s `ArchiveLockFileOps`: it creates the lock path the way `storagePathP`
//! does, takes an exclusive file, and removes it on release. The flock semantics arrive with the
//! lock-primitive round.
//!
//! Only the two functions the protocol role commands need are ported here (`cmdLockList` and
//! `cmdLockAcquireP`); `cmdLockWrite`/`cmdLockRead`/`cmdLockOwn`/`cmdLockRelease` belong to the
//! commands that use them.

use std::cell::Cell;

use crate_common::lock as common_lock;
use crate_config::config::{
    LockType, cfg_command_help, cfg_lock_required, cfg_lock_type, cfg_option_group_idx_default,
    cfg_option_group_idx_to_key, cfg_option_group_idx_total, cfg_option_lst, cfg_option_str,
    cfg_option_test,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_error::{Error, Result, error_type};

use crate::archive::{LockOps, cmd_lock_acquire};

/// `LOCK_FILE_EXT` (`common/lock.h:31`).
const LOCK_FILE_EXT: &str = ".lock";

thread_local! {
    /// Is a command lock held by this process? (`cmdLockLocal.held`).
    static LOCK_HELD: Cell<bool> = const { Cell::new(false) };
}

/// Is a command lock held by this process? (`cmdLockLocal.held`).
///
/// The parallel restore worker applies per-file progress to the command's lock file only when this
/// process actually holds that lock (`cmdLockWrite()` assumes a held lock). A restore driven
/// directly through [`crate::restore::restore_from_repo_with_options`] from a library test holds no
/// lock and skips the progress write; the `restore` command always holds one.
#[must_use]
pub fn cmd_lock_held() -> bool {
    LOCK_HELD.with(Cell::get)
}

/// Lock type names (`lockTypeName`, `command/lock.c:26-31`).
fn lock_type_name(lock_type: LockType) -> &'static str {
    match lock_type {
        LockType::Archive => "archive",
        LockType::Backup => "backup",
        LockType::Restore => "restore",
        LockType::All | LockType::None => panic!("lock type has no name"),
    }
}

/// The numeric discriminant of a lock type, so the `All` range can be iterated.
fn lock_type_value(lock_type: LockType) -> u8 {
    match lock_type {
        LockType::Archive => 0,
        LockType::Backup => 1,
        LockType::Restore => 2,
        LockType::All => 3,
        LockType::None => 4,
    }
}

/// Rebuild a lock type from its numeric discriminant.
fn lock_type_from_value(value: u8) -> LockType {
    match value {
        0 => LockType::Archive,
        1 => LockType::Backup,
        2 => LockType::Restore,
        3 => LockType::All,
        _ => LockType::None,
    }
}

/// Generate a lock file name (`cmdLockFileName()`, `command/lock.c:36-52`).
fn cmd_lock_file_name(stanza: &str, lock_type: LockType, repo_key: u32) -> String {
    assert!(lock_type != LockType::All, "lockType < lockTypeAll");
    assert!(repo_key > 0, "repoKey > 0");
    format!(
        "{stanza}-{}-{repo_key}{LOCK_FILE_EXT}",
        lock_type_name(lock_type)
    )
}

/// Get the list of required locks (`cmdLockList()`, `command/lock.c:55-88`).
///
/// # Panics
/// When the command requires no lock (`cfgLockType() == lockTypeNone`), matching the upstream
/// assert.
#[must_use]
pub fn cmd_lock_list() -> Vec<String> {
    let lock_type = cfg_lock_type();
    assert!(
        lock_type != LockType::None,
        "assertion 'cfgLockType() != lockTypeNone' failed"
    );

    let lock_min = if lock_type == LockType::All {
        LockType::Archive
    } else {
        lock_type
    };
    let lock_max = if lock_type == LockType::All {
        LockType::Restore
    } else {
        lock_type
    };

    let repo_set = cfg_option_test(ConfigOption::Repo);
    let repo_min = if repo_set {
        cfg_option_group_idx_default(ConfigOptionGroup::Repo)
    } else {
        0
    };
    let repo_max = if repo_set {
        repo_min
    } else {
        cfg_option_group_idx_total(ConfigOptionGroup::Repo) - 1
    };

    let stanza = cfg_option_str(ConfigOption::Stanza);
    let mut result = Vec::new();

    for lock_value in lock_type_value(lock_min)..=lock_type_value(lock_max) {
        let lock_idx = lock_type_from_value(lock_value);

        for repo_idx in repo_min..=repo_max {
            let repo_key = cfg_option_group_idx_to_key(ConfigOptionGroup::Repo, repo_idx) as u32;
            result.push(cmd_lock_file_name(&stanza, lock_idx, repo_key));
        }
    }

    result
}

/// The lock backend: the real `common/lock.c` primitive in `crate-common`. This is the seam that
/// makes the command lock interoperable with the reference pgBackRest binary — the `flock(2)` on
/// the shared `.lock` file, not an `O_CREAT|O_EXCL` file that only our own runs respect.
pub(crate) struct CommonLockOps;

impl LockOps for CommonLockOps {
    fn acquire(&mut self, lock_name: &str, return_on_no_lock: bool) -> Result<bool> {
        if !common_lock::lock_is_initialized() {
            cmd_lock_init();
        }
        common_lock::lock_acquire(lock_name, return_on_no_lock)
    }

    fn release(&mut self, return_on_no_lock: bool) -> Result<bool> {
        common_lock::lock_release(return_on_no_lock)
    }
}

/// Initialize the lock module for this process (`lockInit()`, `cfgLoad()` calls it,
/// `config/load.c:551-553`).
///
/// `lock-path` and the process `exec-id` are read from the loaded configuration. main (and the
/// role-command server) call this once per command, before any lock is acquired. `lock-path` is
/// only valid for commands that can lock, so a command without it (e.g. `repo-get`) skips
/// initialization, matching `cfgOptionTest(cfgOptLockPath)`.
pub fn cmd_lock_init() {
    if cfg_option_test(ConfigOption::LockPath) {
        common_lock::lock_init(
            &cfg_option_str(ConfigOption::LockPath),
            &cfg_option_str(ConfigOption::ExecId),
        );
    }
}

/// Acquire the command lock when the command requires one (`cfgLoad()`, `config/load.c:556-557`).
///
/// Upstream gates this on `cfgLockType() != lockTypeNone && !cfgCommandHelp() && cfgLockRequired()`,
/// so a command with no lock — or a `help` invocation — never takes one. The lock is acquired
/// after `cmdBegin()` and before the command runs, and released on every exit path by
/// [`cmd_lock_release_p`].
///
/// # Errors
/// Any [`cmd_lock_acquire_p`] error (`lock-acquire` on contention).
pub fn cmd_lock_begin() -> Result<()> {
    if cfg_lock_type() != LockType::None && !cfg_command_help() && cfg_lock_required() {
        cmd_lock_acquire_p()?;
    }

    Ok(())
}

/// Acquire a command lock (`cmdLockAcquireP()`, `command/lock.c:91-128`).
///
/// # Errors
/// `AssertError` when a lock is already held by this process, and any error from the lock backend.
pub fn cmd_lock_acquire_p() -> Result<bool> {
    // Guarantee the lock module is initialized even when a caller (a spawned role process, a test)
    // reaches this without the startup path having done it.
    if !common_lock::lock_is_initialized() {
        cmd_lock_init();
    }

    let already_held = LOCK_HELD.with(Cell::get);

    let lock_list = if cfg_option_test(ConfigOption::Lock) {
        cfg_option_lst(ConfigOption::Lock)
    } else {
        cmd_lock_list()
    };

    let mut ops = CommonLockOps;

    let result = cmd_lock_acquire(&mut ops, &lock_list, false, already_held)?;
    LOCK_HELD.with(|held| held.set(result));

    Ok(result)
}

/// Release the command lock(s) (`cmdLockRelease()` / `exitSafe()`, `command/exit.c:170-173`).
///
/// # Errors
/// `AssertError` when no lock is held and `return_on_no_lock` is not set.
pub fn cmd_lock_release_p(return_on_no_lock: bool) -> Result<bool> {
    let held = LOCK_HELD.with(Cell::get);

    let result = if held {
        let result = common_lock::lock_release(return_on_no_lock);
        LOCK_HELD.with(|flag| flag.set(false));
        result?
    } else if return_on_no_lock {
        false
    } else {
        return Err(Error::throw(
            error_type("assert"),
            "no lock is held by this process",
        ));
    };

    Ok(result)
}

/// Write progress into the command's lock file (`cmdLockWrite()`, `command/lock.c:120-137`).
///
/// # Errors
/// `AssertError` when the lock is not held by this process.
pub fn cmd_lock_write(param: common_lock::LockWriteParam) -> Result<()> {
    let lock_file_name = cmd_lock_file_name(
        &cfg_option_str(ConfigOption::Stanza),
        cfg_lock_type(),
        cfg_option_group_idx_to_key(
            ConfigOptionGroup::Repo,
            cfg_option_group_idx_default(ConfigOptionGroup::Repo),
        ) as u32,
    );

    common_lock::lock_write(&lock_file_name, param)
}
