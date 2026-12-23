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

use crate_config::config::{
    LockType, cfg_lock_type, cfg_option_group_idx_default, cfg_option_group_idx_to_key,
    cfg_option_group_idx_total, cfg_option_lst, cfg_option_str, cfg_option_test,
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

/// The lock-file backend seam (`lockAcquire`/`lockRelease`, `common/lock.c`).
struct CmdLockFileOps {
    /// Lock directory (`lock-path`).
    lock_path: String,
    /// Files this process created and must remove on release.
    files: Vec<String>,
}

impl LockOps for CmdLockFileOps {
    fn acquire(&mut self, lock_name: &str, return_on_no_lock: bool) -> Result<bool> {
        // `lockAcquire()` resolves the lock file through the lock storage, which creates the lock
        // path. A failure there is the upstream `PathCreateError`.
        if let Err(error) = std::fs::create_dir_all(&self.lock_path) {
            return Err(Error::throw_sys(
                error_type("path-create"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to create path '{}'", self.lock_path),
            ));
        }

        let path = format!("{}/{lock_name}", self.lock_path);

        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => {
                self.files.push(path);
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if return_on_no_lock {
                    Ok(false)
                } else {
                    Err(Error::throw(
                        error_type("lock-acquire"),
                        format!("lock file '{path}' already exists"),
                    ))
                }
            }
            Err(error) => Err(Error::throw_sys(
                error_type("file-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open lock file '{path}'"),
            )),
        }
    }

    fn release(&mut self, _return_on_no_lock: bool) -> Result<bool> {
        for file in self.files.drain(..) {
            let _ = std::fs::remove_file(file);
        }
        Ok(true)
    }
}

/// Acquire a command lock (`cmdLockAcquireP()`, `command/lock.c:91-128`).
///
/// # Errors
/// `AssertError` when a lock is already held by this process, and any error from the lock backend.
pub fn cmd_lock_acquire_p() -> Result<bool> {
    let already_held = LOCK_HELD.with(Cell::get);

    let lock_list = if cfg_option_test(ConfigOption::Lock) {
        cfg_option_lst(ConfigOption::Lock)
    } else {
        cmd_lock_list()
    };

    let mut ops = CmdLockFileOps {
        lock_path: cfg_option_str(ConfigOption::LockPath),
        files: Vec::new(),
    };

    let result = cmd_lock_acquire(&mut ops, &lock_list, false, already_held)?;
    LOCK_HELD.with(|held| held.set(result));

    Ok(result)
}
