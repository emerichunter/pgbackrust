//! `cmdLockAcquire` must release the locks it already holds when a later one cannot be taken.
//!
//! This is the `6ee76f8202ae` requirement. Without it the held locks leak and the next attempt
//! fails with "lock on file ... already held".

use std::cell::RefCell;

use crate_command::archive::{LockOps, cmd_lock_acquire};
use crate_error::Result;

#[derive(Default)]
struct FakeLock {
    acquire_calls: RefCell<Vec<(String, bool)>>,
    release_calls: RefCell<Vec<bool>>,
    /// 1-based index of the acquire that fails; 0 means every acquire succeeds.
    fail_at: usize,
}

impl LockOps for FakeLock {
    fn acquire(&mut self, lock_name: &str, return_on_no_lock: bool) -> Result<bool> {
        let mut calls = self.acquire_calls.borrow_mut();
        calls.push((lock_name.to_string(), return_on_no_lock));
        Ok(self.fail_at == 0 || calls.len() != self.fail_at)
    }

    fn release(&mut self, return_on_no_lock: bool) -> Result<bool> {
        self.release_calls.borrow_mut().push(return_on_no_lock);
        Ok(true)
    }
}

fn locks() -> Vec<String> {
    vec![
        "test-archive-1.lock".to_string(),
        "test-archive-2.lock".to_string(),
    ]
}

#[test]
fn second_lock_held_releases_the_first_and_returns_false() {
    let mut ops = FakeLock {
        fail_at: 2,
        ..FakeLock::default()
    };

    let result = cmd_lock_acquire(&mut ops, &locks(), true, false).expect("no assertion");
    assert!(!result);
    assert_eq!(
        ops.acquire_calls.borrow().len(),
        2,
        "must stop at the first lock it cannot take"
    );
    assert!(ops.acquire_calls.borrow()[0].1);
    assert_eq!(
        *ops.release_calls.borrow(),
        vec![true],
        "the held locks must be released with returnOnNoLock"
    );
}

#[test]
fn all_locks_acquired_holds_and_returns_true() {
    let mut ops = FakeLock::default();
    let result = cmd_lock_acquire(&mut ops, &locks(), true, false).expect("no assertion");
    assert!(result);
    assert_eq!(ops.acquire_calls.borrow().len(), 2);
    assert!(ops.release_calls.borrow().is_empty());
}

#[test]
fn first_lock_held_releases_nothing_and_returns_false() {
    let mut ops = FakeLock {
        fail_at: 1,
        ..FakeLock::default()
    };
    let result = cmd_lock_acquire(&mut ops, &locks(), true, false).expect("no assertion");
    assert!(!result);
    assert_eq!(ops.acquire_calls.borrow().len(), 1);
    // Releasing when nothing was acquired is still the upstream cleanup call.
    assert_eq!(*ops.release_calls.borrow(), vec![true]);
}

#[test]
fn a_lock_already_held_by_this_process_is_an_assertion() {
    let mut ops = FakeLock::default();
    let error = cmd_lock_acquire(&mut ops, &locks(), true, true).expect_err("must assert");
    assert_eq!(error.name(), "assert");
}
