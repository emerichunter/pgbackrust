//! Restore filesystem synchronization (`src/command/restore/sync.c.inc`).
//!
//! Upstream's `--restore-sync-method=syncfs` replaces the per-file `fsync()` of `restorePathSync()`
//! with one `syncfs(2)` per filesystem that received restored data. Before the file phase opens
//! each destination path with `open(O_RDONLY | O_CLOEXEC | O_DIRECTORY)`, takes the device from
//! `fstat()` of that descriptor, and retains the descriptor once per distinct device; after the
//! file phase it syncs each retained filesystem once and closes the descriptors.
//!
//! The device comes from the **open descriptor**, not a separate `stat(2)` of the path. Upstream
//! changed this in `69da77df493f` to close a time-of-check/time-of-use race (a path replaced
//! between `stat()` and `open()` would have been reported under the wrong device); the old shape
//! must not be reproduced.
//!
//! The syscalls sit behind [`RestoreSyncSyscalls`] so the call sequence can be scripted in tests,
//! the same seam upstream's own `test/src/harness/restore.c` installs by macro. Production uses
//! [`OsRestoreSyncSyscalls`], whose calls live in `crate-system::os` (the designated `unsafe`
//! module).

use crate_error::{Error, Result, error_type};
use crate_info::manifest::{MANIFEST_TARGET_PGTBLSPC, Manifest, manifest_path_pg};

/// The filesystem syscalls the barrier performs.
///
/// A test substitutes its own implementation to script the open/fstat/syncfs/close sequence and
/// count the `syncfs` calls, exactly as upstream's restore harness scripts the C syscalls.
pub trait RestoreSyncSyscalls {
    /// Open a directory `O_RDONLY | O_CLOEXEC | O_DIRECTORY`, returning a descriptor.
    fn open_dir(&self, path: &str) -> std::io::Result<i32>;
    /// `fstat(2)` the descriptor and return its device.
    fn device(&self, fd: i32) -> std::io::Result<u64>;
    /// `syncfs(2)` the descriptor.
    fn syncfs(&self, fd: i32) -> std::io::Result<()>;
    /// `close(2)` the descriptor, ignoring the result.
    fn close(&self, fd: i32);
}

/// The real syscalls, from `crate-system::os`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRestoreSyncSyscalls;

impl RestoreSyncSyscalls for OsRestoreSyncSyscalls {
    fn open_dir(&self, path: &str) -> std::io::Result<i32> {
        crate_system::os::open_dir_cloexec(path)
    }

    fn device(&self, fd: i32) -> std::io::Result<u64> {
        crate_system::os::fstat_device(fd)
    }

    fn syncfs(&self, fd: i32) -> std::io::Result<()> {
        crate_system::os::syncfs(fd)
    }

    fn close(&self, fd: i32) {
        crate_system::os::close_fd(fd);
    }
}

/// One filesystem retained for the barrier: the device that identifies it, the descriptor opened on
/// it, and the path the descriptor was opened on (used in messages).
#[derive(Debug)]
pub struct RestoreSyncFileSystem {
    /// `st_dev` of the filesystem.
    pub device: u64,
    /// Descriptor retained until the filesystem is synced.
    pub fd: i32,
    /// Path the descriptor was opened on, used in messages.
    pub path: String,
}

/// The distinct filesystems that received restored data, with one descriptor each.
///
/// Dropping the value closes every retained descriptor, so a restore that fails before the barrier
/// releases them exactly as a successful one does.
pub struct RestoreSync {
    file_system_list: Vec<RestoreSyncFileSystem>,
    ops: Box<dyn RestoreSyncSyscalls>,
}

impl std::fmt::Debug for RestoreSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreSync")
            .field("file_system_list", &self.file_system_list)
            .finish()
    }
}

impl Drop for RestoreSync {
    /// `restoreSyncFreeResource()`: close the descriptors without syncing them, ignoring errors.
    fn drop(&mut self) {
        for file_system in &self.file_system_list {
            self.ops.close(file_system.fd);
        }
    }
}

impl RestoreSync {
    /// The retained filesystems, in the order they were first seen.
    #[must_use]
    pub fn file_system_list(&self) -> &[RestoreSyncFileSystem] {
        &self.file_system_list
    }

    /// Retain a descriptor for each filesystem containing a restored path (`restoreSyncNew()`).
    ///
    /// The manifest paths include the data directory, tablespaces, path links and directly mounted
    /// paths (e.g. `pg_wal`); the `pg_tblspc` path itself only maps to the manifest and is skipped,
    /// as upstream skips `MANIFEST_TARGET_PGTBLSPC_STR`. Paths on the same device share one
    /// descriptor.
    ///
    /// # Errors
    /// `path-open` when a path cannot be opened for synchronization and `file-info` when the
    /// descriptor cannot be `fstat`ed. On either error the descriptors retained so far are closed
    /// as the partially built value is dropped.
    pub fn new(
        manifest: &Manifest,
        pg_path: &str,
        ops: Box<dyn RestoreSyncSyscalls>,
    ) -> Result<Self> {
        let mut sync = Self {
            file_system_list: Vec::new(),
            ops,
        };

        for path_idx in 0..manifest.path_total() {
            let name = &manifest.path(path_idx as u32).name;

            if name.bytes().eq(MANIFEST_TARGET_PGTBLSPC) {
                continue;
            }

            let relative = manifest_path_pg(name).log_text();
            let path = if relative.is_empty() {
                pg_path.to_string()
            } else {
                format!("{pg_path}/{relative}")
            };

            sync.path_add(&path)?;
        }

        Ok(sync)
    }

    /// `restoreSyncPathAdd()`: open the path, take the device from the descriptor, and keep the
    /// descriptor only when the filesystem is new.
    fn path_add(&mut self, path: &str) -> Result<()> {
        let fd = self.ops.open_dir(path).map_err(|error| {
            Error::throw_sys(
                error_type("path-open"),
                error.raw_os_error().unwrap_or(0),
                format!("unable to open path '{path}' for synchronization"),
            )
        })?;

        let device = match self.ops.device(fd) {
            Ok(device) => device,
            Err(error) => {
                self.ops.close(fd);
                return Err(Error::throw_sys(
                    error_type("file-info"),
                    error.raw_os_error().unwrap_or(0),
                    format!("unable to get info for path '{path}'"),
                ));
            }
        };

        if self.file_system_list.iter().any(|fs| fs.device == device) {
            self.ops.close(fd);
        } else {
            self.file_system_list.push(RestoreSyncFileSystem {
                device,
                fd,
                path: path.to_string(),
            });
        }

        Ok(())
    }

    /// `restoreFileSystemSync()`: log and `syncfs(2)` each retained filesystem once.
    ///
    /// # Errors
    /// `file-sync` with the `syncfs(2)` errno when a filesystem cannot be synced.
    pub fn file_system_sync(&self) -> Result<()> {
        for file_system in &self.file_system_list {
            let _ = crate_log::log_detail(
                "command/restore",
                "restoreFileSystemSync",
                &format!("sync filesystem containing '{}'", file_system.path),
            );

            self.ops.syncfs(file_system.fd).map_err(|error| {
                Error::throw_sys(
                    error_type("file-sync"),
                    error.raw_os_error().unwrap_or(0),
                    format!(
                        "unable to sync filesystem containing '{}'",
                        file_system.path
                    ),
                )
            })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;

    use crate_info::manifest::{Manifest, ManifestPath};
    use crate_types::String as PgString;

    use super::{RestoreSync, RestoreSyncSyscalls};

    /// One scripted syscall, in the order it happened.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Call {
        Open(String),
        Device(i32),
        Sync(i32),
        Close(i32),
    }

    /// A scripted [`RestoreSyncSyscalls`]: each path/fd has a configured result and every call is
    /// recorded, so a test can assert both the sequence and the count.
    #[derive(Default)]
    struct MockSyscalls {
        opens: HashMap<String, (i32, i32)>,
        devices: HashMap<i32, (u64, i32)>,
        syncs: HashMap<i32, i32>,
        calls: Rc<RefCell<Vec<Call>>>,
    }

    impl RestoreSyncSyscalls for MockSyscalls {
        fn open_dir(&self, path: &str) -> std::io::Result<i32> {
            self.calls.borrow_mut().push(Call::Open(path.to_string()));
            let (fd, err_no) = *self
                .opens
                .get(path)
                .unwrap_or_else(|| panic!("unexpected open of '{path}'"));

            if err_no != 0 {
                Err(std::io::Error::from_raw_os_error(err_no))
            } else {
                Ok(fd)
            }
        }

        fn device(&self, fd: i32) -> std::io::Result<u64> {
            self.calls.borrow_mut().push(Call::Device(fd));
            let (device, err_no) = *self
                .devices
                .get(&fd)
                .unwrap_or_else(|| panic!("unexpected fstat of {fd}"));

            if err_no != 0 {
                Err(std::io::Error::from_raw_os_error(err_no))
            } else {
                Ok(device)
            }
        }

        fn syncfs(&self, fd: i32) -> std::io::Result<()> {
            self.calls.borrow_mut().push(Call::Sync(fd));
            let err_no = self.syncs.get(&fd).copied().unwrap_or(0);

            if err_no != 0 {
                Err(std::io::Error::from_raw_os_error(err_no))
            } else {
                Ok(())
            }
        }

        fn close(&self, fd: i32) {
            self.calls.borrow_mut().push(Call::Close(fd));
        }
    }

    fn s(value: &str) -> PgString {
        PgString::from_bytes(value.as_bytes())
    }

    /// The manifest paths of the upstream `restoreSyncNew()` vector: the data directory, two paths
    /// on the data directory filesystem, the `pg_tblspc` marker, and a tablespace with its version
    /// path on two more devices.
    fn sync_manifest() -> Manifest {
        let mut manifest = Manifest::new(5);
        for name in [
            "pg_data",
            "pg_data/pg_wal",
            "pg_data/pg_xact",
            "pg_tblspc",
            "pg_tblspc/16384",
            "pg_tblspc/16384/PG_17_202406281",
        ] {
            manifest.path_add(&ManifestPath {
                name: s(name),
                mode: 0o700,
                user: None,
                group: None,
            });
        }
        manifest
    }

    /// A two-path manifest (data directory plus one path on it), for the failure vectors.
    fn sync_manifest_two() -> Manifest {
        let mut manifest = Manifest::new(5);
        for name in ["pg_data", "pg_data/pg_wal"] {
            manifest.path_add(&ManifestPath {
                name: s(name),
                mode: 0o700,
                user: None,
                group: None,
            });
        }
        manifest
    }

    /// One descriptor per filesystem: a device already retained closes the new descriptor, and the
    /// `pg_tblspc` marker is skipped entirely.
    #[test]
    fn one_descriptor_per_filesystem() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let ops = MockSyscalls {
            opens: [
                ("/pg".to_string(), (90, 0)),
                ("/pg/pg_wal".to_string(), (91, 0)),
                ("/pg/pg_xact".to_string(), (92, 0)),
                ("/pg/pg_tblspc/16384".to_string(), (93, 0)),
                ("/pg/pg_tblspc/16384/PG_17_202406281".to_string(), (94, 0)),
            ]
            .into_iter()
            .collect(),
            devices: [
                (90, (1, 0)),
                (91, (2, 0)),
                (92, (1, 0)),
                (93, (3, 0)),
                (94, (4, 0)),
            ]
            .into_iter()
            .collect(),
            syncs: HashMap::new(),
            calls: Rc::clone(&calls),
        };

        let sync = RestoreSync::new(&sync_manifest(), "/pg", Box::new(ops)).expect("open paths");

        assert_eq!(
            sync.file_system_list().len(),
            4,
            "four filesystems retained"
        );
        assert_eq!(sync.file_system_list()[0].path, "/pg");
        assert_eq!(sync.file_system_list()[1].path, "/pg/pg_wal");
        assert_eq!(sync.file_system_list()[2].path, "/pg/pg_tblspc/16384");
        assert_eq!(
            sync.file_system_list()[3].path,
            "/pg/pg_tblspc/16384/PG_17_202406281"
        );

        // `pg_xact` shares the data directory device, so its descriptor is closed immediately.
        assert!(
            calls.borrow().contains(&Call::Close(92)),
            "the duplicate filesystem descriptor is closed"
        );

        sync.file_system_sync().expect("sync each filesystem");
        drop(sync);

        let calls = calls.borrow();
        let sync_calls: Vec<i32> = calls
            .iter()
            .filter_map(|call| match call {
                Call::Sync(fd) => Some(*fd),
                _ => None,
            })
            .collect();
        assert_eq!(
            sync_calls,
            vec![90, 91, 93, 94],
            "one syncfs per filesystem"
        );

        let close_calls: Vec<i32> = calls
            .iter()
            .filter_map(|call| match call {
                Call::Close(fd) => Some(*fd),
                _ => None,
            })
            .collect();
        assert_eq!(
            close_calls,
            vec![92, 90, 91, 93, 94],
            "the duplicate is closed during collection, the retained descriptors on release"
        );
    }

    /// An open failure reports upstream's message and releases the descriptors already retained.
    #[test]
    fn open_failure_releases_retained_descriptors() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let ops = MockSyscalls {
            opens: [
                ("/pg".to_string(), (90, 0)),
                ("/pg/pg_wal".to_string(), (-1, 24)), // EMFILE
            ]
            .into_iter()
            .collect(),
            devices: [(90, (1, 0))].into_iter().collect(),
            syncs: HashMap::new(),
            calls: Rc::clone(&calls),
        };

        let error = RestoreSync::new(&sync_manifest_two(), "/pg", Box::new(ops))
            .expect_err("open must fail");
        assert_eq!(error.error_type().ident, "PathOpenError");
        assert_eq!(
            error.message(),
            "unable to open path '/pg/pg_wal' for synchronization: [24] Too many open files"
        );

        assert!(
            calls.borrow().contains(&Call::Close(90)),
            "the descriptor retained before the failure is released"
        );
    }

    /// A `fstat` failure reports upstream's message and closes the descriptor it was called on plus
    /// every descriptor already retained.
    #[test]
    fn stat_failure_releases_retained_descriptors() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let ops = MockSyscalls {
            opens: [
                ("/pg".to_string(), (90, 0)),
                ("/pg/pg_wal".to_string(), (91, 0)),
            ]
            .into_iter()
            .collect(),
            devices: [(90, (1, 0)), (91, (0, 5))] // EIO
                .into_iter()
                .collect(),
            syncs: HashMap::new(),
            calls: Rc::clone(&calls),
        };

        let error = RestoreSync::new(&sync_manifest_two(), "/pg", Box::new(ops))
            .expect_err("fstat must fail");
        assert_eq!(error.error_type().ident, "FileInfoError");
        assert_eq!(
            error.message(),
            "unable to get info for path '/pg/pg_wal': [5] Input/output error"
        );

        let calls = calls.borrow();
        assert!(
            calls.contains(&Call::Close(91)),
            "the failed descriptor is closed"
        );
        assert!(
            calls.contains(&Call::Close(90)),
            "the earlier descriptor is released"
        );
    }

    /// A `syncfs` failure reports upstream's message and releases every descriptor.
    #[test]
    fn sync_failure_releases_descriptors() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let ops = MockSyscalls {
            opens: [
                ("/pg".to_string(), (90, 0)),
                ("/pg/pg_wal".to_string(), (91, 0)),
            ]
            .into_iter()
            .collect(),
            devices: [(90, (1, 0)), (91, (2, 0))].into_iter().collect(),
            syncs: [(91, 28)].into_iter().collect(), // ENOSPC
            calls: Rc::clone(&calls),
        };

        let sync =
            RestoreSync::new(&sync_manifest_two(), "/pg", Box::new(ops)).expect("open paths");
        let error = sync.file_system_sync().expect_err("syncfs must fail");
        assert_eq!(error.error_type().ident, "FileSyncError");
        assert_eq!(
            error.message(),
            "unable to sync filesystem containing '/pg/pg_wal': [28] No space left on device"
        );

        drop(sync);
        let calls = calls.borrow();
        assert!(
            calls.contains(&Call::Close(90)),
            "the first descriptor is released"
        );
        assert!(
            calls.contains(&Call::Close(91)),
            "the second descriptor is released"
        );
    }
}
