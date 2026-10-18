#![allow(clippy::ok_expect)]
#![allow(clippy::manual_flatten)]
#![allow(clippy::bool_compare)]
#![allow(clippy::zero_comparison)]

//! Tests for the POSIX storage backend.

use crate_storage::posix::PosixStorage;
use crate_storage::storage::{
    FileType, InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, WriteOptions,
};

fn make_opts() -> WriteOptions {
    WriteOptions {
        mode_file: MODE_FILE_DEFAULT,
        mode_path: MODE_PATH_DEFAULT,
        create_path: true,
        sync_file: false,
        sync_path: false,
        atomic: false,
        truncate: true,
        user: None,
        group: None,
        time_modified: 0,
    }
}

fn dir(prefix: &str) -> String {
    format!("/tmp/pgbr-{}-{}", prefix, std::process::id())
}

fn ok<T>(r: std::result::Result<T, crate_error::Error>) -> T {
    r.ok().expect("Ok")
}

fn new_storage(prefix: &str) -> (PosixStorage, String) {
    let d = dir(prefix);
    let _ = std::fs::create_dir_all(&d);
    (
        PosixStorage::new(&d, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true),
        d,
    )
}

fn cleanup(d: &str) {
    let p = std::path::Path::new(d);
    if p.exists() {
        if let Ok(dir) = std::fs::read_dir(p) {
            for entry_result in dir {
                if let Ok(entry) = entry_result {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name != "." && name != ".." {
                        let child = format!("{}/{}", d, name);
                        let _ = std::fs::remove_file(child);
                    }
                }
            }
        }
        let _ = std::fs::remove_dir(p);
    }
}

#[test]
fn storage_new() {
    let s = PosixStorage::new("/", MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, false);
    assert!(s.mode_file() == MODE_FILE_DEFAULT);
    assert!(s.mode_path() == MODE_PATH_DEFAULT);
    assert!(!s.is_write());
    assert!(s.base_path() == "/");
}

#[test]
fn storage_exists() {
    let (s, d) = new_storage("ex");
    let opts = make_opts();
    assert!(!ok(s.exists("nosuch")));
    let _ = s.create_dir("d", 0o755, false, false);
    assert!(!ok(s.exists("d")));
    let _ = s.open_write("f", &opts);
    assert!(ok(s.exists("f")));
    cleanup(&d);
}

#[test]
fn storage_info() {
    let (s, d) = new_storage("info");
    let opts = make_opts();

    assert!(!ok(s.info("nosuch", InfoLevel::Basic, true)).exists);

    let _ = s.create_dir("sub", 0o755, false, false);
    assert!(ok(s.info("sub", InfoLevel::Detail, true)).exists);
    assert!(ok(s.info("sub", InfoLevel::Detail, true)).file_type == FileType::Path);

    let _ = s.open_write("f", &opts);
    assert!(ok(s.info("f", InfoLevel::Basic, true)).file_type == FileType::File);

    cleanup(&d);
}

#[test]
fn storage_list() {
    let (s, d) = new_storage("ls");
    let opts = make_opts();

    let _ = s.create_dir("empty", 0o755, false, false);
    assert!(ok(s.info_list("empty", InfoLevel::Exists)).is_empty());

    let _ = s.open_write("a", &opts);
    let _ = s.open_write("b", &opts);
    let _ = s.create_dir("c", 0o755, false, false);

    let list = ok(s.info_list("", InfoLevel::Exists));
    assert!(list.len() == 4);

    cleanup(&d);
}

#[test]
fn storage_rename_copy() {
    let (s, d) = new_storage("mv");
    let opts = make_opts();

    let _ = s.open_write("src", &opts);
    assert!(ok(s.exists("src")));
    assert!(ok(s.rename_file("src", "dst")));
    assert!(ok(s.exists("dst")));

    assert!(ok(s.copy_file("dst", "dst2")));
    assert!(ok(s.exists("dst2")));

    cleanup(&d);
}

#[test]
fn storage_remove() {
    let (s, d) = new_storage("rm");
    let opts = make_opts();

    let _ = s.remove_file("nosuch", false);
    assert!(s.remove_file("nosuch", true).is_err());

    let _ = s.open_write("target", &opts);
    let _ = s.remove_file("target", true);
    assert!(!ok(s.exists("target")));

    cleanup(&d);
}

#[test]
fn storage_create_remove_dir() {
    let (s, d) = new_storage("mkdir");

    let _ = s.create_dir("newdir", 0o755, false, false);
    assert!(ok(s.info("newdir", InfoLevel::Type, true)).file_type == FileType::Path);

    assert!(ok(s.remove_dir("newdir", false)));
    assert!(!ok(s.info("newdir", InfoLevel::Exists, true)).exists);

    assert!(!ok(s.remove_dir("bogus", false)));

    cleanup(&d);
}

#[test]
fn storage_symlink() {
    let (s, d) = new_storage("ln");
    let opts = make_opts();

    let _ = s.open_write("target", &opts);
    let _ = s.symlink("target", "mylink");
    assert!(ok(s.info("mylink", InfoLevel::Detail, false)).file_type == FileType::Link);

    cleanup(&d);
}

#[test]
fn storage_sync_dir() {
    let (s, d) = new_storage("sync");
    let _ = s.sync_dir("");
    cleanup(&d);
}

#[test]
fn storage_chmod() {
    let (s, d) = new_storage("chmod");
    let opts = make_opts();
    let _ = s.open_write("x", &opts);
    let _ = s.chmod("x", 0o644);
    cleanup(&d);
}

#[test]
fn storage_remove_dir_recursive() {
    let (s, d) = new_storage("rmr");
    let opts = make_opts();

    let _ = s.create_dir("parent/child", 0o755, false, false);
    let _ = s.open_write("parent/child/f", &opts);
    let _ = s.create_dir("parent/child2", 0o755, false, false);

    assert!(ok(s.remove_dir("parent", true)));
    assert!(!ok(s.exists("parent/child/f")));

    cleanup(&d);
}
