//! Filesystem-level tests for the abstract storage API surface ported in round 60:
//! `storageCopy`, `storageMove`, `storageNewItr`, `storageNewReadMulti`, `storagePathCreate`,
//! `storagePathExists`, `storageLinkCreate`, the feature query, and `storagePosixFileOpen`.
//!
//! Upstream vectors: `test/src/module/storage/posixTest.c` (`storageCopy()`, `storageMove()`,
//! `storageNewItrP()`, `storagePathCreate()`, `storageExists() and storagePathExists()`,
//! `storageLinkCreate()`).

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use crate_storage::cifs::storage_cifs_new;
use crate_storage::iterator::{StorageNewItrParam, storage_new_itr};
use crate_storage::posix::{
    PosixFileOpenFlags, PosixNewParam, PosixStorage, StoragePosixIoMode, storage_posix_file_open,
};
use crate_storage::read_multi::{storage_new_read_multi, storage_new_read_multi_with};
use crate_storage::storage::{
    FileType, InfoLevel, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, Storage, StorageFeature,
    StorageLinkType, storage_copy, storage_link_create, storage_move, storage_path_create,
    storage_path_exists, write_options_default,
};
use crate_types::list::SortOrder;

/// A unique temporary directory under `/tmp`.
fn temp_dir(prefix: &str) -> String {
    let unique = format!(
        "pgbr-api-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp dir");
    path.to_string_lossy().into_owned()
}

/// A writable POSIX storage rooted at `dir`.
fn posix(dir: &str) -> PosixStorage {
    PosixStorage::new(dir, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true)
}

fn mode_of(path: &str) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777
}

fn ok<T>(result: Result<T, crate_error::Error>) -> T {
    result.expect("Ok")
}

// ── storageCopy ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn storage_copy_writes_equal_file_with_recorded_mode() {
    let dir = temp_dir("copy");
    let storage = posix(&dir);

    let opts = write_options_default();
    storage
        .write_file("source", b"TESTFILE\n", &opts)
        .expect("source");

    // Destination writer records mode 0600; the copy must publish exactly that mode.
    let mut dest_opts = write_options_default();
    dest_opts.mode_file = 0o600;
    let mut destination = storage.new_write("destination", &dest_opts);

    assert!(ok(storage_copy(
        &storage,
        "source",
        false,
        &mut destination
    )));
    assert_eq!(
        std::fs::read(format!("{dir}/destination")).expect("read dest"),
        b"TESTFILE\n"
    );
    assert_eq!(mode_of(&format!("{dir}/destination")), 0o600);

    // Missing source with ignoreMissing=false is upstream's FileMissingError and message.
    let mut missing_dest = storage.new_write("missing-dest", &opts);
    let error =
        storage_copy(&storage, "nope", false, &mut missing_dest).expect_err("missing source");
    assert_eq!(error.name(), "file-missing");
    assert_eq!(
        error.message(),
        "unable to open missing file 'nope' for read"
    );
    assert!(!std::path::Path::new(&format!("{dir}/missing-dest")).exists());

    // Missing source with ignoreMissing=true reports false and writes nothing.
    let mut ignore_dest = storage.new_write("ignore-dest", &opts);
    assert!(!ok(storage_copy(&storage, "nope", true, &mut ignore_dest)));

    let _ = std::fs::remove_dir_all(&dir);
}

// ── storageMove ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn storage_move_leaves_no_source_and_replaces_existing_destination() {
    let dir = temp_dir("move");
    let storage = posix(&dir);
    let opts = write_options_default();

    storage.write_file("source", b"NEW", &opts).expect("source");
    storage
        .write_file("destination", b"OLD", &opts)
        .expect("dest");
    assert!(std::path::Path::new(&format!("{dir}/destination")).exists());

    let mut destination = storage.new_write("destination", &opts);
    ok(storage_move(&storage, "source", &mut destination));

    // The source is gone and the existing destination was atomically replaced.
    assert!(!ok(storage.exists("source")));
    assert_eq!(
        std::fs::read(format!("{dir}/destination")).expect("read"),
        b"NEW"
    );

    // Moving a missing source throws the driver's file-missing error.
    let mut destination2 = storage.new_write("destination2", &opts);
    let error = storage_move(&storage, "gone", &mut destination2).expect_err("missing source");
    assert_eq!(error.name(), "file-missing");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_move_across_devices_falls_back_to_copy() {
    // Use two directories on different devices when the machine has them, otherwise this still
    // exercises the rename path (the assertion holds for both paths).
    let dir = temp_dir("move-xdev");
    let storage = posix(&dir);
    let opts = write_options_default();
    storage
        .write_file("source", b"XDEV", &opts)
        .expect("source");

    let other = if std::path::Path::new("/dev/shm").is_dir() {
        temp_dir_on("/dev/shm", "move-xdev")
    } else {
        temp_dir("move-xdev2")
    };

    let other_storage = posix(&other);
    // The destination writer belongs to the other storage; storage_move takes the source storage.
    let mut destination = other_storage.new_write("destination", &opts);
    ok(storage_move(&storage, "source", &mut destination));

    assert!(!ok(storage.exists("source")));
    assert_eq!(
        std::fs::read(format!("{other}/destination")).expect("read"),
        b"XDEV"
    );
    // The source was removed and the destination is complete on both the rename and copy paths.

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
}

fn temp_dir_on(base: &str, prefix: &str) -> String {
    let unique = format!(
        "pgbr-api-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let path = std::path::Path::new(base).join(unique);
    std::fs::create_dir_all(&path).expect("create temp dir");
    path.to_string_lossy().into_owned()
}

// ── storageNewItr ───────────────────────────────────────────────────────────────────────────────

fn itr_names(storage: &PosixStorage, param: &StorageNewItrParam) -> Vec<String> {
    let mut itr = storage_new_itr(storage, "pg", param)
        .expect("iterator")
        .expect("not null");
    let mut names = Vec::new();
    while itr.more().expect("more") {
        names.push(itr.next_info().name.expect("name"));
    }
    names
}

#[test]
fn storage_new_itr_orders_recurses_and_filters() {
    let dir = temp_dir("itr");
    let storage = posix(&dir);
    let opts = write_options_default();

    storage.write_file("pg/file", b"data", &opts).expect("file");
    storage
        .write_file("pg/path/file", b"data", &opts)
        .expect("path file");
    storage
        .write_file("pg/zzz/yyy/nested", b"data", &opts)
        .expect("nested");

    // Ascending order, recursing into paths.
    let mut param = StorageNewItrParam {
        level: InfoLevel::Basic,
        recurse: true,
        sort_order: SortOrder::Asc,
        ..Default::default()
    };
    let names = itr_names(&storage, &param);
    assert_eq!(
        names,
        vec![
            "file".to_string(),
            "path".to_string(),
            "path/file".to_string(),
            "zzz".to_string(),
            "zzz/yyy".to_string(),
            "zzz/yyy/nested".to_string(),
        ]
    );

    // A filter drops the entries that do not match; a path whose content matches is still visited
    // (`posixTest.c` `filter in subpath during recursion`).
    param.expression = Some("\\/file$".to_string());
    let names = itr_names(&storage, &param);
    assert_eq!(names, vec!["path/file".to_string()]);

    // A path-only filter keeps the matching path but not its content.
    let path_only = StorageNewItrParam {
        level: InfoLevel::Type,
        recurse: true,
        sort_order: SortOrder::Asc,
        expression: Some("^zzz$".to_string()),
        ..Default::default()
    };
    let names = itr_names(&storage, &path_only);
    assert_eq!(names, vec!["zzz".to_string()]);

    // Missing root: errorOnMissing throws, nullOnMissing returns None, neither yields an empty walk.
    let missing = StorageNewItrParam {
        error_on_missing: true,
        ..Default::default()
    };
    let error = storage_new_itr(&storage, "nope", &missing).expect_err("missing root");
    assert_eq!(error.name(), "path-missing");
    assert_eq!(
        error.message(),
        "unable to list file info for missing path 'nope'"
    );

    let null = StorageNewItrParam {
        null_on_missing: true,
        ..Default::default()
    };
    assert!(
        storage_new_itr(&storage, "nope", &null)
            .expect("null")
            .is_none()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── storageNewReadMulti ─────────────────────────────────────────────────────────────────────────

#[test]
fn storage_new_read_multi_batches_contiguous_and_gapped_ranges() {
    let dir = temp_dir("multi");
    let storage = posix(&dir);
    let opts = write_options_default();
    storage
        .write_file("f", b"ABCDEFGHIJ", &opts)
        .expect("write");

    // Contiguous ranges combine into a single batch (read-over window 0 still combines a 0 gap).
    let mut multi = storage_new_read_multi(&storage);
    multi.add("f", 0, Some(4)).expect("add 1");
    multi.add("f", 4, Some(4)).expect("add 2");
    assert_eq!(multi.batches().len(), 1);
    assert_eq!(multi.batches()[0].limit, Some(8));
    assert_eq!(multi.read().expect("read"), b"ABCDEFGH");

    // A gap larger than readOver starts a second batch, and the read skips the gap.
    let mut gapped = storage_new_read_multi(&storage);
    gapped.add("f", 0, Some(4)).expect("add 1");
    gapped.add("f", 6, Some(4)).expect("add 2");
    assert_eq!(gapped.batches().len(), 2);
    assert_eq!(gapped.read().expect("read"), b"ABCDGHIJ");

    // With a read-over window the same two ranges become one batch with a sub-range list, and the
    // read still skips the unused bytes (`storageReadMultiDefaultAdd`).
    let mut read_over = storage_new_read_multi_with(&storage, 8);
    read_over.add("f", 0, Some(4)).expect("add 1");
    read_over.add("f", 6, Some(4)).expect("add 2");
    assert_eq!(read_over.batches().len(), 1);
    assert_eq!(read_over.batches()[0].limit, Some(10));
    assert_eq!(read_over.batches()[0].ranges, vec![(0, 4), (6, 4)]);
    assert_eq!(read_over.read().expect("read"), b"ABCDGHIJ");

    let _ = std::fs::remove_dir_all(&dir);
}

// ── storagePathCreate / storagePathExists ───────────────────────────────────────────────────────

#[test]
fn storage_path_create_recursive_and_mode() {
    let dir = temp_dir("path");
    let storage = posix(&dir);

    ok(storage_path_create(&storage, "a/b/c", false, false, 0o700));
    assert!(ok(storage_path_exists(&storage, "a/b/c")));
    assert_eq!(mode_of(&format!("{dir}/a/b/c")), 0o700);
    assert!(std::path::Path::new(&format!("{dir}/a/b")).is_dir());

    // The default storage path mode is used when mode is 0.
    ok(storage_path_create(
        &storage,
        "default-mode",
        false,
        false,
        0,
    ));
    assert_eq!(mode_of(&format!("{dir}/default-mode")), MODE_PATH_DEFAULT);

    // Existing path with errorOnExists is upstream's PathCreateError.
    let error = storage_path_create(&storage, "a/b/c", true, false, 0).expect_err("exists");
    assert_eq!(error.name(), "path-create");

    // noParentCreate on a missing parent is also path-create.
    let error = storage_path_create(&storage, "x/y", false, true, 0).expect_err("no parent");
    assert_eq!(error.name(), "path-create");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn storage_path_exists_through_symlink_and_rejects_files() {
    let dir = temp_dir("pathex");
    let storage = posix(&dir);
    let opts = write_options_default();

    storage.write_file("file", b"x", &opts).expect("file");
    storage
        .create_dir("real", 0o750, false, false)
        .expect("dir");
    std::os::unix::fs::symlink("real", format!("{dir}/link")).expect("symlink");

    // A file is not a path.
    assert!(!ok(storage_path_exists(&storage, "file")));
    // A real path is a path.
    assert!(ok(storage_path_exists(&storage, "real")));
    // A symlink to a path is a path (the info call follows the link).
    assert!(ok(storage_path_exists(&storage, "link")));
    // Missing is false, not an error.
    assert!(!ok(storage_path_exists(&storage, "missing")));

    let _ = std::fs::remove_dir_all(&dir);
}

// ── storageLinkCreate ───────────────────────────────────────────────────────────────────────────

#[test]
fn link_create_hard_link_is_second_name_for_same_inode() {
    let dir = temp_dir("hard");
    let storage = posix(&dir);
    let opts = write_options_default();
    storage
        .write_file("target", b"LINKED", &opts)
        .expect("target");

    ok(storage_link_create(
        &storage,
        "target",
        "hard",
        StorageLinkType::Hard,
    ));

    let target_meta = std::fs::metadata(format!("{dir}/target")).expect("target meta");
    let link_meta = std::fs::metadata(format!("{dir}/hard")).expect("hard meta");
    // Same inode, link count 2: it is genuinely a second name, not a copy.
    assert_eq!(target_meta.ino(), link_meta.ino());
    assert_eq!(target_meta.nlink(), 2);
    assert_eq!(
        std::fs::read(format!("{dir}/hard")).expect("read"),
        b"LINKED"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn link_create_symbolic_link_points_at_target() {
    let dir = temp_dir("sym");
    let storage = posix(&dir);
    let opts = write_options_default();
    storage
        .write_file("target", b"LINKED", &opts)
        .expect("target");

    ok(storage_link_create(
        &storage,
        "target",
        "soft",
        StorageLinkType::Sym,
    ));

    assert_eq!(
        std::fs::read_link(format!("{dir}/soft")).expect("readlink"),
        std::path::Path::new("target")
    );
    let info = ok(storage.info("soft", InfoLevel::Detail, false));
    assert_eq!(info.file_type, FileType::Link);
    assert_eq!(info.link_destination.as_deref(), Some("target"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn link_create_unsupported_type_asserts_like_upstream() {
    let dir = temp_dir("linkbad");
    let cifs = storage_cifs_new(
        &dir,
        MODE_FILE_DEFAULT,
        MODE_PATH_DEFAULT,
        true,
        None,
        StoragePosixIoMode::Default,
    );

    // CIFS passes both link features off, so both link types hit the same assertion.
    for link_type in [StorageLinkType::Sym, StorageLinkType::Hard] {
        let error =
            storage_link_create(&cifs, "target", "link", link_type).expect_err("unsupported link");
        assert_eq!(error.name(), "assert");
        assert_eq!(
            error.message(),
            crate_storage::storage::STORAGE_ERROR_LINK_TYPE
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Feature query ───────────────────────────────────────────────────────────────────────────────

#[test]
fn storage_feature_reports_posix_and_cifs_values() {
    let dir = temp_dir("feature");
    let storage = posix(&dir);

    // POSIX carries Path, PathSync, HardLink, SymLink, InfoDetail and FileRemoveMissing.
    assert!(storage.storage_feature(StorageFeature::Path));
    assert!(storage.storage_feature(StorageFeature::PathSync));
    assert!(storage.storage_feature(StorageFeature::HardLink));
    assert!(storage.storage_feature(StorageFeature::SymLink));
    assert!(storage.storage_feature(StorageFeature::InfoDetail));
    assert!(storage.storage_feature(StorageFeature::FileRemoveMissing));
    assert!(!storage.storage_feature(StorageFeature::Versioning));
    assert!(!storage.storage_feature(StorageFeature::ReadRetry));

    // A POSIX storage with noSymLink keeps HardLink on and turns SymLink off.
    let no_sym = PosixStorage::new_internal(
        crate_storage::write::STORAGE_POSIX_TYPE,
        &dir,
        PosixNewParam {
            mode_file: MODE_FILE_DEFAULT,
            mode_path: MODE_PATH_DEFAULT,
            write: true,
            path_expression: None,
            path_sync: true,
            sym_link: false,
            io_mode: StoragePosixIoMode::Default,
        },
    );
    assert!(no_sym.storage_feature(StorageFeature::HardLink));
    assert!(!no_sym.storage_feature(StorageFeature::SymLink));

    // The CIFS driver passes both link booleans off and is not the POSIX type, so both are false.
    let cifs = storage_cifs_new(
        &dir,
        MODE_FILE_DEFAULT,
        MODE_PATH_DEFAULT,
        true,
        None,
        StoragePosixIoMode::Default,
    );
    assert!(cifs.storage_feature(StorageFeature::Path));
    assert!(!cifs.storage_feature(StorageFeature::HardLink));
    assert!(!cifs.storage_feature(StorageFeature::SymLink));
    assert!(!cifs.storage_feature(StorageFeature::PathSync));
    assert!(!cifs.storage_feature(StorageFeature::InfoDetail));
    // Approve a storage whose link features are off.
    assert!(!cifs.storage_feature(StorageFeature::FileRemoveMissing));

    let _ = std::fs::remove_dir_all(&dir);
}

// ── storagePosixFileOpen ────────────────────────────────────────────────────────────────────────

#[test]
fn storage_posix_file_open_flags_and_io_mode() {
    let dir = temp_dir("open");
    let file = format!("{dir}/file");
    std::fs::write(&file, b"OPEN").expect("seed file");

    // Read-only open returns the bytes.
    let mut io_mode = StoragePosixIoMode::Default;
    let mut opened =
        storage_posix_file_open(&file, PosixFileOpenFlags::read_only(), 0, &mut io_mode)
            .expect("open read");
    use std::io::Read as _;
    let mut contents = Vec::new();
    opened.read_to_end(&mut contents).expect("read");
    assert_eq!(contents, b"OPEN");
    assert_eq!(io_mode, StoragePosixIoMode::Default);

    // A direct I/O request falls back to buffered I/O (approved `O_DIRECT` gap).
    let mut direct = StoragePosixIoMode::Direct;
    let opened = storage_posix_file_open(&file, PosixFileOpenFlags::read_only(), 0, &mut direct)
        .expect("open direct");
    drop(opened);
    assert_eq!(direct, StoragePosixIoMode::Default);

    // Write + create + truncate publishes the new content.
    let created = format!("{dir}/created");
    let mut io_mode = StoragePosixIoMode::Default;
    let mut handle = storage_posix_file_open(
        &created,
        PosixFileOpenFlags::write_create_truncate(),
        0o600,
        &mut io_mode,
    )
    .expect("create");
    use std::io::Write as _;
    handle.write_all(b"WRITTEN").expect("write");
    drop(handle);
    assert_eq!(std::fs::read(&created).expect("read created"), b"WRITTEN");

    // Write + create without truncate (`O_CREAT | O_WRONLY`) leaves the tail of the existing file
    // in place, which is the `truncate = false` case of `storageWritePosixOpen`.
    let mut keep = storage_posix_file_open(
        &created,
        PosixFileOpenFlags::write_create(),
        0o600,
        &mut io_mode,
    )
    .expect("reopen without truncate");
    keep.write_all(b"AB").expect("write prefix");
    drop(keep);
    assert_eq!(
        std::fs::read(&created).expect("read kept"),
        b"ABITTEN".to_vec()
    );

    // A missing read-only open reports the OS error.
    let error = storage_posix_file_open(
        &format!("{dir}/missing"),
        PosixFileOpenFlags::read_only(),
        0,
        &mut io_mode,
    )
    .expect_err("missing");
    assert_eq!(error.name(), "file-open");
    assert!(error.message().contains("unable to open file"));
    assert!(error.message().contains("[2]"));

    let _ = std::fs::remove_dir_all(&dir);
}
