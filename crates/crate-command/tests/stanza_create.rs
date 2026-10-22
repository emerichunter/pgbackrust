//! `stanza-create` writes an empty repository the reference implementation accepts.
//!
//! The test writes into a fresh temporary directory, so it never touches a real repository. It
//! checks the on-disk surface, reads the files back through our own `crate-info` loaders, and
//! proves the header carries the live cluster's `pg_control` identity.

#![allow(clippy::bool_assert_comparison)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate_command::stanza::{pg_control_from_path, stanza_create_repo};
use crate_info::info_archive::info_archive_load_file;
use crate_info::info_backup::info_backup_load_file;

const STANZA: &str = "test";
const REPO_NAME: &str = "repo1";
const REPO_FORMAT: u32 = 5;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-stanza-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp root");
    path
}

fn pgdata() -> String {
    std::env::var("PGBR_PGDATA").unwrap_or_else(|_| "/var/lib/postgresql/16/main".to_string())
}

fn relative_entries(root: &Path) -> Vec<String> {
    fn walk(root: &Path, current: &Path, entries: &mut Vec<String>) {
        let mut children: Vec<_> = std::fs::read_dir(current)
            .expect("read directory")
            .map(|entry| entry.expect("directory entry").path())
            .collect();
        children.sort();

        for child in children {
            let relative = child
                .strip_prefix(root)
                .expect("child below root")
                .to_string_lossy()
                .to_string();
            entries.push(relative);
            if child.is_dir() {
                walk(root, &child, entries);
            }
        }
    }

    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    entries.sort();
    entries
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn stanza_create_writes_the_exact_empty_repository_surface() {
    let root = temp_root("surface");
    let repo = root.join("repo");
    std::fs::create_dir(&repo).expect("create repo root");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        REPO_FORMAT,
    )
    .expect("stanza-create");

    let expected = vec![
        "archive".to_string(),
        "archive/test".to_string(),
        "archive/test/archive.info".to_string(),
        "archive/test/archive.info.copy".to_string(),
        "backup".to_string(),
        "backup/test".to_string(),
        "backup/test/backup.info".to_string(),
        "backup/test/backup.info.copy".to_string(),
    ];
    assert_eq!(
        relative_entries(&repo),
        expected,
        "stanza-create must write exactly the four info files and their four directories"
    );

    for path in ["archive", "archive/test", "backup", "backup/test"] {
        assert_eq!(mode(&repo.join(path)), 0o750, "directory mode for {path}");
    }
    for path in [
        "archive/test/archive.info",
        "archive/test/archive.info.copy",
        "backup/test/backup.info",
        "backup/test/backup.info.copy",
    ] {
        assert_eq!(mode(&repo.join(path)), 0o640, "file mode for {path}");
    }

    let archive_file = repo.join("archive/test/archive.info");
    let backup_file = repo.join("backup/test/backup.info");

    let archive = info_archive_load_file(archive_file.to_str().unwrap(), None)
        .expect("archive.info must parse with our reader");
    let backup = info_backup_load_file(backup_file.to_str().unwrap(), None)
        .expect("backup.info must parse with our reader");

    assert_eq!(archive.current_data().id, 1, "archive db-id");
    assert_eq!(backup.current_pg_data().id, 1, "backup db-id");
    assert_eq!(
        archive.current_data().system_id,
        control.system_id,
        "archive system-id must be pg_control's"
    );
    assert_eq!(
        backup.current_pg_data().system_id,
        control.system_id,
        "backup system-id must be pg_control's"
    );
    assert_eq!(
        archive.current_data().version,
        control.version,
        "archive version"
    );
    assert_eq!(
        backup.current_pg_data().version,
        control.version,
        "backup version"
    );
    assert_eq!(
        backup.current_pg_data().catalog_version,
        control.catalog_version,
        "backup catalog version"
    );

    assert_eq!(
        std::fs::read(&archive_file).unwrap(),
        std::fs::read(repo.join("archive/test/archive.info.copy")).unwrap(),
        "archive.info and archive.info.copy must be identical"
    );
    assert_eq!(
        std::fs::read(&backup_file).unwrap(),
        std::fs::read(repo.join("backup/test/backup.info.copy")).unwrap(),
        "backup.info and backup.info.copy must be identical"
    );

    // The reference binary rejects a checksummed empty [backup:current] section: upstream does
    // not write sections that have no entries. Also lock the backup db key order to upstream's
    // catalog/control/id/system-id/version sequence.
    let backup_bytes = std::fs::read(&backup_file).unwrap();
    assert!(
        !backup_bytes
            .windows(b"[backup:current]".len())
            .any(|window| window == b"[backup:current]"),
        "an empty stanza must not contain a [backup:current] section"
    );
    let catalog = backup_bytes
        .windows(b"db-catalog-version=".len())
        .position(|window| window == b"db-catalog-version=")
        .expect("db-catalog-version key");
    let control = backup_bytes
        .windows(b"db-control-version=".len())
        .position(|window| window == b"db-control-version=")
        .expect("db-control-version key");
    let db_id = backup_bytes
        .windows(b"\ndb-id=".len())
        .position(|window| window == b"\ndb-id=")
        .expect("db-id key");
    assert!(
        catalog < control && control < db_id,
        "backup db key order must be catalog, control, then id"
    );

    std::fs::remove_dir_all(root).expect("clean temp root");
}

#[test]
fn second_stanza_create_on_a_valid_stanza_is_idempotent_like_upstream() {
    let root = temp_root("idempotent");
    let repo = root.join("repo");
    std::fs::create_dir(&repo).expect("create repo root");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        REPO_FORMAT,
    )
    .expect("first stanza-create");
    let before = relative_entries(&repo);

    // Upstream logs "already exists and is valid" and returns success; it is not an error.
    stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        REPO_FORMAT,
    )
    .expect("second stanza-create must be idempotent");
    assert_eq!(
        relative_entries(&repo),
        before,
        "second run must add no files"
    );

    std::fs::remove_dir_all(root).expect("clean temp root");
}

#[test]
fn second_stanza_create_reports_corruption_with_upstream_message_not_a_panic() {
    let root = temp_root("corrupt");
    let repo = root.join("repo");
    std::fs::create_dir(&repo).expect("create repo root");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        REPO_FORMAT,
    )
    .expect("first stanza-create");

    // Leave backup.info behind but remove the archive pair: exactly the corruption branch in
    // cmdStanzaCreate(), not an ordinary idempotent second run.
    std::fs::remove_file(repo.join("archive/test/archive.info")).expect("remove archive.info");
    std::fs::remove_file(repo.join("archive/test/archive.info.copy"))
        .expect("remove archive.info.copy");

    let error = stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        REPO_FORMAT,
    )
    .expect_err("a half-deleted stanza must fail");

    assert_eq!(
        error.message(),
        "backup.info exists but archive.info is missing on repo1\n\
HINT: this may be a symptom of repository corruption!"
    );

    std::fs::remove_dir_all(root).expect("clean temp root");
}

#[test]
fn non_empty_stanza_directory_without_info_files_fails_like_upstream() {
    let root = temp_root("notempty");
    let repo = root.join("repo");
    std::fs::create_dir(&repo).expect("create repo root");
    std::fs::create_dir_all(repo.join("archive/test")).expect("create archive stanza dir");
    std::fs::write(repo.join("archive/test/stray"), b"x").expect("write stray file");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    let error = stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        REPO_FORMAT,
    )
    .expect_err("a non-empty stanza directory must be rejected");

    assert_eq!(error.message(), "archive directory not empty");

    std::fs::remove_dir_all(root).expect("clean temp root");
}
