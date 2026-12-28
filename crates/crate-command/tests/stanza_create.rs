//! `stanza-create` writes an empty repository the reference implementation accepts.
//!
//! The test writes into a fresh temporary directory, so it never touches a real repository. It
//! checks the on-disk surface, reads the files back through our own `crate-info` loaders, and
//! proves the header carries the live cluster's `pg_control` identity.
//!
//! The cipher tests drive the repo passphrase rules from `stanza-create` at upstream commit
//! 92d0a5ed7bcc (create.c:177-205): a documentation example is rejected at every format, and an
//! encrypted stanza at format >= 6 additionally requires the passphrase to look generated.

#![allow(clippy::bool_assert_comparison)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate_command::stanza::{
    CIPHER_PASS_EXAMPLE_PREFIX, RepoCipher, pg_control_from_path, stanza_create_repo,
};
use crate_crypto::spec::CIPHER_TYPE_AES_256_CBC;
use crate_error::error_type;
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
    std::env::var("PGBR_PGDATA").unwrap_or_default()
}

fn require_pgdata() -> Option<String> {
    let pg = pgdata();
    if pg.is_empty() || !std::path::Path::new(&pg).join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return None;
    }
    Some(pg)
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
    if require_pgdata().is_none() {
        return;
    }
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
        0,
        &crate_command::stanza::RepoCipher::none(),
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
    if require_pgdata().is_none() {
        return;
    }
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
        0,
        &crate_command::stanza::RepoCipher::none(),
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
        0,
        &crate_command::stanza::RepoCipher::none(),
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
    if require_pgdata().is_none() {
        return;
    }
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
        0,
        &crate_command::stanza::RepoCipher::none(),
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
        0,
        &crate_command::stanza::RepoCipher::none(),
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
    if require_pgdata().is_none() {
        return;
    }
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
        0,
        &crate_command::stanza::RepoCipher::none(),
    )
    .expect_err("a non-empty stanza directory must be rejected");

    assert_eq!(error.message(), "archive directory not empty");

    std::fs::remove_dir_all(root).expect("clean temp root");
}

// ──── Cipher passphrase rules (upstream 92d0a5ed7bcc, create.c:177-205) ─────────────

/// The passphrase used by the upstream test suite for a format-6 stanza
/// (stanzaTest.c, TEST_CIPHER_PASS_FMT6): 32 decoded bytes, not text.
const CIPHER_PASS_FMT6: &str = "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=";

/// The generated-check error upstream raises when the passphrase does not look generated.
const GENERATED_ERROR: &str = "option 'repo1-cipher-pass' must be at least 256 random bits \
encoded as hex, base64, or base64url to create a stanza at repository format 6 or higher\n\
HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32'.";

/// The example-passphrase error upstream raises at every format.
const EXAMPLE_ERROR: &str = "option 'repo1-cipher-pass' must not be the example passphrase from \
the documentation\n\
HINT: generate a passphrase from at least 256 random bits, e.g. with 'openssl rand -base64 32'.";

/// Run stanza-create against a fresh repo for an encrypted stanza and assert it is rejected.
fn expect_cipher_rejection(repo: &Path, format: u32, passphrase: &str, message: &str) {
    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    let repo_cipher = RepoCipher {
        cipher_type: CIPHER_TYPE_AES_256_CBC,
        pass: passphrase.to_string(),
    };

    let error = stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        format,
        0,
        &repo_cipher,
    )
    .expect_err("a bad passphrase must be rejected");

    assert_eq!(
        error.error_type(),
        error_type("option-invalid-value"),
        "expected exit code 32 (OptionInvalidValueError) for {passphrase:?}"
    );
    assert_eq!(
        error.message(),
        message,
        "exact error text must match upstream for {passphrase:?}"
    );

    // Nothing may have been created: the passphrase checks run before any write
    // (create.c:177-205 precede infoArchiveSaveFile).
    assert!(
        !repo.join("archive").exists() && !repo.join("backup").exists(),
        "repo must stay empty after a rejected stanza-create for {passphrase:?}"
    );
}

/// Rejection (upstream 92d0a5ed7bcc stanzaTest.c): a format-6 encrypted stanza requires a
/// passphrase that looks generated. Each vector is rejected with the exact upstream message and
/// the repo directory stays empty.
#[test]
fn stanza_create_rejects_weak_passphrases_at_format_6() {
    if require_pgdata().is_none() {
        return;
    }
    let vectors: &[(&str, &str)] = &[
        // Not decodable in any encoding
        ("x", GENERATED_ERROR),
        // Base64 of 24 text bytes: < 256 bits
        ("passwordpasswordpasswordpassword", GENERATED_ERROR),
        // Hex of 16 bytes: < 256 bits
        ("0123456789abcdef0123456789abcdef", GENERATED_ERROR),
        // Hex of 32 identical bytes: too few distinct byte values
        (&"AA".repeat(32), GENERATED_ERROR),
        // Base64 of 24 sequence bytes: decodes short (also all text)
        ("abcdefghijklmnopqrstuvwxyz012345", GENERATED_ERROR),
        // Valid base64 of 31 bytes: < 256 bits
        (
            "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtA==",
            GENERATED_ERROR,
        ),
        // Hex of 29 bytes: < 256 bits
        (
            "48e6f949136854b75546daf62b796bfe80e6a1c01187673e",
            GENERATED_ERROR,
        ),
        // Not base64 at all
        ("not base64", GENERATED_ERROR),
        // Base64 of 40 text bytes: every decoded byte is text
        (
            "Y29ycmVjdAlob3JzZQ0KYmF0dGVyeSBzdGFwbGUgYW5kIG1vcmUgdGV4dA==",
            GENERATED_ERROR,
        ),
        // Base64 of 32 'a' bytes: every decoded byte is text (oracle reference, round 21B)
        (
            "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ==",
            GENERATED_ERROR,
        ),
        // Base64 of 32 identical bytes: too few distinct values
        (
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            GENERATED_ERROR,
        ),
        // Base64 of the byte sequence 0x00..0x1F: too few distinct deltas
        (
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            GENERATED_ERROR,
        ),
        // The documentation example is rejected by its own check
        (CIPHER_PASS_EXAMPLE_PREFIX, EXAMPLE_ERROR),
        // A 43-char base64url (32 decoded bytes) built only from one character fails the
        // distinct-values rule, exercising the base64url decode path added in round A.
        (&"A".repeat(43), GENERATED_ERROR),
    ];

    for (passphrase, message) in vectors {
        let root = temp_root("reject");
        let repo = root.join("repo");
        std::fs::create_dir(&repo).expect("create repo root");
        expect_cipher_rejection(&repo, 6, passphrase, message);
        std::fs::remove_dir_all(root).expect("clean temp root");
    }

    // The example prefix is also rejected at format 5, where the generated rule does not apply.
    let root = temp_root("reject-fmt5");
    let repo = root.join("repo");
    std::fs::create_dir(&repo).expect("create repo root");
    expect_cipher_rejection(&repo, 5, CIPHER_PASS_EXAMPLE_PREFIX, EXAMPLE_ERROR);
    std::fs::remove_dir_all(root).expect("clean temp root");
}

/// Acceptance: passphrases that look generated create the stanza at format 6 — 44-char base64,
/// 64-char hex, and 43-char unpadded base64url.
#[test]
fn stanza_create_accepts_generated_passphrases_at_format_6() {
    if require_pgdata().is_none() {
        return;
    }
    let vectors: &[&str] = &[
        CIPHER_PASS_FMT6, // openssl rand -base64 32
        "48e6f949136854b75546daf62b796bfe80e6a1c01187673e48e6cae87f02b456", // hex
        "SOb5SRNoVLdVRtr2K3lr_oDmocARh2c-SObK6H8CtFY", // base64url, no padding
    ];

    for passphrase in vectors {
        let root = temp_root("accept");
        let repo = root.join("repo");
        std::fs::create_dir(&repo).expect("create repo root");

        let control = pg_control_from_path(&pgdata()).expect("read pg_control");
        let repo_cipher = RepoCipher {
            cipher_type: CIPHER_TYPE_AES_256_CBC,
            pass: (*passphrase).to_string(),
        };
        stanza_create_repo(
            STANZA,
            &control,
            REPO_NAME,
            repo.to_str().unwrap(),
            6,
            0,
            &repo_cipher,
        )
        .expect("stanza-create with a generated passphrase must succeed");

        std::fs::remove_dir_all(root).expect("clean temp root");
    }
}

/// Acceptance at format 5: the generated rule does not apply, so a short passphrase is fine.
#[test]
fn stanza_create_accepts_short_passphrase_at_format_5() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("accept5");
    let repo = root.join("repo");
    std::fs::create_dir(&repo).expect("create repo root");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    let repo_cipher = RepoCipher {
        cipher_type: CIPHER_TYPE_AES_256_CBC,
        pass: "12345678".to_string(),
    };
    stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        5,
        0,
        &repo_cipher,
    )
    .expect("short passphrase is fine at format 5");

    std::fs::remove_dir_all(root).expect("clean temp root");
}

/// An encrypted format-6 stanza writes `archive.info`/`backup.info` starting with `PGBR006_`,
/// both not readable as text, and the copy is byte-identical to the file (same salt).
#[test]
fn stanza_create_writes_encrypted_info_files_at_format_6() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("encrypted");
    let repo = root.join("repo");
    std::fs::create_dir(&repo).expect("create repo root");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    let repo_cipher = RepoCipher {
        cipher_type: CIPHER_TYPE_AES_256_CBC,
        pass: CIPHER_PASS_FMT6.to_string(),
    };
    stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        6,
        0,
        &repo_cipher,
    )
    .expect("stanza-create at format 6");

    for file in ["archive/test/archive.info", "backup/test/backup.info"] {
        let path = repo.join(file);
        let bytes = std::fs::read(&path).expect("read info file");

        // The cipher block format header replaces the magic (cipherBlockFormat.c): PGBR<006>_
        // then salt, then ciphertext. The file is not readable as text.
        assert!(
            bytes.starts_with(b"PGBR006_"),
            "{file} must start with the format-6 header, got {:?}",
            &bytes[..bytes.len().min(16)]
        );
        assert!(
            !bytes.windows(11).any(|w| w == b"[backrest]\n"),
            "{file} must not contain readable info content"
        );

        // The copy is byte-identical: one encrypt produced both files, so the salt is not
        // regenerated (infoArchive.c:375-380 writes one buffer to both).
        let copy = std::fs::read(repo.join(format!("{file}.copy"))).expect("read info copy");
        assert_eq!(copy, bytes, "{file} and its .copy must be identical");

        // And our own reader decrypts the matching file back with the passphrase. Each info
        // file is only parsed with the loader for its own kind (archives and backups use
        // different keys inside db:history).
        if file.starts_with("archive/") {
            info_archive_load_file(path.to_str().unwrap(), Some(CIPHER_PASS_FMT6.as_bytes()))
                .expect("archive.info must decrypt and load");
        } else {
            info_backup_load_file(path.to_str().unwrap(), Some(CIPHER_PASS_FMT6.as_bytes()))
                .expect("backup.info must decrypt and load");
        }
    }

    std::fs::remove_dir_all(root).expect("clean temp root");
}
