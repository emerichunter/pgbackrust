//! Encrypted backup write side: the manifest `[cipher]` section, the per-backup-set manifest key in
//! `backup.info`, and a full round trip through our own restore.
//!
//! The end-to-end test writes a real encrypted repository from the live cluster and restores it, so
//! it is the slow one. The synthetic tests around it pin the invariants that do not need a cluster:
//! the manifest's `[cipher]` survives a save/load, the per-set key resolves by backup label, and
//! the restart manifest saved into PGDATA carries no key material (upstream 7320d787e91e).
//!
//! The oracle differential that has the reference binary restore a PgBackRust-written encrypted
//! backup lives in `backup_encrypted_oracle.rs` because it needs the reference binary.

use std::path::{Path, PathBuf};

use crate_command::backup::cmd_backup;
use crate_command::restore::{restore_from_repo, save_restart_manifest};
use crate_command::stanza::{RepoCipher, pg_control_from_path, stanza_create_repo};
use crate_crypto::hash::{HASH_TYPE_SHA1, HASH_TYPE_SHA256, hash_one};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CIPHER_TYPE_NONE, CipherSpec};
use crate_info::info_backup::{
    InfoBackup, info_backup_cipher_spec_add, info_backup_cipher_spec_manifest,
    info_backup_load_file,
};
use crate_info::manifest::{
    Manifest, manifest_load, manifest_load_file_cipher, manifest_path_pg, manifest_save,
};

const STANZA: &str = "test";
const REPO_NAME: &str = "repo1";
const REPO_FORMAT: u32 = 6;

/// 32 decoded bytes of a generated passphrase (the format-6 policy requires one).
const CIPHER_PASS: &str = "SOb5SRNoVLdVRtr2K3lr/oDmocARh2c+SObK6H8CtFY=";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-backup-encrypted-{name}-{}-{}",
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
    if pg.is_empty() || !Path::new(&pg).join("global/pg_control").exists() {
        eprintln!("skipping: set PGBR_PGDATA to a PostgreSQL data directory");
        return None;
    }
    Some(pg)
}

fn pgport(pg: &str) -> String {
    if let Ok(port) = std::env::var("PGBR_PGPORT") {
        if !port.is_empty() {
            return port;
        }
    }
    std::fs::read_to_string(format!("{pg}/postmaster.pid"))
        .ok()
        .and_then(|text| {
            text.lines()
                .nth(3)
                .and_then(|port| port.trim().parse::<u16>().ok())
        })
        .map(|port| port.to_string())
        .unwrap_or_else(|| "5432".to_string())
}

fn repo_cipher() -> RepoCipher {
    RepoCipher {
        cipher_type: CIPHER_TYPE_AES_256_CBC,
        pass: CIPHER_PASS.to_string(),
    }
}

/// Set a valid format-6 file cipher on the manifest (a key needs a digest and a non-empty pass).
fn set_manifest_file_cipher(manifest: &mut Manifest, pass: &[u8]) {
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, pass)
        .expect("valid cipher spec");
    manifest.cipher_spec_set(Some(&spec));
}

#[test]
fn manifest_cipher_spec_survives_save_and_load() {
    let mut manifest = Manifest::new(REPO_FORMAT);
    let pass: Vec<u8> = (0u8..32).collect();
    set_manifest_file_cipher(&mut manifest, &pass);

    let bytes = manifest_save(&manifest).unwrap();
    let text = bytes.log_text();
    assert!(
        text.contains("[cipher]"),
        "manifest must render a [cipher] section:\n{text}"
    );
    assert!(
        text.contains("cipher-pass="),
        "manifest [cipher] must carry the file passphrase"
    );

    let loaded = manifest_load(bytes.bytes()).expect("load manifest");
    let loaded_spec = loaded.cipher_spec().expect("manifest file cipher");
    assert_eq!(loaded_spec.cipher_type(), CIPHER_TYPE_AES_256_CBC);
    assert_eq!(
        loaded_spec.pass(),
        pass.as_slice(),
        "the file passphrase must survive the round trip"
    );

    // A manifest with no cipher section loads as unencrypted.
    let plain = Manifest::new(REPO_FORMAT);
    let plain_loaded =
        manifest_load(manifest_save(&plain).unwrap().bytes()).expect("load plain manifest");
    assert_eq!(
        plain_loaded.cipher_spec().expect("none").cipher_type(),
        CIPHER_TYPE_NONE
    );
}

#[test]
fn per_set_manifest_key_resolves_by_full_backup_label() {
    let mut info = InfoBackup::new(160000, 1234, 202307071, REPO_FORMAT, None);

    let set_key = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, &[7u8; 32])
        .expect("valid set key");
    info_backup_cipher_spec_add(&mut info, "20240101-000000F", &set_key);

    // Both the full label and any dependent label resolve to the full backup's key.
    let full = info_backup_cipher_spec_manifest(&info, "20240101-000000F").expect("full key");
    assert_eq!(full.pass(), set_key.pass());
    let diff = info_backup_cipher_spec_manifest(&info, "20240101-000000F_20240102-000000D")
        .expect("dependent key");
    assert_eq!(diff.pass(), set_key.pass());

    // A backup set with no key and no shared key is an error, never a silent fallback.
    let err = info_backup_cipher_spec_manifest(&info, "20250101-000000F")
        .expect_err("a missing backup set key must error");
    assert!(
        err.message().contains("unable to find key for backup set"),
        "unexpected message: {}",
        err.message()
    );
}

#[test]
fn restart_manifest_carries_no_key_material() {
    let root = temp_root("restart");
    let pg_path = root.join("pgdata");
    std::fs::create_dir_all(&pg_path).expect("create pgdata");

    let mut manifest = Manifest::new(REPO_FORMAT);
    manifest.data.backup_label = Some(crate_types::String::from_bytes(b"20240101-000000F"));
    let secret: Vec<u8> = (0u8..32).map(|b| b.wrapping_mul(7)).collect();
    set_manifest_file_cipher(&mut manifest, &secret);

    save_restart_manifest(&mut manifest, pg_path.to_str().unwrap()).expect("save restart manifest");

    let restart = std::fs::read(pg_path.join("backup.manifest")).expect("restart manifest");
    let text = String::from_utf8_lossy(&restart);
    assert!(
        !text.contains("[cipher]"),
        "the restart manifest must not carry a [cipher] section:\n{text}"
    );

    // No encoded form of the key may leak either.
    let base64 = crate_types::encode_to_str(crate_types::EncodingType::Base64, &secret);
    assert!(
        !text.contains(base64.log_text().as_str()),
        "the restart manifest leaked the file passphrase"
    );
}

#[test]
fn encrypted_full_backup_round_trips() {
    if require_pgdata().is_none() {
        return;
    }
    let root = temp_root("roundtrip");
    let repo = root.join("repo");
    let log = root.join("log");
    let restore_dir = root.join("restore");
    std::fs::create_dir(&repo).expect("create repo");
    std::fs::create_dir(&log).expect("create log");
    std::fs::create_dir(&restore_dir).expect("create restore dir");

    let control = pg_control_from_path(&pgdata()).expect("read pg_control");
    stanza_create_repo(
        STANZA,
        &control,
        REPO_NAME,
        repo.to_str().unwrap(),
        REPO_FORMAT,
        0,
        &repo_cipher(),
    )
    .expect("stanza-create");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nrepo1-cipher-type=aes-256-cbc\nrepo1-cipher-pass={}\n\
             log-path={}\nlog-level-console=off\n\n[test]\npg1-path={}\npg1-port={}\n",
            repo.display(),
            CIPHER_PASS,
            log.display(),
            pgdata(),
            pgport(&pgdata()),
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "backup".to_string(),
        "--type=full".to_string(),
        "--no-archive-check".to_string(),
    ];
    crate_config::load::cfg_load(&args);

    cmd_backup().expect("encrypted full backup must succeed");

    let backup_root = repo.join("backup/test");
    let label = std::fs::read_link(backup_root.join("latest"))
        .expect("latest symlink")
        .to_string_lossy()
        .to_string();

    // backup.info carries a manifest key for this backup set.
    let info = info_backup_load_file(
        backup_root.join("backup.info").to_str().unwrap(),
        Some(CIPHER_PASS.as_bytes()),
    )
    .expect("load backup.info");
    let manifest_key = info_backup_cipher_spec_manifest(&info, &label).expect("manifest set key");
    assert_ne!(
        manifest_key.cipher_type(),
        CIPHER_TYPE_NONE,
        "an encrypted repository must store a manifest key"
    );

    // The manifest is encrypted with the set key and names a *different* key for the data files.
    let manifest_path = backup_root.join(&label).join("backup.manifest");
    let manifest = manifest_load_file_cipher(manifest_path.to_str().unwrap(), &manifest_key)
        .expect("decrypt the manifest with the set key");
    let file_key = manifest.cipher_spec().expect("manifest file cipher");
    assert_ne!(
        file_key.pass(),
        manifest_key.pass(),
        "the data-file key must be distinct from the manifest key"
    );

    // Restore with our own code and verify every file against the manifest checksum.
    restore_from_repo(
        repo.to_str().unwrap(),
        STANZA,
        &label,
        restore_dir.to_str().unwrap(),
        &manifest_key,
    )
    .expect("restore the encrypted backup");

    let mut verified = 0usize;
    for idx in 0..manifest.file_total() {
        let file = manifest.file(idx as u32);
        if file.size == 0 {
            continue;
        }
        let relative = manifest_path_pg(&file.name).log_text();
        // An online restore invalidates the pg_control checkpoint, so its bytes intentionally no
        // longer match the checksum recorded at backup time.
        if relative == "global/pg_control" {
            continue;
        }
        let restored = restore_dir.join(&relative);
        let bytes = std::fs::read(&restored)
            .unwrap_or_else(|error| panic!("missing restored file {relative}: {error}"));
        assert_eq!(
            bytes.len() as u64,
            file.size,
            "size mismatch for {relative}"
        );
        assert_eq!(
            hash_one(HASH_TYPE_SHA1, &bytes).expect("hash restored file"),
            file.checksum_sha1.clone().expect("manifest checksum"),
            "checksum mismatch for {relative}"
        );
        verified += 1;
    }
    assert!(
        verified > 100,
        "expected many restored files, got {verified}"
    );

    // The restart manifest is removed once the restore completes.
    assert!(
        !restore_dir.join("backup.manifest").exists(),
        "restore must remove the restart manifest"
    );
}
