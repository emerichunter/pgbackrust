//! WAL archived to an encrypted repository must be stored as ciphertext, not plaintext.
//!
//! `archive_push_file` compresses a segment and then adds the repository cipher write filter
//! (`cipherBlockFormatFilterGroupWriteAdd`), so the stored object is the format header plus the
//! encrypted, compressed bytes. This test reads the object back, asserts it is neither the raw
//! segment nor its compressed form, and decrypts it to prove the stored bytes are the segment.
//!
//! One test per file: the config is process-global, so two configs in one binary would race.

use std::path::PathBuf;

use crate_command::archive::{ArchivePushFileParam, ArchivePushFileRepoData, archive_push_file};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_format::cipher_block_format::cipher_block_format_new;
use crate_format::cipher_spec_map::{cipher_spec_map_add, cipher_spec_map_new};
use crate_io::compress::CompressType;
use crate_types::Buffer;

const STANZA: &str = "test";
const ARCHIVE_ID: &str = "16-1";
const KEY_ID: &str = "1";
const PASS: &[u8] = b"a-32-byte-archive-key-material!!";

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-archive-push-encrypted-{name}-{}-{}",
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

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut filter = CompressType::Gz
        .decompress_filter(false)
        .expect("gz decompressor");
    let input = Buffer::from_bytes(bytes);
    let mut output = Buffer::new(bytes.len().saturating_mul(4).max(1024));
    filter.process_in_out(Some(&input), &mut output);
    while !filter.done() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        let _ = output.append(more.bytes());
    }
    output.bytes().to_vec()
}

#[test]
fn wal_pushed_to_an_encrypted_repository_is_not_plaintext() {
    let root = temp_root("core");
    let repo = root.join("repo");
    let log = root.join("log");
    let pg_wal = root.join("pg_wal");
    let pg_path = root.join("pg");
    for dir in [&repo, &log, &pg_wal, &pg_path] {
        std::fs::create_dir(dir).expect("create dir");
    }
    std::fs::create_dir_all(repo.join(format!("archive/{STANZA}/{ARCHIVE_ID}")))
        .expect("create archive dir");

    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\npg1-path={}\n",
            repo.display(),
            log.display(),
            pg_path.display()
        ),
    )
    .expect("write config");

    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        "--stanza=test".to_string(),
        "--allow-root".to_string(),
        "archive-push".to_string(),
    ];
    crate_config::load::cfg_load(&args);

    let segment = "000000010000000100000001";
    let content = b"wal-segment-one-contents-encrypted";
    let source = pg_wal.join(segment);
    std::fs::write(&source, content).expect("write source");

    let spec = CipherSpec::new(
        CIPHER_TYPE_AES_256_CBC,
        crate_crypto::hash::HASH_TYPE_SHA256,
        PASS,
    )
    .expect("valid archive key");

    let param = ArchivePushFileParam {
        header_check: false,
        mode_check: true,
        pg_version: 160000,
        pg_system_id: 0,
        compress_type: CompressType::Gz,
        compress_level: 6,
    };
    let repos = vec![ArchivePushFileRepoData {
        repo_idx: 0,
        archive_id: ARCHIVE_ID.to_string(),
        format: 6,
        cipher_spec_archive: spec.clone(),
        cipher_id_archive: Some(KEY_ID.to_string()),
    }];

    let result = archive_push_file(param, source.to_str().unwrap(), segment, &repos, &[])
        .expect("push must return a result");
    assert!(result.error.is_none(), "push error: {:?}", result.error);

    let sha1 =
        crate_crypto::hash::hash_one(crate_crypto::hash::HASH_TYPE_SHA1, content).expect("sha1");
    let sha1_hex: String = sha1.iter().map(|b| format!("{b:02x}")).collect();
    let stored = repo.join(format!(
        "archive/{STANZA}/{ARCHIVE_ID}/{}/{segment}-{sha1_hex}.gz",
        &segment[..16]
    ));
    let bytes = std::fs::read(&stored)
        .unwrap_or_else(|e| panic!("missing repo file {}: {e}", stored.display()));

    // The stored object is not the plaintext segment and not its compressed form either.
    assert_ne!(bytes, content, "the WAL segment was stored in plaintext");
    let compressed = {
        // Compress the segment independently to compare against the stored bytes.
        let mut filter = CompressType::Gz
            .compress_filter(6, false)
            .expect("gz compressor");
        let input = Buffer::from_bytes(content);
        let mut output = Buffer::new(4096);
        filter.process_in_out(Some(&input), &mut output);
        while !filter.done() {
            let mut more = Buffer::new(4096);
            filter.process_in_out(None, &mut more);
            if more.used() == 0 {
                break;
            }
            let _ = output.append(more.bytes());
        }
        output.bytes().to_vec()
    };
    assert_ne!(bytes, compressed, "the WAL segment was stored unencrypted");

    // The stored bytes carry the format-6 header with the key id.
    assert!(
        bytes.starts_with(b"PGBR006K"),
        "encrypted WAL must carry the format header and key marker, got {:?}",
        &bytes[..bytes.len().min(16)]
    );

    // Decrypt and decompress to prove the stored bytes are the segment.
    let mut map = cipher_spec_map_new();
    cipher_spec_map_add(&mut map, KEY_ID, &spec);
    let mut filter = cipher_block_format_new(&map, 0);
    let input = Buffer::from_bytes(&bytes);
    let mut plain = Buffer::new(bytes.len() * 2);
    filter.process_in_out(Some(&input), &mut plain);
    while !filter.done() {
        let mut more = Buffer::new(64 * 1024);
        filter.process_in_out(None, &mut more);
        if more.used() == 0 {
            break;
        }
        let _ = plain.append(more.bytes());
    }
    assert_eq!(
        gunzip(plain.bytes()),
        content,
        "the archived object must decrypt and decompress to the segment"
    );
}
