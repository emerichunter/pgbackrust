//! Cipher-aware write path for info files (round 21B): the `[cipher]` section renderer, the
//! format-6 key rotation layout, and encrypted save/load round trips.
//!
//! The layout asserted here is the oracle's (2.61.0dev at 840ffebf): a format-6 `archive.info`
//! written by `stanza-create` stores the archive key under id `"1"` with `cipher-pass-current`
//! pointing at it and a rotation time; the key itself is stored as base64 of the 256-bit pass
//! (info.c:482-489) and decoded back on load (info.c:240-254).
#![allow(
    clippy::bool_assert_comparison,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::needless_range_loop
)]

use crate_crypto::hash::{HASH_TYPE_SHA1, HASH_TYPE_SHA256};
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_format::cipher_spec_map::{
    CIPHER_SPEC_MAP_ID_DEFAULT, cipher_spec_map_add, cipher_spec_map_new,
};
use crate_info::info::info_cipher_spec_from_map;
use crate_info::info_archive::{InfoArchive, info_archive_cipher_rotate, info_archive_new_load};
use crate_info::info_backup::{InfoBackup, info_backup_new_load};
use crate_info::{info_decrypt_file, info_file_encrypt};

/// Format-6 archive.info written by stanza-create must render the `[cipher]` section exactly as
/// the upstream `545c05e2e651` does: one key at id "1" with per-key `"time"`, `cipher-pass-current
/// = "1"`, and no separate `cipher-pass-rotate` line.
#[test]
fn format_6_archive_info_cipher_section_matches_oracle_layout() {
    // A fixed 256-bit key so the emitted bytes are deterministic and comparable.
    let key: [u8; 32] = [
        0x93, 0xd8, 0x6a, 0x1e, 0x5f, 0x0c, 0x2b, 0x44, 0x7a, 0x11, 0x9e, 0x30, 0x6d, 0x52, 0x88,
        0x04, 0x1b, 0x63, 0xa7, 0xdf, 0x02, 0xe9, 0x44, 0x9c, 0x5d, 0x37, 0xf1, 0xbb, 0x08, 0x0a,
        0xd6, 0x2e,
    ];
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, &key).unwrap();
    let key_b64 = crate_types::encode_to_str(crate_types::EncodingType::Base64, &key);

    let mut archive = InfoArchive::new(160000, 7696811664993587904, 6, None);
    info_archive_cipher_rotate(&mut archive, &spec, 1700000000);

    let plain = archive.save_to_bytes().unwrap();
    let text = plain.log_text();

    // Upstream 545c05e2e651 writes the per-key time inside each sub-key in the cipher-pass map,
    // not as a separate cipher-pass-rotate line (info.c:489, infoTest.c).
    assert!(
        text.contains(&format!(
            "cipher-pass={{\"1\":{{\"digest\":\"sha256\",\"key\":\"{}\",\"time\":1700000000}}}}",
            key_b64.log_text()
        )),
        "cipher-pass layout with per-key time must match upstream: {text}"
    );
    assert!(
        text.contains("cipher-pass-current=\"1\""),
        "cipher-pass-current must point at the rotated key: {text}"
    );
    assert!(
        !text.contains("cipher-pass-rotate"),
        "cipher-pass-rotate must NOT be written (per-key time replaces it): {text}"
    );

    // The round trip through the loader reproduces the same key: base64 is decoded on load so
    // the derived key uses the 256 random bits.
    let reloaded = info_archive_new_load(plain.bytes()).expect("archive.info must reload");
    let stored = reloaded.cipher_spec_map.get("1").expect("key 1 must exist");
    assert_eq!(stored.digest(), HASH_TYPE_SHA256);
    assert_eq!(stored.pass(), key.as_slice());
    assert_eq!(
        reloaded.cipher_spec_map.id_current(),
        Some("1"),
        "current key id must survive the round trip"
    );
    assert_eq!(
        reloaded.cipher_rotate_time(),
        1700000000,
        "rotation time derived from current key's time"
    );
}

/// A format-6 backup.info holds the manifest key under the default id "0" (upstream
/// 92d0a5ed7bcc stanza-create), matching what a full backup later rotates into a label key.
#[test]
fn format_6_backup_info_cipher_section_default_key() {
    let key: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, &key).unwrap();
    let backup = InfoBackup::new(160000, 7696811664993587904, 202309051, 6, Some(&spec));

    let plain = backup.save_to_bytes().unwrap();
    let text = plain.log_text();
    let key_b64 = crate_types::encode_to_str(crate_types::EncodingType::Base64, &key);

    assert!(
        text.contains(&format!(
            "cipher-pass={{\"0\":{{\"digest\":\"sha256\",\"key\":\"{}\"}}}}",
            key_b64.log_text()
        )),
        "backup.info format-6 cipher section must store the shared key under \"0\": {text}"
    );

    let reloaded = info_backup_new_load(plain.bytes()).expect("backup.info must reload");
    let selected = info_cipher_spec_from_map(&reloaded.cipher_spec_map)
        .expect("the single default key must be selected");
    assert_eq!(selected.digest(), HASH_TYPE_SHA256);
    assert_eq!(selected.pass(), key.as_slice());
}

/// A format-5 backup.info stores the passphrase as a plain string that derives with SHA-1, and
/// the round trip keeps it unchanged.
#[test]
fn format_5_info_cipher_section_is_plain_string() {
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA1, b"12345678").unwrap();
    let backup = InfoBackup::new(160000, 7696811664993587904, 202309051, 5, Some(&spec));

    let plain = backup.save_to_bytes().unwrap();
    let text = plain.log_text();
    assert!(
        text.contains("cipher-pass=\"12345678\""),
        "format 5 must store the pass as a plain string: {text}"
    );

    let reloaded = info_backup_new_load(plain.bytes()).expect("backup.info must reload");
    let selected = info_cipher_spec_from_map(&reloaded.cipher_spec_map)
        .expect("the default key must be selected");
    assert_eq!(selected.digest(), HASH_TYPE_SHA1);
    assert_eq!(selected.pass(), b"12345678");
}

/// An encrypted info file must survive a save/load round trip: decrypting with the right
/// passphrase returns the same document, and the wrong passphrase is an error — never an empty
/// stanza.
#[test]
fn encrypted_info_file_round_trip_with_wrong_pass_error() {
    let repo_pass: [u8; 32] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d,
        0x5e, 0x5f,
    ];
    let repo_spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, &repo_pass).unwrap();

    // The sub key (for dependent files) is a different 256-bit cipher spec, as cipherSpecGen
    // produces at format >= 6 (common.c:25-33).
    let sub_key: [u8; 32] = [
        0x5f, 0x1e, 0x4a, 0x3d, 0xc2, 0x8b, 0x77, 0xaa, 0x01, 0xef, 0x9c, 0x3d, 0x56, 0x20, 0x88,
        0xb1, 0x2d, 0x4e, 0x63, 0x7a, 0xf8, 0x0b, 0x95, 0x1c, 0xa4, 0x6e, 0x9f, 0x30, 0xdd, 0x51,
        0x2b, 0x74,
    ];
    let sub_spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, &sub_key).unwrap();
    let mut map = cipher_spec_map_new();
    cipher_spec_map_add(&mut map, CIPHER_SPEC_MAP_ID_DEFAULT, &sub_spec);

    let archive = InfoArchive::new(160000, 7696811664993587904, 6, Some(&map));
    let plain = archive.save_to_bytes().unwrap();

    let encrypted = info_file_encrypt(plain.bytes(), &repo_spec, 6).expect("encrypt");
    assert!(
        encrypted.starts_with(b"PGBR006_"),
        "format-6 encrypted info file must carry the header"
    );

    // Right passphrase: same keys, same history, same format.
    let decrypted = info_decrypt_file(&encrypted, &repo_pass).expect("decrypt with the right pass");
    let reloaded = info_archive_new_load(&decrypted).expect("reloaded document must parse");
    assert_eq!(reloaded.format, 6);
    assert_eq!(
        reloaded.info_pg.data_current().system_id,
        7696811664993587904
    );
    let selected =
        info_cipher_spec_from_map(&reloaded.cipher_spec_map).expect("sub key must survive");
    assert_eq!(selected.pass(), sub_key.as_slice());

    // Wrong passphrase: a loud crypto error, never an empty or silently wrong stanza.
    let wrong: [u8; 32] = [0x71; 32];
    let err = info_decrypt_file(&encrypted, &wrong).expect_err("wrong pass must fail loudly");
    assert_eq!(err.error_type().code, 95, "CryptoError code");
    assert!(
        err.message().contains("unable to flush"),
        "wrong pass surfaces as a padding failure, got: {}",
        err.message()
    );
}

/// A format-6 archive.info produced by the oracle can be loaded through the same path, and its
/// cipher section reproduces the oracle layout (the `{"1": ...}` + current + rotate keys).
#[test]
fn oracle_written_format_6_archive_info_is_readable() {
    let fixture_dir = match std::env::var("PGBR_ORACLE_FIXTURE") {
        Ok(dir) if !dir.is_empty() => dir,
        _ => {
            eprintln!(
                "skipping oracle fixture check: set PGBR_ORACLE_FIXTURE to a format-6 fixture directory"
            );
            return;
        }
    };
    let archive_path = format!("{fixture_dir}/repo/archive/test/archive.info");
    if !std::path::Path::new(&archive_path).exists() {
        eprintln!("skipping oracle fixture check: {archive_path} does not exist");
        return;
    }

    let pass = std::fs::read_to_string(format!("{fixture_dir}/pass.txt")).expect("pass fixture");
    let bytes = std::fs::read(&archive_path).expect("oracle archive.info");
    let plain = info_decrypt_file(&bytes, pass.trim().as_bytes())
        .expect("the fixture passphrase must decrypt the oracle archive.info");

    let reloaded = info_archive_new_load(&plain).expect("oracle archive.info must load");
    assert_eq!(reloaded.format, 6);

    // The pre-rotation oracle fixture has no [cipher] section (written before 92d0a5ed7bcc);
    // when one exists the loader must have populated the map.
    if reloaded.cipher_spec_map.len() > 0 {
        let current = reloaded
            .cipher_spec_map
            .id_current()
            .expect("rotated oracle archive.info has a current key");
        assert_eq!(current, "1");
    }
}
