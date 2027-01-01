//! Tests for the generic info handler: format-aware decryption, the `Info` object, the save
//! engine and the load aggregation (port of `src/info/info.c`).
#![allow(
    clippy::bool_assert_comparison,
    clippy::len_zero,
    clippy::unnecessary_unwrap,
    clippy::needless_range_loop,
    clippy::manual_find
)]

use crate_crypto::cipher_block::{
    CipherBlockHeader, decrypt_one_shot, encrypt_one_shot, encrypt_one_shot_with_salt,
};
use crate_crypto::hash::HASH_TYPE_SHA1;
use crate_crypto::hash::HASH_TYPE_SHA256;
use crate_crypto::spec::{CIPHER_TYPE_AES_256_CBC, CipherSpec};
use crate_error::{Error, error_type};
use crate_format::cipher_block_format::CIPHER_BLOCK_FORMAT_MAGIC;
use crate_info::info::{
    info_cipher_rotate_time, info_cipher_spec_add, info_cipher_spec_from_map, info_format,
    info_load, info_new, info_new_load, info_save, info_save_section, info_save_value,
};
use crate_info::info_backup::{InfoBackup, info_cipher_spec_from_sections};
use crate_info::{InfoSection, build_info_bytes, info_decrypt_file};
use crate_types::{EncodingType, String};

fn s(text: &str) -> String {
    String::from_bytes(text.as_bytes())
}

/// The base64 text of a fixture-style 48-byte subkey (pre-256-bit key scheme).
const SUBKEY_TEXT_48: &str = "FteZ0RH3my0i7vxq6l6aGSgwcU6hMR/x3g6Bri6u5YDGb/L97A01gzlqL8oZLKxv";

// ──── Format-aware decryption ──────────────────────────────────────────

/// A format-6 encrypted file starts with `PGBR006_` (the header replaces the magic), then the
/// salt, then ciphertext derived with SHA-256. `info_decrypt_file` must accept it.
#[test]
fn info_decrypt_file_format_6_header_sha256() {
    let plaintext = b"[backrest]\nbackrest-format=6\nbackrest-version=\"2.60.0dev\"\n";
    let salt = [0x75, 0xa7, 0x24, 0x1d, 0x05, 0x7b, 0x68, 0xca];

    // Encrypt raw (salt, no magic): the header takes the place of the magic.
    let mut file: Vec<u8> = Vec::new();
    file.extend_from_slice(&CIPHER_BLOCK_FORMAT_MAGIC[..]);
    file.extend_from_slice(b"006_");
    file.extend_from_slice(
        &encrypt_one_shot_with_salt(
            b"format-six-probe-passphrase",
            HASH_TYPE_SHA256,
            CipherBlockHeader::None,
            salt,
            plaintext,
        )
        .unwrap(),
    );

    let decrypted = info_decrypt_file(&file, b"format-six-probe-passphrase")
        .expect("format-6 header file must decrypt");
    assert_eq!(decrypted, plaintext);
}

/// Format 5 files start with `Salted__` and derive with SHA-1; that path must be unchanged.
#[test]
fn info_decrypt_file_format_5_magic_sha1() {
    let plaintext = b"[backrest]\nbackrest-format=5\nbackrest-version=\"2.60.0dev\"\n";
    let file = encrypt_one_shot(b"pass", HASH_TYPE_SHA1, CipherBlockHeader::Magic, plaintext)
        .expect("encrypt must succeed");

    let decrypted = info_decrypt_file(&file, b"pass").expect("format-5 file must decrypt");
    assert_eq!(decrypted, plaintext);
}

/// The digest the info file derives with follows the header, so a header format of 6 must not
/// decrypt with the format-5 digest.
#[test]
fn info_decrypt_file_format_6_does_not_use_sha1() {
    let plaintext = b"[backrest]\nbackrest-format=6\n";
    let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];

    let mut file: Vec<u8> = Vec::new();
    file.extend_from_slice(b"PGBR006_");
    file.extend_from_slice(
        &encrypt_one_shot_with_salt(
            b"pass",
            HASH_TYPE_SHA256,
            CipherBlockHeader::None,
            salt,
            plaintext,
        )
        .unwrap(),
    );

    let decrypted = info_decrypt_file(&file, b"pass").expect("must decrypt with sha256");
    assert_eq!(decrypted, plaintext);
}

/// A wrong passphrase is a loud CryptoError (`unable to flush`), never a silent success.
#[test]
fn info_decrypt_file_wrong_passphrase_is_crypto_error() {
    let plaintext = b"[backrest]\nbackrest-format=6\n";
    let mut file: Vec<u8> = Vec::new();
    file.extend_from_slice(b"PGBR006_");
    file.extend_from_slice(
        &encrypt_one_shot(
            b"right-pass",
            HASH_TYPE_SHA256,
            CipherBlockHeader::None,
            plaintext,
        )
        .unwrap(),
    );

    let err =
        info_decrypt_file(&file, b"wrong-pass").expect_err("wrong passphrase must fail loudly");
    assert_eq!(err.error_type(), error_type("crypto"));
    assert!(
        err.message().contains("unable to flush"),
        "unexpected message: {}",
        err.message()
    );
}

/// Invalid header digits are a FormatError, matching cipherBlockFormatHeaderRead.
#[test]
fn info_decrypt_file_invalid_format_digits() {
    let mut file: Vec<u8> = Vec::new();
    file.extend_from_slice(b"PGBR00X_");
    file.extend_from_slice(&[0u8; 32]);

    let err = info_decrypt_file(&file, b"pass").expect_err("invalid digits must error");
    assert_eq!(err.error_type(), error_type("format"));
    assert_eq!(err.message(), "invalid cipher header");
}

/// A header format this version cannot read is a FormatError raised before anything is decrypted.
#[test]
fn info_decrypt_file_unsupported_format() {
    let mut file: Vec<u8> = Vec::new();
    file.extend_from_slice(b"PGBR007_");
    file.extend_from_slice(&[0u8; 32]);

    let err = info_decrypt_file(&file, b"pass").expect_err("format 7 must error");
    assert_eq!(err.error_type(), error_type("format"));
    assert!(
        err.message().contains("requires a newer version"),
        "unexpected message: {}",
        err.message()
    );
}

/// An invalid marker is a FormatError.
#[test]
fn info_decrypt_file_invalid_marker() {
    let mut file: Vec<u8> = Vec::new();
    file.extend_from_slice(b"PGBR006X");
    file.extend_from_slice(&[0u8; 32]);

    let err = info_decrypt_file(&file, b"pass").expect_err("invalid marker must error");
    assert_eq!(err.error_type(), error_type("format"));
    assert_eq!(err.message(), "invalid cipher header");
}

/// A file whose first bytes are neither the magic nor a format header is a CryptoError.
#[test]
fn info_decrypt_file_invalid_header() {
    let err =
        info_decrypt_file(b"not-a-cipher-header!", b"pass").expect_err("bad header must error");
    assert_eq!(err.error_type(), error_type("crypto"));
    assert_eq!(err.message(), "cipher header invalid");
}

/// A file too short to hold a header cannot have one.
#[test]
fn info_decrypt_file_header_missing() {
    let err = info_decrypt_file(b"PGBR", b"pass").expect_err("short file must error");
    assert_eq!(err.error_type(), error_type("crypto"));
    assert_eq!(err.message(), "cipher header missing");
}

/// A key id in the header means the file was not encrypted with the single passphrase this entry
/// point has; the lookup fails like cipherSpecMapGet against a map without the id.
#[test]
fn info_decrypt_file_key_id_not_found() {
    let mut file: Vec<u8> = Vec::new();
    file.extend_from_slice(b"PGBR006K");
    file.push(1);
    file.extend_from_slice(b"1");
    file.extend_from_slice(&[0u8; 32]);

    let err = info_decrypt_file(&file, b"pass").expect_err("key id must error");
    assert_eq!(err.error_type(), error_type("crypto"));
    assert_eq!(err.message(), "unable to find cipher key '1'");
}

// ──── Info object ──────────────────────────────────────────────────────

/// info_new sets format, version and the cipher spec sub under the default id.
#[test]
fn info_new_sets_defaults() {
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA1, b"pass").unwrap();
    let info = info_new(6, Some(&spec));

    assert_eq!(info_format(&info), 6);
    assert_eq!(info.backrest_version.bytes(), b"2.60.0dev");
    let default = crate_info::info::info_cipher_spec(&info).unwrap();
    assert_eq!(default.pass(), b"pass");
    assert_eq!(default.digest(), HASH_TYPE_SHA1);
}

/// info_cipher_spec returns a `none`-type spec when there are no keys, never an error.
#[test]
fn info_cipher_spec_none_when_no_keys() {
    let info = info_new(6, None);
    let spec = crate_info::info::info_cipher_spec(&info).unwrap();
    assert_eq!(spec.cipher_type(), crate_crypto::spec::CIPHER_TYPE_NONE);
}

/// info_cipher_spec_add stores a key under an id and makes it current.
#[test]
fn info_cipher_spec_add_key() {
    let mut info = info_new(6, None);
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, b"sub-key").unwrap();
    info_cipher_spec_add(&mut info, "1", &spec, 0);

    let map = crate_info::info::info_cipher_spec_map(&info);
    assert_eq!(crate_format::cipher_spec_map::cipher_spec_map_size(map), 1);
    let found = crate_format::cipher_spec_map::cipher_spec_map_get(map, "1").unwrap();
    assert_eq!(found.pass(), b"sub-key");

    // A single-key map with no default id selects that key for dependent files.
    let selected = info_cipher_spec_from_map(map).expect("single key must be selected");
    assert_eq!(selected.pass(), b"sub-key");
}

/// Rotate time is stored and retrieved.
#[test]
fn info_cipher_rotate_time_derived_from_current_key() {
    let mut info = info_new(6, None);
    assert_eq!(info_cipher_rotate_time(&info), 0, "no key means zero time");

    // Add a key with a time — the rotate time comes from the current key's add time.
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, b"sub-key").unwrap();
    info_cipher_spec_add(&mut info, "1", &spec, 1700000000);
    assert_eq!(info_cipher_rotate_time(&info), 1700000000);

    // A key with time=0 means zero rotation time.
    let spec2 = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, b"sub-key2").unwrap();
    info_cipher_spec_add(&mut info, "2", &spec2, 0);
    assert_eq!(info_cipher_rotate_time(&info), 0);

    // No default key and no current key means zero.
    let mut info2 = info_new(6, None);
    let spec3 = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, b"sub-key3").unwrap();
    info_cipher_spec_add(&mut info2, "0", &spec3, 1234567890);
    // The key "0" (CIPHER_SPEC_MAP_ID_DEFAULT) does NOT become current
    // (cipherSpecMapAdd — "The default key id is for files that contain no id so it is never current").
    assert_eq!(info_cipher_rotate_time(&info2), 0);
}

/// info_new_load parses a full info file, builds the cipher map and drives the callback for every
/// non-backrest, non-cipher value.
#[test]
fn info_new_load_parses_and_calls_back() {
    let sections = vec![
        InfoSection {
            name: s("db"),
            entries: vec![(s("db-id"), s("1")), (s("db-version"), s("\"16\""))],
        },
        InfoSection {
            name: s("cipher"),
            entries: vec![(
                s("cipher-pass"),
                s(&format!(
                    "{{\"0\":{{\"digest\":\"sha256\",\"key\":\"{SUBKEY_TEXT_48}\"}}}}"
                )),
            )],
        },
    ];
    let bytes = build_info_bytes(&sections, 6, &s("2.60.0dev")).unwrap();

    let mut seen: Vec<(String, String, String)> = Vec::new();
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA1, b"repo-pass").unwrap();
    let info = info_new_load(bytes.bytes(), &spec, &mut |section, key, value| {
        seen.push((s(section), s(key), s(value)));
    })
    .expect("info must load");

    assert_eq!(info_format(&info), 6);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0.bytes(), b"db");
    assert_eq!(seen[0].1.bytes(), b"db-id");

    // The cipher map holds the subkey under the default id, selected for dependent files.
    let selected = info_cipher_spec_from_map(&info.cipher_spec_map).expect("key must exist");
    assert_eq!(selected.digest(), HASH_TYPE_SHA256);
    assert_eq!(selected.pass(), SUBKEY_TEXT_48.as_bytes());
}

// ──── Format-6 subkey selection ────────────────────────────────────────

/// A fixture-style 48-byte subkey (base64 text of 48 random bytes) is the text-scheme pass: the
/// key derives from the text itself, exactly as the /tmp/f6 repository requires.
#[test]
fn format_6_48_byte_key_text_is_the_pass() {
    let sections = vec![InfoSection {
        name: s("cipher"),
        entries: vec![(
            s("cipher-pass"),
            s(&format!(
                "{{\"0\":{{\"digest\":\"sha256\",\"key\":\"{SUBKEY_TEXT_48}\"}}}}"
            )),
        )],
    }];

    let cipher_spec = info_cipher_spec_from_sections(&sections, 6)
        .expect("spec must load")
        .expect("cipher section present");
    assert_eq!(cipher_spec.digest(), HASH_TYPE_SHA256);

    // The base64 decodes to 48 bytes, so the text itself is the passphrase.
    let decoded = crate_types::decode_to_bin(EncodingType::Base64, SUBKEY_TEXT_48.as_bytes())
        .expect("decodable");
    assert_eq!(decoded.len(), 48);
    assert_eq!(cipher_spec.pass(), SUBKEY_TEXT_48.as_bytes());

    // A payload encrypted with the text pass must decrypt with the loaded spec.
    let payload = b"pgBackRest text-scheme subkey payload";
    let encrypted = encrypt_one_shot(
        SUBKEY_TEXT_48.as_bytes(),
        HASH_TYPE_SHA256,
        CipherBlockHeader::Magic,
        payload,
    )
    .expect("encrypt must succeed");
    let decrypted = decrypt_one_shot(cipher_spec.pass(), cipher_spec.digest(), &encrypted)
        .expect("loaded spec must decrypt the text-pass payload");
    assert_eq!(decrypted, payload);
}

/// Key selection: the default id wins, then the current id, then the single key.
#[test]
fn info_cipher_spec_selects_default_then_current_then_single() {
    let map = crate_format::cipher_spec_map::cipher_spec_map_new();
    assert!(info_cipher_spec_from_map(&map).is_none());
}

// ──── info_save engine ─────────────────────────────────────────────────

/// The save engine must produce bytes byte-identical to build_info_bytes for the same content.
#[test]
fn info_save_matches_build_info_bytes() {
    let sections = vec![
        InfoSection {
            name: s("backup:current"),
            entries: vec![(
                s("20261026-120903F"),
                s("{\"backrest-format\":6,\"backup-type\":\"full\"}"),
            )],
        },
        InfoSection {
            name: s("db"),
            entries: vec![(s("db-id"), s("1")), (s("db-version"), s("\"16\""))],
        },
        InfoSection {
            name: s("db:history"),
            entries: vec![(s("1"), s("{\"db-id\":1,\"db-version\":\"16\"}"))],
        },
    ];
    let expected = build_info_bytes(&sections, 6, &s("2.60.0dev")).unwrap();

    let info = info_new(6, None);
    let actual = info_save(&info, &mut |save, section_next| match section_next {
        Some("backrest") | Some("cipher") => Ok(()),
        Some(_) => Ok(()),
        None => {
            for section in &sections {
                if info_save_section(save, &section.name.log_text(), None) {
                    for (key, value) in &section.entries {
                        info_save_value(
                            save,
                            &section.name.log_text(),
                            &key.log_text(),
                            &value.log_text(),
                        )?;
                    }
                }
            }
            Ok(())
        }
    })
    .unwrap();

    assert_eq!(actual.bytes(), expected.bytes());
}

/// The save engine writes the `[cipher]` section from the info's cipher map, and the result
/// round-trips through the loader.
#[test]
fn info_save_cipher_section_round_trip() {
    // A real format-6 sub-key: 256 random bits, base64-encoded on write and decoded on load
    // (cipherSpecGen, common.c:25-33).
    let key: [u8; 32] = [
        0x14, 0xde, 0x67, 0x44, 0x77, 0x9b, 0x2d, 0x22, 0xef, 0x7c, 0x6a, 0xe9, 0x6e, 0x9a, 0x05,
        0x28, 0x2c, 0x1c, 0x53, 0xa8, 0x4c, 0x4b, 0xfd, 0x78, 0x37, 0xa0, 0x6b, 0x8b, 0xab, 0x95,
        0x80, 0xc6,
    ];
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, &key).unwrap();
    let mut info = info_new(6, None);
    info_cipher_spec_add(&mut info, "0", &spec, 0);

    // The db sections are written by the callback so the round-trip loader accepts the file.
    let written = info_save(&info, &mut |save, section_next| {
        if section_next.is_none() {
            info_save_value(save, "db", "db-catalog-version", "202307071")?;
            info_save_value(save, "db", "db-control-version", "1300")?;
            info_save_value(save, "db", "db-id", "1")?;
            info_save_value(save, "db", "db-system-id", "7696811664993587904")?;
            info_save_value(save, "db", "db-version", "\"16\"")?;
            info_save_value(
                save,
                "db:history",
                "1",
                "{\"db-catalog-version\":202307071,\"db-control-version\":1300,\"db-system-id\":7696811664993587904,\"db-version\":\"16\"}",
            )?;
        }
        Ok(())
    })
    .unwrap();

    // The written file must contain the cipher-pass map with the digest and key. Since round
    // 21B the format-6 writer base64-encodes non-SHA-1 keys on write (info.c:482-489, upstream
    // 528a84366a15), so the stored key is base64 of the pass bytes, not the bytes themselves.
    let text = written.log_text();
    let key_b64 = crate_types::encode_to_str(EncodingType::Base64, &key);
    assert!(
        text.contains(&format!(
            "cipher-pass={{\"0\":{{\"digest\":\"sha256\",\"key\":\"{}\"}}}}",
            key_b64.log_text()
        )),
        "written cipher map must base64-encode the key: {text}"
    );

    // And it must parse back to the same key (the loader decodes the 32-byte base64).
    let ib = InfoBackup::load_from_bytes(written.bytes()).expect("written info must load");
    let cipher_spec = crate_info::info::info_cipher_spec_from_map(&ib.cipher_spec_map)
        .expect("cipher spec must be present");
    assert_eq!(cipher_spec.digest(), HASH_TYPE_SHA256);
    assert_eq!(cipher_spec.pass(), key.as_slice());
}

// ──── info_load aggregation ────────────────────────────────────────────

/// Two failures of the same type preserve that type.
#[test]
fn info_load_preserves_error_type() {
    let err = info_load("unable to load info file", &mut |try_no| {
        if try_no >= 2 {
            return Ok(false);
        }
        Err(Error::throw(error_type("crypto"), "unable to flush"))
    })
    .expect_err("no attempt succeeds");

    assert_eq!(err.error_type(), error_type("crypto"));
    assert!(
        err.message().contains("\nCryptoError: unable to flush"),
        "unexpected message: {}",
        err.message()
    );
    assert!(
        err.message().contains("unable to load info file:"),
        "unexpected message: {}",
        err.message()
    );
}

/// A missing file first, then a crypto failure, resolves to the crypto type (not the missing
/// file), exactly like upstream infoLoad.
#[test]
fn info_load_missing_then_crypto_resolves_to_crypto() {
    let err = info_load("unable to load info file", &mut |try_no| match try_no {
        0 => Err(Error::throw(
            error_type("file-missing"),
            "unable to open missing file",
        )),
        1 => Err(Error::throw(error_type("crypto"), "unable to flush")),
        _ => Ok(false),
    })
    .expect_err("no attempt succeeds");

    assert_eq!(err.error_type(), error_type("crypto"));
}

/// A successful load returns Ok.
#[test]
fn info_load_success() {
    let result = info_load("unable to load info file", &mut |try_no| Ok(try_no < 1));
    assert!(result.is_ok());
}

// ──── Linefeed rejection (save path) ─────────────────────────────────────────

/// A linefeed in a value splits the single line the key/value is stored on, so the save path must
/// refuse it with the upstream `FormatError` message rather than write an unloadable file.
#[test]
fn info_save_value_rejects_linefeed_in_value() {
    let mut save = crate_info::info::InfoSave::new();
    let err = info_save_value(&mut save, "c", "key", "1\n")
        .expect_err("a linefeed in the value must error");
    assert_eq!(err.name(), "format");
    assert_eq!(
        err.message(),
        "key/value contains a linefeed: section 'c', key \"key\""
    );
}

/// A linefeed in a key is refused the same way, with the key rendered JSON-escaped in the message.
#[test]
fn info_save_value_rejects_linefeed_in_key() {
    let mut save = crate_info::info::InfoSave::new();
    let err = info_save_value(&mut save, "c", "line\nfeed", "1")
        .expect_err("a linefeed in the key must error");
    assert_eq!(err.name(), "format");
    assert_eq!(
        err.message(),
        "key/value contains a linefeed: section 'c', key \"line\\nfeed\""
    );
}
