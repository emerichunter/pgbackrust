//! Parity tests for the crypto crate.
//!
//! Two oracles, both external to this crate:
//!
//! 1. Upstream's own constants: the StringIds in `common.h:22-42`, the zero-length hashes in
//!    `hash.h:29-33`, and the xxHash expectations in `cryptoTest.c:496-500`.
//! 2. The real `openssl` CLI. The cipherBlock format is OpenSSL's `enc` format, so identical
//!    bytes for a fixed salt, passphrase and digest is the strongest statement we can make about
//!    write compatibility. Tests that need it skip cleanly when `openssl` is absent.

use std::io::Write as _;
use std::process::{Command, Stdio};

use crate_crypto::cipher_block::{
    CIPHER_BLOCK_MAGIC, CIPHER_BLOCK_SIZE, CipherBlock, CipherBlockHeader, CipherMode,
    decrypt_one_shot, decrypt_one_shot_raw, encrypt_one_shot, encrypt_one_shot_with_salt,
};
use crate_crypto::common::crypto_random_bytes;
use crate_crypto::evp::evp_bytes_to_key;
use crate_crypto::hash::{
    CryptoHash, HASH_TYPE_MD5, HASH_TYPE_MD5_SIZE, HASH_TYPE_SHA1, HASH_TYPE_SHA1_SIZE,
    HASH_TYPE_SHA256, HASH_TYPE_SHA256_SIZE, hash_one, hmac_one,
};
use crate_crypto::spec::{
    CIPHER_BLOCK_FILTER_TYPE, CIPHER_MODE_DECRYPT, CIPHER_MODE_ENCRYPT, CIPHER_TYPE_AES_256_CBC,
    CIPHER_TYPE_NONE, CRYPTO_HASH_FILTER_TYPE, CipherSpec,
};
use crate_crypto::xxhash::{XX_HASH_FILTER_TYPE, xx_hash_one};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether the openssl CLI is available.
fn have_openssl() -> bool {
    Command::new("openssl")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Encrypt with openssl at a fixed salt, returning the ciphertext without any header.
///
/// `openssl enc` with `-S` omits the `Salted__` header, which is exactly the payload we want to
/// compare against after stripping our own header.
fn openssl_encrypt(digest: &str, salt: &str, pass: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args([
            "enc",
            "-aes-256-cbc",
            "-md",
            digest,
            "-S",
            salt,
            "-pass",
            &format!("pass:{pass}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    child.stdin.as_mut()?.write_all(data).ok()?;
    let output = child.wait_with_output().ok()?;

    if !output.status.success() {
        return None;
    }

    Some(output.stdout)
}

/// Decrypt with openssl, letting it read the `Salted__` header from the input.
fn openssl_decrypt(digest: &str, pass: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args([
            "enc",
            "-d",
            "-aes-256-cbc",
            "-md",
            digest,
            "-pass",
            &format!("pass:{pass}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    child.stdin.as_mut()?.write_all(data).ok()?;
    let output = child.wait_with_output().ok()?;

    if !output.status.success() {
        return None;
    }

    Some(output.stdout)
}

// ---------------------------------------------------------------------------
// StringIds (upstream common.h:22-42)
// ---------------------------------------------------------------------------

#[test]
fn string_ids_match_upstream_header() {
    // Values computed with upstream's own build helper (build/lib/common/string_id.py) and
    // cross-checked against the literals in the C headers.
    assert_eq!(CIPHER_TYPE_NONE, 0x2b9ee0);
    assert_eq!(CIPHER_TYPE_AES_256_CBC, 0xc43dfbbcdcca10);
    assert_eq!(CIPHER_MODE_ENCRYPT, 0x521990dc50);
    assert_eq!(CIPHER_MODE_DECRYPT, 0x521990ca40);
    assert_eq!(HASH_TYPE_MD5, 0x748d0);
    assert_eq!(HASH_TYPE_SHA1, 0x7412131);
    assert_eq!(HASH_TYPE_SHA256, 0x3dde05130);
    assert_eq!(CIPHER_BLOCK_FILTER_TYPE, 0x16c16e45441230);
    assert_eq!(CRYPTO_HASH_FILTER_TYPE, 0x44c280);
    assert_eq!(XX_HASH_FILTER_TYPE, 0x1130a3180);
}

// ---------------------------------------------------------------------------
// Hashes
// ---------------------------------------------------------------------------

#[test]
fn hash_known_answers() {
    // Upstream cryptoTest.c:470 — sha1("12345").
    assert_eq!(
        hex(&hash_one(HASH_TYPE_SHA1, b"12345").unwrap()),
        "8cb2237d0679ca88db6464eac60da96345513964"
    );

    // Zero-length hashes from hash.h:29-33.
    assert_eq!(
        hex(&hash_one(HASH_TYPE_SHA1, b"").unwrap()),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        hex(&hash_one(HASH_TYPE_MD5, b"").unwrap()),
        "d41d8cd98f00b204e9800998ecf8427e"
    );
    assert_eq!(
        hex(&hash_one(HASH_TYPE_SHA256, b"").unwrap()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // Digest sizes.
    assert_eq!(HASH_TYPE_MD5_SIZE, 16);
    assert_eq!(HASH_TYPE_SHA1_SIZE, 20);
    assert_eq!(HASH_TYPE_SHA256_SIZE, 32);
}

#[test]
fn hash_streaming_matches_one_shot() {
    let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();

    for hash_type in [HASH_TYPE_MD5, HASH_TYPE_SHA1, HASH_TYPE_SHA256] {
        let one_shot = hash_one(hash_type, &data).unwrap();

        let mut stream = CryptoHash::new(hash_type).unwrap();
        for chunk in data.chunks(7) {
            stream.update(chunk);
        }
        assert_eq!(stream.final_hash(), one_shot, "type {hash_type:#x}");
    }
}

#[test]
fn hash_unknown_type_is_an_error() {
    assert!(hash_one(0x123456, b"x").is_err());
    assert!(CryptoHash::new(0x123456).is_err());
}

#[test]
fn hmac_matches_openssl() {
    if !have_openssl() {
        eprintln!("skipping hmac check: openssl not available");
        return;
    }

    let key = b"key material";
    let data = b"the quick brown fox";

    let ours = hex(&hmac_one(HASH_TYPE_SHA256, key, data).unwrap());

    let expected = Command::new("openssl")
        .args(["dgst", "-sha256", "-hmac", "key material"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(data)?;
            child.wait_with_output()
        })
        .expect("openssl dgst");

    let expected = String::from_utf8(expected.stdout).unwrap();
    // `openssl dgst` prints "HMAC-SHA2-256(stdin)= <hex>".
    let expected_hex = expected.split("= ").nth(1).unwrap_or("").trim().to_string();
    assert_eq!(ours, expected_hex, "hmac mismatch");
}

// ---------------------------------------------------------------------------
// xxHash (upstream cryptoTest.c:496-500)
// ---------------------------------------------------------------------------

#[test]
fn xxhash_matches_upstream_vectors() {
    assert_eq!(
        hex(xx_hash_one(16, b"12345\n").bytes()),
        "1a3e11127b8856b804f0f99dc9fa4b56"
    );
    assert_eq!(hex(xx_hash_one(5, b"12345\n").bytes()), "1a3e11127b");
    assert_eq!(hex(xx_hash_one(5, b"").bytes()), "99aa06d301");
}

// ---------------------------------------------------------------------------
// EVP_BytesToKey and cipherBlock against openssl
// ---------------------------------------------------------------------------

/// The single most important test in the crate: the same passphrase, salt and digest must
/// produce the same ciphertext as openssl, for every digest and a range of lengths that exercises
/// no padding, exact-block and multi-block inputs.
#[test]
fn ciphertext_matches_openssl_for_every_length() {
    if !have_openssl() {
        eprintln!("skipping ciphertext comparison: openssl not available");
        return;
    }

    let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let salt_hex = "0001020304050607";

    for (digest, digest_name) in [(HASH_TYPE_SHA1, "sha1"), (HASH_TYPE_SHA256, "sha256")] {
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 1000, 100_000] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();

            let ours = encrypt_one_shot_with_salt(
                b"test",
                digest,
                CipherBlockHeader::Magic,
                salt,
                &plaintext,
            )
            .unwrap();

            // Strip our header, keep the ciphertext.
            let ours_ciphertext = &ours[16..];

            let theirs = openssl_encrypt(digest_name, salt_hex, "test", &plaintext)
                .expect("openssl encrypt");

            assert_eq!(
                hex(ours_ciphertext),
                hex(&theirs),
                "digest {digest_name}, length {len}"
            );

            // And the header we write is the one openssl reads.
            assert_eq!(&ours[..8], &CIPHER_BLOCK_MAGIC);
            assert_eq!(&ours[8..16], &salt);
        }
    }
}

/// openssl must be able to decrypt what we produce, header included.
#[test]
fn openssl_decrypts_our_output() {
    if !have_openssl() {
        eprintln!("skipping openssl decrypt: openssl not available");
        return;
    }

    let plaintext = b"pgbackrest compatibility";

    for (digest, digest_name) in [(HASH_TYPE_SHA1, "sha1"), (HASH_TYPE_SHA256, "sha256")] {
        let ours = crate_crypto::encrypt_one_shot(
            b"correct horse",
            digest,
            CipherBlockHeader::Magic,
            plaintext,
        )
        .unwrap();

        let theirs = openssl_decrypt(digest_name, "correct horse", &ours).expect("openssl decrypt");

        assert_eq!(theirs, plaintext, "digest {digest_name}");
    }
}

/// And we must decrypt what openssl produces (the read direction).
#[test]
fn we_decrypt_openssl_output() {
    if !have_openssl() {
        eprintln!("skipping openssl encrypt: openssl not available");
        return;
    }

    let plaintext = b"restore path";

    for (digest, digest_name) in [(HASH_TYPE_SHA1, "sha1"), (HASH_TYPE_SHA256, "sha256")] {
        let salt = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let ciphertext =
            openssl_encrypt(digest_name, "1122334455667788", "secret", plaintext).unwrap();

        let mut input = CIPHER_BLOCK_MAGIC.to_vec();
        input.extend_from_slice(&salt);
        input.extend_from_slice(&ciphertext);

        let plain = decrypt_one_shot(b"secret", digest, &input).unwrap();
        assert_eq!(plain, plaintext, "digest {digest_name}");
    }
}

/// Streaming in arbitrary chunks must equal the one-shot result, byte for byte.
#[test]
fn streaming_matches_one_shot() {
    let plaintext: Vec<u8> = (0..5000u32).map(|i| (i % 253) as u8).collect();
    let salt = [9u8; 8];

    let one_shot = encrypt_one_shot_with_salt(
        b"pass",
        HASH_TYPE_SHA1,
        CipherBlockHeader::Magic,
        salt,
        &plaintext,
    )
    .unwrap();

    for chunk_size in [1usize, 7, 16, 17, 4096] {
        let mut cipher = CipherBlock::with_salt(
            CipherMode::Encrypt,
            b"pass",
            HASH_TYPE_SHA1,
            CipherBlockHeader::Magic,
            salt,
        );
        let mut out = Vec::new();

        for chunk in plaintext.chunks(chunk_size) {
            cipher.process(chunk, &mut out).unwrap();
            // The header is written exactly once.
            if out.len() >= 16 {
                assert_eq!(&out[..16], &one_shot[..16]);
            }
        }
        cipher.finish(&mut out).unwrap();

        assert_eq!(hex(&out), hex(&one_shot), "chunk size {chunk_size}");
    }
}

/// Round-trip through our own encrypt/decrypt for every length around a block boundary.
#[test]
fn round_trip_all_lengths() {
    let salt = [0x42u8; 8];

    for len in [0usize, 1, 15, 16, 17, 32, 33, 999, 4096] {
        let plaintext: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();

        let ciphertext = encrypt_one_shot_with_salt(
            b"passphrase",
            HASH_TYPE_SHA256,
            CipherBlockHeader::Magic,
            salt,
            &plaintext,
        )
        .unwrap();

        let plain = decrypt_one_shot(b"passphrase", HASH_TYPE_SHA256, &ciphertext).unwrap();
        assert_eq!(plain, plaintext, "length {len}");
    }
}

/// A WAL-segment-sized payload must decrypt in one pass, byte for byte. This guards the decryption
/// loop against the quadratic `Vec::drain(..16)` front removal: a 1 MiB payload would take on the
/// order of seconds with the old loop and is effectively instant with the batched one.
#[test]
fn large_raw_payload_round_trips() {
    let salt = [0x24u8; 8];
    let plaintext: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();

    let ciphertext = encrypt_one_shot_with_salt(
        b"wal-pass",
        HASH_TYPE_SHA1,
        CipherBlockHeader::None,
        salt,
        &plaintext,
    )
    .unwrap();

    let plain = decrypt_one_shot_raw(b"wal-pass", HASH_TYPE_SHA1, &ciphertext).unwrap();
    assert_eq!(plain, plaintext);
}

/// `header: none` omits the magic but keeps the salt.
#[test]
fn header_none_omits_magic() {
    let salt = [7u8; 8];

    let with_magic = encrypt_one_shot_with_salt(
        b"p",
        HASH_TYPE_SHA1,
        CipherBlockHeader::Magic,
        salt,
        b"data",
    )
    .unwrap();
    let without =
        encrypt_one_shot_with_salt(b"p", HASH_TYPE_SHA1, CipherBlockHeader::None, salt, b"data")
            .unwrap();

    assert_eq!(&with_magic[..8], &CIPHER_BLOCK_MAGIC);
    assert_eq!(&without[..8], &salt);
    assert_eq!(&with_magic[16..], &without[8..]);
    assert_eq!(with_magic.len() - without.len(), 8);
}

/// Decrypting with the wrong passphrase fails rather than returning garbage.
#[test]
fn wrong_passphrase_fails() {
    let ciphertext = encrypt_one_shot(
        b"right",
        HASH_TYPE_SHA1,
        CipherBlockHeader::Magic,
        b"secret data",
    )
    .unwrap();

    assert!(decrypt_one_shot(b"wrong", HASH_TYPE_SHA1, &ciphertext).is_err());
}

/// Malformed input is an error, never a panic.
#[test]
fn malformed_input_errors() {
    // Not an encrypted stream.
    let mut bad_magic = b"NotSalted".to_vec();
    bad_magic.extend_from_slice(&[0u8; 32]);
    assert!(decrypt_one_shot(b"p", HASH_TYPE_SHA1, &bad_magic).is_err());

    // Header only, no payload block.
    let mut header_only = CIPHER_BLOCK_MAGIC.to_vec();
    header_only.extend_from_slice(&[1u8; 8]);
    assert!(decrypt_one_shot(b"p", HASH_TYPE_SHA1, &header_only).is_err());

    // Truncated header.
    assert!(decrypt_one_shot(b"p", HASH_TYPE_SHA1, &CIPHER_BLOCK_MAGIC[..4]).is_err());

    // Empty input.
    assert!(decrypt_one_shot(b"p", HASH_TYPE_SHA1, &[]).is_err());

    // Truncated ciphertext (not a whole block).
    let ciphertext = encrypt_one_shot(
        b"p",
        HASH_TYPE_SHA1,
        CipherBlockHeader::Magic,
        b"0123456789abcdef",
    )
    .unwrap();
    assert!(decrypt_one_shot(b"p", HASH_TYPE_SHA1, &ciphertext[..ciphertext.len() - 1]).is_err());

    // Corrupting the ciphertext block before the final block flips the final plaintext block's
    // last byte from 0x10 (full PKCS#7 padding) to 0x00, which is always invalid.
    let mut corrupted = ciphertext.clone();
    let previous_block_last = corrupted.len() - 1 - CIPHER_BLOCK_SIZE;
    corrupted[previous_block_last] ^= 0x10;
    assert!(decrypt_one_shot(b"p", HASH_TYPE_SHA1, &corrupted).is_err());
}

/// The salt is random per encryption and never all zeros in practice.
#[test]
fn salt_is_random() {
    let a = encrypt_one_shot(b"p", HASH_TYPE_SHA1, CipherBlockHeader::Magic, b"same data").unwrap();
    let b = encrypt_one_shot(b"p", HASH_TYPE_SHA1, CipherBlockHeader::Magic, b"same data").unwrap();

    assert_ne!(&a[8..16], &b[8..16], "salt must differ between encryptions");

    let mut buf = [0u8; 32];
    crypto_random_bytes(&mut buf).unwrap();
    assert!(
        buf.iter().any(|b| *b != 0),
        "random source must not be dead"
    );
}

// ---------------------------------------------------------------------------
// Cipher spec pack round-trip
// ---------------------------------------------------------------------------

#[test]
fn cipher_spec_pack_round_trip() {
    let spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, b"passphrase").unwrap();
    let bytes = spec.to_bytes().unwrap();

    // strid type (id 1), strid digest (id 2), bin pass (id 3), terminator.
    assert_eq!(bytes[0] & 0xF0, 0xA0, "cipher type is a strid tag");
    assert_eq!(bytes[bytes.len() - 1], 0x00, "pack terminator");

    let parsed = CipherSpec::from_bytes(&bytes).unwrap();
    assert_eq!(parsed, spec);
}

#[test]
fn cipher_spec_none_round_trip() {
    let spec = CipherSpec::none();
    let bytes = spec.to_bytes().unwrap();
    let parsed = CipherSpec::from_bytes(&bytes).unwrap();

    assert_eq!(parsed.cipher_type(), CIPHER_TYPE_NONE);
    assert_eq!(parsed.digest(), 0);
    assert!(parsed.pass().is_empty());
}

// ---------------------------------------------------------------------------
// EVP_BytesToKey shape
// ---------------------------------------------------------------------------

/// 48 bytes of key material from SHA-1 needs three digest iterations; the IV must continue from
/// the digest that completed the key, starting at its first byte.
#[test]
fn evp_key_derivation_shape() {
    let salt = [0xABu8; 8];
    let (key, iv) = evp_bytes_to_key(HASH_TYPE_SHA1, b"pass", &salt).unwrap();

    // Recompute by hand: D1 and the first 12 bytes of D2 fill the 32-byte key, then the IV
    // continues through the rest of D2 and the start of D3.
    let d1 = hash_one(HASH_TYPE_SHA1, b"pass\xAB\xAB\xAB\xAB\xAB\xAB\xAB\xAB").unwrap();
    assert_eq!(&key[..20], &d1[..]);

    let mut input = d1.clone();
    input.extend_from_slice(b"pass\xAB\xAB\xAB\xAB\xAB\xAB\xAB\xAB");
    let d2 = hash_one(HASH_TYPE_SHA1, &input).unwrap();
    assert_eq!(&key[20..32], &d2[..12]);

    let mut input = d2.clone();
    input.extend_from_slice(b"pass\xAB\xAB\xAB\xAB\xAB\xAB\xAB\xAB");
    let d3 = hash_one(HASH_TYPE_SHA1, &input).unwrap();

    // IV = D2[12..20] || D3[0..8]
    assert_eq!(&iv[..8], &d2[12..20]);
    assert_eq!(&iv[8..16], &d3[..8]);
}
