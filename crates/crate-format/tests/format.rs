//! Tests for crate-format — port of `test/src/module/common/formatTest.c`.

use crate_crypto::{
    CIPHER_BLOCK_MAGIC, CIPHER_BLOCK_MAGIC_SIZE, CIPHER_TYPE_AES_256_CBC, CipherSpec,
    HASH_TYPE_SHA1, HASH_TYPE_SHA256,
};
use crate_error::error_type_by_name;
use crate_io::filter_group::FilterGroup;
use crate_io::io::io_buffer_size_set;
use crate_pack::{PackRead, PackWrite};
use crate_types::Buffer;

use crate_format::{
    CIPHER_BLOCK_FORMAT_FILTER_TYPE, CIPHER_BLOCK_FORMAT_HEADER_SIZE,
    CIPHER_BLOCK_FORMAT_MARKER_KEY, CIPHER_SPEC_MAP_ID_DEFAULT, PROJECT_NAME, PROJECT_VERSION,
    REPOSITORY_FORMAT_5, REPOSITORY_FORMAT_6, REPOSITORY_FORMAT_MAX, REPOSITORY_FORMAT_MIN,
    cipher_block_format_filter_group_read_add, cipher_block_format_filter_group_read_add_map,
    cipher_block_format_filter_group_write_add, cipher_block_format_header_read,
    cipher_block_format_result, cipher_spec_map_add, cipher_spec_map_add_time, cipher_spec_map_dup,
    cipher_spec_map_find, cipher_spec_map_get, cipher_spec_map_get_idx, cipher_spec_map_id_current,
    cipher_spec_map_new, cipher_spec_map_new_pack, cipher_spec_map_pack, cipher_spec_map_remove,
    cipher_spec_map_size, cipher_spec_map_time, cipher_spec_map_to_log, repo_format_digest,
    repo_format_validate,
};

const TEST_PASS: &[u8] = b"areallybadpassphrase";
const TEST_PLAINTEXT: &[u8] = b"plaintext";
const TEST_BUFFER_SIZE: usize = 256;

// --------------------------------------------------------------------------------------------------------------------------------
// repoFormatValidate()
// --------------------------------------------------------------------------------------------------------------------------------
#[test]
fn repo_format_validate_test() {
    // Format 4 is too old
    {
        let result = repo_format_validate(4);
        assert!(result.is_err());
        let e = result.err().unwrap();
        assert_eq!(
            e.error_type().code,
            error_type_by_name("format").unwrap().code
        );
        assert_eq!(
            e.message(),
            format!(
                "repository format 4 is no longer supported by {project}\n\
HINT: {project} {version} supports repository format {min} to {max}.",
                project = PROJECT_NAME,
                version = PROJECT_VERSION,
                min = REPOSITORY_FORMAT_MIN,
                max = REPOSITORY_FORMAT_MAX,
            ),
        );
    }

    // Format 7 is too new
    {
        let result = repo_format_validate(7);
        assert!(result.is_err());
        let e = result.err().unwrap();
        assert_eq!(
            e.message(),
            format!(
                "repository format 7 requires a newer version of {project}\n\
HINT: {project} {version} supports repository format {min} to {max}.",
                project = PROJECT_NAME,
                version = PROJECT_VERSION,
                min = REPOSITORY_FORMAT_MIN,
                max = REPOSITORY_FORMAT_MAX,
            ),
        );
    }

    assert!(repo_format_validate(REPOSITORY_FORMAT_5).is_ok());
    assert!(repo_format_validate(REPOSITORY_FORMAT_6).is_ok());
}

// --------------------------------------------------------------------------------------------------------------------------------
// repoFormatDigest()
// --------------------------------------------------------------------------------------------------------------------------------
#[test]
fn repo_format_digest_test() {
    assert_eq!(repo_format_digest(REPOSITORY_FORMAT_5), HASH_TYPE_SHA1);
    assert_eq!(repo_format_digest(REPOSITORY_FORMAT_6), HASH_TYPE_SHA256);
}

// --------------------------------------------------------------------------------------------------------------------------------
// cipherBlockFormatNew() sub-tests
// --------------------------------------------------------------------------------------------------------------------------------

#[test]
fn cipher_block_no_encryption_test() {
    let mut group = FilterGroup::new();
    cipher_block_format_filter_group_write_add(
        &mut group,
        &CipherSpec::none(),
        REPOSITORY_FORMAT_6,
        None,
    );
    assert_eq!(group.len(), 0);

    let mut read_group = FilterGroup::new();
    cipher_block_format_filter_group_read_add(&mut read_group, &CipherSpec::none());
    assert_eq!(read_group.len(), 0);
}

#[test]
fn cipher_block_write_read_header_test() {
    let cipher_spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, TEST_PASS).unwrap();

    let mut write_group = FilterGroup::new();
    cipher_block_format_filter_group_write_add(
        &mut write_group,
        &cipher_spec,
        REPOSITORY_FORMAT_6,
        None,
    );

    write_group.open();
    let mut header_buffer = Buffer::new(TEST_BUFFER_SIZE);
    let input = Buffer::from_bytes(TEST_PLAINTEXT);
    write_group
        .process(Some(&input), &mut header_buffer)
        .unwrap();
    write_group.process(None, &mut header_buffer).unwrap();
    write_group.close();

    // Check header contains the format
    assert_eq!(
        header_buffer.bytes()[..CIPHER_BLOCK_FORMAT_HEADER_SIZE].to_vec(),
        b"PGBR006_".to_vec(),
    );

    let mut read_group = FilterGroup::new();
    cipher_block_format_filter_group_read_add(&mut read_group, &cipher_spec);

    read_group.open();
    let mut header_result = Buffer::new(TEST_BUFFER_SIZE);
    let read_input = Buffer::from_bytes(header_buffer.bytes());
    read_group
        .process(Some(&read_input), &mut header_result)
        .unwrap();
    read_group.process(None, &mut header_result).unwrap();
    read_group.close();

    assert_eq!(header_result.bytes(), TEST_PLAINTEXT);

    let result_pack = read_group
        .result(CIPHER_BLOCK_FORMAT_FILTER_TYPE, 0)
        .unwrap();
    assert_eq!(
        cipher_block_format_result(result_pack).unwrap(),
        REPOSITORY_FORMAT_6
    );
}

#[test]
fn cipher_block_pieces_test() {
    let cipher_spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, TEST_PASS).unwrap();
    let pieces_plaintext = [b'x'; TEST_BUFFER_SIZE];

    let mut write_group = FilterGroup::new();
    cipher_block_format_filter_group_write_add(
        &mut write_group,
        &cipher_spec,
        REPOSITORY_FORMAT_6,
        None,
    );

    write_group.open();
    let mut pieces_buffer = Buffer::new(TEST_BUFFER_SIZE * 2);
    let input = Buffer::from_bytes(&pieces_plaintext);
    write_group
        .process(Some(&input), &mut pieces_buffer)
        .unwrap();
    write_group.process(None, &mut pieces_buffer).unwrap();
    write_group.close();

    // Read back in 4-byte pieces
    io_buffer_size_set(4);

    let mut read_group = FilterGroup::new();
    cipher_block_format_filter_group_read_add(&mut read_group, &cipher_spec);

    read_group.open();
    let mut pieces_result = Buffer::new(TEST_BUFFER_SIZE * 2);
    let read_input = Buffer::from_bytes(pieces_buffer.bytes());
    let mut pos = 0usize;

    while pos < read_input.used() {
        let chunk_size = 4usize.min(read_input.used() - pos);
        let chunk_buf = Buffer::from_bytes(&read_input.bytes()[pos..pos + chunk_size]);
        read_group
            .process(Some(&chunk_buf), &mut pieces_result)
            .unwrap();
        pos += chunk_size;
    }

    read_group.process(None, &mut pieces_result).unwrap();
    read_group.close();

    io_buffer_size_set(TEST_BUFFER_SIZE);

    assert_eq!(pieces_result.bytes(), &pieces_plaintext);
}

#[test]
fn cipher_block_split_header_test() {
    let cipher_spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, TEST_PASS).unwrap();

    let mut write_group = FilterGroup::new();
    cipher_block_format_filter_group_write_add(
        &mut write_group,
        &cipher_spec,
        REPOSITORY_FORMAT_6,
        None,
    );

    write_group.open();
    let mut full_encrypted = Buffer::new(TEST_BUFFER_SIZE);
    let input = Buffer::from_bytes(TEST_PLAINTEXT);
    write_group
        .process(Some(&input), &mut full_encrypted)
        .unwrap();
    write_group.process(None, &mut full_encrypted).unwrap();
    write_group.close();

    let data = full_encrypted.bytes();

    io_buffer_size_set(4);

    let mut read_group = FilterGroup::new();
    cipher_block_format_filter_group_read_add(&mut read_group, &cipher_spec);

    read_group.open();
    let mut split_result = Buffer::new(TEST_BUFFER_SIZE);

    // Write in pieces smaller than the header
    let chunk1 = Buffer::from_bytes(&data[..4]);
    read_group
        .process(Some(&chunk1), &mut split_result)
        .unwrap();

    let chunk2 = Buffer::from_bytes(&data[4..8]);
    read_group
        .process(Some(&chunk2), &mut split_result)
        .unwrap();

    let chunk3 = Buffer::from_bytes(&data[8..]);
    read_group
        .process(Some(&chunk3), &mut split_result)
        .unwrap();

    read_group.process(None, &mut split_result).unwrap();
    read_group.close();

    io_buffer_size_set(TEST_BUFFER_SIZE);

    assert_eq!(split_result.bytes(), TEST_PLAINTEXT);
}

#[test]
fn cipher_block_magic_format5_test() {
    let cipher_spec = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, TEST_PASS).unwrap();

    let mut write_group = FilterGroup::new();
    cipher_block_format_filter_group_write_add(
        &mut write_group,
        &cipher_spec,
        REPOSITORY_FORMAT_5,
        None,
    );

    write_group.open();
    let mut magic_buffer = Buffer::new(TEST_BUFFER_SIZE);
    let input = Buffer::from_bytes(TEST_PLAINTEXT);
    write_group
        .process(Some(&input), &mut magic_buffer)
        .unwrap();
    write_group.process(None, &mut magic_buffer).unwrap();
    write_group.close();

    assert_eq!(
        magic_buffer.bytes()[..CIPHER_BLOCK_MAGIC_SIZE].to_vec(),
        CIPHER_BLOCK_MAGIC.to_vec()
    );

    let mut read_group = FilterGroup::new();
    cipher_block_format_filter_group_read_add(&mut read_group, &cipher_spec);

    read_group.open();
    let mut magic_result = Buffer::new(TEST_BUFFER_SIZE);
    let read_input = Buffer::from_bytes(magic_buffer.bytes());
    read_group
        .process(Some(&read_input), &mut magic_result)
        .unwrap();
    read_group.process(None, &mut magic_result).unwrap();
    read_group.close();

    assert_eq!(magic_result.bytes(), TEST_PLAINTEXT);

    let result_pack = read_group
        .result(CIPHER_BLOCK_FORMAT_FILTER_TYPE, 0)
        .unwrap();
    assert_eq!(
        cipher_block_format_result(result_pack).unwrap(),
        REPOSITORY_FORMAT_5
    );
}

#[test]
fn cipher_block_header_read_tests() {
    // Format 5 from magic
    {
        let magic: [u8; 8] = *b"Salted__";
        assert_eq!(
            cipher_block_format_header_read(&magic).unwrap(),
            REPOSITORY_FORMAT_5
        );
    }

    // Format 6 from PGBR header
    {
        let f6 = *b"PGBR006_";
        assert_eq!(
            cipher_block_format_header_read(&f6).unwrap(),
            REPOSITORY_FORMAT_6
        );
    }

    // Invalid format digits
    {
        let bad = *b"PGBRXYZ_";
        let result = cipher_block_format_header_read(&bad);
        assert!(result.is_err());
        assert_eq!(result.err().unwrap().message(), "invalid cipher header");
    }

    // Invalid marker
    {
        let bad = *b"PGBR006X";
        let result = cipher_block_format_header_read(&bad);
        assert!(result.is_err());
        assert_eq!(result.err().unwrap().message(), "invalid cipher header");
    }

    // Neither magic nor format header
    {
        let bad = *b"XXXXXXXX";
        let result = cipher_block_format_header_read(&bad);
        assert!(result.is_err());
        let e = result.err().unwrap();
        assert_eq!(
            e.error_type().code,
            error_type_by_name("crypto").unwrap().code
        );
        assert_eq!(e.message(), "cipher header invalid");
    }

    // Format 7 too new
    {
        let f7 = *b"PGBR007_";
        let result = cipher_block_format_header_read(&f7);
        assert!(result.is_err());
        assert!(
            result
                .err()
                .unwrap()
                .message()
                .contains("requires a newer version")
        );
    }

    // Format 4 too old
    {
        let f4 = *b"PGBR004_";
        let result = cipher_block_format_header_read(&f4);
        assert!(result.is_err());
        assert!(
            result
                .err()
                .unwrap()
                .message()
                .contains("is no longer supported")
        );
    }
}

#[test]
fn cipher_block_key_id_test() {
    let key_spec_old = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA1, b"oldkey").unwrap();
    let key_spec_new = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, 0, b"newkey").unwrap();

    let mut key_map = cipher_spec_map_new();
    cipher_spec_map_add(&mut key_map, CIPHER_SPEC_MAP_ID_DEFAULT, &key_spec_old);
    cipher_spec_map_add(&mut key_map, "7", &key_spec_new);

    let mut write_group = FilterGroup::new();
    cipher_block_format_filter_group_write_add(
        &mut write_group,
        &key_spec_new,
        REPOSITORY_FORMAT_6,
        Some("7"),
    );

    write_group.open();
    let mut key_buffer = Buffer::new(TEST_BUFFER_SIZE);
    let input = Buffer::from_bytes(TEST_PLAINTEXT);
    write_group.process(Some(&input), &mut key_buffer).unwrap();
    write_group.process(None, &mut key_buffer).unwrap();
    write_group.close();

    // Check header contains key
    let data = key_buffer.bytes();
    assert_eq!(
        data[CIPHER_BLOCK_FORMAT_HEADER_SIZE - 1],
        CIPHER_BLOCK_FORMAT_MARKER_KEY
    );
    assert_eq!(data[CIPHER_BLOCK_FORMAT_HEADER_SIZE], 1);
    assert_eq!(data[CIPHER_BLOCK_FORMAT_HEADER_SIZE + 1], b'7');

    // Read back with map
    let mut read_group = FilterGroup::new();
    cipher_block_format_filter_group_read_add_map(&mut read_group, &key_map);

    read_group.open();
    let mut key_result = Buffer::new(TEST_BUFFER_SIZE);
    let read_input = Buffer::from_bytes(key_buffer.bytes());
    read_group
        .process(Some(&read_input), &mut key_result)
        .unwrap();
    read_group.process(None, &mut key_result).unwrap();
    read_group.close();

    assert_eq!(key_result.bytes(), TEST_PLAINTEXT);

    // Key id not in map
    let mut key_map_short = cipher_spec_map_new();
    cipher_spec_map_add(
        &mut key_map_short,
        CIPHER_SPEC_MAP_ID_DEFAULT,
        &key_spec_old,
    );

    let result = cipher_spec_map_get(&key_map_short, "7");
    assert!(result.is_err());
    assert_eq!(
        result.err().unwrap().message(),
        "unable to find cipher key '7'"
    );
}

// --------------------------------------------------------------------------------------------------------------------------------
// cipherSpecMapNew()
// --------------------------------------------------------------------------------------------------------------------------------
#[test]
fn cipher_spec_map_ops_test() {
    let spec1 = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA256, b"key1").unwrap();
    let spec2 = CipherSpec::new(CIPHER_TYPE_AES_256_CBC, HASH_TYPE_SHA1, b"key2").unwrap();

    // Add and get keys
    {
        let mut map = cipher_spec_map_new();
        assert_eq!(cipher_spec_map_size(&map), 0);

        cipher_spec_map_add(&mut map, "2", &spec2);
        cipher_spec_map_add(&mut map, "0", &spec1);

        assert_eq!(cipher_spec_map_size(&map), 2);
        assert_eq!(cipher_spec_map_get_idx(&map, 0).id, "0");
        assert_eq!(cipher_spec_map_get_idx(&map, 1).id, "2");

        assert_eq!(
            cipher_spec_map_get(&map, "0").unwrap().digest(),
            HASH_TYPE_SHA256
        );
        assert_eq!(
            cipher_spec_map_get(&map, "2").unwrap().digest(),
            HASH_TYPE_SHA1
        );
        assert_eq!(cipher_spec_map_get(&map, "2").unwrap().pass(), b"key2");

        assert_eq!(cipher_spec_map_id_current(&map), Some("2"));

        // Default key only - no current
        let mut mdef = cipher_spec_map_new();
        cipher_spec_map_add(&mut mdef, CIPHER_SPEC_MAP_ID_DEFAULT, &spec1);
        assert_eq!(cipher_spec_map_id_current(&mdef), None);
    }

    // Duplicate
    {
        let mut map = cipher_spec_map_new();
        cipher_spec_map_add(&mut map, "2", &spec2);
        cipher_spec_map_add(&mut map, "0", &spec1);

        let dup = cipher_spec_map_dup(&map);
        assert_eq!(cipher_spec_map_size(&dup), 2);
        assert_eq!(cipher_spec_map_id_current(&dup), Some("2"));
    }

    // Not found
    {
        let mut map = cipher_spec_map_new();
        cipher_spec_map_add(&mut map, "0", &spec1);
        cipher_spec_map_add(&mut map, "2", &spec2);

        let result = cipher_spec_map_get(&map, "1");
        assert!(result.is_err());
        assert_eq!(
            result.err().unwrap().message(),
            "unable to find cipher key '1'"
        );
    }

    // Pack round trip
    {
        let mut map = cipher_spec_map_new();
        cipher_spec_map_add(&mut map, "2", &spec2);
        cipher_spec_map_add(&mut map, "0", &spec1);

        let mut writer = PackWrite::new(64);
        cipher_spec_map_pack(&mut writer, &map).unwrap();
        writer.write_end().unwrap();

        let mut reader = PackRead::new(writer.result());
        let unpacked = cipher_spec_map_new_pack(&mut reader).unwrap();

        assert_eq!(cipher_spec_map_size(&unpacked), 2);
        assert_eq!(cipher_spec_map_get(&unpacked, "0").unwrap().pass(), b"key1");
        assert_eq!(
            cipher_spec_map_get(&unpacked, "2").unwrap().digest(),
            HASH_TYPE_SHA1
        );
        assert_eq!(cipher_spec_map_id_current(&unpacked), Some("2"));
    }

    // Log ids but not keys
    {
        let mut map = cipher_spec_map_new();
        cipher_spec_map_add(&mut map, "0", &spec1);
        cipher_spec_map_add(&mut map, "2", &spec2);

        assert_eq!(cipher_spec_map_to_log(&map), "{ids: [0, 2]}");
    }

    // Time and remove operations
    {
        let mut map = cipher_spec_map_new();
        cipher_spec_map_add_time(&mut map, "2", &spec2, 1700000000);
        cipher_spec_map_add(&mut map, "0", &spec1);

        assert_eq!(cipher_spec_map_time(&map, "0"), 0, "no time");
        assert_eq!(cipher_spec_map_time(&map, "2"), 1700000000, "time");

        // Duplicate preserves time
        let mut dup = cipher_spec_map_dup(&map);
        assert_eq!(cipher_spec_map_time(&dup, "2"), 1700000000, "dup time");

        // Remove
        cipher_spec_map_remove(&mut dup, "0");
        assert_eq!(cipher_spec_map_size(&dup), 1);
        assert!(cipher_spec_map_find(&dup, "0").is_none(), "removed");

        // Pack round trip does NOT include time (upstream: "Key add times are not included")
        let mut writer = PackWrite::new(64);
        cipher_spec_map_pack(&mut writer, &map).unwrap();
        writer.write_end().unwrap();
        let mut reader = PackRead::new(writer.result());
        let unpacked = cipher_spec_map_new_pack(&mut reader).unwrap();
        assert_eq!(cipher_spec_map_time(&unpacked, "2"), 0, "time not packed");
    }
}

// --------------------------------------------------------------------------------------------------------------------------------
// cipherBlockFormatKeyId()
// --------------------------------------------------------------------------------------------------------------------------------
#[test]
fn cipher_block_format_key_id_tests() {
    let crypto_error_type = error_type_by_name("crypto").unwrap();
    let format_error_type = error_type_by_name("format").unwrap();

    // PGBR + 006 + _ (default-key header) -> "0"
    {
        let buf = b"PGBR006_testdatahere";
        let id = crate_format::cipher_block_format_key_id(buf).expect("default key header");
        assert_eq!(id, "0");
    }

    // A buffer carrying only the magic (no header yet) -> "0"
    {
        let buf = b"Salted__test";
        let id = crate_format::cipher_block_format_key_id(buf).expect("magic");
        assert_eq!(id, CIPHER_SPEC_MAP_ID_DEFAULT);
    }

    // A buffer of only "PGBR" (too short, < 8 bytes) -> CryptoError "cipher header missing"
    {
        let err =
            crate_format::cipher_block_format_key_id(b"PGBR").expect_err("too short must error");
        assert_eq!(err.error_type().code, crypto_error_type.code);
        assert_eq!(err.message(), "cipher header missing");
    }

    // An invalid header buffer -> FormatError "invalid cipher header"
    {
        let err =
            crate_format::cipher_block_format_key_id(b"PGBR00X_").expect_err("bad format digit");
        assert_eq!(err.error_type().code, format_error_type.code);
        assert_eq!(err.message(), "invalid cipher header");
    }

    // Invalid marker -> FormatError
    {
        let err = crate_format::cipher_block_format_key_id(b"PGBR006X").expect_err("bad marker");
        assert_eq!(err.error_type().code, format_error_type.code);
        assert_eq!(err.message(), "invalid cipher header");
    }

    // An explicit-id header (marker + length + id) -> that id
    {
        // PGBR006K + length(1) + "7" + rest
        let mut buf = Vec::new();
        buf.extend_from_slice(b"PGBR006K");
        buf.push(1u8);
        buf.push(b'7');
        buf.extend_from_slice(b"encrypted_data");

        let id = crate_format::cipher_block_format_key_id(&buf).expect("key id header");
        assert_eq!(id, "7");
    }

    // Key id with zero length -> FormatError "invalid cipher header"
    {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"PGBR006K");
        buf.push(0u8); // Zero length

        let err = crate_format::cipher_block_format_key_id(&buf).expect_err("zero length key id");
        assert_eq!(err.error_type().code, format_error_type.code);
        assert_eq!(err.message(), "invalid cipher header");
    }

    // Key id, buffer too short for it -> FormatError
    {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"PGBR006K");
        buf.push(5u8); // Claims 5 bytes but doesn't have them

        let err = crate_format::cipher_block_format_key_id(&buf).expect_err("truncated key id");
        assert_eq!(err.error_type().code, format_error_type.code);
        assert_eq!(err.message(), "invalid cipher header");
    }

    // Buffer with key marker but no length byte -> FormatError
    {
        let buf = b"PGBR006K"; // Exactly 9 bytes: header + marker, no length byte
        let err = crate_format::cipher_block_format_key_id(buf).expect_err("missing length byte");
        assert_eq!(err.error_type().code, format_error_type.code);
        assert_eq!(err.message(), "invalid cipher header");
    }

    // Format 5 header (Salted__) -> "0" (default key)
    {
        let buf = b"Salted__";
        // This is exactly the magic length, which is also 8 bytes (same as CIPHER_BLOCK_FORMAT_HEADER_SIZE)
        assert_eq!(buf.len(), CIPHER_BLOCK_FORMAT_HEADER_SIZE);
        let id = crate_format::cipher_block_format_key_id(buf).expect("format 5 magic -> default");
        assert_eq!(id, "0");
    }

    // Any other invalid (not magic, not PGBR) -> CryptoError "cipher header invalid"
    {
        let buf = b"XXXXXXXX";
        let err = crate_format::cipher_block_format_key_id(buf).expect_err("invalid header");
        assert_eq!(err.error_type().code, crypto_error_type.code);
        assert_eq!(err.message(), "cipher header invalid");
    }
}
