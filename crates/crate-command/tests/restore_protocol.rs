//! The restore `restore-file` protocol handler (`restoreFileProtocol`, `restore/protocol.c`).
//!
//! The handler is the server half of the parallel restore protocol. These tests build the exact
//! parameter pack the client writes in `restore/process.c.inc`, hand it to `restore_file_protocol`
//! and check both the materialised files and the packed result triples, so the wire format and the
//! restore behaviour are exercised together. A block-incremental job is included because it is the
//! branch that rebuilds a file from super blocks.
//!
//! The config is process-global and only the block-incremental case reads it, so that case loads
//! the config once and the other cases pass explicit parameters only.

use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use crate_command::block_checksum::block_checksum_data;
use crate_command::block_map::{BlockMap, BlockMapItem, block_map_write};
use crate_command::restore::{RestoreResult, restore_file_protocol};
use crate_crypto::hash::{HASH_TYPE_SHA1, hash_one};
use crate_crypto::spec::CipherSpec;
use crate_io::IoWrite as _;
use crate_io::buffer_write::BufferWrite;
use crate_io::compress::CompressType;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_protocol::protocol_server_result_data;
use crate_types::Buffer;

const STANZA: &str = "test";
const LABEL: &str = "20240101-000000F";
const BLOCK_SIZE: usize = 8192;
const CHECKSUM_SIZE: usize = 8;
const COPY_TIME_BEGIN: i64 = 1_700_000_500;
const FILE_TIME: i64 = 1_700_000_000;

fn temp_root(name: &str) -> PathBuf {
    let unique = format!(
        "pgbr-restore-proto-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).expect("create temp root");
    path
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut filter = CompressType::Gz
        .compress_filter(6, false)
        .expect("gzip compressor");
    let input = Buffer::from_bytes(data);
    let mut output = Buffer::new(data.len().saturating_mul(2).max(1024));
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

/// One file descriptor as the client writes it (`restore/process.c.inc:452-493`).
struct ReqFile {
    name: String,
    manifest_file: String,
    checksum: Vec<u8>,
    size: u64,
    time_modified: i64,
    mode: u32,
    zero: bool,
    /// `Some((offset, limit))` when bundled; `None` for a plain file.
    offset_limit: Option<(u64, u64)>,
    /// Offset of the block map inside the repository file (block-incremental only).
    map_offset: u64,
    block_incr_map_size: u64,
    block_incr_size: u64,
    block_incr_checksum_size: u64,
}

fn plain(name: &str, manifest_file: &str, raw: &[u8], mode: u32) -> ReqFile {
    ReqFile {
        name: name.to_string(),
        manifest_file: manifest_file.to_string(),
        checksum: hash_one(HASH_TYPE_SHA1, raw).expect("sha1"),
        size: raw.len() as u64,
        time_modified: FILE_TIME,
        mode,
        zero: false,
        offset_limit: None,
        map_offset: 0,
        block_incr_map_size: 0,
        block_incr_size: 0,
        block_incr_checksum_size: 0,
    }
}

/// The common `restore-file` job parameters (`restore/process.c.inc:433-447`).
struct RequestParam<'a> {
    repo_file: &'a str,
    compress: CompressType,
    delta: bool,
    delta_force: bool,
    bundle_raw: bool,
    cipher: &'a CipherSpec,
    references: &'a [&'a str],
}

/// Build the parameter pack for a `restore-file` job.
fn build_request(param: &RequestParam<'_>, files: &[ReqFile]) -> Vec<u8> {
    let mut pack = PackWrite::new(4096);
    pack.write_str(Some(param.repo_file.as_bytes()), WriteParam::Default)
        .expect("repo file");
    pack.write_u32(0, WriteParam::DefaultWrite)
        .expect("repo idx");
    pack.write_u32(param.compress.id() as u32, WriteParam::DefaultWrite)
        .expect("compress type");
    pack.write_time(COPY_TIME_BEGIN, WriteParam::DefaultWrite)
        .expect("copy time begin");
    pack.write_bool(param.delta, WriteParam::Default)
        .expect("delta");
    pack.write_bool(param.delta_force, WriteParam::Default)
        .expect("delta force");
    pack.write_bool(param.bundle_raw, WriteParam::Default)
        .expect("bundle raw");
    param.cipher.pack(&mut pack).expect("cipher spec");
    let references: Vec<Vec<u8>> = param
        .references
        .iter()
        .map(|r| r.as_bytes().to_vec())
        .collect();
    pack.write_str_lst(Some(references.as_slice()), IdParam::Default)
        .expect("reference list");

    for file in files {
        pack.write_str(Some(file.name.as_bytes()), WriteParam::Default)
            .expect("name");
        let checksum = Buffer::from_bytes(&file.checksum);
        pack.write_bin(Some(&checksum), IdParam::Default)
            .expect("checksum");
        pack.write_u64(file.size, WriteParam::DefaultWrite)
            .expect("size");
        pack.write_time(file.time_modified, WriteParam::DefaultWrite)
            .expect("time");
        pack.write_mode(file.mode, WriteParam::DefaultWrite)
            .expect("mode");
        pack.write_bool(file.zero, WriteParam::Default)
            .expect("zero");
        pack.write_bool(false, WriteParam::Default)
            .expect("no sync file");
        pack.write_str(None, WriteParam::Default).expect("user");
        pack.write_str(None, WriteParam::Default).expect("group");

        if let Some((offset, limit)) = file.offset_limit {
            pack.write_bool(true, WriteParam::Default)
                .expect("has offset");
            pack.write_u64(offset, WriteParam::DefaultWrite)
                .expect("offset");
            pack.write_u64(limit, WriteParam::DefaultWrite)
                .expect("limit");
        } else if file.block_incr_map_size != 0 {
            // The client writes the block map location in the offset/limit fields.
            pack.write_bool(true, WriteParam::Default)
                .expect("has offset");
            pack.write_u64(file.map_offset, WriteParam::DefaultWrite)
                .expect("map offset");
            pack.write_u64(file.block_incr_map_size, WriteParam::DefaultWrite)
                .expect("map limit");
        } else {
            pack.write_bool(false, WriteParam::Default)
                .expect("no offset");
        }

        pack.write_u64(file.block_incr_map_size, WriteParam::DefaultWrite)
            .expect("block incr map size");
        if file.block_incr_map_size != 0 {
            pack.write_u64(file.block_incr_size, WriteParam::DefaultWrite)
                .expect("block incr size");
            pack.write_u64(file.block_incr_checksum_size, WriteParam::DefaultWrite)
                .expect("block incr checksum size");
        }
        pack.write_str(Some(file.manifest_file.as_bytes()), WriteParam::Default)
            .expect("manifest file");
    }

    pack.write_end().expect("write end");
    pack.result().to_vec()
}

/// Run the handler and decode the `(manifest file, result, block incr delta size)` triples.
///
/// The handler packs exactly one triple per requested file and no terminator.
fn run(bytes: &[u8], expected: usize) -> Vec<(String, u32, u64)> {
    let mut result = restore_file_protocol(Some(PackRead::new(bytes)))
        .expect("handler")
        .expect("result");
    let result_bytes = protocol_server_result_data(&mut result).result().to_vec();

    let mut read = PackRead::new(&result_bytes);
    let mut out = Vec::new();
    for _ in 0..expected {
        let manifest_file = read
            .read_str(IdParam::Default)
            .expect("manifest file")
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .expect("manifest file present");
        let result = read.read_u32(ReadParam::Default).expect("result");
        let delta_size = read.read_u64(ReadParam::Default).expect("delta size");
        out.push((manifest_file, result, delta_size));
    }
    out
}

#[test]
fn handler_restores_a_plain_file_and_reports_copy() {
    let root = temp_root("plain");
    let repo = root.join("repo");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).expect("dest");
    let raw = b"ordinary relation bytes";

    let repo_file = repo.join(format!("backup/{STANZA}/{LABEL}/rel.gz"));
    std::fs::create_dir_all(repo_file.parent().expect("parent")).expect("repo dir");
    std::fs::write(&repo_file, gzip(raw)).expect("write repo file");

    let destination = dest.join("rel");
    let file = plain(
        destination.to_str().unwrap(),
        "pg_data/base/1/rel",
        raw,
        0o640,
    );
    let bytes = build_request(
        &RequestParam {
            repo_file: repo_file.to_str().unwrap(),
            compress: CompressType::Gz,
            delta: false,
            delta_force: false,
            bundle_raw: false,
            cipher: &CipherSpec::none(),
            references: &[LABEL],
        },
        &[file],
    );

    let results = run(&bytes, 1);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].0, "pg_data/base/1/rel");
    assert_eq!(results[0].1, RestoreResult::Copy as u32);
    assert_eq!(std::fs::read(&destination).expect("read"), raw);
}

#[test]
fn handler_preserves_a_matching_file_when_delta_is_on() {
    let root = temp_root("delta");
    let repo = root.join("repo");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).expect("dest");
    let raw = b"unchanged relation bytes";

    let repo_file = repo.join(format!("backup/{STANZA}/{LABEL}/rel.gz"));
    std::fs::create_dir_all(repo_file.parent().expect("parent")).expect("repo dir");
    std::fs::write(&repo_file, gzip(raw)).expect("write repo file");

    let destination = dest.join("rel");
    let file = plain(
        destination.to_str().unwrap(),
        "pg_data/base/1/rel",
        raw,
        0o640,
    );

    // First restore materialises the matching file.
    let first = build_request(
        &RequestParam {
            repo_file: repo_file.to_str().unwrap(),
            compress: CompressType::Gz,
            delta: false,
            delta_force: false,
            bundle_raw: false,
            cipher: &CipherSpec::none(),
            references: &[LABEL],
        },
        std::slice::from_ref(&file),
    );
    assert_eq!(run(&first, 1)[0].1, RestoreResult::Copy as u32);

    // Align the mtime so the delta no-op leaves the inode untouched.
    let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(FILE_TIME as u64);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&destination)
        .expect("open")
        .set_times(
            std::fs::FileTimes::new()
                .set_accessed(timestamp)
                .set_modified(timestamp),
        )
        .expect("set time");
    let before = std::fs::metadata(&destination).expect("before");

    let second = build_request(
        &RequestParam {
            repo_file: repo_file.to_str().unwrap(),
            compress: CompressType::Gz,
            delta: true,
            delta_force: false,
            bundle_raw: false,
            cipher: &CipherSpec::none(),
            references: &[LABEL],
        },
        std::slice::from_ref(&file),
    );
    assert_eq!(run(&second, 1)[0].1, RestoreResult::Preserve as u32);

    let after = std::fs::metadata(&destination).expect("after");
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(
        before.ino(),
        after.ino(),
        "preserve must not rewrite the file"
    );
    assert_eq!(
        before.mtime(),
        after.mtime(),
        "preserve must not touch the time"
    );
}

#[test]
fn handler_creates_a_zero_length_file_and_reports_zero() {
    let root = temp_root("zero");
    let repo = root.join("repo");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).expect("dest");

    let repo_file = repo.join(format!("backup/{STANZA}/{LABEL}/empty.gz"));
    std::fs::create_dir_all(repo_file.parent().expect("parent")).expect("repo dir");
    std::fs::write(&repo_file, gzip(b"")).expect("write repo file");

    let destination = dest.join("empty");
    let file = plain(
        destination.to_str().unwrap(),
        "pg_data/base/1/empty",
        b"",
        0o600,
    );
    let bytes = build_request(
        &RequestParam {
            repo_file: repo_file.to_str().unwrap(),
            compress: CompressType::Gz,
            delta: false,
            delta_force: false,
            bundle_raw: false,
            cipher: &CipherSpec::none(),
            references: &[LABEL],
        },
        &[file],
    );

    let results = run(&bytes, 1);
    assert_eq!(results[0].1, RestoreResult::Zero as u32);
    let meta = std::fs::metadata(&destination).expect("metadata");
    assert_eq!(meta.len(), 0);
}

#[test]
fn handler_reads_a_bundled_file_from_its_offset_and_limit() {
    let root = temp_root("bundle");
    let repo = root.join("repo");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).expect("dest");
    let raw = b"bundled relation bytes";

    // A bundle holds the (gz) file at a nonzero offset, preceded by other bundle data.
    let repo_file = repo.join(format!("backup/{STANZA}/{LABEL}/bundle/1"));
    std::fs::create_dir_all(repo_file.parent().expect("parent")).expect("bundle dir");
    let stored = gzip(raw);
    let offset = 7u64;
    let mut bundle = vec![0xAAu8; offset as usize];
    bundle.extend_from_slice(&stored);
    std::fs::write(&repo_file, &bundle).expect("write bundle");

    let destination = dest.join("rel");
    let mut file = plain(
        destination.to_str().unwrap(),
        "pg_data/base/1/rel",
        raw,
        0o600,
    );
    file.offset_limit = Some((offset, stored.len() as u64));
    let bytes = build_request(
        &RequestParam {
            repo_file: repo_file.to_str().unwrap(),
            compress: CompressType::Gz,
            delta: false,
            delta_force: false,
            bundle_raw: false,
            cipher: &CipherSpec::none(),
            references: &[LABEL],
        },
        &[file],
    );

    let results = run(&bytes, 1);
    assert_eq!(results[0].1, RestoreResult::Copy as u32);
    assert_eq!(std::fs::read(&destination).expect("read"), raw);
}

#[test]
fn handler_reconstructs_a_block_incremental_file() {
    let root = temp_root("blockincr");
    let repo = root.join("repo");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).expect("dest");

    // Two blocks of distinct bytes in one super block.
    let mut raw = vec![0x41u8; BLOCK_SIZE];
    raw.extend(std::iter::repeat_n(0x42u8, BLOCK_SIZE));

    // Encode the block map with one super block holding every block.
    let mut map = BlockMap::new();
    for (block_no, block) in raw.chunks(BLOCK_SIZE).enumerate() {
        map.add(BlockMapItem {
            reference: 0,
            super_block_size: raw.len() as u64,
            bundle_id: 0,
            offset: 0,
            size: raw.len() as u64,
            block: block_no as u64,
            checksum: block_checksum_data(BLOCK_SIZE, CHECKSUM_SIZE, block),
        });
    }
    let mut map_bytes = Buffer::new(0);
    {
        let mut write = BufferWrite::new_open(&mut map_bytes).expect("buffer write");
        block_map_write(&map, &mut write, BLOCK_SIZE, CHECKSUM_SIZE).expect("write block map");
        write.close().expect("close");
    }
    let map_len = map_bytes.bytes().len() as u64;

    let manifest_name = "pg_data/base/1/rel";
    let repo_file = repo.join(format!("backup/{STANZA}/{LABEL}/{manifest_name}.pgbi"));
    std::fs::create_dir_all(repo_file.parent().expect("parent")).expect("repo dir");
    let mut stored = raw.clone();
    stored.extend_from_slice(map_bytes.bytes());
    std::fs::write(&repo_file, &stored).expect("write pgbi");

    // The super blocks are read from the same `.pgbi` path, which is built from repo1-path and
    // the stanza, so load the config the handler reads.
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n[{STANZA}]\npg1-path={}\n",
            repo.display(),
            root.join("log").display(),
            root.display(),
        ),
    )
    .expect("write config");
    let args = vec![
        "pgbackrust".to_string(),
        format!("--config={}", conf.display()),
        format!("--stanza={STANZA}"),
        "--allow-root".to_string(),
        "restore".to_string(),
    ];
    crate_config::load::cfg_load(&args);

    let destination = dest.join("rel");
    let mut file = plain(destination.to_str().unwrap(), manifest_name, &raw, 0o600);
    file.block_incr_map_size = map_len;
    file.block_incr_size = BLOCK_SIZE as u64;
    file.block_incr_checksum_size = CHECKSUM_SIZE as u64;
    file.map_offset = raw.len() as u64;
    let bytes = build_request(
        &RequestParam {
            repo_file: repo_file.to_str().unwrap(),
            compress: CompressType::None,
            delta: false,
            delta_force: false,
            bundle_raw: false,
            cipher: &CipherSpec::none(),
            references: &[LABEL],
        },
        &[file],
    );

    let results = run(&bytes, 1);
    assert_eq!(results[0].1, RestoreResult::Copy as u32);
    assert_eq!(std::fs::read(&destination).expect("read"), raw);
}
