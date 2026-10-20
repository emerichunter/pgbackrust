//! Tests for the storage write side (round 10a):
//! temp-file protocol, atomic publish, directory fsync, mode bits, and compression interop.

use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};

use crate_storage::posix::{PosixStorage, storage_write_posix_new};
use crate_storage::storage::{MODE_FILE_DEFAULT, MODE_PATH_DEFAULT};
use crate_storage::write::{
    ChunkBuffer, STORAGE_CHUNK_SIZE_MAX, storage_write_chunk_buffer_resize,
    storage_write_chunk_size, storage_write_to_log,
};

/// Test directory, unique per process.
fn dir(prefix: &str) -> String {
    format!("/tmp/pgbr-w-{prefix}-{}", std::process::id())
}

fn new_storage(prefix: &str) -> (PosixStorage, String) {
    let d = dir(prefix);
    let _ = std::fs::create_dir_all(&d);
    (
        PosixStorage::new(&d, MODE_FILE_DEFAULT, MODE_PATH_DEFAULT, true),
        d,
    )
}

fn cleanup(d: &str) {
    let p = std::path::Path::new(d);
    if p.exists() {
        if let Ok(items) = std::fs::read_dir(p) {
            for entry in items.flatten() {
                let child = entry.path();
                if child.is_dir() {
                    let _ = std::fs::remove_dir_all(&child);
                } else {
                    let _ = std::fs::remove_file(&child);
                }
            }
        }
        let _ = std::fs::remove_dir(p);
    }
}

/// Raw POSIX permission bits (0o777 mask), bypassing the documented `info()` mode gap.
fn unix_mode(path: &str) -> u32 {
    std::fs::metadata(path).expect("metadata").mode() & 0o777
}

fn have(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Decompress `file` with `cmd args...`, returning stdout.
fn decompress(cmd: &str, args: &[&str], file: &str) -> Option<Vec<u8>> {
    let out = Command::new(cmd).args(args).arg(file).output().ok()?;
    out.status.success().then_some(out.stdout)
}

fn payload() -> Vec<u8> {
    let mut data: Vec<u8> = b"pgbackrust storage write interop. ".repeat(200);
    data.extend((0..512u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8));
    data
}

/// Write `data` to `name` through a storage with the given file mode, returning the writer.
fn write_defaults(storage: &PosixStorage, name: &str, mode_file: u32, data: &[u8]) {
    let mut w = storage_write_posix_new(
        storage,
        name,
        mode_file,
        MODE_PATH_DEFAULT,
        None,
        None,
        0,
        true,
        true,
        true,
        true,
        true,
    );
    w.open().expect("open");
    w.write(data).expect("write");
    w.close().expect("close");
}

#[test]
fn atomic_temp_file_protocol() {
    let (storage, d) = new_storage("atomic");

    let mut w = storage_write_posix_new(
        &storage,
        "f",
        0o640,
        MODE_PATH_DEFAULT,
        None,
        None,
        0,
        true,
        true,
        true,
        true,
        true,
    );
    w.open().expect("open");
    w.write(b"hello").expect("write");

    // While open and written, the final name must not exist, but the temp file must.
    assert!(!std::path::Path::new(&format!("{d}/f")).exists());
    let tmp = format!("{d}/f.{}", crate_storage::write::STORAGE_FILE_TEMP_EXT);
    assert!(
        std::path::Path::new(&tmp).exists(),
        "temp file exists while open"
    );

    w.close().expect("close");

    // After close, the final file exists and is complete, and the temp file is gone.
    assert_eq!(std::fs::read(format!("{d}/f")).unwrap(), b"hello");
    assert!(
        !std::path::Path::new(&tmp).exists(),
        "temp file renamed away"
    );

    cleanup(&d);
}

#[test]
fn directory_fsync_is_reached() {
    let (storage, d) = new_storage("fsync");

    write_defaults(&storage, "f", 0o640, b"data");
    assert!(
        storage.path_sync_count() >= 1,
        "directory fsync was performed (count {})",
        storage.path_sync_count()
    );

    cleanup(&d);
}

#[test]
fn mode_bits_repo_and_info() {
    let (storage, d) = new_storage("mode");

    // Repository files are 0600; info files are 0640 (upstream STORAGE_MODE_FILE_DEFAULT).
    write_defaults(&storage, "repo/file", 0o600, b"x");
    write_defaults(&storage, "info", 0o640, b"y");

    assert_eq!(
        unix_mode(&format!("{d}/repo/file")),
        0o600,
        "repository file mode 0600"
    );
    assert_eq!(
        unix_mode(&format!("{d}/info")),
        0o640,
        "info file mode 0640"
    );
    // Auto-created directory uses the path mode (0750 default).
    assert_eq!(
        unix_mode(&format!("{d}/repo")),
        0o750,
        "created path mode 0750"
    );

    cleanup(&d);
}

#[test]
fn gz_written_file_matches_cli() {
    if !have("gzip") {
        eprintln!("skipping: gzip missing");
        return;
    }
    let (storage, d) = new_storage("gz");
    let data = payload();
    write_defaults(&storage, "data.gz", 0o640, &data);

    let file = format!("{d}/data.gz");
    let magic = std::fs::read(&file).unwrap();
    assert_eq!(&magic[..2], &[0x1f, 0x8b], "gzip magic");
    let back = decompress("gzip", &["-d", "-c"], &file).expect("gzip -d");
    assert_eq!(back, data, "gzip -d of written file");

    cleanup(&d);
}

#[test]
fn bz2_written_file_matches_cli() {
    if !have("bzip2") {
        eprintln!("skipping: bzip2 missing");
        return;
    }
    let (storage, d) = new_storage("bz2");
    let data = payload();
    write_defaults(&storage, "data.bz2", 0o640, &data);

    let file = format!("{d}/data.bz2");
    let magic = std::fs::read(&file).unwrap();
    assert_eq!(&magic[..3], b"BZh", "bzip2 magic");
    let back = decompress("bzip2", &["-d", "-c"], &file).expect("bzip2 -d");
    assert_eq!(back, data, "bzip2 -d of written file");

    cleanup(&d);
}

#[test]
fn zst_written_file_matches_cli() {
    if !have("zstd") {
        eprintln!("skipping: zstd missing");
        return;
    }
    let (storage, d) = new_storage("zst");
    let data = payload();
    write_defaults(&storage, "data.zst", 0o640, &data);

    let file = format!("{d}/data.zst");
    let magic = std::fs::read(&file).unwrap();
    assert_eq!(&magic[..4], &[0x28, 0xb5, 0x2f, 0xfd], "zstd magic");
    let back = decompress("zstd", &["-d", "-c"], &file).expect("zstd -d");
    assert_eq!(back, data, "zstd -d of written file");

    cleanup(&d);
}

#[test]
fn lz4_written_file_frame_magic() {
    let (storage, d) = new_storage("lz4");
    let data = payload();
    write_defaults(&storage, "data.lz4", 0o640, &data);

    let file = format!("{d}/data.lz4");
    let magic = std::fs::read(&file).unwrap();
    assert_eq!(&magic[..4], &[0x04, 0x22, 0x4d, 0x18], "LZ4 frame magic");

    // No lz4 CLI on this host; decompress with the crate-i filter to prove a round-trip.
    use crate_io::compress::CompressType;
    let mut dec = CompressType::Lz4
        .decompress_filter(false)
        .expect("lz4 decompress filter");
    let input = crate_types::Buffer::from_bytes(&magic);
    let mut out = crate_types::Buffer::new(data.len().saturating_mul(2).saturating_add(64));
    dec.process_in_out(Some(&input), &mut out);
    while !dec.done() {
        let mut more = crate_types::Buffer::new(64 * 1024);
        dec.process_in_out(None, &mut more);
        let produced = more.used();
        if produced == 0 {
            break;
        }
        let _ = out.append(more.bytes());
    }
    assert_eq!(out.bytes(), data, "lz4 round-trip");

    cleanup(&d);
}

#[test]
fn chunk_size_matches_upstream() {
    assert_eq!(storage_write_chunk_size(5, 1, 2, 0), 5);
    assert_eq!(storage_write_chunk_size(5, 1, 2, 3), STORAGE_CHUNK_SIZE_MAX);
    assert_eq!(storage_write_chunk_size(35_165_824, 1, 100, 2), 35_165_824);
    assert_eq!(storage_write_chunk_size(32, 1, 100, 2), 25_165_824);
    assert_eq!(storage_write_chunk_size(32, 1, 2, 1), 1_065_353_216);
}

#[test]
fn chunk_buffer_resize_matches_upstream() {
    let mut input = ChunkBuffer::new(8);
    input.set_used(8);
    let mut chunk = ChunkBuffer::new(0);
    storage_write_chunk_buffer_resize(&input, 0, &mut chunk, 40);
    assert_eq!(chunk.size(), 16, "chunk buffer is double input buffer");

    chunk.set_used(16);
    storage_write_chunk_buffer_resize(&input, 0, &mut chunk, 16);
    assert_eq!(chunk.size(), 16, "chunk buffer not resized at max");

    let mut small = ChunkBuffer::new(0);
    input.set_used(3);
    storage_write_chunk_buffer_resize(&input, 0, &mut small, 40);
    assert_eq!(small.size(), 3, "chunk buffer sized for input");

    small.set_used(3);
    storage_write_chunk_buffer_resize(&input, 0, &mut small, 40);
    assert_eq!(small.size(), 6, "chunk buffer doubled");

    small.set_used(6);
    input.set_used(8);
    storage_write_chunk_buffer_resize(&input, 6, &mut small, 40);
    assert_eq!(small.size(), 12, "chunk buffer doubled for remainder");
}

#[test]
fn to_log_shape() {
    let (storage, d) = new_storage("tolog");
    let w = storage_write_posix_new(
        &storage,
        "repo/backup.info",
        0o640,
        0o750,
        None,
        None,
        0,
        true,
        true,
        true,
        true,
        true,
    );
    let log = storage_write_to_log(&w);
    assert_eq!(
        log,
        "{type: posix, name: repo/backup.info, modeFile: 0640, modePath: 0750, createPath: true, syncFile: true, syncPath: true, atomic: true}"
    );
    cleanup(&d);
}
