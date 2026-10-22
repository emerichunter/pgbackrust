//! Pre-port interop check for the compression crates.
//!
//! Compatibility for compressed data means "the other side can decompress it", not "the bytes are
//! identical". This test proves that with the real system tools, before any filter code exists:
//! we compress with a crate and let the CLI decompress, then the reverse. It also guards against a
//! dependency upgrade silently changing a stream into something upstream cannot read.
//!
//! Oracles on this host: gzip 1.12, bzip2 1.0.8, zstd 1.5.5. There is no lz4 CLI, so lz4 is
//! checked for frame magic and a self round-trip only — documented, not silently skipped.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn have(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Run `cmd args...` feeding `input` on stdin, returning stdout.
fn pipe(cmd: &str, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    child.stdin.as_mut()?.write_all(input).ok()?;
    let out = child.wait_with_output().ok()?;
    out.status.success().then_some(out.stdout)
}

fn payload() -> Vec<u8> {
    // Compressible but not trivial, with an incompressible tail.
    let mut data: Vec<u8> = b"pgbackrest compression interop. ".repeat(200);
    data.extend((0..512u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8));
    data
}

#[test]
fn gz_interoperates_with_the_gzip_cli() {
    if !have("gzip") {
        eprintln!("skipping: gzip missing");
        return;
    }

    let data = payload();

    // ours -> gzip
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(&data).unwrap();
    let ours = encoder.finish().unwrap();
    assert_eq!(&ours[..2], &[0x1f, 0x8b], "gzip magic");

    let back = pipe("gzip", &["-d", "-c"], &ours).expect("gzip must decompress our stream");
    assert_eq!(back, data, "gzip -d of our output");

    // gzip -> ours
    let theirs = pipe("gzip", &["-6", "-c"], &data).expect("gzip compress");
    let mut decoder = flate2::read::GzDecoder::new(theirs.as_slice());
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).unwrap();
    assert_eq!(out, data, "our decoder of gzip output");
}

#[test]
fn bz2_interoperates_with_the_bzip2_cli() {
    if !have("bzip2") {
        eprintln!("skipping: bzip2 missing");
        return;
    }

    let data = payload();

    let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
    encoder.write_all(&data).unwrap();
    let ours = encoder.finish().unwrap();
    assert_eq!(&ours[..3], b"BZh", "bzip2 magic");

    let back = pipe("bzip2", &["-d", "-c"], &ours).expect("bzip2 must decompress our stream");
    assert_eq!(back, data, "bzip2 -d of our output");

    let theirs = pipe("bzip2", &["-9", "-c"], &data).expect("bzip2 compress");
    let mut decoder = bzip2::read::BzDecoder::new(theirs.as_slice());
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).unwrap();
    assert_eq!(out, data, "our decoder of bzip2 output");
}

#[test]
fn zst_interoperates_with_the_zstd_cli() {
    if !have("zstd") {
        eprintln!("skipping: zstd missing");
        return;
    }

    let data = payload();

    let ours = zstd::stream::encode_all(data.as_slice(), 3).unwrap();
    assert_eq!(&ours[..4], &[0x28, 0xb5, 0x2f, 0xfd], "zstd frame magic");

    let back = pipe("zstd", &["-d", "-c"], &ours).expect("zstd must decompress our stream");
    assert_eq!(back, data, "zstd -d of our output");

    let theirs = pipe("zstd", &["-3", "-c"], &data).expect("zstd compress");
    let out = zstd::stream::decode_all(theirs.as_slice()).unwrap();
    assert_eq!(out, data, "our decoder of zstd output");
}

#[test]
fn lz4_frame_magic_and_round_trip() {
    let data = payload();

    let prefs = lzzzz::lz4f::PreferencesBuilder::new()
        .compression_level(1)
        .content_checksum(lzzzz::lz4f::ContentChecksum::Enabled)
        .build();
    let mut encoder =
        lzzzz::lz4f::WriteCompressor::new(Vec::new(), prefs).expect("lz4 frame encoder");
    encoder.write_all(&data).expect("lz4 frame write");
    let ours = encoder.into_inner();
    assert_eq!(&ours[..4], &[0x04, 0x22, 0x4d, 0x18], "LZ4 frame magic");

    let mut decoded = Vec::new();
    lzzzz::lz4f::decompress_to_vec(ours.as_slice(), &mut decoded).expect("lz4 frame decode");
    assert_eq!(decoded, data);

    // No lz4 CLI on this host, so cross-implementation validation is not possible here. The frame
    // magic plus the header checksum are what a liblz4 reader validates first; the rest is
    // reported in the round-5b notes as an open verification gap.
    if have("lz4") {
        let back = pipe("lz4", &["-d", "-c"], &ours).expect("lz4 must decompress our stream");
        assert_eq!(back, data);
    } else {
        eprintln!("note: no lz4 CLI, frame cross-validation deferred");
    }
}
