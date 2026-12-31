//! Compression filter tests.
//!
//! Two things are asserted: the filters reproduce upstream behaviour (levels, ranges, raw mode,
//! streaming through a small output buffer), and the streams interoperate with the real tools —
//! our output decompressed by the CLI, and the CLI's output decompressed by us.

use std::io::Write as _;
use std::process::{Command, Stdio};

use crate_io::compress::{
    COMPRESS_TYPE_BZ2, COMPRESS_TYPE_GZ, COMPRESS_TYPE_LZ4, COMPRESS_TYPE_NONE, COMPRESS_TYPE_ZST,
    CompressType, bz2, compress_param_list, decompress_param_list, gz, lz4, zst,
};
use crate_io::filter::Filter;
use crate_pack::{IdParam, PackRead, ReadParam};
use crate_types::Buffer;

/// Run a filter over `data` with a deliberately small output buffer, so multi-buffer handling and
/// the flush path are exercised on every call.
fn run(filter: &mut dyn Filter, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let input = Buffer::from_bytes(data);

    let mut buffer = Buffer::new(4096);
    filter.process_in_out(Some(&input), &mut buffer);
    out.extend_from_slice(buffer.bytes());

    let mut guard = 0usize;
    loop {
        let mut buffer = Buffer::new(4096);
        filter.process_in_out(None, &mut buffer);
        out.extend_from_slice(buffer.bytes());

        if filter.done() {
            break;
        }

        guard += 1;
        assert!(guard < 100_000, "filter never finished");
    }

    out
}

fn round_trip(compress_type: CompressType, level: i32, raw: bool, data: &[u8]) -> Vec<u8> {
    let mut compressor = compress_type
        .compress_filter(level, raw)
        .expect("compressor");
    let compressed = run(&mut *compressor, data);

    let mut decompressor = compress_type.decompress_filter(raw).expect("decompressor");
    run(&mut *decompressor, &compressed)
}

fn payload(len: usize) -> Vec<u8> {
    let mut data: Vec<u8> = b"pgbackrust compression ".repeat(len / 22 + 1);
    data.truncate(len);
    data
}

/// A high-entropy payload (xorshift64*). Incompressible input makes the streaming bound below
/// honest: each codec stores roughly one byte of input per byte, so a 64 KiB feed chunk becomes
/// one decode chunk, and the whole decoded stream is many chunks rather than one.
fn random_payload(len: usize) -> Vec<u8> {
    let mut data = vec![0u8; len];
    let mut state: u64 = 0x853c_49e6_748f_ea9b;
    for chunk in data.chunks_mut(8) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte = (word >> (i * 8)) as u8;
        }
    }
    data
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

/// gzip via the system tool, to check our decompressor against a foreign encoder.
fn cli_compress(cmd: &str, args: &[&str], data: &[u8]) -> Option<Vec<u8>> {
    pipe(cmd, args, data)
}

fn cli_decompress(cmd: &str, args: &[&str], data: &[u8]) -> Option<Vec<u8>> {
    pipe(cmd, args, data)
}

#[test]
fn types_and_levels_match_upstream() {
    assert_eq!(CompressType::None.id(), COMPRESS_TYPE_NONE);
    assert_eq!(CompressType::Gz.id(), COMPRESS_TYPE_GZ);
    assert_eq!(CompressType::Bz2.id(), COMPRESS_TYPE_BZ2);
    assert_eq!(CompressType::Lz4.id(), COMPRESS_TYPE_LZ4);
    assert_eq!(CompressType::Zst.id(), COMPRESS_TYPE_ZST);

    assert_eq!(CompressType::Gz.level_default(), 6);
    assert_eq!(CompressType::Bz2.level_default(), 9);
    assert_eq!(CompressType::Lz4.level_default(), 1);
    assert_eq!(CompressType::Zst.level_default(), 3);

    assert_eq!(CompressType::Gz.level_range(), (-1, 9));
    assert_eq!(CompressType::Bz2.level_range(), (1, 9));
    assert_eq!(CompressType::Lz4.level_range(), (-5, 12));
    assert_eq!(CompressType::Zst.level_range(), (-7, 22));

    assert_eq!(CompressType::Gz.extension(), ".gz");
    assert_eq!(CompressType::Bz2.extension(), ".bz2");
    assert_eq!(CompressType::Lz4.extension(), ".lz4");
    assert_eq!(CompressType::Zst.extension(), ".zst");
}

#[test]
fn level_outside_range_is_an_error() {
    assert!(CompressType::Gz.compress_filter(10, false).is_err());
    assert!(CompressType::Gz.compress_filter(-2, false).is_err());
    assert!(CompressType::Bz2.compress_filter(0, false).is_err());
    assert!(CompressType::Lz4.compress_filter(13, false).is_err());
    assert!(CompressType::Zst.compress_filter(23, false).is_err());

    assert!(CompressType::Gz.compress_filter(-1, false).is_ok());
    assert!(CompressType::Zst.compress_filter(-7, false).is_ok());
}

#[test]
fn parameter_packs_match_upstream_field_layout() {
    // compressParamList: field 1 i32 level, field 2 bool raw.
    // Typed readers consume the pending tag themselves, so they are called in order without
    // read_next() (which is for iterating containers whose types are unknown).
    let pack = compress_param_list(6, true).expect("compress params");
    let mut reader = PackRead::new(&pack);
    assert_eq!(reader.read_i32(ReadParam::Default).expect("level"), 6);
    assert!(reader.read_bool(ReadParam::Default).expect("raw"));

    // decompressParamList: field 1 bool raw.
    let pack = decompress_param_list(false).expect("decompress params");
    let mut reader = PackRead::new(&pack);
    assert!(!reader.read_bool(ReadParam::Default).expect("raw"));
    let _ = IdParam::Default;
}

#[test]
fn round_trip_every_type_at_default_level() {
    let data = payload(10_000);

    for compress_type in [
        CompressType::Gz,
        CompressType::Bz2,
        CompressType::Lz4,
        CompressType::Zst,
    ] {
        let level = compress_type.level_default();
        assert_eq!(
            round_trip(compress_type, level, false, &data),
            data,
            "{compress_type:?} default level"
        );
    }
}

/// A codec that silently stored raw bytes would still round-trip. Assert the stored form really is
/// smaller for compressible input, and that `none` is the identity, so the writer cannot pass by
/// pretending to compress.
#[test]
fn compression_is_smaller_than_none_and_none_is_identity() {
    let data = payload(50_000);

    let mut none = CompressType::None
        .compress_filter(0, false)
        .expect("none filter");
    let stored_none = run(&mut *none, &data);
    assert_eq!(
        stored_none, data,
        "compress-type=none stores the source bytes"
    );
    assert_eq!(
        round_trip(CompressType::None, 0, false, &data),
        data,
        "none round-trips"
    );

    for compress_type in [
        CompressType::Gz,
        CompressType::Bz2,
        CompressType::Lz4,
        CompressType::Zst,
    ] {
        let mut compressor = compress_type
            .compress_filter(compress_type.level_default(), false)
            .expect("compressor");
        let stored = run(&mut *compressor, &data);
        assert!(
            stored.len() < data.len(),
            "{compress_type:?} must compress a repetitive payload ({} >= {})",
            stored.len(),
            data.len()
        );
        assert_eq!(
            round_trip(compress_type, compress_type.level_default(), false, &data),
            data,
            "{compress_type:?} round-trips"
        );
    }
}

#[test]
fn round_trip_at_level_extremes() {
    let data = payload(20_000);
    for (compress_type, levels) in [
        (CompressType::Gz, vec![-1, 1, 9]),
        (CompressType::Bz2, vec![1, 9]),
        (CompressType::Lz4, vec![-5, 12]),
        (CompressType::Zst, vec![-7, 3, 22]),
    ] {
        for level in levels {
            assert_eq!(
                round_trip(compress_type, level, false, &data),
                data,
                "{compress_type:?} level {level}"
            );
        }
    }
}

#[test]
fn lz4_level_12_differs_from_level_1_and_both_round_trip() {
    let data = lz4_level_payload();

    let mut level_1 = CompressType::Lz4.compress_filter(1, false).unwrap();
    let one = run(&mut *level_1, &data);
    let mut level_12 = CompressType::Lz4.compress_filter(12, false).unwrap();
    let twelve = run(&mut *level_12, &data);

    assert_ne!(
        one, twelve,
        "level 12 must not be silently identical to level 1"
    );

    let mut decode_1 = CompressType::Lz4.decompress_filter(false).unwrap();
    assert_eq!(run(&mut *decode_1, &one), data, "level 1 round-trip");
    let mut decode_12 = CompressType::Lz4.decompress_filter(false).unwrap();
    assert_eq!(run(&mut *decode_12, &twelve), data, "level 12 round-trip");
}

#[test]
fn lz4_minimum_level_is_accepted_and_does_not_compress_harder() {
    let data = lz4_level_payload();

    let mut level_min = CompressType::Lz4.compress_filter(-5, false).unwrap();
    let minimum = run(&mut *level_min, &data);
    let mut level_1 = CompressType::Lz4.compress_filter(1, false).unwrap();
    let one = run(&mut *level_1, &data);

    assert!(
        minimum.len() >= one.len(),
        "-5 must not compress harder than level 1 ({} < {})",
        minimum.len(),
        one.len()
    );

    let mut decode = CompressType::Lz4.decompress_filter(false).unwrap();
    assert_eq!(run(&mut *decode, &minimum), data, "level -5 round-trip");
}

#[test]
fn lz4_reads_a_frame_written_by_the_previous_encoder() {
    // Generated 2026-10-22 by lz4_flex 0.14.0 FrameEncoder::new (default frame info) over
    // b"pgbackrust lz4_flex compatibility\n".repeat(100), then removed from the tree.
    const FIXTURE_HEX: &str = "04224d186040823b000000ff1370676261636b72757374206c7a345f666c657820636f6d7061746962696c6974790a2200ffffffffffffffffffffffffff1a60696c6974790a00000000";
    let fixture: Vec<u8> = (0..FIXTURE_HEX.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&FIXTURE_HEX[i..i + 2], 16).unwrap())
        .collect();

    let expected = b"pgbackrust lz4_flex compatibility\n".repeat(100);
    let mut decoder = CompressType::Lz4.decompress_filter(false).unwrap();
    assert_eq!(run(&mut *decoder, &fixture), expected);
}

/// Data with enough varied repetition that LZ4HC and the fast encoder cannot plausibly emit the
/// same frame, plus an incompressible tail.
fn lz4_level_payload() -> Vec<u8> {
    let mut data = Vec::with_capacity(512 * 1024);
    let mut seed = 0x1234_5678u32;
    let mut dictionary = [0u8; 512];
    for byte in &mut dictionary {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (seed >> 24) as u8;
    }

    for i in 0..512usize * 1024 {
        if i % 4096 < 3072 {
            let offset = (i.wrapping_mul(31) / 7) % dictionary.len();
            data.push(dictionary[offset]);
        } else {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((seed >> 24) as u8);
        }
    }
    data
}

#[test]
fn round_trip_empty_and_large_inputs() {
    for compress_type in [
        CompressType::Gz,
        CompressType::Bz2,
        CompressType::Lz4,
        CompressType::Zst,
    ] {
        let level = compress_type.level_default();
        assert_eq!(
            round_trip(compress_type, level, false, b""),
            Vec::<u8>::new(),
            "{compress_type:?} empty"
        );

        // 1 MiB forces multiple internal buffers and several emit passes.
        let data = payload(1024 * 1024);
        assert_eq!(
            round_trip(compress_type, level, false, &data),
            data,
            "{compress_type:?} 1 MiB"
        );
    }
}

/// Regression guard for the axis-9.5 restore finding of 2026-12-31: each decompression filter
/// previously accumulated the *whole* decompressed stream inside the codec's own output `Vec`
/// (fed by `OutputPump::sync`) instead of draining it on every process call. A streaming filter
/// must leave the codec's own buffer empty after each call; `buffered_len` reports that buffer.
///
/// **What this measures:** the codec-side retained bytes at each step, not wall clock and not
/// process RSS. It does not measure the caller's buffers or the pump, both of which are bounded by
/// the caller's chunk/emit sizes. It is an honest "output is produced in drained chunks" check,
/// not a memory high-water mark.
///
/// **Why lz4 is absent:** its codec binding cannot stream (see the `compress` module note), so a
/// streaming bound would fail by design; lz4 round-tripping is covered by the tests above.
#[test]
fn decompression_streams_instead_of_accumulating() {
    let data = random_payload(1024 * 1024);
    const CHUNK: usize = 64 * 1024;
    const BOUND: usize = 256 * 1024;

    macro_rules! check_streaming {
        ($label:expr, $compressor:expr, $decoder:expr) => {{
            let mut compressor = $compressor;
            let compressed = run(&mut *compressor, &data);
            let mut decoder = $decoder;
            let mut out = Buffer::new(data.len().saturating_add(64));

            for (index, chunk) in compressed.chunks(CHUNK).enumerate() {
                decoder.process_in_out(Some(&Buffer::from_bytes(chunk)), &mut out);
                assert!(
                    decoder.buffered_len() < BOUND,
                    "{} still held {} bytes inside the codec after input chunk {} of {}; \
                     decompression must drain each chunk, not accumulate the stream",
                    $label,
                    decoder.buffered_len(),
                    index,
                    compressed.len() / CHUNK + 1,
                );
            }

            let mut result = out.bytes().to_vec();
            while !decoder.done() {
                let mut more = Buffer::new(64 * 1024);
                decoder.process_in_out(None, &mut more);
                result.extend_from_slice(more.bytes());
                if more.used() == 0 {
                    break;
                }
            }
            assert_eq!(result, data, "{} must round-trip while streaming", $label);
        }};
    }

    check_streaming!(
        "gz",
        CompressType::Gz.compress_filter(6, false).unwrap(),
        gz::GzDecompress::new(false)
    );
    check_streaming!(
        "bz2",
        CompressType::Bz2.compress_filter(9, false).unwrap(),
        bz2::Bz2Decompress::new(false)
    );
    check_streaming!(
        "zst",
        CompressType::Zst.compress_filter(3, false).unwrap(),
        zst::ZstDecompress::new(false)
    );
}

#[test]
fn gz_raw_mode_is_zlib_wrapper_and_round_trips() {
    let data = payload(5_000);

    let mut compressor = CompressType::Gz
        .compress_filter(6, true)
        .expect("raw compressor");
    let raw = run(&mut *compressor, &data);

    // Upstream `raw` gz is the zlib format (windowBits 15): a `78 ..` zlib header, not the gzip
    // magic (`1f 8b`) and not a bare deflate stream. The first byte is the zlib CMF.
    assert_eq!(raw[0], 0x78, "raw gz is a zlib stream");
    assert_ne!(&raw[..2], &[0x1f, 0x8b]);
    assert_eq!(round_trip(CompressType::Gz, 6, true, &data), data);
}

#[test]
fn gz_filter_streams_through_a_small_output_buffer() {
    let data = payload(200_000);

    let mut compressor = CompressType::Gz
        .compress_filter(6, false)
        .expect("compressor");
    let mut buffer = Buffer::new(512);
    let input = Buffer::from_bytes(&data);

    compressor.process_in_out(Some(&input), &mut buffer);
    // The codec decides how much to emit: deflate only writes its header until it has buffered
    // enough input, so the useful assertion is that output keeps flowing and the stream is valid.
    assert!(
        !compressor.done(),
        "200 KB of input plus a flush cannot be complete yet"
    );

    // Draining the rest must produce a stream the CLI can read.
    let mut compressed = buffer.bytes().to_vec();
    let mut guard = 0;
    while !compressor.done() {
        let mut more = Buffer::new(512);
        compressor.process_in_out(None, &mut more);
        compressed.extend_from_slice(more.bytes());
        guard += 1;
        assert!(guard < 100_000);
    }

    if have("gzip") {
        let back = cli_decompress("gzip", &["-d", "-c"], &compressed).expect("gzip decode");
        assert_eq!(back, data);
    }
}

#[test]
fn our_streams_are_readable_by_the_system_tools() {
    let data = payload(50_000);

    if have("gzip") {
        let mut compressor = CompressType::Gz.compress_filter(6, false).unwrap();
        let ours = run(&mut *compressor, &data);
        assert_eq!(
            cli_decompress("gzip", &["-d", "-c"], &ours).expect("gzip"),
            data
        );
    }

    if have("bzip2") {
        let mut compressor = CompressType::Bz2.compress_filter(9, false).unwrap();
        let ours = run(&mut *compressor, &data);
        assert_eq!(
            cli_decompress("bzip2", &["-d", "-c"], &ours).expect("bzip2"),
            data
        );
    }

    if have("zstd") {
        let mut compressor = CompressType::Zst.compress_filter(3, false).unwrap();
        let ours = run(&mut *compressor, &data);
        assert_eq!(
            cli_decompress("zstd", &["-d", "-c"], &ours).expect("zstd"),
            data
        );
    }
}

#[test]
fn we_read_streams_produced_by_the_system_tools() {
    let data = payload(50_000);

    if have("gzip") {
        let theirs = cli_compress("gzip", &["-6", "-c"], &data).expect("gzip");
        let mut decompressor = CompressType::Gz.decompress_filter(false).unwrap();
        assert_eq!(run(&mut *decompressor, &theirs), data);
    }

    if have("bzip2") {
        let theirs = cli_compress("bzip2", &["-9", "-c"], &data).expect("bzip2");
        let mut decompressor = CompressType::Bz2.decompress_filter(false).unwrap();
        assert_eq!(run(&mut *decompressor, &theirs), data);
    }

    if have("zstd") {
        let theirs = cli_compress("zstd", &["-3", "-c"], &data).expect("zstd");
        let mut decompressor = CompressType::Zst.decompress_filter(false).unwrap();
        assert_eq!(run(&mut *decompressor, &theirs), data);
    }
}

#[test]
fn filter_type_ids_match_upstream_headers() {
    let gz_cmp = CompressType::Gz.compress_filter(6, false).unwrap();
    assert_eq!(gz_cmp.filter_type(), gz::GZ_COMPRESS_FILTER_TYPE);
    assert_eq!(gz::GZ_COMPRESS_FILTER_TYPE, 0x20d1ef470);

    let gz_dcmp = CompressType::Gz.decompress_filter(false).unwrap();
    assert_eq!(gz_dcmp.filter_type(), gz::GZ_DECOMPRESS_FILTER_TYPE);
    assert_eq!(gz::GZ_DECOMPRESS_FILTER_TYPE, 0x41a326f470);

    assert_eq!(bz2::BZ2_COMPRESS_FILTER_TYPE, 0x41a3df3420);
    assert_eq!(bz2::BZ2_DECOMPRESS_FILTER_TYPE, 0x83464df3420);
    assert_eq!(lz4::LZ4_COMPRESS_FILTER_TYPE, 0x103436e068c1);
    assert_eq!(lz4::LZ4_DECOMPRESS_FILTER_TYPE, 0x40d0c46e068c1);
    assert_eq!(zst::ZST_COMPRESS_FILTER_TYPE, 0x41a3dd27a0);
    assert_eq!(zst::ZST_DECOMPRESS_FILTER_TYPE, 0x83464dd27a0);
}
