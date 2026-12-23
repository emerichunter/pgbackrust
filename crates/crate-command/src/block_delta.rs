//! Block restore — port of `src/command/restore/blockDelta.c` / `blockDelta.h`.
//!
//! A block-incremental file is reconstructed from the location (reference, bundle id, offset,
//! size) of each super block plus the per-block checksums carried by the [`crate::block_map`].
//! [`block_delta_new`] reduces that map into a read list ([`BlockDeltaRead`]); the write iterator
//! [`block_delta_next`] walks each super block and yields, one block at a time, every block that
//! must be written plus the offset it belongs at in the restored file.
//!
//! # The 32-bit overflow fix (`a7eb817923cb`)
//!
//! The write offset of a block is `(block_index as u64) * block_size`. It is computed in
//! [`block_delta_new`] and never passes through a 32-bit type: a file larger than 4 GiB stored
//! with block incremental must land its blocks beyond 4 GiB at the correct offset, and only a
//! 64-bit multiply does that. The host cannot reproduce the 32-bit overflow, which is exactly
//! why this is a code-shape requirement with an asserting unit test.

use crate_crypto::cipher_block::decrypt_one_shot_raw;
use crate_crypto::spec::{CIPHER_TYPE_NONE, CipherSpec};
use crate_error::{Error, Result, error_type};
use crate_io::compress::CompressType;
use crate_io::io::io_buffer_size;
use crate_io::{Buffer, IoRead};

use crate::block_map::BlockMap;

/// A block to be written back to the restored file, `BlockDeltaWrite`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDeltaWrite {
    /// Offset in the restored file to write the block.
    pub offset: u64,
    /// The block bytes (fewer than the block size for the trailing partial block of a file).
    pub block: Vec<u8>,
}

/// One block inside a super block, `BlockDeltaBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDeltaBlock {
    /// Block number within the super block (0-based).
    pub no: u64,
    /// Offset of the block in the restored file.
    pub offset: u64,
    /// Checksum of the block as stored in the repository.
    pub checksum: Vec<u8>,
}

/// A super block: its stored size and the blocks it contains, `BlockDeltaSuperBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDeltaSuperBlock {
    /// Super block size in bytes (the block-size multiple that was backed up).
    pub super_block_size: u64,
    /// Stored size, with compression and encryption.
    pub size: u64,
    /// The blocks carried by this super block.
    pub block_list: Vec<BlockDeltaBlock>,
}

/// One read required to fetch blocks, `BlockDeltaRead`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDeltaRead {
    /// Reference (index into the manifest reference list) to read from.
    pub reference: u32,
    /// Bundle id to read from (0 if not bundled).
    pub bundle_id: u64,
    /// Offset to begin the read from (in the bundle, or the file for `bundle_id == 0`).
    pub offset: u64,
    /// Total size of the read, the sum of the super block stored sizes.
    pub size: u64,
    /// The super blocks in the order they must be read.
    pub super_block_list: Vec<BlockDeltaSuperBlock>,
}

/// The block delta object, `BlockDelta`.
#[derive(Debug)]
pub struct BlockDelta {
    block_size: usize,
    cipher_spec: CipherSpec,
    compress_type: CompressType,
    /// Public read list, `BlockDeltaPub.readList`.
    pub read_list: Vec<BlockDeltaRead>,

    // Iteration state for [`block_delta_next`].
    super_block_idx: usize,
    plain: Option<Vec<u8>>,
    block_idx: u64,
    block_total: u64,
    block_find_idx: usize,
    current_block: Option<BlockDeltaBlock>,
}

/// Compute the restored-file offset of a block, `(block_index as u64) * block_size`.
///
/// This is the whole of the `a7eb817923cb` fix: the multiply happens in 64 bits, so a file
/// larger than 4 GiB stored with block incremental lands its blocks at the right offset even on
/// a 32-bit platform.
#[inline]
fn block_offset(block_index: usize, block_size: usize) -> u64 {
    (block_index as u64) * (block_size as u64)
}

/// Build the read list for a block map, `blockDeltaNew()`.
///
/// `block_checksum` is the checksum list generated for an existing file during a `--delta`
/// restore: blocks whose repository checksum matches are skipped (reused from the existing file).
/// `None` means every block must be fetched. The offset of every block is computed as
/// `(block_index as u64) * block_size`.
///
/// # Errors
/// Propagates cipher/decompression construction errors (none arise until reads begin).
pub fn block_delta_new(
    block_map: &BlockMap,
    block_size: usize,
    checksum_size: usize,
    block_checksum: Option<&[u8]>,
    cipher_spec: &CipherSpec,
    compress_type: CompressType,
) -> Result<BlockDelta> {
    assert!(block_size > 0, "block size must be greater than zero");

    let block_checksum_size = block_checksum.map_or(0, |checksum| checksum.len() / checksum_size);

    // Group blocks that must be updated by reference. The order of blocks within a reference is
    // ascending block-map index, which is the order they appear in the file.
    let mut reference_blocks: std::collections::BTreeMap<u32, Vec<usize>> =
        std::collections::BTreeMap::new();

    for block_map_idx in 0..block_map.size() {
        let item = block_map.get(block_map_idx);

        // The block must be updated when it is beyond the blocks in the checksum list, or when the
        // repository checksum differs from the existing file's checksum.
        let same = block_checksum.is_some_and(|checksum| {
            block_map_idx < block_checksum_size
                && item.checksum
                    == checksum[block_map_idx * checksum_size..(block_map_idx + 1) * checksum_size]
        });

        if !same {
            reference_blocks
                .entry(item.reference)
                .or_default()
                .push(block_map_idx);
        }
    }

    // Build the read list, references descending (order is arbitrary).
    let mut read_list: Vec<BlockDeltaRead> = Vec::new();

    for reference in reference_blocks.keys().rev().copied().collect::<Vec<u32>>() {
        let block_list = &reference_blocks[&reference];
        let mut block_map_item_prior: Option<(u64, u64)> = None;

        for &block_map_idx in block_list {
            let item = block_map.get(block_map_idx);

            // Start a new read when the prior block is absent or this block is not contiguous with
            // the prior super block.
            let new_read = block_map_item_prior
                .is_none_or(|(offset, size)| offset != item.offset && offset + size != item.offset);

            if new_read {
                read_list.push(BlockDeltaRead {
                    reference: item.reference,
                    bundle_id: item.bundle_id,
                    offset: item.offset,
                    size: 0,
                    super_block_list: Vec::new(),
                });
            }

            let read = read_list.last_mut().expect("a read was just added");

            // Start a new super block when the prior block is absent or the offset changed.
            let new_super_block =
                block_map_item_prior.is_none_or(|(offset, _)| offset != item.offset);

            if new_super_block {
                read.super_block_list.push(BlockDeltaSuperBlock {
                    super_block_size: item.super_block_size,
                    size: item.size,
                    block_list: Vec::new(),
                });
                read.size += item.size;
            }

            let super_block = read
                .super_block_list
                .last_mut()
                .expect("a super block was just added");

            super_block.block_list.push(BlockDeltaBlock {
                no: item.block,
                offset: block_offset(block_map_idx, block_size),
                checksum: item.checksum.clone(),
            });

            block_map_item_prior = Some((item.offset, item.size));
        }
    }

    Ok(BlockDelta {
        block_size,
        cipher_spec: cipher_spec.clone(),
        compress_type,
        read_list,
        super_block_idx: 0,
        plain: None,
        block_idx: 0,
        block_total: 0,
        block_find_idx: 0,
        current_block: None,
    })
}

/// Get the next write for the restore, `blockDeltaNext()`.
///
/// `read_io` is positioned at the start of `read_delta` (its `offset` and `size` already applied
/// by the caller). Each super block is read in turn: super blocks are consumed until their stored
/// size is exhausted, decrypted (raw framing) and decompressed (raw), and every block in
/// `block_list` is yielded exactly once with its restored-file offset. After the last block the
/// next call returns `None`, leaving `read_io` positioned exactly at the end of the read.
///
/// # Errors
/// `file-read` "unexpected eof" on a truncated super block, and cipher/decompression errors.
pub fn block_delta_next(
    this: &mut BlockDelta,
    read_delta: &BlockDeltaRead,
    read_io: &mut dyn IoRead,
) -> Result<Option<BlockDeltaWrite>> {
    let mut result: Option<BlockDeltaWrite> = None;

    while this.super_block_idx < read_delta.super_block_list.len() {
        // Start the next super block if one is not already in progress.
        if this.plain.is_none() {
            let super_block = &read_delta.super_block_list[this.super_block_idx];

            let stored = read_stored(read_io, super_block.size)?;
            let decrypted = if this.cipher_spec.cipher_type() != CIPHER_TYPE_NONE {
                decrypt_one_shot_raw(this.cipher_spec.pass(), this.cipher_spec.digest(), &stored)?
            } else {
                stored
            };
            let plain = decompress_all(this.compress_type, &decrypted)?;

            this.plain = Some(plain);
            this.block_idx = 0;
            this.block_total = super_block.super_block_size / this.block_size as u64
                + if super_block.super_block_size % this.block_size as u64 == 0 {
                    0
                } else {
                    1
                };
            this.block_find_idx = 0;
            this.current_block = super_block.block_list.first().cloned();
        }

        let plain = this.plain.as_ref().expect("super block is in progress");

        while this.block_idx < this.block_total {
            let block_start = (this.block_idx * this.block_size as u64) as usize;
            let block_end = (block_start + this.block_size).min(plain.len());

            let current = this
                .current_block
                .as_ref()
                .expect("block data is set while a super block is in progress");

            if this.block_idx == current.no {
                result = Some(BlockDeltaWrite {
                    offset: current.offset,
                    block: plain[block_start..block_end].to_vec(),
                });

                this.block_find_idx += 1;
                // A continued super block can hold fewer blocks than `block_total` (its block
                // total was delta-encoded in the map). When the list is exhausted the current
                // block stays at the last one, whose `no` never matches the remaining indices,
                // exactly as upstream keeps `blockData` pointing at the last block.
                if let Some(next) = read_delta.super_block_list[this.super_block_idx]
                    .block_list
                    .get(this.block_find_idx)
                {
                    this.current_block = Some(next.clone());
                }
            }

            this.block_idx += 1;

            if result.is_some() {
                break;
            }
        }

        if result.is_some() {
            break;
        }

        // Super block finished. Any bytes it had left over are already consumed by the one-shot
        // decompression above, so the next super block starts at the right position.
        this.plain = None;
        this.super_block_idx += 1;
    }

    if result.is_none() {
        this.super_block_idx = 0;
        this.plain = None;
        this.block_idx = 0;
        this.block_total = 0;
        this.block_find_idx = 0;
    }

    Ok(result)
}

/// Read exactly `count` bytes from `read` into a new vector.
///
/// # Errors
/// `file-read` "unexpected eof" when the stream ends before `count` bytes.
fn read_stored(read: &mut dyn IoRead, count: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(count as usize);
    let mut remaining = count;

    while remaining > 0 {
        let chunk = remaining.min(io_buffer_size() as u64);
        let mut buffer = Buffer::new(chunk as usize);
        let read = read.read(&mut buffer)?;

        if read == 0 {
            return Err(Error::throw(error_type("file-read"), "unexpected eof"));
        }

        out.extend_from_slice(&buffer.bytes()[..read]);
        remaining -= read as u64;
    }

    Ok(out)
}

/// Decompress a whole buffer with raw framing, the restore-side read of one super block.
fn decompress_all(compress_type: CompressType, data: &[u8]) -> Result<Vec<u8>> {
    if compress_type == CompressType::None {
        return Ok(data.to_vec());
    }

    let mut filter = compress_type.decompress_filter(true)?;
    let mut out = Vec::with_capacity(data.len().saturating_mul(2).max(io_buffer_size()));
    let mut buffer = Buffer::new(io_buffer_size());

    filter.process_in_out(Some(&Buffer::from_bytes(data)), &mut buffer);

    loop {
        out.extend_from_slice(buffer.bytes());
        if buffer.used() < io_buffer_size() {
            break;
        }
        buffer = Buffer::new(io_buffer_size());
        filter.process_in_out(Some(&Buffer::new(0)), &mut buffer);
    }

    while !filter.done() {
        buffer = Buffer::new(io_buffer_size());
        filter.process_in_out(None, &mut buffer);
        if buffer.used() == 0 {
            break;
        }
        out.extend_from_slice(buffer.bytes());
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_map::{BlockMapItem, block_map_new_read};
    use crate_io::Read;
    use crate_io::buffer_read::BufferRead;

    /// A block map item with a zero bundle id, for building test inputs from literals.
    fn item(
        reference: u32,
        super_block_size: u64,
        offset: u64,
        size: u64,
        block: u64,
    ) -> BlockMapItem {
        BlockMapItem {
            reference,
            super_block_size,
            bundle_id: 0,
            offset,
            size,
            block,
            checksum: vec![0x00; 5],
        }
    }

    /// When a block checksum list from the existing destination is supplied, blocks whose
    /// repository checksum matches are skipped and only the changed blocks appear in the read list.
    /// This is the comparison the `--delta` restore is built on.
    #[test]
    fn matching_blocks_are_skipped_in_the_read_list() {
        let map = four_block_map();

        // Blocks 0, 1 and 2 match the repository (all-zero checksum); block 3 differs.
        let mut checksums = vec![0x00u8; 15];
        checksums.extend_from_slice(&[0xffu8; 5]);

        let delta = block_delta_new(
            &map,
            3,
            5,
            Some(&checksums),
            &CipherSpec::none(),
            CompressType::None,
        )
        .unwrap();

        assert_eq!(
            delta.read_list.len(),
            1,
            "only one super block holds a change"
        );
        let read = &delta.read_list[0];
        assert_eq!(read.reference, 0);
        assert_eq!(
            read.offset, 6,
            "the changed block is in the second super block"
        );
        assert_eq!(read.super_block_list.len(), 1);
        let blocks = &read.super_block_list[0].block_list;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].offset, 9, "block index 3 at offset 9");

        // With every block matching, the read list is empty: nothing needs to be fetched.
        let all_match = vec![0x00u8; 20];
        let delta = block_delta_new(
            &map,
            3,
            5,
            Some(&all_match),
            &CipherSpec::none(),
            CompressType::None,
        )
        .unwrap();
        assert!(delta.read_list.is_empty());
    }

    /// The four-block map of restoreTest.c's `BlockDelta` case: block size 3, two super blocks of
    /// six bytes each holding two blocks, built from literals.
    fn four_block_map() -> BlockMap {
        let mut map = BlockMap::new();
        map.add(item(0, 6, 0, 6, 0));
        map.add(item(0, 6, 0, 6, 1));
        map.add(item(0, 6, 6, 6, 0));
        map.add(item(0, 6, 6, 6, 1));
        map
    }

    #[test]
    fn super_blocks_read_until_end() {
        let map = four_block_map();
        let mut delta =
            block_delta_new(&map, 3, 5, None, &CipherSpec::none(), CompressType::None).unwrap();

        assert_eq!(delta.read_list.len(), 1);
        let read = delta.read_list[0].clone();
        assert_eq!(read.reference, 0);
        assert_eq!(read.offset, 0);
        assert_eq!(read.size, 12);
        assert_eq!(read.super_block_list.len(), 2);

        let stored = Buffer::from_bytes(b"123456789ABC");
        let mut io = Read::new_open(BufferRead::new(&stored)).unwrap();

        let mut writes = Vec::new();
        while let Some(write) = block_delta_next(&mut delta, &read, &mut io).unwrap() {
            writes.push(write);
        }

        assert_eq!(
            writes,
            vec![
                BlockDeltaWrite {
                    offset: 0,
                    block: b"123".to_vec()
                },
                BlockDeltaWrite {
                    offset: 3,
                    block: b"456".to_vec()
                },
                BlockDeltaWrite {
                    offset: 6,
                    block: b"789".to_vec()
                },
                BlockDeltaWrite {
                    offset: 9,
                    block: b"ABC".to_vec()
                },
            ]
        );
    }

    /// After several super blocks the map is re-read at the right position: the super blocks were
    /// consumed byte-for-byte, leaving the reader exactly at the start of the block map.
    #[test]
    fn map_re_read_at_right_position() {
        let map_bytes = [
            0x00, 0x01, 0x32, 0x04, 0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x01, 0x33, 0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44, 0x44,
        ];

        // Decode the map from its own bytes first, to build the delta.
        let map_buffer = Buffer::from_bytes(&map_bytes);
        let mut map_read = Read::new_open(BufferRead::new(&map_buffer)).unwrap();
        let map = block_map_new_read(&mut map_read, 3, 5).unwrap();

        let mut delta =
            block_delta_new(&map, 3, 5, None, &CipherSpec::none(), CompressType::None).unwrap();
        let read = delta.read_list[0].clone();

        // The destination holds the super block data followed by the block map, mirroring a
        // block-incremental repository file.
        let mut whole = b"123456789ABC".to_vec();
        whole.extend_from_slice(&map_bytes);
        let whole_buffer = Buffer::from_bytes(&whole);
        let mut io = Read::new_open(BufferRead::new(&whole_buffer)).unwrap();

        while block_delta_next(&mut delta, &read, &mut io)
            .unwrap()
            .is_some()
        {}

        // The reader is now positioned at the start of the map, so re-reading decodes the same
        // four blocks.
        let re_read = block_map_new_read(&mut io, 3, 5).unwrap();
        assert_eq!(re_read.size(), 4);
        assert_eq!(re_read.get(3).offset, 6);
        assert_eq!(re_read.get(3).block, 1);
    }

    /// The offset is 64-bit arithmetic: `(block_index as u64) * block_size`. A block index of
    /// 5 000 000 at a 1 KiB block size exceeds `u32::MAX`, and a 32-bit multiply would wrap.
    #[test]
    fn block_offset_exceeds_u32_max() {
        assert_eq!(block_offset(5_000_000, 1024), 5_120_000_000);
        assert!(5_120_000_000 > u32::MAX as u64);
    }

    /// End-to-end: the write iterator returns offsets past 4 GiB computed in 64 bits, not wrapped.
    #[test]
    fn write_offset_past_four_gib() {
        // 5001 blocks of 1 MiB puts the last block index times the block size past u32::MAX while
        // keeping the input map small enough for a unit test.
        const BLOCK_SIZE: u64 = 1_048_576;
        const BLOCK_COUNT: u64 = 5001;

        let mut map = BlockMap::new();
        for idx in 0..BLOCK_COUNT {
            map.add(item(0, BLOCK_SIZE, idx * BLOCK_SIZE, BLOCK_SIZE, 0));
        }

        let delta = block_delta_new(
            &map,
            BLOCK_SIZE as usize,
            5,
            None,
            &CipherSpec::none(),
            CompressType::None,
        )
        .unwrap();
        assert_eq!(delta.read_list.len(), 1);
        let read = &delta.read_list[0];

        // The last block's offset must be (BLOCK_COUNT - 1) * BLOCK_SIZE, far past u32::MAX.
        let last_super_block = read.super_block_list.last().unwrap();
        let last_block = last_super_block.block_list.last().unwrap();
        assert_eq!(last_block.offset, (BLOCK_COUNT - 1) * BLOCK_SIZE);
        assert!(last_block.offset > u32::MAX as u64);
    }
}
