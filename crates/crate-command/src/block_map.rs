//! Block incremental map — port of `src/command/backup/blockMap.c` / `blockMap.h`.
//!
//! A block-incremental file's stored bytes end with the block map: the location (reference,
//! bundle id, offset, size) of every super block plus the per-block checksums, encoded as a
//! varint-128 stream. This module reads that map back ([`block_map_new_read`]) and writes it
//! ([`block_map_write`], the reserve of its inverse, needed by the block-incremental backup
//! path which is not yet ported).
//!
//! # Wire format
//!
//! - A varint-128 flag byte, currently always zero (a future version bit).
//! - References (an index into the manifest's reference list), super blocks, and blocks, each
//!   terminated by a `LAST` bit and delta-encoded where upstream can: the super-block stored
//!   size is the difference from the prior size (zig-zag encoded), and the super-block size is
//!   encoded as a block-count plus a possible remainder.
//!
//! The framing constants therefore carry the exact bit positions of `blockMap.c`:
//! `BLOCK_MAP_FLAG_*` and `BLOCK_MAP_*_SHIFT`.

use crate_error::{Error, Result, error_type};
use crate_io::{Buffer, IoRead, IoWrite};

/// `BLOCK_MAP_FLAG_LAST` — the last reference/super block.
const BLOCK_MAP_FLAG_LAST: u64 = 1;
/// `BLOCK_MAP_FLAG_OFFSET` — the reference carries an explicit offset.
const BLOCK_MAP_FLAG_OFFSET: u64 = 4;
/// `BLOCK_MAP_FLAG_BUNDLE_ID` — the reference carries a bundle id.
const BLOCK_MAP_FLAG_BUNDLE_ID: u64 = 2;
/// `BLOCK_MAP_FLAG_CONTINUE` — the reference continues a prior super block.
const BLOCK_MAP_FLAG_CONTINUE: u64 = 2;
/// `BLOCK_MAP_FLAG_CONTINUE_LAST` — the continued super block is last for the reference.
const BLOCK_MAP_FLAG_CONTINUE_LAST: u64 = 4;
/// `BLOCK_MAP_REFERENCE_SHIFT` — bits used for the reference index.
const BLOCK_MAP_REFERENCE_SHIFT: u32 = 3;
/// `BLOCK_MAP_FLAG_SUPER_BLOCK_SIZE_REMAINDER` — super block size has a remainder byte.
const BLOCK_MAP_FLAG_SUPER_BLOCK_SIZE_REMAINDER: u64 = 1;
/// `BLOCK_MAP_SUPER_BLOCK_SIZE_SHIFT` — bits used for the super block block-count.
const BLOCK_MAP_SUPER_BLOCK_SIZE_SHIFT: u32 = 1;
/// `BLOCK_MAP_FLAG_SUPER_BLOCK_CHANGE` — the super block size changed.
const BLOCK_MAP_FLAG_SUPER_BLOCK_CHANGE: u64 = 2;
/// `BLOCK_MAP_FLAG_SUPER_BLOCK_TOTAL_OFFSET` — block total is not the default.
const BLOCK_MAP_FLAG_SUPER_BLOCK_TOTAL_OFFSET: u64 = 4;
/// `BLOCK_MAP_SUPER_BLOCK_SHIFT` — bits used for the super block stored size.
const BLOCK_MAP_SUPER_BLOCK_SHIFT: u32 = 3;
/// `BLOCK_MAP_FLAG_BLOCK_TOTAL_OFFSET` — block total has an explicit offset.
const BLOCK_MAP_FLAG_BLOCK_TOTAL_OFFSET: u64 = 1;
/// `BLOCK_MAP_BLOCK_TOTAL_SHIFT` — bits used for the block total.
const BLOCK_MAP_BLOCK_TOTAL_SHIFT: u32 = 1;

/// The version flag bit position, currently always zero.
const BLOCK_MAP_FLAG_VERSION: u32 = 0;

/// One location of backed-up data, `BlockMapItem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockMapItem {
    /// Reference (index into the manifest reference list) to the backup holding the block.
    pub reference: u32,
    /// Super block size in bytes.
    pub super_block_size: u64,
    /// Bundle id where the block is stored (0 if not bundled).
    pub bundle_id: u64,
    /// Offset of the super block into the bundle/file.
    pub offset: u64,
    /// Stored super block size (with compression and encryption).
    pub size: u64,
    /// Block number inside the super block.
    pub block: u64,
    /// Checksum of the block (`checksum_size` leading bytes are meaningful).
    pub checksum: Vec<u8>,
}

/// The block map, `BlockMap` — an ordered list of [`BlockMapItem`].
#[derive(Clone, Debug, Default)]
pub struct BlockMap {
    items: Vec<BlockMapItem>,
}

impl BlockMap {
    /// Create an empty map, `blockMapNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Append an item, `blockMapAdd()`.
    pub fn add(&mut self, item: BlockMapItem) {
        self.items.push(item);
    }

    /// Get an item by index, `blockMapGet()`.
    #[must_use]
    pub fn get(&self, idx: usize) -> &BlockMapItem {
        &self.items[idx]
    }

    /// Get a mutable item by index. The block-incremental writer fills in each item's stored size
    /// and super block size once the super block it belongs to is closed.
    #[must_use]
    pub fn get_mut(&mut self, idx: usize) -> &mut BlockMapItem {
        &mut self.items[idx]
    }

    /// Number of items, `blockMapSize()`.
    #[must_use]
    pub fn size(&self) -> usize {
        self.items.len()
    }

    /// All items as a slice, for iteration.
    #[must_use]
    pub fn items(&self) -> &[BlockMapItem] {
        &self.items
    }
}

/// The running state of one reference while decoding, `BlockMapReference`.
#[derive(Clone, Debug)]
struct BlockMapReference {
    reference: u32,
    super_block_size: u64,
    bundle_id: u64,
    offset: u64,
    size: u64,
    block: u64,
}

/// Read a block map from an open [`IoRead`], `blockMapNewRead()`.
///
/// Read the map in full before returning anything: the layout is a sequence of references, each
/// with super blocks, each with blocks. The framing, bit flags and error classes are the wire
/// contract.
///
/// # Errors
/// `format` "block map version must be zero" when the version bit is set; `file-read` "unexpected
/// eof" when the stream ends mid-record (surfaced by the underlying reader).
pub fn block_map_new_read(
    map: &mut dyn IoRead,
    block_size: usize,
    checksum_size: usize,
) -> Result<BlockMap> {
    debug_assert!(block_size > 0);
    debug_assert!(checksum_size > 0);

    // Read flags. The version flag must currently be zero.
    let flags = map.read_var_int_u64()?;
    if flags & (1 << BLOCK_MAP_FLAG_VERSION) != 0 {
        return Err(Error::throw(
            error_type("format"),
            "block map version must be zero",
        ));
    }

    let mut result = BlockMap::new();
    let mut ref_list: Vec<BlockMapReference> = Vec::new();
    let mut size_last: i64 = 0;
    let mut reference_continue = false;

    loop {
        let reference_encoded = map.read_var_int_u64()?;
        let mut item = BlockMapItem {
            reference: (reference_encoded >> BLOCK_MAP_REFERENCE_SHIFT) as u32,
            super_block_size: 0,
            bundle_id: 0,
            offset: 0,
            size: 0,
            block: 0,
            checksum: vec![0u8; checksum_size],
        };

        let reference_pos = ref_list
            .iter()
            .position(|reference| reference.reference == item.reference);

        match reference_pos {
            // First time this reference has been read.
            None => {
                if reference_encoded & BLOCK_MAP_FLAG_BUNDLE_ID != 0 {
                    item.bundle_id = map.read_var_int_u64()?;
                }
                if reference_encoded & BLOCK_MAP_FLAG_OFFSET != 0 {
                    item.offset = map.read_var_int_u64()?;
                }
                item.super_block_size = block_size as u64;

                ref_list.push(BlockMapReference {
                    reference: item.reference,
                    super_block_size: item.super_block_size,
                    bundle_id: item.bundle_id,
                    offset: item.offset,
                    size: 0,
                    block: 0,
                });
            }
            // Reference read before.
            Some(pos) => {
                item.super_block_size = ref_list[pos].super_block_size;
                item.bundle_id = ref_list[pos].bundle_id;

                if reference_encoded & BLOCK_MAP_FLAG_CONTINUE != 0 {
                    item.offset = ref_list[pos].offset;
                    item.size = ref_list[pos].size;
                    reference_continue = true;
                } else {
                    item.offset = ref_list[pos].offset + ref_list[pos].size;

                    if reference_encoded & BLOCK_MAP_FLAG_OFFSET != 0 {
                        item.offset += map.read_var_int_u64()?;
                    }
                    ref_list[pos].offset = item.offset;
                }
            }
        }

        // The reference position we are mutating (either just pushed or found).
        let reference_pos = ref_list
            .iter()
            .position(|reference| reference.reference == item.reference)
            .expect("reference was just added or found");

        let mut super_block_first = true;

        loop {
            let super_block_encoded;

            if reference_continue {
                super_block_encoded = if reference_encoded & BLOCK_MAP_FLAG_CONTINUE_LAST != 0 {
                    BLOCK_MAP_FLAG_LAST
                } else {
                    0
                } | BLOCK_MAP_FLAG_SUPER_BLOCK_TOTAL_OFFSET;
                reference_continue = false;
            } else {
                super_block_encoded = map.read_var_int_u64()?;

                item.size = super_block_encoded >> BLOCK_MAP_SUPER_BLOCK_SHIFT;
                if size_last != 0 {
                    item.size = (zigzag_decode(item.size) + size_last) as u64;
                }

                if super_block_encoded & BLOCK_MAP_FLAG_SUPER_BLOCK_CHANGE != 0 {
                    let super_block_size_encoded = map.read_var_int_u64()?;
                    item.super_block_size = (super_block_size_encoded
                        >> BLOCK_MAP_SUPER_BLOCK_SIZE_SHIFT)
                        * block_size as u64;

                    if super_block_size_encoded & BLOCK_MAP_FLAG_SUPER_BLOCK_SIZE_REMAINDER != 0 {
                        item.super_block_size += map.read_var_int_u64()?;
                    }
                    ref_list[reference_pos].super_block_size = item.super_block_size;
                }

                if super_block_first {
                    ref_list[reference_pos].offset = item.offset;
                } else {
                    ref_list[reference_pos].offset += size_last as u64;
                }

                ref_list[reference_pos].size = item.size;
                ref_list[reference_pos].block = 0;
            }

            size_last = item.size as i64;
            super_block_first = false;

            // Block total for the super block.
            let block_total;
            if super_block_encoded & BLOCK_MAP_FLAG_SUPER_BLOCK_TOTAL_OFFSET != 0 {
                let block_total_encoded = map.read_var_int_u64()?;
                block_total = (block_total_encoded >> BLOCK_MAP_BLOCK_TOTAL_SHIFT) + 1;

                if block_total_encoded & BLOCK_MAP_FLAG_BLOCK_TOTAL_OFFSET != 0 {
                    ref_list[reference_pos].block += map.read_var_int_u64()?;
                }
            } else {
                block_total = item.super_block_size / block_size as u64
                    + if item.super_block_size % block_size as u64 == 0 {
                        0
                    } else {
                        1
                    };
            }

            for block_idx in 0..block_total {
                item.block = ref_list[reference_pos].block + block_idx;
                read_exact(map, &mut item.checksum, checksum_size)?;
                result.add(item.clone());
            }

            ref_list[reference_pos].block += block_total;
            item.offset += item.size;

            if super_block_encoded & BLOCK_MAP_FLAG_LAST != 0 {
                break;
            }
        }

        if reference_encoded & BLOCK_MAP_FLAG_LAST != 0 {
            break;
        }
    }

    Ok(result)
}

/// Read exactly `count` bytes into `into`, `ioRead()` of a checksum.
///
/// # Errors
/// `file-read` "unexpected eof" when the underlying stream ends before `count` bytes.
fn read_exact(read: &mut dyn IoRead, into: &mut [u8], count: usize) -> Result<()> {
    let mut buffer = Buffer::new(count);
    let mut total = 0;
    while total < count {
        buffer.set_used(0);
        let read = read.read(&mut buffer)?;
        if read == 0 {
            return Err(Error::throw(error_type("file-read"), "unexpected eof"));
        }
        into[total..total + read].copy_from_slice(&buffer.bytes()[..read]);
        total += read;
    }
    Ok(())
}

/// Decode a zig-zag encoded size delta, `cvtInt64FromZigZag()`.
fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

/// Encode a size delta with zig-zag, `cvtInt64ToZigZag()`.
fn zigzag_encode(value: i64) -> u64 {
    ((value as u64) << 1) ^ ((value >> 63) as u64)
}

/// Write a block map to an [`IoWrite`], `blockMapWrite()` — the inverse of [`block_map_new_read`].
///
/// # Panics
/// When the map is empty (upstream asserts `blockMapSize(this) > 0`).
///
/// # Errors
/// Underlying write errors.
pub fn block_map_write(
    map: &BlockMap,
    output: &mut dyn IoWrite,
    block_size: usize,
    checksum_size: usize,
) -> Result<()> {
    assert!(map.size() > 0, "block map must not be empty");
    assert!(block_size > 0, "block size must be greater than zero");

    // Write flags.
    output.write_var_int_u64(0)?;

    let mut ref_list: Vec<BlockMapReference> = Vec::new();
    let mut reference_idx = 0;
    let mut size_last: i64 = 0;
    let mut reference_continue = false;

    while reference_idx < map.size() {
        let reference = map.get(reference_idx);
        let mut super_block_idx = reference_idx;
        let mut block_idx = reference_idx;

        // Is this the last reference?
        let mut reference_encoded = BLOCK_MAP_FLAG_LAST;
        reference_idx += 1;
        while reference_idx < map.size() {
            if reference.reference != map.get(reference_idx).reference {
                reference_encoded = 0;
                break;
            }
            assert!(reference.offset <= map.get(reference_idx).offset);
            reference_idx += 1;
        }

        let reference_pos = ref_list
            .iter()
            .position(|item| item.reference == reference.reference);

        match reference_pos {
            // First write of this reference.
            None => {
                if reference.bundle_id > 0 {
                    reference_encoded |= BLOCK_MAP_FLAG_BUNDLE_ID;
                }
                if reference.offset > 0 {
                    reference_encoded |= BLOCK_MAP_FLAG_OFFSET;
                }

                output.write_var_int_u64(
                    reference_encoded | ((reference.reference as u64) << BLOCK_MAP_REFERENCE_SHIFT),
                )?;

                if reference_encoded & BLOCK_MAP_FLAG_BUNDLE_ID != 0 {
                    output.write_var_int_u64(reference.bundle_id)?;
                }
                if reference_encoded & BLOCK_MAP_FLAG_OFFSET != 0 {
                    output.write_var_int_u64(reference.offset)?;
                }

                ref_list.push(BlockMapReference {
                    reference: reference.reference,
                    super_block_size: block_size as u64,
                    bundle_id: reference.bundle_id,
                    offset: reference.offset,
                    size: 0,
                    block: 0,
                });
            }
            // Reference written before.
            Some(pos) => {
                assert!(reference.reference == ref_list[pos].reference);
                assert!(reference.bundle_id == ref_list[pos].bundle_id);
                assert!(reference.offset >= ref_list[pos].offset);

                if reference.offset == ref_list[pos].offset {
                    assert!(reference.super_block_size == ref_list[pos].super_block_size);
                    reference_encoded |= BLOCK_MAP_FLAG_CONTINUE;
                    reference_continue = true;
                } else {
                    if reference.offset > ref_list[pos].offset + ref_list[pos].size {
                        reference_encoded |= BLOCK_MAP_FLAG_OFFSET;
                    }

                    output.write_var_int_u64(
                        reference_encoded
                            | ((reference.reference as u64) << BLOCK_MAP_REFERENCE_SHIFT),
                    )?;

                    if reference_encoded & BLOCK_MAP_FLAG_OFFSET != 0 {
                        output.write_var_int_u64(
                            reference.offset - (ref_list[pos].offset + ref_list[pos].size),
                        )?;
                    }

                    ref_list[pos].offset = reference.offset;
                    ref_list[pos].size = reference.size;
                }
            }
        }

        while super_block_idx < reference_idx {
            let super_block = map.get(super_block_idx);
            let mut super_block_encoded = BLOCK_MAP_FLAG_LAST;

            super_block_idx += 1;
            while super_block_idx < reference_idx {
                if super_block.offset != map.get(super_block_idx).offset {
                    super_block_encoded = 0;
                    break;
                }
                super_block_idx += 1;
            }

            let block_total = (super_block_idx - block_idx) as u64;
            assert!(block_total > 0);

            if reference_continue
                || super_block.block != 0
                || block_total
                    != super_block.super_block_size / block_size as u64
                        + if super_block.super_block_size % block_size as u64 == 0 {
                            0
                        } else {
                            1
                        }
            {
                super_block_encoded |= BLOCK_MAP_FLAG_SUPER_BLOCK_TOTAL_OFFSET;
            }

            if reference_continue {
                assert!(
                    super_block.super_block_size
                        == ref_list[reference_pos.unwrap()].super_block_size
                );

                if super_block_encoded & BLOCK_MAP_FLAG_LAST != 0 {
                    reference_encoded |= BLOCK_MAP_FLAG_CONTINUE_LAST;
                }

                output.write_var_int_u64(
                    reference_encoded | ((reference.reference as u64) << BLOCK_MAP_REFERENCE_SHIFT),
                )?;
                reference_continue = false;
            } else {
                let reference_pos = ref_list
                    .iter()
                    .position(|item| item.reference == reference.reference)
                    .expect("reference exists");
                ref_list[reference_pos].offset = super_block.offset;
                ref_list[reference_pos].size = super_block.size;
                ref_list[reference_pos].block = 0;

                assert!(reference.super_block_size > 0);

                if super_block.super_block_size != ref_list[reference_pos].super_block_size {
                    super_block_encoded |= BLOCK_MAP_FLAG_SUPER_BLOCK_CHANGE;
                }

                output.write_var_int_u64(
                    super_block_encoded
                        | (if size_last == 0 {
                            super_block.size
                        } else {
                            zigzag_encode(super_block.size as i64 - size_last)
                        }) << BLOCK_MAP_SUPER_BLOCK_SHIFT,
                )?;

                if super_block_encoded & BLOCK_MAP_FLAG_SUPER_BLOCK_CHANGE != 0 {
                    let super_block_size_encoded = (super_block.super_block_size
                        / block_size as u64)
                        << BLOCK_MAP_SUPER_BLOCK_SIZE_SHIFT
                        | if super_block.super_block_size % block_size as u64 == 0 {
                            0
                        } else {
                            BLOCK_MAP_FLAG_SUPER_BLOCK_SIZE_REMAINDER
                        };

                    output.write_var_int_u64(super_block_size_encoded)?;

                    if super_block_size_encoded & BLOCK_MAP_FLAG_SUPER_BLOCK_SIZE_REMAINDER != 0 {
                        output
                            .write_var_int_u64(super_block.super_block_size % block_size as u64)?;
                    }

                    ref_list[reference_pos].super_block_size = super_block.super_block_size;
                }
            }

            size_last = super_block.size as i64;

            if super_block_encoded & BLOCK_MAP_FLAG_SUPER_BLOCK_TOTAL_OFFSET != 0 {
                let reference_pos = ref_list
                    .iter()
                    .position(|item| item.reference == reference.reference)
                    .expect("reference exists");
                let block_total_encoded = (block_total - 1) << BLOCK_MAP_BLOCK_TOTAL_SHIFT
                    | if super_block.block > ref_list[reference_pos].block {
                        BLOCK_MAP_FLAG_BLOCK_TOTAL_OFFSET
                    } else {
                        0
                    };

                output.write_var_int_u64(block_total_encoded)?;

                if block_total_encoded & BLOCK_MAP_FLAG_BLOCK_TOTAL_OFFSET != 0 {
                    output.write_var_int_u64(super_block.block - ref_list[reference_pos].block)?;
                    ref_list[reference_pos].block = super_block.block;
                }
            }

            let reference_pos = ref_list
                .iter()
                .position(|item| item.reference == reference.reference)
                .expect("reference exists");
            assert!(super_block.block >= ref_list[reference_pos].block);
            ref_list[reference_pos].block += block_total;

            // Write the checksums for the blocks in this super block.
            for idx in block_idx..super_block_idx {
                let item = map.get(idx);
                output.write(&Buffer::from_bytes(&item.checksum[..checksum_size]))?;
            }

            block_idx = super_block_idx;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_io::Read;
    use crate_io::buffer_read::BufferRead;
    use crate_io::buffer_write::BufferWrite;

    fn item(
        reference: u32,
        super_block_size: u64,
        offset: u64,
        size: u64,
        block: u64,
        checksum: &[u8],
    ) -> BlockMapItem {
        BlockMapItem {
            reference,
            super_block_size,
            bundle_id: 0,
            offset,
            size,
            block,
            checksum: checksum.to_vec(),
        }
    }

    /// Decoding a single super block written by hand mirrors the wire format exactly: a zero
    /// version flag, one continuing reference, a stored size of 100 delta-encoded against zero and
    /// one checksum. The bytes are literals, never produced by the code under test.
    #[test]
    fn literal_map_decodes() {
        let checksum: Vec<u8> = (1..=11).collect();
        let mut map: Vec<u8> = vec![0x00, 0x01, 0xa1, 0x06];
        map.extend_from_slice(&checksum);

        let buffer = Buffer::from_bytes(&map);
        let mut read = Read::new_open(BufferRead::new(&buffer)).unwrap();
        let decoded = block_map_new_read(&mut read, 8192, 11).unwrap();

        assert_eq!(decoded.size(), 1);
        let got = decoded.get(0);
        assert_eq!(got.reference, 0);
        assert_eq!(got.super_block_size, 8192);
        assert_eq!(got.bundle_id, 0);
        assert_eq!(got.offset, 0);
        assert_eq!(got.size, 100);
        assert_eq!(got.block, 0);
        assert_eq!(got.checksum, checksum);
    }

    /// Two super blocks of two blocks each (the restoreTest.c shape) round-trip through the
    /// writer and reader, so the packed framing is symmetric.
    #[test]
    fn write_read_round_trip() {
        let mut source = BlockMap::new();
        source.add(item(0, 6, 0, 6, 0, &[0x11; 5]));
        source.add(item(0, 6, 0, 6, 1, &[0x22; 5]));
        source.add(item(0, 6, 6, 6, 0, &[0x33; 5]));
        source.add(item(0, 6, 6, 6, 1, &[0x44; 5]));

        let mut written = Buffer::new(0);
        {
            let mut write = BufferWrite::new_open(&mut written).unwrap();
            block_map_write(&source, &mut write, 3, 5).unwrap();
            write.close().unwrap();
        }

        // The packed bytes match the hand-encoded literal below.
        assert_eq!(
            written.bytes(),
            &[
                0x00, 0x01, 0x32, 0x04, 0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22,
                0x01, 0x33, 0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44, 0x44,
            ][..]
        );

        let mut read = Read::new_open(BufferRead::new(&written)).unwrap();
        let decoded = block_map_new_read(&mut read, 3, 5).unwrap();

        assert_eq!(decoded.size(), 4);
        assert_eq!(decoded.get(0), &source.items()[0]);
        assert_eq!(decoded.get(1), &source.items()[1]);
        assert_eq!(decoded.get(2), &source.items()[2]);
        assert_eq!(decoded.get(3), &source.items()[3]);
    }

    /// A non-zero version flag is rejected with the format error upstream throws.
    #[test]
    fn version_flag_must_be_zero() {
        let buffer = Buffer::from_bytes(&[0x01]);
        let mut read = Read::new_open(BufferRead::new(&buffer)).unwrap();
        let err = block_map_new_read(&mut read, 8192, 11).unwrap_err();
        assert_eq!(err.name(), "format");
        assert_eq!(err.message(), "block map version must be zero");
    }
}
