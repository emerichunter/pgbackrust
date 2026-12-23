//! Block incremental filter — port of `src/command/backup/blockIncr.c` / `blockIncr.h`.
//!
//! The block-incremental filter is the write side of `--repo-block`. It consumes the raw bytes of
//! a file, splits them into fixed-size blocks, hashes each block with xxHash, and compares the hash
//! against the block map of the prior backup. Blocks that are new or changed are grouped into
//! *super blocks*, compressed and encrypted together, and written to the repository. Blocks that
//! are unchanged are recorded as a reference to the prior backup, so only the map entry is stored.
//!
//! The output of the filter is the super block list followed by the block map; the filter's result
//! is the size of the map, which the backup layer records as `block-incr-map-size` so the map can be
//! read back separately (see [`crate::block_map`] and [`crate::block_delta`]).
//!
//! # Wire format (a compatibility surface)
//!
//! - parameter list: `u64 superBlockSize`, `u64 blockSize`, `u64 checksumSize`, `u32 reference`,
//!   `u64 bundleId`, `u64 bundleOffset`, `bin blockMapPrior`, `pack compressParam`,
//!   (`strid compressType` when `compressParam` is present), `pack encryptParam`
//! - result: `u64 blockMapSize`
//!
//! The super block list is `blockMapSize` bytes from the end of the filter output. The block map
//! itself is encrypted when the repository is encrypted but never compressed, exactly as upstream.
//!
//! # Chunking
//!
//! Upstream's `inputSame` machinery exists because its output buffer is fixed. Rust's output buffer
//! grows, so this port consumes every byte it is given in one call and never replays input. The
//! bytes produced are identical: the block boundaries are decided by `blockSize`, not by how the
//! caller chunks the stream.

use crate_crypto::cipher_block::CipherBlock;
use crate_crypto::{cipher_block_new_pack, xx_hash_one};
use crate_error::{Error, Result, error_type};
use crate_io::IoWrite;
use crate_io::Read;
use crate_io::buffer_read::BufferRead;
use crate_io::buffer_write::BufferWrite;
use crate_io::compress::CompressType;
use crate_io::filter::Filter;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::Buffer;

use crate::block_map::{BlockMap, BlockMapItem, block_map_new_read, block_map_write};

/// `BLOCK_INCR_FILTER_TYPE` — `STRID5("blk-incr", 0x90dc9dad820)`.
pub const BLOCK_INCR_FILTER_TYPE: u64 = 0x90dc9dad820;

/// gz compress filter type (`src/common/compress/gz/compress.h`).
const GZ_COMPRESS_FILTER_TYPE: u64 = 0x20d1ef470;
/// bz2 compress filter type.
const BZ2_COMPRESS_FILTER_TYPE: u64 = 0x41a3df3420;
/// lz4 compress filter type.
const LZ4_COMPRESS_FILTER_TYPE: u64 = 0x103436e068c1;
/// zst compress filter type.
const ZST_COMPRESS_FILTER_TYPE: u64 = 0x41a3dd27a0;

/// The parameters `blockIncrNew()` takes, grouped so the signature stays readable.
///
/// `compress` and `encrypt_param` describe the filters a super block is written through. Upstream
/// passes live `IoFilter`s and duplicates their parameter lists; here the compression filter is
/// rebuilt per super block from its type and parameters, and the cipher from its parameter pack.
#[derive(Debug, Default)]
pub struct BlockIncrNew<'a> {
    /// Super block size before rounding up to a whole number of blocks.
    pub super_block_size: u64,
    /// Block size.
    pub block_size: usize,
    /// Checksum size.
    pub checksum_size: usize,
    /// Current backup reference.
    pub reference: u32,
    /// Bundle id.
    pub bundle_id: u64,
    /// Offset of the file inside the bundle.
    pub bundle_offset: u64,
    /// Prior block map, when this backup has a reference.
    pub block_map_prior: Option<&'a Buffer>,
    /// Compression filter, or `None` for an uncompressed super block.
    pub compress: Option<&'a dyn Filter>,
    /// Encrypt filter parameter pack, or `None` for an unencrypted super block.
    pub encrypt_param: Option<&'a [u8]>,
}

/// A compression filter described by its type id and its parameter pack, so a fresh filter can be
/// created for every super block (each super block is its own compression stream).
#[derive(Clone, Debug)]
struct CompressSpec {
    type_id: u64,
    level: i32,
    raw: bool,
}

impl CompressSpec {
    /// Parse the type id and parameter pack of a compression filter (`compressFilterPack()`).
    fn from_filter(filter: &dyn Filter) -> Self {
        let (level, raw) = match filter.param_list() {
            Some(param) => {
                let mut reader = PackRead::new(param);
                (
                    reader.read_i32(ReadParam::Default).unwrap_or(0),
                    reader.read_bool(ReadParam::Default).unwrap_or(false),
                )
            }
            None => (0, false),
        };

        Self {
            type_id: filter.filter_type(),
            level,
            raw,
        }
    }

    /// The [`CompressType`] for this filter type id.
    fn compress_type(&self) -> Option<CompressType> {
        match self.type_id {
            GZ_COMPRESS_FILTER_TYPE => Some(CompressType::Gz),
            BZ2_COMPRESS_FILTER_TYPE => Some(CompressType::Bz2),
            LZ4_COMPRESS_FILTER_TYPE => Some(CompressType::Lz4),
            ZST_COMPRESS_FILTER_TYPE => Some(CompressType::Zst),
            _ => None,
        }
    }

    /// Create a fresh compression filter for a new super block.
    fn filter(&self) -> Box<dyn Filter> {
        self.compress_type()
            .expect("known compression filter type")
            .compress_filter(self.level, self.raw)
            .expect("compression filter")
    }
}

/// Build a compression filter from its filter type id and parameter pack, the reverse of
/// [`CompressSpec::from_filter`].
///
/// # Errors
/// `assert` when the type id is not a compression filter, and any pack or codec error.
fn compress_filter_from_pack(type_id: u64, param: &[u8]) -> Result<Box<dyn Filter>> {
    let mut reader = PackRead::new(param);
    let level = reader.read_i32(ReadParam::Default)?;
    let raw = reader.read_bool(ReadParam::Default)?;

    let spec = CompressSpec {
        type_id,
        level,
        raw,
    };

    let compress = spec
        .compress_type()
        .ok_or_else(|| Error::throw(error_type("assert"), "unknown compression filter type"))?;

    compress.compress_filter(spec.level, spec.raw)
}

/// The write pipeline for one super block: the compression filter and cipher are opened when the
/// first block of the super block is written and closed when the super block is flushed, so the
/// whole super block is one compression stream and one cipher stream.
struct SuperBlockWriter {
    compress: Option<Box<dyn Filter>>,
    cipher: Option<CipherBlock>,
}

impl SuperBlockWriter {
    fn new(compress: Option<&CompressSpec>, encrypt_param: Option<&[u8]>) -> Self {
        Self {
            compress: compress.map(CompressSpec::filter),
            cipher: encrypt_param.map(|param| {
                cipher_block_new_pack(param).expect("block incr encrypt filter from pack")
            }),
        }
    }

    /// Feed one block through the compression and encryption filters into `out`.
    fn write(&mut self, block: &[u8], out: &mut Vec<u8>) {
        let compressed: Vec<u8> = match self.compress.as_mut() {
            Some(compress) => {
                let mut buffer = Buffer::new(block.len() + 1024);
                compress.process_in_out(Some(&Buffer::from_bytes(block)), &mut buffer);
                buffer.bytes().to_vec()
            }
            None => block.to_vec(),
        };

        emit_cipher(&mut self.cipher, &compressed, out);
    }

    /// Flush the compression trailer and the cipher's final block.
    fn finish(&mut self, out: &mut Vec<u8>) {
        let SuperBlockWriter { compress, cipher } = self;

        if let Some(compress) = compress.as_mut() {
            loop {
                let mut buffer = Buffer::new(64 * 1024);
                compress.process_in_out(None, &mut buffer);
                let data = buffer.bytes().to_vec();

                if data.is_empty() {
                    break;
                }

                emit_cipher(cipher, &data, out);

                if compress.done() {
                    break;
                }
            }
        }

        if let Some(cipher) = cipher.as_mut() {
            cipher.finish(out).expect("block incr cipher finish");
        }
    }
}

/// Run `data` through the cipher (when configured) and append to `out`.
fn emit_cipher(cipher: &mut Option<CipherBlock>, data: &[u8], out: &mut Vec<u8>) {
    match cipher.as_mut() {
        Some(cipher) => cipher
            .process(data, out)
            .expect("block incr cipher process"),
        None => out.extend_from_slice(data),
    }
}

/// Streaming block-incremental filter, `BlockIncr`.
pub struct BlockIncr {
    /// Current backup reference, stored in each new block map item.
    reference: u32,
    /// Bundle id.
    bundle_id: u64,

    /// Compression filter type and parameters, or `None` for an uncompressed super block.
    compress_spec: Option<CompressSpec>,
    /// Encrypt filter parameters, or `None` for an unencrypted super block.
    encrypt_param: Option<Vec<u8>>,

    /// Block number in the file.
    block_no: u32,
    /// Block number inside the current super block.
    super_block_no: u64,
    /// Offset of the next super block in the repository file.
    block_offset: u64,
    /// Super block size, rounded up to a whole number of blocks.
    super_block_size: u64,
    /// Block size.
    block_size: usize,
    /// Checksum size.
    checksum_size: usize,
    /// The block currently being filled.
    block: Vec<u8>,

    /// Filter output: the super block list followed by the block map.
    block_out: Vec<u8>,
    /// Write pipeline for the super block being accumulated.
    super_block_writer: Option<SuperBlockWriter>,
    /// Offset into `block_out` where the current super block began.
    super_block_begin: usize,
    /// Indices into `block_map_out` whose size/super block size are set when the super block closes.
    block_out_list: Vec<usize>,
    /// Raw bytes written to the current super block (excluding block numbers).
    block_out_size: usize,
    /// How much of `block_out` has already been handed to the caller.
    block_out_offset: usize,

    /// Prior block map, when this backup has a reference.
    block_map_prior: Option<BlockMap>,
    /// Output block map.
    block_map_out: BlockMap,
    /// Size of the written block map (0 when no map is written).
    block_map_out_size: u64,
    /// Write the block map (at least one new or changed block, or a truncated list).
    block_map_write: bool,

    /// Input is complete and the filter has produced its final bytes.
    finalized: bool,
    /// Pack-encoded parameters, the wire representation.
    param_list: Vec<u8>,
}

impl std::fmt::Debug for BlockIncr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockIncr")
            .field("super_block_size", &self.super_block_size)
            .field("block_size", &self.block_size)
            .finish()
    }
}

/// Create a block incremental filter, `blockIncrNew()`.
///
/// # Panics
/// When `block_size` or `checksum_size` is zero, or the prior block map cannot be parsed.
#[must_use]
pub fn block_incr_new(context: BlockIncrNew<'_>) -> Box<dyn Filter> {
    let BlockIncrNew {
        super_block_size,
        block_size,
        checksum_size,
        reference,
        bundle_id,
        bundle_offset,
        block_map_prior,
        compress,
        encrypt_param,
    } = context;

    assert!(block_size > 0, "block size must be greater than zero");
    assert!(checksum_size > 0, "checksum size must be greater than zero");

    // Round the super block size up to a whole number of blocks.
    let super_block_size = (super_block_size / block_size as u64
        + if super_block_size % block_size as u64 == 0 {
            0
        } else {
            1
        })
        * block_size as u64;

    // Load the prior block map, when present.
    let prior = block_map_prior.map(|buffer| {
        let mut read = Read::new_open(BufferRead::new(buffer)).expect("prior map read");
        block_map_new_read(&mut read, block_size, checksum_size).expect("prior block map parse")
    });

    let compress_spec = compress.map(CompressSpec::from_filter);
    let compress_param = compress.and_then(|filter| filter.param_list().map(<[u8]>::to_vec));
    let encrypt_param = encrypt_param.map(<[u8]>::to_vec);

    // Build the parameter list, the exact field sequence `blockIncrNew()` writes.
    let param_list = {
        let mut writer = PackWrite::new(64);

        writer
            .write_u64(super_block_size, WriteParam::Default)
            .expect("super block size");
        writer
            .write_u64(block_size as u64, WriteParam::Default)
            .expect("block size");
        writer
            .write_u64(checksum_size as u64, WriteParam::Default)
            .expect("checksum size");
        writer
            .write_u32(reference, WriteParam::Default)
            .expect("reference");
        writer
            .write_u64(bundle_id, WriteParam::Default)
            .expect("bundle id");
        writer
            .write_u64(bundle_offset, WriteParam::Default)
            .expect("bundle offset");
        writer
            .write_bin(block_map_prior, IdParam::Default)
            .expect("prior block map");
        writer
            .write_pack(compress_param.as_deref(), IdParam::Default)
            .expect("compress param");

        if compress_param.is_some() {
            writer
                .write_str_id(
                    compress_spec.as_ref().expect("compress spec").type_id,
                    WriteParam::Default,
                )
                .expect("compress type");
        }

        writer
            .write_pack(encrypt_param.as_deref(), IdParam::Default)
            .expect("encrypt param");
        writer.write_end().expect("param pack end");

        writer.result().to_vec()
    };

    Box::new(BlockIncr {
        reference,
        bundle_id,
        compress_spec,
        encrypt_param,
        block_no: 0,
        super_block_no: 0,
        block_offset: bundle_offset,
        super_block_size,
        block_size,
        checksum_size,
        block: Vec::new(),
        block_out: Vec::new(),
        super_block_writer: None,
        super_block_begin: 0,
        block_out_list: Vec::new(),
        block_out_size: 0,
        block_out_offset: 0,
        block_map_prior: prior,
        block_map_out: BlockMap::new(),
        block_map_out_size: 0,
        block_map_write: false,
        finalized: false,
        param_list,
    })
}

/// Reconstruct a block incremental filter from its parameter pack, `blockIncrNewPack()`.
///
/// # Errors
/// FormatError when the parameter pack is malformed, and any codec error from the compression or
/// encryption filters.
pub fn block_incr_new_pack(param_list: &[u8]) -> Result<Box<dyn Filter>> {
    let mut reader = PackRead::new(param_list);
    let super_block_size = reader.read_u64(ReadParam::Default)?;
    let block_size = reader.read_u64(ReadParam::Default)? as usize;
    let checksum_size = reader.read_u64(ReadParam::Default)? as usize;
    let reference = reader.read_u32(ReadParam::Default)?;
    let bundle_id = reader.read_u64(ReadParam::Default)?;
    let bundle_offset = reader.read_u64(ReadParam::Default)?;
    let block_map_prior = reader.read_bin(IdParam::Default)?;

    let compress_param = reader.read_pack(IdParam::Default)?;
    let compress = match compress_param.as_deref() {
        Some(param) => {
            let type_id = reader.read_str_id(ReadParam::Default)?;
            Some(compress_filter_from_pack(type_id, param)?)
        }
        None => None,
    };

    let encrypt_param = reader.read_pack(IdParam::Default)?;

    let prior_buffer = block_map_prior.as_deref().map(Buffer::from_bytes);

    Ok(block_incr_new(BlockIncrNew {
        super_block_size,
        block_size,
        checksum_size,
        reference,
        bundle_id,
        bundle_offset,
        block_map_prior: prior_buffer.as_ref(),
        compress: compress.as_deref(),
        encrypt_param: encrypt_param.as_deref(),
    }))
}

impl BlockIncr {
    /// Process one complete (or final partial) block, `blockIncrProcess()`'s block branch.
    fn process_block(&mut self) {
        let checksum = xx_hash_one(self.checksum_size, &self.block);

        // Does the block exist in the prior map and is the checksum unchanged?
        let item_in = self
            .block_map_prior
            .as_ref()
            .filter(|map| (self.block_no as usize) < map.size())
            .map(|map| map.get(self.block_no as usize).clone());

        let changed = match &item_in {
            None => true,
            Some(item) => {
                item.checksum.len() < self.checksum_size
                    || item.checksum[..self.checksum_size] != checksum.bytes()[..self.checksum_size]
            }
        };

        if changed {
            // Begin the super block on the first changed block.
            if self.super_block_writer.is_none() {
                self.super_block_begin = self.block_out.len();
                self.super_block_writer = Some(SuperBlockWriter::new(
                    self.compress_spec.as_ref(),
                    self.encrypt_param.as_deref(),
                ));
            }

            // Copy the block through the filters and zero the block buffer.
            let block = std::mem::take(&mut self.block);
            self.block_out_size += block.len();
            {
                let BlockIncr {
                    super_block_writer,
                    block_out,
                    ..
                } = self;
                super_block_writer
                    .as_mut()
                    .expect("super block writer")
                    .write(&block, block_out);
            }

            // Write to the block map. The stored size and super block size are filled in when the
            // super block closes.
            let item = BlockMapItem {
                reference: self.reference,
                super_block_size: self.super_block_size,
                bundle_id: self.bundle_id,
                offset: self.block_offset,
                size: 0,
                block: self.super_block_no,
                checksum: checksum.bytes().to_vec(),
            };

            let idx = self.block_map_out.size();
            self.block_map_out.add(item);
            self.block_out_list.push(idx);

            self.super_block_no += 1;
        } else {
            // Write a reference to the block in the prior backup.
            self.block_map_out
                .add(item_in.expect("unchanged block has a prior item"));
            self.block.clear();
        }

        self.block_no += 1;

        // Flush the super block when it reaches the target size.
        if self.super_block_writer.is_some()
            && self.block_out_size >= self.super_block_size as usize
        {
            self.flush_super_block();
        }
    }

    /// Close the current super block and fill in the stored size of its block map items,
    /// `blockIncrProcess()`'s super block branch.
    fn flush_super_block(&mut self) {
        let mut writer = self.super_block_writer.take().expect("super block writer");
        writer.finish(&mut self.block_out);

        let stored_size = (self.block_out.len() - self.super_block_begin) as u64;

        for &idx in &self.block_out_list {
            let item = self.block_map_out.get_mut(idx);
            item.size = stored_size;
            item.super_block_size = self.block_out_size as u64;
        }

        self.block_out_list.clear();
        self.block_offset += stored_size;
        self.block_out_size = 0;
        self.super_block_no = 0;

        // A new or changed block was written, so the map must be stored.
        self.block_map_write = true;
    }

    /// Serialise the output block map, encrypted when the repository is encrypted and never
    /// compressed.
    fn write_map(&self) -> Vec<u8> {
        let mut plain = Buffer::new(0);
        {
            let mut write = BufferWrite::new_open(&mut plain).expect("map buffer write");
            block_map_write(
                &self.block_map_out,
                &mut write,
                self.block_size,
                self.checksum_size,
            )
            .expect("block map write");
            write.close().expect("map write close");
        }

        match self.encrypt_param.as_deref() {
            Some(param) => {
                let mut cipher = cipher_block_new_pack(param).expect("map cipher from pack");
                let mut out = Vec::new();
                cipher
                    .process(plain.bytes(), &mut out)
                    .expect("map cipher process");
                cipher.finish(&mut out).expect("map cipher finish");
                out
            }
            None => plain.bytes().to_vec(),
        }
    }

    /// Consume input bytes into blocks, processing each full block as it completes.
    fn process_input(&mut self, data: &[u8]) {
        let mut offset = 0;

        while offset < data.len() {
            let remains = self.block_size - self.block.len();
            let take = remains.min(data.len() - offset);
            self.block.extend_from_slice(&data[offset..offset + take]);
            offset += take;

            if self.block.len() == self.block_size {
                self.process_block();
            }
        }
    }

    /// Finish the file: flush the partial block, the open super block and the block map.
    fn finish(&mut self) {
        if self.finalized {
            return;
        }

        // Flush a partial block.
        if !self.block.is_empty() {
            self.process_block();
        }

        // Flush an open super block.
        if self.super_block_writer.is_some() {
            self.flush_super_block();
        }

        // Write the block map when there are new or changed blocks, or the block list was
        // truncated. A map with no blocks is never written because it cannot be read back.
        if self.block_map_write
            || (self.block_map_prior.is_some()
                && self.block_map_out.size() > 0
                && self.block_map_out.size()
                    < self.block_map_prior.as_ref().expect("prior map").size())
        {
            let begin = self.block_out.len();
            let map = self.write_map();
            self.block_out.extend_from_slice(&map);
            self.block_map_out_size = (self.block_out.len() - begin) as u64;
        }

        self.finalized = true;
    }

    /// Hand the super block list and map to the caller's output buffer.
    fn flush_output(&mut self, output: &mut Buffer) {
        // While a super block is open its bytes stay in `block_out` so the map write can measure
        // from a stable offset, exactly as upstream delays the copy until the writer is closed.
        if self.super_block_writer.is_some() {
            return;
        }

        if self.block_out_offset < self.block_out.len() {
            let _ = output.append(&self.block_out[self.block_out_offset..]);
            self.block_out.clear();
            self.block_out_offset = 0;
        }
    }
}

impl Filter for BlockIncr {
    fn filter_type(&self) -> u64 {
        BLOCK_INCR_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param_list)
    }

    fn produces_output(&self) -> bool {
        true
    }

    fn done(&self) -> bool {
        self.finalized
    }

    fn process_in_out(&mut self, input: Option<&Buffer>, output: &mut Buffer) {
        match input {
            Some(input) => self.process_input(input.bytes()),
            None => self.finish(),
        }

        self.flush_output(output);
    }

    fn result(&mut self) -> Option<Vec<u8>> {
        let mut writer = PackWrite::new(16);
        writer
            .write_u64(self.block_map_out_size, WriteParam::Default)
            .ok()?;
        writer.write_end().ok()?;
        Some(writer.result().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_crypto::CIPHER_MODE_ENCRYPT;

    /// Build a filter with the given super block / block / checksum sizes, reference and location.
    fn filter(
        super_block_size: u64,
        block_size: usize,
        checksum_size: usize,
        reference: u32,
        bundle_id: u64,
        bundle_offset: u64,
        block_map_prior: Option<&Buffer>,
    ) -> Box<dyn Filter> {
        block_incr_new(BlockIncrNew {
            super_block_size,
            block_size,
            checksum_size,
            reference,
            bundle_id,
            bundle_offset,
            block_map_prior,
            ..BlockIncrNew::default()
        })
    }

    /// Run `input` through a filter and return `(output, mapSize)`.
    fn run(filter: &mut Box<dyn Filter>, input: &[u8]) -> (Vec<u8>, u64) {
        let mut output = Buffer::new(256);
        filter.process_in_out(Some(&Buffer::from_bytes(input)), &mut output);
        while !filter.done() {
            let mut more = Buffer::new(256);
            filter.process_in_out(None, &mut more);
            if more.used() == 0 {
                break;
            }
            let _ = output.append(more.bytes());
        }

        let result = filter.result().expect("result");
        let mut reader = PackRead::new(&result);
        let map_size = reader.read_u64(ReadParam::Default).expect("map size");
        (output.bytes().to_vec(), map_size)
    }

    /// Read a block map from raw bytes.
    fn read_map(bytes: &[u8], block_size: usize, checksum_size: usize) -> BlockMap {
        let buffer = Buffer::from_bytes(bytes);
        let mut read = Read::new_open(BufferRead::new(&buffer)).unwrap();
        block_map_new_read(&mut read, block_size, checksum_size).unwrap()
    }

    /// `backupTest.c` "full backup with zero block": no input, no map, empty output.
    #[test]
    fn full_backup_with_zero_block() {
        let mut filter = filter(3, 3, 6, 0, 0, 0, None);
        let (output, map_size) = run(&mut filter, b"");
        assert_eq!(map_size, 0);
        assert!(output.is_empty());
    }

    /// `backupTest.c` "full backup with partial block": two bytes, one partial block, map size 13.
    #[test]
    fn full_backup_with_partial_block() {
        let mut filter = filter(3, 3, 8, 0, 0, 0, None);
        let (output, map_size) = run(&mut filter, b"12");

        assert_eq!(map_size, 13);
        assert_eq!(
            &output[..output.len() - map_size as usize],
            b"12",
            "block list"
        );

        // The map reads back with a single block referencing offset 0 size 2.
        let map_bytes = &output[output.len() - map_size as usize..];
        let map = read_map(map_bytes, 3, 8);
        assert_eq!(map.size(), 1);
        assert_eq!(map.get(0).reference, 0);
        assert_eq!(map.get(0).offset, 0);
        assert_eq!(map.get(0).size, 2);
        assert_eq!(map.get(0).super_block_size, 2);
        assert_eq!(map.get(0).block, 0);
    }

    /// `backupTest.c` "full backup": three blocks, each its own super block, map size 31.
    #[test]
    fn full_backup() {
        let param_list = {
            let filter = filter(2, 3, 8, 2, 4, 5, None);
            filter.param_list().expect("param list").to_vec()
        };
        let mut filter = block_incr_new_pack(&param_list).expect("pack round-trip");
        let (output, map_size) = run(&mut filter, b"ABCXYZ123");

        assert_eq!(map_size, 31);
        assert_eq!(&output[..output.len() - map_size as usize], b"ABCXYZ123");

        let map_bytes = &output[output.len() - map_size as usize..];
        let map = read_map(map_bytes, 3, 8);
        assert_eq!(map.size(), 3);
        for (idx, item) in map.items().iter().enumerate() {
            assert_eq!(item.reference, 2);
            assert_eq!(item.bundle_id, 4);
            assert_eq!(item.offset, 5 + idx as u64 * 3);
            assert_eq!(item.size, 3);
            assert_eq!(item.super_block_size, 3);
            assert_eq!(item.block, 0);
        }
    }

    /// `backupTest.c` "diff/incr backup": the changed first block is stored fresh, the unchanged
    /// second and third blocks reference the prior backup, and the appended byte is a new partial
    /// block.
    #[test]
    fn diff_incr_backup() {
        // Build the prior map from the full backup of "ABCXYZ123".
        let (prior_output, prior_map_size) = run(&mut filter(2, 3, 8, 2, 4, 5, None), b"ABCXYZ123");
        let prior_map =
            Buffer::from_bytes(&prior_output[prior_output.len() - prior_map_size as usize..]);

        let param_list = {
            let filter = filter(3, 3, 8, 3, 0, 0, Some(&prior_map));
            filter.param_list().expect("param list").to_vec()
        };
        let mut filter = block_incr_new_pack(&param_list).expect("pack round-trip");
        let (output, map_size) = run(&mut filter, b"ACCXYZ123@");

        assert_eq!(map_size, 44);
        assert_eq!(
            &output[..output.len() - map_size as usize],
            b"ACC@",
            "block list"
        );

        let map_bytes = &output[output.len() - map_size as usize..];
        let map = read_map(map_bytes, 3, 8);

        // Block 0 is fresh in this backup (reference 3), block 3 is the appended byte.
        assert_eq!(map.get(0).reference, 3);
        assert_eq!(map.get(0).offset, 0);
        assert_eq!(map.get(0).size, 3);
        assert_eq!(map.get(3).reference, 3);
        assert_eq!(map.get(3).offset, 3);
        assert_eq!(map.get(3).size, 1);

        // Blocks 1 and 2 reference the prior backup.
        assert_eq!(map.get(1).reference, 2);
        assert_eq!(map.get(1).bundle_id, 4);
        assert_eq!(map.get(1).offset, 8);
        assert_eq!(map.get(2).reference, 2);
        assert_eq!(map.get(2).offset, 11);
    }

    /// `backupTest.c` "diff/incr backup with identical data": nothing changed, so no map is written
    /// and the repository output is empty.
    #[test]
    fn diff_incr_backup_with_identical_data() {
        let (prior_output, prior_map_size) = run(&mut filter(3, 3, 8, 2, 4, 5, None), b"ABCXYZ123");
        let prior_map =
            Buffer::from_bytes(&prior_output[prior_output.len() - prior_map_size as usize..]);

        let mut filter = filter(3, 3, 8, 3, 0, 0, Some(&prior_map));
        let (output, map_size) = run(&mut filter, b"ABCXYZ123");

        assert_eq!(map_size, 0);
        assert!(output.is_empty());
    }

    /// `backupTest.c` "full backup with larger super block": a 6-byte super block holds two blocks,
    /// then a third super block holds the last.
    #[test]
    fn full_backup_with_larger_super_block() {
        let mut filter = filter(6, 3, 8, 2, 4, 5, None);
        let (output, map_size) = run(&mut filter, b"ABCXYZ123");

        assert_eq!(map_size, 32);
        assert_eq!(&output[..output.len() - map_size as usize], b"ABCXYZ123");

        let map_bytes = &output[output.len() - map_size as usize..];
        let map = read_map(map_bytes, 3, 8);
        assert_eq!(map.size(), 3);
        assert_eq!(map.get(0).super_block_size, 6);
        assert_eq!(map.get(0).block, 0);
        assert_eq!(map.get(1).super_block_size, 6);
        assert_eq!(map.get(1).block, 1);
        assert_eq!(map.get(2).super_block_size, 3);
        assert_eq!(map.get(2).block, 0);
    }

    /// `backupTest.c` "new filter from pack": a filter with a gz compression filter and an
    /// encryption filter round-trips through its parameter pack.
    #[test]
    fn new_filter_from_pack() {
        let compress = CompressType::Gz
            .compress_filter(1, true)
            .expect("compress filter");

        // Encrypt parameter pack: u64 mode, inline spec, u32 header (1 = none).
        let spec = crate_crypto::spec::CipherSpec::new(
            crate_crypto::CIPHER_TYPE_AES_256_CBC,
            crate_crypto::HASH_TYPE_SHA256,
            b"pass",
        )
        .expect("cipher spec");
        let encrypt_param = {
            let mut writer = PackWrite::new(0);
            writer
                .write_u64(CIPHER_MODE_ENCRYPT, WriteParam::Default)
                .unwrap();
            spec.pack(&mut writer).unwrap();
            writer.write_u32(1, WriteParam::Default).unwrap();
            writer.write_end().unwrap();
            writer.result().to_vec()
        };

        let param_list = {
            let filter = block_incr_new(BlockIncrNew {
                super_block_size: 3,
                block_size: 3,
                checksum_size: 8,
                reference: 2,
                bundle_id: 4,
                bundle_offset: 5,
                block_map_prior: None,
                compress: Some(compress.as_ref()),
                encrypt_param: Some(&encrypt_param),
            });
            filter.param_list().expect("param list").to_vec()
        };

        block_incr_new_pack(&param_list).expect("block incr pack");
    }
}
