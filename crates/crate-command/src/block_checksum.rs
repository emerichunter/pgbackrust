//! Block hash list — port of `src/command/restore/blockChecksum.c` / `blockChecksum.h`.
//!
//! A `--delta` restore compares the bytes that are already in the PostgreSQL data directory
//! against the block map recorded in the repository. This filter is the comparison's input side:
//! it consumes the destination file as a stream, hashes it one block at a time with XXH3-128
//! truncated to `checksumSize`, and emits the concatenated per-block checksums as its result.
//! [`crate::block_delta`] then keeps the blocks whose repository checksum matches and fetches only
//! the ones that differ.
//!
//! # Wire format (a compatibility surface)
//!
//! This filter crosses the restore protocol from the coordinator to a worker, and upstream
//! reconstructs it with [`block_checksum_new_pack`], so both packs are fixed:
//!
//! - parameter list (`ioFilterParamList`): `u64 blockSize`, `u64 checksumSize`
//! - result: one binary field holding `blockCount * checksumSize` bytes
//!
//! # Shape vs the C filter
//!
//! Upstream builds a nested `xxHash` `IoFilter` per block and stores each finished digest in a
//! `List`. Rust's [`crate_crypto::XxHash`] is streaming and not an `IoFilter`, so this port keeps
//! the running hasher and a flat byte vector directly. The observable bytes are identical.

use crate_crypto::XxHash;
use crate_error::{Error, Result, error_type};
use crate_io::filter::Filter;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::Buffer;

/// `BLOCK_CHECKSUM_FILTER_TYPE` — `STRID5("blk-chk", 0x2d03dad820)`.
pub const BLOCK_CHECKSUM_FILTER_TYPE: u64 = 0x2d03dad820;

/// Streaming block checksum filter, `BlockChecksum`.
///
/// The finished digests are concatenated as they complete; a partial trailing block stays in
/// [`BlockChecksum::checksum`] until [`Filter::result`] flushes it.
pub struct BlockChecksum {
    /// Block size for checksums.
    block_size: usize,
    /// Checksum size in bytes.
    checksum_size: usize,
    /// Bytes already hashed into the block currently being accumulated.
    block_current: usize,
    /// Hash of the block currently being accumulated, absent between blocks.
    checksum: Option<XxHash>,
    /// Finished checksums, concatenated.
    list: Vec<u8>,
    /// Pack-encoded `{blockSize, checksumSize}`, the wire parameters.
    param_list: Vec<u8>,
}

impl std::fmt::Debug for BlockChecksum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockChecksum")
            .field("block_size", &self.block_size)
            .field("checksum_size", &self.checksum_size)
            .field("block_current", &self.block_current)
            .finish()
    }
}

/// Create a block checksum filter, `blockChecksumNew()`.
///
/// # Panics
/// When `block_size` or `checksum_size` is zero, matching the upstream asserts.
#[must_use]
pub fn block_checksum_new(block_size: usize, checksum_size: usize) -> Box<dyn Filter> {
    assert!(block_size != 0, "block size must be greater than zero");
    assert!(
        checksum_size != 0,
        "checksum size must be greater than zero"
    );

    // Parameter list: blockSize then checksumSize, the pack the protocol carries.
    let mut writer = PackWrite::new(16);
    writer
        .write_u64(block_size as u64, WriteParam::Default)
        .expect("block size field");
    writer
        .write_u64(checksum_size as u64, WriteParam::Default)
        .expect("checksum size field");
    writer.write_end().expect("param pack end");
    let param_list = writer.result().to_vec();

    Box::new(BlockChecksum {
        block_size,
        checksum_size,
        block_current: 0,
        checksum: None,
        list: Vec::new(),
        param_list,
    })
}

/// Reconstruct a block checksum filter from its parameter pack, `blockChecksumNewPack()`.
///
/// This is what the restore worker receives over the protocol.
///
/// # Errors
/// FormatError when the parameter pack is malformed.
pub fn block_checksum_new_pack(param_list: &[u8]) -> Result<Box<dyn Filter>> {
    let mut reader = PackRead::new(param_list);
    let block_size = reader.read_u64(ReadParam::Default)?;
    let checksum_size = reader.read_u64(ReadParam::Default)?;

    if block_size == 0 {
        return Err(Error::throw(
            error_type("assert"),
            "assertion 'blockSize != 0' failed",
        ));
    }
    if checksum_size == 0 {
        return Err(Error::throw(
            error_type("assert"),
            "assertion 'checksumSize != 0' failed",
        ));
    }

    Ok(block_checksum_new(
        block_size as usize,
        checksum_size as usize,
    ))
}

impl BlockChecksum {
    /// Flush a completed block into the concatenated list.
    fn finish_block(&mut self) {
        let checksum = self
            .checksum
            .take()
            .expect("a block checksum is in progress");
        self.list.extend_from_slice(checksum.result().bytes());
        self.block_current = 0;
    }
}

impl Filter for BlockChecksum {
    fn filter_type(&self) -> u64 {
        BLOCK_CHECKSUM_FILTER_TYPE
    }

    fn param_list(&self) -> Option<&[u8]> {
        Some(&self.param_list)
    }

    fn produces_output(&self) -> bool {
        false
    }

    fn process_in(&mut self, input: &Buffer) {
        let mut offset = 0;
        let used = input.used();

        // Loop until input is consumed.
        while offset != used {
            // Create the checksum object if needed.
            if self.checksum.is_none() {
                self.checksum = Some(XxHash::new(self.checksum_size));
                self.block_current = 0;
            }

            // Calculate how much data to checksum and perform the checksum.
            let block_remains = self.block_size - self.block_current;
            let input_remains = used - offset;
            let block_checksum_size = block_remains.min(input_remains);

            self.checksum
                .as_mut()
                .expect("checksum was just created")
                .update(&input.bytes()[offset..offset + block_checksum_size]);

            // Update the amount of data checksummed.
            offset += block_checksum_size;
            self.block_current += block_checksum_size;

            // If the block size has been reached then output the checksum.
            if self.block_current == self.block_size {
                self.finish_block();
            }
        }
    }

    fn result(&mut self) -> Option<Vec<u8>> {
        // If there is a remainder in the checksum, flush it.
        if self.checksum.is_some() {
            self.finish_block();
        }

        let mut writer = PackWrite::new(16 + self.list.len());
        let binary = Buffer::from_bytes(&self.list);
        writer.write_bin(Some(&binary), IdParam::Default).ok()?;
        writer.write_end().ok()?;
        Some(writer.result().to_vec())
    }
}

/// One-shot block checksum: the concatenated digests of `data`, the binary field the filter's
/// result pack carries.
///
/// This is the helper the restore delta decision uses to hash a destination file. It exists so a
/// caller that only needs the bytes does not have to drive a filter and unwrap its result pack.
#[must_use]
pub fn block_checksum_data(block_size: usize, checksum_size: usize, data: &[u8]) -> Vec<u8> {
    let mut filter = block_checksum_new(block_size, checksum_size);
    filter.process_in(&Buffer::from_bytes(data));
    let result = filter.result().expect("block checksum result");

    // The result is a pack with one binary field; read it back.
    let mut reader = PackRead::new(&result);
    reader
        .read_bin(IdParam::Default)
        .expect("binary field")
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The upstream `restoreTest.c:207-254` "BlockChecksum" vectors.
    ///
    /// The filter is reconstructed from its own parameter pack every time, so this also pins the
    /// parameter list round-trip (`blockChecksumNewPack(ioFilterParamList(blockChecksumNew(...)))`).
    #[test]
    fn upstream_vectors() {
        // Too large for one buffer: "ABCDEF" fills two blocks, "ABC" leaves a remainder.
        let filter = block_checksum_new(3, 8);
        let param_list = filter.param_list().expect("param list").to_vec();
        let mut filter = block_checksum_new_pack(&param_list).expect("pack round-trip");

        filter.process_in(&Buffer::from_bytes(b"ABCDEF"));
        filter.process_in(&Buffer::from_bytes(b"ABC"));
        let result = filter.result().expect("result");
        let mut reader = PackRead::new(&result);
        let binary = reader
            .read_bin(IdParam::Default)
            .expect("binary field")
            .expect("binary present");

        assert_eq!(
            hex(&binary),
            "9e947f00ecd6acb2cb221327e5a387af9e947f00ecd6acb2"
        );

        // Buffer smaller than block and remainder.
        let mut filter = block_checksum_new(3, 8);
        for chunk in [&b"DE"[..], b"FA", b"BC", b"AB", b"CX"] {
            filter.process_in(&Buffer::from_bytes(chunk));
        }
        let result = filter.result().expect("result");
        let mut reader = PackRead::new(&result);
        let binary = reader
            .read_bin(IdParam::Default)
            .expect("binary field")
            .expect("binary present");

        assert_eq!(
            hex(&binary),
            "cb221327e5a387af9e947f00ecd6acb29e947f00ecd6acb292c3453969207870"
        );
    }

    /// The one-shot helper agrees with the filter for a single full block and a remainder.
    #[test]
    fn one_shot_matches_block_vectors() {
        assert_eq!(hex(&block_checksum_data(3, 8, b"ABCDEFABC")), {
            let mut filter = block_checksum_new(3, 8);
            filter.process_in(&Buffer::from_bytes(b"ABCDEFABC"));
            let result = filter.result().expect("result");
            let mut reader = PackRead::new(&result);
            let binary = reader
                .read_bin(IdParam::Default)
                .expect("binary field")
                .expect("binary present");
            hex(&binary)
        });

        // Two identical blocks hash identically, so a repeated block is a repeated digest.
        assert_eq!(hex(&block_checksum_data(3, 8, b"ABCABC")), {
            let one = block_checksum_data(3, 8, b"ABC");
            format!("{}{}", hex(&one), hex(&one))
        });
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
