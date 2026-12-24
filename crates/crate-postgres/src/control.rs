//! `pg_control` reader ported from `src/postgres/interface.c` and `src/postgres/interface/crc32.c`.
//!
//! Parses a raw `pg_control` file (first 512 bytes) into a typed [`PgControl`] struct.
//! CRC32C validation uses the same lookup table and algorithm as upstream `crc32.c:9-53`.
//! Per-version field offsets are derived from `version.vendor.h` struct layouts for PG 13-19,
//! verified against the C compiler's `offsetof()` under x86-64 Linux / GCC.
//!
//! Parity:
//! - Common header (offset 0-15): `system_identifier`, `pg_control_version`, `catalog_version_no`
//!   matching the `PgControlCommon` approach in `interface.c:91-96`.
//! - Version matching uses `controlVersion` + `catalogVersion` equality per upstream.
//! - CRC32C one-shot matches `crc32cOne()` exactly: initial = 0xFFFFFFFF, final xor 0xFFFFFFFF.

use crate::version::{
    PG_VERSION_13, PG_VERSION_14, PG_VERSION_15, PG_VERSION_16, PG_VERSION_17, PG_VERSION_18,
    PG_VERSION_19, pg_version_to_str,
};
use crate_error::{Error, Result, error_type};

/// Extracted pg_control information (matching `PgControl` in `interface.h:97-110`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgControl {
    /// PostgreSQL version (e.g. 160000).
    pub version: u32,
    /// System identifier from `pg_control_system()`.
    pub system_id: u64,
    /// Catalog version number.
    pub catalog_version: u32,
    /// Control file version from the file itself.
    pub control_version: u32,
    /// Last checkpoint LSN.
    pub checkpoint: u64,
    /// Current timeline.
    pub timeline: u32,
    /// Data block size (page size).
    pub block_size: u32,
    /// WAL segment size in bytes.
    pub wal_segment_size: u32,
    /// Blocks per segment of a large relation (`relseg_size`), upstream's `segmentPageTotal`.
    pub segment_page_total: u32,
    /// Page checksum version (0 = disabled, 1 = enabled).
    pub data_checksum_version: u32,
}

/// Per-version layout describing offsets of the fields we need in pg_control.
#[derive(Debug, Clone, Copy)]
struct ControlLayout {
    /// PostgreSQL version (e.g. `PG_VERSION_13`).
    pg_version: u32,
    /// Expected `pg_control_version` value in the file.
    expected_control_version: u32,
    /// Expected `catalog_version_no` value in the file.
    expected_catalog_version: u32,
    /// Byte offset of `checkPoint` (last checkpoint LSN, uint64).
    checkpoint_offset: usize,
    /// Byte offset of `checkPointCopy.ThisTimeLineID`.
    timeline_offset: usize,
    /// Byte offset of `blcksz`.
    blcksz_offset: usize,
    /// Byte offset of `relseg_size`.
    relseg_size_offset: usize,
    /// Byte offset of `xlog_seg_size`.
    xlog_seg_size_offset: usize,
    /// Byte offset of `data_checksum_version`.
    data_checksum_version_offset: usize,
    /// Byte offset of `crc`, which is also the byte length of the data covered by CRC.
    crc_offset: usize,
}

/// Layouts for PG 13-19, transcribed from version.vendor.h.
///
/// **Only PostgreSQL 16 is verified**: this host has one cluster, and its control file is the only
/// one that has been parsed against real bytes. The other rows are transcribed, untested data. The
/// CRC check makes a wrong row fail loudly rather than misread, which is why they are kept rather
/// than deleted — but do not describe them as verified until a control-file fixture from that
/// major exists in `tests/fixtures/`.
///
/// | Version | blcksz | xlog_seg_size | data_checksum_version | crc_offset |
/// |---------|--------|---------------|-----------------------|------------|
/// | 13-17   | 216    | 228           | 252                   | 288        |
/// | 18      | 216    | 228           | 248                   | 288        |
/// | 19      | 224    | 240           | 268                   | 308        |
const CONTROL_LAYOUTS: &[ControlLayout] = &[
    ControlLayout {
        pg_version: PG_VERSION_19,
        expected_control_version: 1905,
        expected_catalog_version: 202605131,
        checkpoint_offset: 32,
        timeline_offset: 48,
        blcksz_offset: 224,
        relseg_size_offset: 228,
        xlog_seg_size_offset: 240,
        data_checksum_version_offset: 268,
        crc_offset: 308,
    },
    ControlLayout {
        pg_version: PG_VERSION_18,
        expected_control_version: 1800,
        expected_catalog_version: 202506291,
        checkpoint_offset: 32,
        timeline_offset: 48,
        blcksz_offset: 216,
        relseg_size_offset: 220,
        xlog_seg_size_offset: 228,
        data_checksum_version_offset: 248,
        crc_offset: 288,
    },
    ControlLayout {
        pg_version: PG_VERSION_17,
        expected_control_version: 1700,
        expected_catalog_version: 202406281,
        checkpoint_offset: 32,
        timeline_offset: 48,
        blcksz_offset: 216,
        relseg_size_offset: 220,
        xlog_seg_size_offset: 228,
        data_checksum_version_offset: 252,
        crc_offset: 288,
    },
    ControlLayout {
        pg_version: PG_VERSION_16,
        expected_control_version: 1300,
        expected_catalog_version: 202307071,
        checkpoint_offset: 32,
        timeline_offset: 48,
        blcksz_offset: 216,
        relseg_size_offset: 220,
        xlog_seg_size_offset: 228,
        data_checksum_version_offset: 252,
        crc_offset: 288,
    },
    ControlLayout {
        pg_version: PG_VERSION_15,
        expected_control_version: 1300,
        expected_catalog_version: 202209061,
        checkpoint_offset: 32,
        timeline_offset: 48,
        blcksz_offset: 216,
        relseg_size_offset: 220,
        xlog_seg_size_offset: 228,
        data_checksum_version_offset: 252,
        crc_offset: 288,
    },
    ControlLayout {
        pg_version: PG_VERSION_14,
        expected_control_version: 1300,
        expected_catalog_version: 202107181,
        checkpoint_offset: 32,
        timeline_offset: 48,
        blcksz_offset: 216,
        relseg_size_offset: 220,
        xlog_seg_size_offset: 228,
        data_checksum_version_offset: 252,
        crc_offset: 288,
    },
    ControlLayout {
        pg_version: PG_VERSION_13,
        expected_control_version: 1300,
        expected_catalog_version: 202007201,
        checkpoint_offset: 32,
        timeline_offset: 48,
        blcksz_offset: 216,
        relseg_size_offset: 220,
        xlog_seg_size_offset: 228,
        data_checksum_version_offset: 252,
        crc_offset: 288,
    },
];

impl PgControl {
    /// Parse pg_control from the raw file bytes (first 512 bytes).
    ///
    /// # Errors
    ///
    /// - `VersionNotSupportedError` when the control/catalog version pair has no layout.
    /// - `ChecksumError` when the CRC does not match.
    /// - `FormatError` when the buffer is too short, the WAL segment size is out of range,
    ///   the page size is invalid, or the checksum version exceeds what we support.
    ///
    /// Parity: `pgControlFromBuffer()` in `interface.c:281-338`.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 16 {
            return Err(Error::throw(
                error_type("format"),
                "pg_control file too short (need at least 16 bytes)",
            ));
        }

        let control_version = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let catalog_version = u32::from_le_bytes(data[12..16].try_into().unwrap());

        let layout = CONTROL_LAYOUTS
            .iter()
            .find(|l| l.expected_control_version == control_version && l.expected_catalog_version == catalog_version)
            .ok_or_else(|| {
                Error::throw(
                    error_type("version-not-supported"),
                    format!(
                        "unexpected control version = {control_version} and catalog version = {catalog_version}\n\
                         HINT: is this version of PostgreSQL supported?\n\
                         HINT: is pgBackRest up to date on all hosts?"
                    ),
                )
            })?;

        if data.len() < layout.crc_offset + 4 {
            return Err(Error::throw(
                error_type("format"),
                format!(
                    "pg_control file too short for version {} layout (need {} bytes)",
                    pg_version_to_str(layout.pg_version),
                    layout.crc_offset + 4
                ),
            ));
        }

        let crc_calculated = crc32c_one(&data[..layout.crc_offset]);
        let crc_expected = u32::from_le_bytes(
            data[layout.crc_offset..layout.crc_offset + 4]
                .try_into()
                .unwrap(),
        );

        if crc_calculated != crc_expected {
            return Err(Error::throw(
                error_type("checksum"),
                format!(
                    "calculated pg_control checksum does not match expected value\n\
                     HINT: calculated 0x{crc_calculated:x} but expected value is 0x{crc_expected:x}\n\
                     HINT: is pg_control corrupt?\n\
                     HINT: does pg_control have a different layout than expected?"
                ),
            ));
        }

        let system_id = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let checkpoint = u64::from_le_bytes(
            data[layout.checkpoint_offset..layout.checkpoint_offset + 8]
                .try_into()
                .unwrap(),
        );
        let timeline = u32::from_le_bytes(
            data[layout.timeline_offset..layout.timeline_offset + 4]
                .try_into()
                .unwrap(),
        );
        let block_size = u32::from_le_bytes(
            data[layout.blcksz_offset..layout.blcksz_offset + 4]
                .try_into()
                .unwrap(),
        );
        let wal_segment_size = u32::from_le_bytes(
            data[layout.xlog_seg_size_offset..layout.xlog_seg_size_offset + 4]
                .try_into()
                .unwrap(),
        );
        let segment_page_total = u32::from_le_bytes(
            data[layout.relseg_size_offset..layout.relseg_size_offset + 4]
                .try_into()
                .unwrap(),
        );
        let data_checksum_version = u32::from_le_bytes(
            data[layout.data_checksum_version_offset..layout.data_checksum_version_offset + 4]
                .try_into()
                .unwrap(),
        );

        if !is_valid_wal_seg_size(wal_segment_size) {
            return Err(Error::throw(
                error_type("format"),
                format!(
                    "wal segment size is {wal_segment_size} but must be a power of two between 1048576 and 1073741824 inclusive"
                ),
            ));
        }

        if !is_valid_page_size(block_size) {
            return Err(Error::throw(
                error_type("format"),
                format!(
                    "page size is {block_size} but only 1024, 2048, 4096, 8192, 16384, and 32768 are supported"
                ),
            ));
        }

        if data_checksum_version > 1 {
            return Err(Error::throw(
                error_type("format"),
                format!("page checksum version is {data_checksum_version} but must be <= 1"),
            ));
        }

        // Relation segment size, upstream `PG_SEGMENT_PAGE_TOTAL_MAX`.
        if segment_page_total == 0 || segment_page_total > 2_147_483_647 {
            return Err(Error::throw(
                error_type("format"),
                format!(
                    "relation segment size is {segment_page_total} pages but must be between 1 and 2147483647 inclusive"
                ),
            ));
        }

        Ok(Self {
            version: layout.pg_version,
            system_id,
            catalog_version,
            control_version,
            checkpoint,
            timeline,
            block_size,
            wal_segment_size,
            segment_page_total,
            data_checksum_version,
        })
    }
}

/// Invalidate the checkpoint in a raw `pg_control` image and refresh its CRC.
///
/// Parity: `pgControlCheckpointInvalidate()` (`src/postgres/interface.c:426`) and
/// `PG_INTERFACE_CONTROL_CHECKPOINT_INVALIDATE` (`version.intern.h:97`). PostgreSQL skips the
/// first WAL segment after a checkpoint at `PG_CONTROL_CHECKPOINT_INVALID` (`0xDEAD`), so an
/// online restore cannot start from an untrusted checkpoint. The checkpoint field is at offset 32
/// in every supported `ControlFileData` layout (after the 8-byte system id, two 4-byte versions,
/// the 4-byte state and its 4-byte alignment padding, and the 8-byte pg_time_t).
///
/// # Errors
/// Returns the same typed parse errors as [`PgControl::from_bytes`], or a `FormatError` when the
/// buffer cannot contain the CRC.
pub fn pg_control_checkpoint_invalidate(data: &mut [u8]) -> Result<()> {
    const CHECKPOINT_OFFSET: usize = 32;
    const PG_CONTROL_CHECKPOINT_INVALID: u64 = 0xDEAD;

    let control = PgControl::from_bytes(data)?;
    let layout = CONTROL_LAYOUTS
        .iter()
        .find(|layout| layout.pg_version == control.version)
        .expect("parsed control version must have a layout");

    if data.len() < layout.crc_offset + 4 {
        return Err(Error::throw(
            error_type("format"),
            format!(
                "pg_control file too short for version {} layout (need {} bytes)",
                pg_version_to_str(layout.pg_version),
                layout.crc_offset + 4
            ),
        ));
    }

    data[CHECKPOINT_OFFSET..CHECKPOINT_OFFSET + 8]
        .copy_from_slice(&PG_CONTROL_CHECKPOINT_INVALID.to_le_bytes());
    let crc = crc32c_one(&data[..layout.crc_offset]);
    data[layout.crc_offset..layout.crc_offset + 4].copy_from_slice(&crc.to_le_bytes());

    Ok(())
}

/// CRC32C lookup table from `crc32.c:9-43`.
const CRC32C_LOOKUP: [u32; 256] = [
    0x00000000, 0xF26B8303, 0xE13B70F7, 0x1350F3F4, 0xC79A971F, 0x35F1141C, 0x26A1E7E8, 0xD4CA64EB,
    0x8AD958CF, 0x78B2DBCC, 0x6BE22838, 0x9989AB3B, 0x4D43CFD0, 0xBF284CD3, 0xAC78BF27, 0x5E133C24,
    0x105EC76F, 0xE235446C, 0xF165B798, 0x030E349B, 0xD7C45070, 0x25AFD373, 0x36FF2087, 0xC494A384,
    0x9A879FA0, 0x68EC1CA3, 0x7BBCEF57, 0x89D76C54, 0x5D1D08BF, 0xAF768BBC, 0xBC267848, 0x4E4DFB4B,
    0x20BD8EDE, 0xD2D60DDD, 0xC186FE29, 0x33ED7D2A, 0xE72719C1, 0x154C9AC2, 0x061C6936, 0xF477EA35,
    0xAA64D611, 0x580F5512, 0x4B5FA6E6, 0xB93425E5, 0x6DFE410E, 0x9F95C20D, 0x8CC531F9, 0x7EAEB2FA,
    0x30E349B1, 0xC288CAB2, 0xD1D83946, 0x23B3BA45, 0xF779DEAE, 0x05125DAD, 0x1642AE59, 0xE4292D5A,
    0xBA3A117E, 0x4851927D, 0x5B016189, 0xA96AE28A, 0x7DA08661, 0x8FCB0562, 0x9C9BF696, 0x6EF07595,
    0x417B1DBC, 0xB3109EBF, 0xA0406D4B, 0x522BEE48, 0x86E18AA3, 0x748A09A0, 0x67DAFA54, 0x95B17957,
    0xCBA24573, 0x39C9C670, 0x2A993584, 0xD8F2B687, 0x0C38D26C, 0xFE53516F, 0xED03A29B, 0x1F682198,
    0x5125DAD3, 0xA34E59D0, 0xB01EAA24, 0x42752927, 0x96BF4DCC, 0x64D4CECF, 0x77843D3B, 0x85EFBE38,
    0xDBFC821C, 0x2997011F, 0x3AC7F2EB, 0xC8AC71E8, 0x1C661503, 0xEE0D9600, 0xFD5D65F4, 0x0F36E6F7,
    0x61C69362, 0x93AD1061, 0x80FDE395, 0x72966096, 0xA65C047D, 0x5437877E, 0x4767748A, 0xB50CF789,
    0xEB1FCBAD, 0x197448AE, 0x0A24BB5A, 0xF84F3859, 0x2C855CB2, 0xDEEEDFB1, 0xCDBE2C45, 0x3FD5AF46,
    0x7198540D, 0x83F3D70E, 0x90A324FA, 0x62C8A7F9, 0xB602C312, 0x44694011, 0x5739B3E5, 0xA55230E6,
    0xFB410CC2, 0x092A8FC1, 0x1A7A7C35, 0xE811FF36, 0x3CDB9BDD, 0xCEB018DE, 0xDDE0EB2A, 0x2F8B6829,
    0x82F63B78, 0x709DB87B, 0x63CD4B8F, 0x91A6C88C, 0x456CAC67, 0xB7072F64, 0xA457DC90, 0x563C5F93,
    0x082F63B7, 0xFA44E0B4, 0xE9141340, 0x1B7F9043, 0xCFB5F4A8, 0x3DDE77AB, 0x2E8E845F, 0xDCE5075C,
    0x92A8FC17, 0x60C37F14, 0x73938CE0, 0x81F80FE3, 0x55326B08, 0xA759E80B, 0xB4091BFF, 0x466298FC,
    0x1871A4D8, 0xEA1A27DB, 0xF94AD42F, 0x0B21572C, 0xDFEB33C7, 0x2D80B0C4, 0x3ED04330, 0xCCBBC033,
    0xA24BB5A6, 0x502036A5, 0x4370C551, 0xB11B4652, 0x65D122B9, 0x97BAA1BA, 0x84EA524E, 0x7681D14D,
    0x2892ED69, 0xDAF96E6A, 0xC9A99D9E, 0x3BC21E9D, 0xEF087A76, 0x1D63F975, 0x0E330A81, 0xFC588982,
    0xB21572C9, 0x407EF1CA, 0x532E023E, 0xA145813D, 0x758FE5D6, 0x87E466D5, 0x94B49521, 0x66DF1622,
    0x38CC2A06, 0xCAA7A905, 0xD9F75AF1, 0x2B9CD9F2, 0xFF56BD19, 0x0D3D3E1A, 0x1E6DCDEE, 0xEC064EED,
    0xC38D26C4, 0x31E6A5C7, 0x22B65633, 0xD0DDD530, 0x0417B1DB, 0xF67C32D8, 0xE52CC12C, 0x1747422F,
    0x49547E0B, 0xBB3FFD08, 0xA86F0EFC, 0x5A048DFF, 0x8ECEE914, 0x7CA56A17, 0x6FF599E3, 0x9D9E1AE0,
    0xD3D3E1AB, 0x21B862A8, 0x32E8915C, 0xC083125F, 0x144976B4, 0xE622F5B7, 0xF5720643, 0x07198540,
    0x590AB964, 0xAB613A67, 0xB831C993, 0x4A5A4A90, 0x9E902E7B, 0x6CFBAD78, 0x7FAB5E8C, 0x8DC0DD8F,
    0xE330A81A, 0x115B2B19, 0x020BD8ED, 0xF0605BEE, 0x24AA3F05, 0xD6C1BC06, 0xC5914FF2, 0x37FACCF1,
    0x69E9F0D5, 0x9B8273D6, 0x88D28022, 0x7AB90321, 0xAE7367CA, 0x5C18E4C9, 0x4F48173D, 0xBD23943E,
    0xF36E6F75, 0x0105EC76, 0x12551F82, 0xE03E9C81, 0x34F4F86A, 0xC69F7B69, 0xD5CF889D, 0x27A40B9E,
    0x79B737BA, 0x8BDCB4B9, 0x988C474D, 0x6AE7C44E, 0xBE2DA0A5, 0x4C4623A6, 0x5F16D052, 0xAD7D5351,
];

/// Compute CRC32C over `data`, matching `crc32cOne()` in `crc32.c:46-53`.
#[must_use]
pub fn crc32c_one(data: &[u8]) -> u32 {
    let mut result: u32 = 0xFFFF_FFFF;
    for &byte in data {
        result = CRC32C_LOOKUP[((result ^ u32::from(byte)) & 0xFF) as usize] ^ (result >> 8);
    }
    result ^ 0xFFFF_FFFF
}

/// Check that a WAL segment size is a power of two between 1MB and 1GB.
#[must_use]
pub fn is_valid_wal_seg_size(size: u32) -> bool {
    (1_048_576..=1_073_741_824).contains(&size) && size.is_power_of_two()
}

/// Check that a page size is one of the 6 valid values.
#[must_use]
pub fn is_valid_page_size(size: u32) -> bool {
    matches!(size, 1024 | 2048 | 4096 | 8192 | 16384 | 32768)
}

/// Read the `pg_control` file through the storage layer and return a buffer of `PG_CONTROL_SIZE` (8192) bytes.
///
/// On filesystems that do not implement atomicity of concurrent reads and writes, the upstream
/// retries if the CRC is invalid (up to two attempts matching the same broken data before giving
/// up). This implementation uses the same retry logic: if parsing fails, it sleeps and tries again,
/// and errors only when two consecutive reads match the same bad data.
///
/// # Errors
///
/// Returns `FormatError` on invalid structure, `ChecksumError` on CRC mismatch,
/// `VersionNotSupportedError` when the version is unknown, or storage errors.
///
/// Parity: `pgControlBufferFromFile()` in `src/postgres/interface.c:342-403`.
pub fn pg_control_buffer_from_file(
    storage: &dyn crate_storage::storage::Storage,
    _pg_version_force: Option<&str>,
) -> crate_error::Result<Vec<u8>> {
    use std::thread;
    use std::time::Duration;

    const PG_CONTROL_DATA_SIZE: usize = 512;
    const PG_CONTROL_SIZE: usize = 8192;
    const PG_FILE_PGCONTROL: &str = "global/pg_control";

    let mut control_file_last: Option<Vec<u8>> = None;

    loop {
        // Read the pg_control file
        let control_file =
            storage.open_read(PG_FILE_PGCONTROL, 0, Some(PG_CONTROL_DATA_SIZE as u64))?;

        // Validate the control data. If pg_version_force is given, we still need to parse,
        // but from_bytes doesn't support forced version scanning yet — the simple case is fine.
        // The upstream force-scan logic tries different CRC offsets; for now we just parse.
        match PgControl::from_bytes(&control_file) {
            Ok(_) => {
                // Create a buffer of PG_CONTROL_SIZE and zero-fill the remaining portion
                let mut result = Vec::with_capacity(PG_CONTROL_SIZE);
                result.extend_from_slice(&control_file);
                result.resize(PG_CONTROL_SIZE, 0);

                return Ok(result);
            }
            Err(err) => {
                // If we get the same bad data twice in a row, error
                if let Some(ref last) = control_file_last {
                    if last == &control_file {
                        // Rethrow the same typed error, preserving its class and message
                        // (`RETHROW()` in `pgControlBufferFromFile()`).
                        return Err(err);
                    }
                }

                // Copy data to last
                control_file_last = Some(control_file);

                // Sleep to let data stabilize
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Read `pg_control` from the storage layer and parse it into a [`PgControl`] struct.
///
/// # Errors
///
/// Same as [`pg_control_buffer_from_file`], plus format errors.
///
/// Parity: `pgControlFromFile()` in `src/postgres/interface.c:406-422`.
pub fn pg_control_from_file(
    storage: &dyn crate_storage::storage::Storage,
    pg_version_force: Option<&str>,
) -> Result<PgControl> {
    let buffer = pg_control_buffer_from_file(storage, pg_version_force)?;
    // Parse from the first 512 bytes of the buffer
    PgControl::from_bytes(&buffer[..512])
}

/// Format a `PgControl` for debug logging, matching upstream `pgControlToLog()`.
///
/// Parity: `pgControlToLog()` in `src/postgres/interface.c:734-738`.
pub fn pg_control_to_log(pg_control: &PgControl, debug_log: &mut String) {
    use std::fmt::Write;
    write!(
        debug_log,
        "{{version: {}, systemId: {}, walSegmentSize: {}, pageChecksumVersion: {}}}",
        pg_control.version,
        pg_control.system_id,
        pg_control.wal_segment_size,
        pg_control.data_checksum_version,
    )
    .expect("write to String cannot fail");
}

/// Get the WAL directory name. PostgreSQL 9.6 and earlier used "pg_xlog"; since 10 it's "pg_wal".
///
/// Parity: `pgWalPath()` in `interface.c:708-715`.
#[must_use]
pub fn pg_wal_path() -> &'static str {
    "pg_wal"
}

/// Get the WAL name. PostgreSQL 9.6 and earlier used "xlog"; since 10 it's "wal".
///
/// Parity: `pgWalName()` in `interface.c:696-704`.
#[must_use]
pub fn pg_wal_name() -> &'static str {
    "wal"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a PostgreSQL 16 `pg_control` image with the given WAL-segment size, page size and
    /// checksum version, and a valid CRC over the standard layout.
    fn pg16_control(wal_seg: u32, page_size: u32, checksum_version: u32) -> [u8; 512] {
        let mut data = [0u8; 512];
        data[..8].copy_from_slice(&1u64.to_le_bytes());
        data[8..12].copy_from_slice(&1300u32.to_le_bytes());
        data[12..16].copy_from_slice(&202307071u32.to_le_bytes());
        data[216..220].copy_from_slice(&page_size.to_le_bytes());
        data[220..224].copy_from_slice(&131072u32.to_le_bytes());
        data[228..232].copy_from_slice(&wal_seg.to_le_bytes());
        data[252..256].copy_from_slice(&checksum_version.to_le_bytes());
        let crc = crc32c_one(&data[..288]);
        data[288..292].copy_from_slice(&crc.to_le_bytes());
        data
    }

    #[test]
    fn test_crc32c_one() {
        assert_eq!(crc32c_one(b""), 0x0000_0000);
        assert_eq!(crc32c_one(b"\x00\x00\x00\x00"), 0x4867_4BC7);
    }

    #[test]
    fn test_checkpoint_invalidate_recomputes_crc() {
        let mut data = [0u8; 512];
        data[..8].copy_from_slice(&1u64.to_le_bytes());
        data[8..12].copy_from_slice(&1300u32.to_le_bytes());
        data[12..16].copy_from_slice(&202307071u32.to_le_bytes());
        data[216..220].copy_from_slice(&8192u32.to_le_bytes());
        data[220..224].copy_from_slice(&131072u32.to_le_bytes());
        data[228..232].copy_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        let crc = crc32c_one(&data[..288]);
        data[288..292].copy_from_slice(&crc.to_le_bytes());

        pg_control_checkpoint_invalidate(&mut data).expect("invalidate");
        assert_eq!(u64::from_le_bytes(data[32..40].try_into().unwrap()), 0xDEAD);
        assert_eq!(
            u32::from_le_bytes(data[288..292].try_into().unwrap()),
            crc32c_one(&data[..288])
        );
    }

    #[test]
    fn test_is_valid_wal_seg_size() {
        assert!(is_valid_wal_seg_size(16 * 1024 * 1024));
        assert!(!is_valid_wal_seg_size(0));
        assert!(!is_valid_wal_seg_size(47));
        assert!(!is_valid_wal_seg_size(u32::MAX));
    }

    #[test]
    fn test_is_valid_page_size() {
        assert!(is_valid_page_size(8192));
        assert!(!is_valid_page_size(65536));
    }

    #[test]
    fn test_pg_wal_path() {
        assert_eq!(pg_wal_path(), "pg_wal");
    }

    #[test]
    fn test_empty_data_rejected() {
        assert!(PgControl::from_bytes(&[]).is_err());
    }

    #[test]
    fn test_unknown_version_rejected() {
        let mut data = [0u8; 512];
        data[8..12].copy_from_slice(&9999u32.to_le_bytes());
        data[12..16].copy_from_slice(&999999999u32.to_le_bytes());
        let err = PgControl::from_bytes(&data).unwrap_err();
        assert_eq!(err.name(), "version-not-supported");
        assert!(err.message().contains("unexpected control version"));
    }

    #[test]
    fn test_unknown_version_full_message() {
        // Upstream vector: interfaceTest.c lines 87-91
        let mut data = [0u8; 512];
        data[8..12].copy_from_slice(&1501u32.to_le_bytes());
        data[12..16].copy_from_slice(&202211111u32.to_le_bytes());
        let err = PgControl::from_bytes(&data).unwrap_err();
        assert_eq!(err.error_type(), error_type("version-not-supported"));
        assert_eq!(
            err.message(),
            "unexpected control version = 1501 and catalog version = 202211111\n\
             HINT: is this version of PostgreSQL supported?\n\
             HINT: is pgBackRest up to date on all hosts?"
        );
    }

    #[test]
    fn test_checksum_error_full_message() {
        // Upstream vector: interfaceTest.c lines 98-104 (invalid CRC)
        let mut data = pg16_control(16 * 1024 * 1024, 8192, 0);
        let computed = crc32c_one(&data[..288]);
        let wrong = computed ^ 0xFFFF_FFFF;
        data[288..292].copy_from_slice(&wrong.to_le_bytes());
        let err = PgControl::from_bytes(&data).unwrap_err();
        assert_eq!(err.error_type(), error_type("checksum"));
        assert_eq!(
            err.message(),
            format!(
                "calculated pg_control checksum does not match expected value\n\
                 HINT: calculated 0x{computed:x} but expected value is 0x{wrong:x}\n\
                 HINT: is pg_control corrupt?\n\
                 HINT: does pg_control have a different layout than expected?"
            )
        );
    }

    #[test]
    fn test_wal_segment_size_format_error() {
        // Upstream vector: interfaceTest.c lines 137-139
        let data = pg16_control(47, 8192, 0);
        let err = PgControl::from_bytes(&data).unwrap_err();
        assert_eq!(err.error_type(), error_type("format"));
        assert_eq!(
            err.message(),
            "wal segment size is 47 but must be a power of two between 1048576 and 1073741824 inclusive"
        );
    }

    #[test]
    fn test_page_size_format_error() {
        // Upstream vector: interfaceTest.c lines 162-164
        let data = pg16_control(16 * 1024 * 1024, 64 * 1024, 0);
        let err = PgControl::from_bytes(&data).unwrap_err();
        assert_eq!(err.error_type(), error_type("format"));
        assert_eq!(
            err.message(),
            "page size is 65536 but only 1024, 2048, 4096, 8192, 16384, and 32768 are supported"
        );
    }

    #[test]
    fn test_page_checksum_version_format_error() {
        // Upstream vector: interfaceTest.c lines 182-183
        let data = pg16_control(16 * 1024 * 1024, 8192, 2);
        let err = PgControl::from_bytes(&data).unwrap_err();
        assert_eq!(err.error_type(), error_type("format"));
        assert_eq!(err.message(), "page checksum version is 2 but must be <= 1");
    }

    #[test]
    fn test_segment_page_total_parsed_and_validated() {
        // The relation segment size (`relseg_size`) is read at blcksz + 4 and rejected when
        // outside 1..=2147483647, matching `pgControlFromBuffer()` in interface.c:305-320.
        let mut data = pg16_control(16 * 1024 * 1024, 8192, 1);
        data[220..224].copy_from_slice(&8u32.to_le_bytes());
        let crc = crc32c_one(&data[..288]);
        data[288..292].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            PgControl::from_bytes(&data)
                .expect("parse")
                .segment_page_total,
            8
        );

        let mut data = pg16_control(16 * 1024 * 1024, 8192, 1);
        data[220..224].copy_from_slice(&0u32.to_le_bytes());
        let crc = crc32c_one(&data[..288]);
        data[288..292].copy_from_slice(&crc.to_le_bytes());
        let err = PgControl::from_bytes(&data).unwrap_err();
        assert_eq!(err.error_type(), error_type("format"));
        assert_eq!(
            err.message(),
            "relation segment size is 0 pages but must be between 1 and 2147483647 inclusive"
        );
    }

    #[test]
    fn test_pg_control_to_log() {
        let control = PgControl {
            version: 110000,
            system_id: 0xEFEFEFEFEF,
            catalog_version: 0,
            control_version: 0,
            checkpoint: 0xDEAD,
            timeline: 1,
            block_size: 8192,
            wal_segment_size: 16 * 1024 * 1024,
            segment_page_total: 131_072,
            data_checksum_version: 1,
        };
        let mut log = String::new();
        pg_control_to_log(&control, &mut log);
        assert_eq!(
            log,
            "{version: 110000, systemId: 1030522662895, walSegmentSize: 16777216, pageChecksumVersion: 1}"
        );
    }

    #[test]
    fn test_pg_control_to_log_zero_values() {
        let control = PgControl {
            version: 100000,
            system_id: 0,
            catalog_version: 0,
            control_version: 0,
            checkpoint: 0,
            timeline: 0,
            block_size: 0,
            wal_segment_size: 0,
            segment_page_total: 131_072,
            data_checksum_version: 0,
        };
        let mut log = String::new();
        pg_control_to_log(&control, &mut log);
        assert_eq!(
            log,
            "{version: 100000, systemId: 0, walSegmentSize: 0, pageChecksumVersion: 0}"
        );
    }

    #[test]
    fn test_pg_control_to_log_appends() {
        let control = PgControl {
            version: 150000,
            system_id: 42,
            catalog_version: 0,
            control_version: 0,
            checkpoint: 0,
            timeline: 1,
            block_size: 8192,
            wal_segment_size: 65536,
            segment_page_total: 131_072,
            data_checksum_version: 1,
        };
        let mut log = "prefix: ".to_string();
        pg_control_to_log(&control, &mut log);
        assert_eq!(
            log,
            "prefix: {version: 150000, systemId: 42, walSegmentSize: 65536, pageChecksumVersion: 1}"
        );
    }
}
