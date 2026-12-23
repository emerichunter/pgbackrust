//! The verify protocol handler — port of `src/command/verify/protocol.c` and `protocol.h`.
//!
//! [`verify_file_protocol`] is the worker half of the verify command: the coordinator packs the
//! parameters of one file check, the parallel executor sends them to a worker, and the worker
//! decodes them, runs [`verify_file`] and packs the [`VerifyResult`] back. The command and result
//! shapes are upstream's `PROTOCOL_COMMAND_VERIFY_FILE` (`STRID5("vf-f", 0x36cd60)`).

use crate_error::Result;
use crate_format::cipher_spec_map::cipher_spec_map_new_pack;
use crate_io::compress::CompressType;
use crate_pack::{IdParam, PackRead, ReadParam, WriteParam};
use crate_protocol::server::{ProtocolServerResult, protocol_server_result_data};

use crate::file::{VerifyFileParam, verify_file};
use crate::repo::repo_storage;

/// `PROTOCOL_COMMAND_VERIFY_FILE` = `STRID5("vf-f", 0x36cd60)` (`protocol.h:17`).
pub const PROTOCOL_COMMAND_VERIFY_FILE: u64 = 0x36cd60;

/// Process a `verify-file` request (`verifyFileProtocol()`, `protocol.c:16-55`).
///
/// # Errors
/// A malformed parameter pack, or a read/decryption/decompression error from [`verify_file`].
pub fn verify_file_protocol(param: Option<PackRead<'_>>) -> Result<Option<ProtocolServerResult>> {
    let mut param = param.expect("verify-file request requires a parameter pack");

    let file_path_name = required_str(param.read_str(IdParam::Default)?)?;

    let mut offset = 0;
    let mut limit = None;
    if param.read_bool(ReadParam::Default)? {
        offset = param.read_u64(ReadParam::Default)?;
        limit = Some(param.read_u64(ReadParam::Default)?);
    }

    let compress_id = u64::from(param.read_u32(ReadParam::Default)?);
    let compress_type =
        CompressType::from_id(compress_id).expect("compress type id from verify-file request");
    let file_checksum = param.read_bin(IdParam::Default)?.unwrap_or_default();
    let file_size = param.read_u64(ReadParam::Default)?;
    let cipher_spec_map = cipher_spec_map_new_pack(&mut param)?;
    let format_header = param.read_bool(ReadParam::Default)?;

    let storage = repo_storage();
    let result = verify_file(
        &storage,
        &VerifyFileParam {
            file_path_name: &file_path_name,
            offset,
            limit,
            compress_type,
            file_checksum: &file_checksum,
            file_size,
            cipher_spec_map: &cipher_spec_map,
            format_header,
        },
    )?;

    // Return the result as a u32 (`pckWriteU32P(protocolServerResultData(result), verifyFile(...))`).
    let mut server_result = ProtocolServerResult::new(0);
    {
        let pack = protocol_server_result_data(&mut server_result);
        pack.write_u32(result as u32, WriteParam::DefaultWrite)?;
    }

    Ok(Some(server_result))
}

/// Unwrap a required string field, matching `pckReadStrP`'s non-null contract.
fn required_str(value: Option<Vec<u8>>) -> Result<String> {
    Ok(
        String::from_utf8_lossy(&value.expect("verify-file string parameter required"))
            .into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::VerifyResult;
    use crate_crypto::hash::HASH_TYPE_SHA1;
    use crate_crypto::hash::hash_one;
    use crate_format::cipher_spec_map::cipher_spec_map_new;
    use crate_pack::{PackWrite, WriteParam};

    fn temp_root(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "pgbr-verify-proto-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp root");
        path
    }

    /// Pack a `verify-file` request the way the coordinator does.
    fn request(path: &str, compress_type: u64, checksum: &[u8], size: u64) -> Vec<u8> {
        let mut param = PackWrite::new(64);
        param
            .write_str(Some(path.as_bytes()), WriteParam::Default)
            .expect("path");
        param
            .write_bool(false, WriteParam::Default)
            .expect("offset flag");
        param
            .write_u32(compress_type as u32, WriteParam::DefaultWrite)
            .expect("compress");
        param
            .write_bin(
                Some(&crate_types::Buffer::from_bytes(checksum)),
                IdParam::Default,
            )
            .expect("checksum");
        param
            .write_u64(size, WriteParam::DefaultWrite)
            .expect("size");
        let map = cipher_spec_map_new();
        crate_format::cipher_spec_map::cipher_spec_map_pack(&mut param, &map).expect("cipher map");
        param
            .write_bool(false, WriteParam::Default)
            .expect("format header");
        param.write_end().expect("end");
        param.result().to_vec()
    }

    #[test]
    fn protocol_returns_the_file_result() {
        // The handler reads the repository from config, so give it a config whose repo path is the
        // temp directory the test file lives in. The config layer is process-global, so the test
        // sets it through the command line the way a command run does.
        let root = temp_root("ok");
        let file = root.join("object");
        std::fs::write(&file, b"acefile").expect("write");
        let checksum = hash_one(HASH_TYPE_SHA1, b"acefile").expect("sha1");

        let conf = root.join("pgbackrest.conf");
        std::fs::write(
            &conf,
            format!(
                "[global]\nrepo1-path={}\nlog-path={}\nlog-level-console=off\n\n[test]\npg1-path=/tmp\n",
                root.display(),
                root.display()
            ),
        )
        .expect("write config");

        let args: Vec<String> = vec![
            "pgbackrust".to_string(),
            format!("--config={}", conf.display()),
            "--stanza=test".to_string(),
            "verify".to_string(),
        ];
        crate_config::load::cfg_load(&args);

        let packed = request(
            "object",
            crate_io::compress::COMPRESS_TYPE_NONE,
            &checksum,
            7,
        );
        let mut result = verify_file_protocol(Some(PackRead::new(&packed)))
            .expect("protocol")
            .expect("result");
        let pack = protocol_server_result_data(&mut result);
        assert_eq!(
            PackRead::new(pack.result())
                .read_u32(ReadParam::Default)
                .expect("result u32"),
            VerifyResult::Ok as u32
        );

        // A file that was tampered with is reported as a checksum mismatch, distinctly.
        std::fs::write(&file, b"tampered").expect("overwrite");
        let packed = request(
            "object",
            crate_io::compress::COMPRESS_TYPE_NONE,
            &checksum,
            7,
        );
        let mut result = verify_file_protocol(Some(PackRead::new(&packed)))
            .expect("protocol")
            .expect("result");
        let pack = protocol_server_result_data(&mut result);
        assert_eq!(
            PackRead::new(pack.result())
                .read_u32(ReadParam::Default)
                .expect("result u32"),
            VerifyResult::ChecksumMismatch as u32
        );
    }
}
