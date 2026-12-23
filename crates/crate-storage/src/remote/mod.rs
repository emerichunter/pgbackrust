//! Remote storage — the proxy driver and its protocol handlers.
//!
//! Parity: `src/storage/remote/storage.c` (the [`StorageRemote`] driver a local process uses in
//! place of a local storage), `src/storage/remote/protocol.c` (the request handlers a remote
//! process serves) and `src/storage/remote/read.c` / `readMulti.c` / `write.c` (the client-side
//! streaming halves).
//!
//! Every storage operation the proxy performs is forwarded to the remote process over the protocol
//! and answered by the matching handler. The remote process performs the request against its own
//! real [`crate::posix::PosixStorage`], so a repository behind the remote role becomes transparent
//! to the local process that holds the proxy.
//!
//! # Transport
//!
//! This slice is the plain local process transport: a [`crate_protocol::client::ProtocolClient`]
//! over a socket pair. TLS and SSH wrap the same client and belong to the next slice.

pub(crate) mod filter;
pub(crate) mod info;
pub mod protocol;
pub mod storage;

pub use filter::{StorageRemoteFilterHandler, storage_remote_filter_handler_set};
pub use protocol::storage_remote_handler_list;
pub use storage::{PathExpressionCallback, RemoteStorage, storage_remote_new};

/// `PROTOCOL_COMMAND_STORAGE_FEATURE` = `STRID5("s-f", 0x1b730)` (`storage/remote/protocol.h:38`).
pub(crate) const STORAGE_FEATURE: u64 = 0x1b730;
/// `PROTOCOL_COMMAND_STORAGE_INFO` = `STRID5("s-i", 0x27730)`.
pub(crate) const STORAGE_INFO: u64 = 0x27730;
/// `PROTOCOL_COMMAND_STORAGE_LINK_CREATE` = `STRID5("s-lc", 0x1b3730)`.
pub(crate) const STORAGE_LINK_CREATE: u64 = 0x1b3730;
/// `PROTOCOL_COMMAND_STORAGE_LIST` = `STRID5("s-l", 0x33730)`.
pub(crate) const STORAGE_LIST: u64 = 0x33730;
/// `PROTOCOL_COMMAND_STORAGE_PATH_CREATE` = `STRID5("s-pc", 0x1c3730)`.
pub(crate) const STORAGE_PATH_CREATE: u64 = 0x1c3730;
/// `PROTOCOL_COMMAND_STORAGE_PATH_REMOVE` = `STRID5("s-pr", 0x943730)`.
pub(crate) const STORAGE_PATH_REMOVE: u64 = 0x943730;
/// `PROTOCOL_COMMAND_STORAGE_PATH_SYNC` = `STRID5("s-ps", 0x9c3730)`.
pub(crate) const STORAGE_PATH_SYNC: u64 = 0x9c3730;
/// `PROTOCOL_COMMAND_STORAGE_READ` = `STRID5("s-rd", 0x24b730)`.
pub(crate) const STORAGE_READ: u64 = 0x24b730;
/// `PROTOCOL_COMMAND_STORAGE_READ_MULTI` = `STRID5("s-rdm", 0xd24b730)`.
pub(crate) const STORAGE_READ_MULTI: u64 = 0xd24b730;
/// `PROTOCOL_COMMAND_STORAGE_REMOVE` = `STRID5("s-r", 0x4b730)`.
pub(crate) const STORAGE_REMOVE: u64 = 0x4b730;
/// `PROTOCOL_COMMAND_STORAGE_WRITE` = `STRID5("s-wr", 0x95f730)`.
pub(crate) const STORAGE_WRITE: u64 = 0x95f730;

#[cfg(test)]
mod tests {
    use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};

    /// The hard-coded command ids must agree with the `STRID5` encoder.
    #[test]
    fn command_ids_match_encoding() {
        let enc = |s: &[u8]| str_id_from_zn(s, s.len(), STRING_ID_SEQ_NONE);
        assert_eq!(enc(b"s-f"), super::STORAGE_FEATURE);
        assert_eq!(enc(b"s-i"), super::STORAGE_INFO);
        assert_eq!(enc(b"s-lc"), super::STORAGE_LINK_CREATE);
        assert_eq!(enc(b"s-l"), super::STORAGE_LIST);
        assert_eq!(enc(b"s-pc"), super::STORAGE_PATH_CREATE);
        assert_eq!(enc(b"s-pr"), super::STORAGE_PATH_REMOVE);
        assert_eq!(enc(b"s-ps"), super::STORAGE_PATH_SYNC);
        assert_eq!(enc(b"s-rd"), super::STORAGE_READ);
        assert_eq!(enc(b"s-rdm"), super::STORAGE_READ_MULTI);
        assert_eq!(enc(b"s-r"), super::STORAGE_REMOVE);
        assert_eq!(enc(b"s-wr"), super::STORAGE_WRITE);
    }
}
