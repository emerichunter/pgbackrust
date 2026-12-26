//! Protocol constants and enumerations from `src/protocol/client.h` and `src/protocol/helper.h`.
//!
//! The C `STRID5(...)` macro bakes a precomputed `StringId` into the binary. `str_id_from_zn`
//! produces the identical value for these strings; `command_type_ids_match_string_id_encoding`
//! in `client.rs` and `storage_type_ids_match_encoding` in `helper.rs` assert the literals below
//! against it.

/// Message types used by the protocol (`ProtocolMessageType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProtocolMessageType {
    /// Data passed from server to client.
    Response = 0,
    /// Request sent from the client to the server.
    Request = 1,
    /// A server error; `response` is not sent.
    Error = 2,
}

impl Default for ProtocolMessageType {
    /// The C `ProtocolServerResponseParam.type` default (`protocolMessageTypeResponse`).
    fn default() -> Self {
        Self::Response
    }
}

/// Numeric value of [`ProtocolMessageType::Response`].
pub const PROTOCOL_MESSAGE_TYPE_RESPONSE: u32 = 0;
/// Numeric value of [`ProtocolMessageType::Request`].
pub const PROTOCOL_MESSAGE_TYPE_REQUEST: u32 = 1;
/// Numeric value of [`ProtocolMessageType::Error`].
pub const PROTOCOL_MESSAGE_TYPE_ERROR: u32 = 2;

/// Command types (`ProtocolCommandType`), the `StringId` of each command name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ProtocolCommandType {
    /// Open command for processing (`STRID5("opn", 0x3a0f0)`).
    Open = 0x3a0f0,
    /// Process command (`STRID5("prc", 0xe500)`).
    Process = 0xe500,
    /// Close command (`STRID5("cls", 0x4d830)`).
    Close = 0x4d830,
    /// Cancel command (`STRID5("cnc", 0xdc30)`).
    Cancel = 0xdc30,
}

/// Greeting key `name` (`STRID5("name", 0x2b42e0)`).
pub const PROTOCOL_GREETING_NAME: u64 = 0x2b42e0;
/// Greeting key `service` (`STRID5("service", 0x1469b48b30)`).
pub const PROTOCOL_GREETING_SERVICE: u64 = 0x1469b48b30;
/// Greeting key `version` (`STRID5("version", 0x39e99c8b60)`).
pub const PROTOCOL_GREETING_VERSION: u64 = 0x39e99c8b60;

/// Protocol storage type (`ProtocolStorageType`, `src/protocol/helper.h`).
///
/// The discriminants are the upstream `STRID5` values; the text name is what the enum renders to
/// on the wire (`strNewStrId`), e.g. `--remote-type=repo`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ProtocolStorageType {
    /// PostgreSQL storage (`protocolStorageTypePg`, `STRID5("pg", 0xf00)`).
    Pg = 0xf00,
    /// Repository storage (`protocolStorageTypeRepo`, `STRID5("repo", 0x7c0b20)`).
    Repo = 0x7c0b20,
}

impl ProtocolStorageType {
    /// The text name used on the wire (`strNewStrId(protocolStorageType)`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pg => "pg",
            Self::Repo => "repo",
        }
    }

    /// The `StringId` value of the storage type.
    #[must_use]
    pub const fn str_id(self) -> u64 {
        self as u64
    }
}

/// `PROTOCOL_SERVICE_LOCAL` — service name for a local protocol pair.
pub const PROTOCOL_SERVICE_LOCAL: &str = "local";
/// `PROTOCOL_SERVICE_REMOTE` — service name for a remote protocol connection.
pub const PROTOCOL_SERVICE_REMOTE: &str = "remote";

/// `STRID5("local", 0xc08dec0)` — `protocolClientTypeLocal` (`helper.c`).
pub const PROTOCOL_CLIENT_TYPE_LOCAL: u64 = 0xc08dec0;
/// `STRID5("remote", 0xb47b4b20)` — `protocolClientTypeRemote` (`helper.c`).
pub const PROTOCOL_CLIENT_TYPE_REMOTE: u64 = 0xb47b4b20;

/// Command `config` (`STRID5("config", 0xe9339e30)`).
pub const PROTOCOL_COMMAND_CONFIG: u64 = 0xe9339e30;
/// Command `config-option` (`STRID5("opt-g", 0x7dd20f0)`, `config/protocol.h:24`).
pub const PROTOCOL_COMMAND_CONFIG_OPTION: u64 = 0x7dd20f0;
/// Command `exit` (`STRID5("exit", 0xa27050)`).
pub const PROTOCOL_COMMAND_EXIT: u64 = 0xa27050;
/// Command `noop` (`STRID5("noop", 0x83dee0)`).
pub const PROTOCOL_COMMAND_NOOP: u64 = 0x83dee0;

/// `PROTOCOL_PACK_DEFAULT_SIZE` (1024).
pub const PROTOCOL_PACK_DEFAULT_SIZE: usize = 1024;
