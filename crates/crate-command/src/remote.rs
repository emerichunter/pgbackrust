//! PgBackRust port of pgBackRest `src/command/remote/remote.c` — the repository-side server.
//!
//! `cmdRemote` is the process the coordinator starts for a remote repository. It reads the first
//! request from the invoking process (which must be the `noop` the client sends right after the
//! handshake), takes a command lock when the command needs one and this is the main remote
//! process, answers success or the error over the protocol, and then serves the remote repository
//! request loop.
//!
//! # Scope
//!
//! The handler list is the subset of upstream's `commandRemoteHandlerList` that is ported: the
//! `opt-g` config-option handler. The `db` and storage-remote handlers, and the storage-remote
//! filter-handler registration (`storageRemoteFilterHandlerSet`), arrive with the storage-remote
//! proxy slice; they are the requests a remote *repository* serves, and the proxy that drives them
//! is not ported yet.

use crate_config::config::{
    cfg_lock_remote_required, cfg_option_group, cfg_option_group_id, cfg_option_group_idx_to_key,
    cfg_option_group_idx_total, cfg_option_idx_bool, cfg_option_idx_default_value,
    cfg_option_idx_int64, cfg_option_idx_str, cfg_option_idx_str_id, cfg_option_idx_test,
    cfg_option_uint,
};
use crate_config::parse::{
    CfgParseOptionParam, ConfigOptionDataType, cfg_parse_option, cfg_parse_option_data_type,
    cfg_parse_option_name,
};
use crate_config::{ConfigOption, ConfigOptionGroup};
use crate_error::{Error, Result, error_type};
use crate_pack::{IdParam, PackRead, WriteParam};
use crate_protocol::protocol::PROTOCOL_COMMAND_NOOP;
use crate_protocol::server::{
    ProtocolServer, ProtocolServerHandler, ProtocolServerResponseParam, ProtocolServerResult,
    protocol_server_error, protocol_server_process, protocol_server_request,
    protocol_server_response, protocol_server_result_data,
};
use crate_types::json::json_from_var;
use crate_types::variant::{
    Variant, VariantList, var_new_bool, var_new_int64, var_new_str_z, var_new_uint64,
    var_new_var_lst,
};

use crate::archive::lock_stop_test;
use crate::block_checksum::{BLOCK_CHECKSUM_FILTER_TYPE, block_checksum_new_pack};
use crate::block_incr::{BLOCK_INCR_FILTER_TYPE, block_incr_new_pack};
use crate::lock::cmd_lock_acquire_p;
use crate::page_checksum::{PAGE_CHECKSUM_FILTER_TYPE, page_checksum_new_pack};
use crate_format::cipher_block_format::{
    CIPHER_BLOCK_FORMAT_FILTER_TYPE, CIPHER_BLOCK_FORMAT_HEADER_FILTER_TYPE,
    cipher_block_format_header_new_pack, cipher_block_format_new_pack,
};
use crate_io::filter::{Filter, SINK_FILTER_TYPE, SIZE_FILTER_TYPE};
use crate_io::filter_sink::SinkFilter;
use crate_io::filter_size::SizeFilter;
use crate_storage::remote::{
    StorageRemoteFilterHandler, storage_remote_filter_handler_set, storage_remote_handler_list,
};

/// `PROTOCOL_COMMAND_CONFIG_OPTION` = `STRID5("opt-g", 0x7dd20f0)` (`config/protocol.h:24`).
const PROTOCOL_COMMAND_CONFIG_OPTION: u64 = 0x7dd20f0;

/// Map a group id to its [`ConfigOptionGroup`] (`cfgOptionGroupId` is 0 for pg, 1 for repo).
fn option_group_from_id(group_id: usize) -> ConfigOptionGroup {
    if group_id == 0 {
        ConfigOptionGroup::Pg
    } else {
        ConfigOptionGroup::Repo
    }
}

/// Find the option index for a group key (`cfgOptionKeyToIdx()`, `config/config.c:357-385`).
///
/// # Errors
/// `AssertError` when the key is not valid for the option's group.
fn cfg_option_key_to_idx(option: ConfigOption, key: u32) -> Result<usize> {
    if !cfg_option_group(option) {
        return Ok(0);
    }

    let group = option_group_from_id(cfg_option_group_id(option));
    let total = cfg_option_group_idx_total(group);

    for idx in 0..total {
        if cfg_option_group_idx_to_key(group, idx) as u32 == key {
            return Ok(idx);
        }
    }

    Err(Error::throw(
        error_type("assert"),
        format!(
            "key '{key}' is not valid for '{}' option",
            cfg_parse_option_name(option)
        ),
    ))
}

/// Get an option value as a Variant (`cfgOptionIdxVar()`, `config/config.c:703-750`).
///
/// An unset option returns its typed default (`cfgOptionIdxVar` reads `cfgOptionIdxDefaultValue`
/// when the index is not set), so a remote that still carries the default for `repo-cipher-type`
/// answers with the `none` string id rather than a null. Hash and list options need the Variant
/// key-value/list infrastructure, which is not ported; they return a null variant.
fn cfg_option_idx_var(option: ConfigOption, idx: usize) -> Variant {
    if !cfg_option_idx_test(option, idx) {
        return match cfg_option_idx_default_value(option, idx) {
            Some(default) => cfg_default_var(option, &default),
            None => Variant::Null,
        };
    }

    match cfg_parse_option_data_type(option) {
        ConfigOptionDataType::Boolean => var_new_bool(cfg_option_idx_bool(option, idx)),
        ConfigOptionDataType::Integer => var_new_int64(cfg_option_idx_int64(option, idx)),
        ConfigOptionDataType::StringId => var_new_uint64(cfg_option_idx_str_id(option, idx)),
        ConfigOptionDataType::String => var_new_str_z(cfg_option_idx_str(option, idx).as_bytes()),
        ConfigOptionDataType::Hash | ConfigOptionDataType::List => Variant::Null,
    }
}

/// Convert an option's stored default (the raw display string the parse layer keeps) to a typed
/// Variant, matching `cfgOptionIdxDefaultValue()`.
fn cfg_default_var(option: ConfigOption, default: &str) -> Variant {
    match cfg_parse_option_data_type(option) {
        ConfigOptionDataType::Boolean => var_new_bool(default == "y" || default == "true"),
        ConfigOptionDataType::Integer => var_new_int64(default.parse().unwrap_or(0)),
        ConfigOptionDataType::StringId => var_new_uint64(crate_types::string_id::str_id_from_zn(
            default.as_bytes(),
            default.len(),
            crate_types::string_id::STRING_ID_SEQ_NONE,
        )),
        ConfigOptionDataType::String => var_new_str_z(default.as_bytes()),
        ConfigOptionDataType::Hash | ConfigOptionDataType::List => Variant::Null,
    }
}

/// Process a config-option request (`configOptionProtocol()`, `config/protocol.c:30-64`).
///
/// The request is a pack of option names; the response is the JSON array of their values, in the
/// same order.
///
/// # Errors
/// `AssertError` for an unknown option name, and any pack error.
fn config_option_protocol(param: Option<PackRead<'_>>) -> Result<Option<ProtocolServerResult>> {
    let mut param = param
        .ok_or_else(|| Error::throw(error_type("assert"), "assertion 'param != NULL' failed"))?;

    let mut option_list = VariantList::new();

    while param.read_next()? {
        let name = param.read_str(IdParam::Default)?.unwrap_or_default();
        let name = crate_types::String::from_bytes(&name);
        let option = cfg_parse_option(&name, CfgParseOptionParam::default());

        if !option.found {
            return Err(Error::throw(error_type("assert"), "option not found"));
        }

        let idx = cfg_option_key_to_idx(option.id, option.key_idx + 1)?;
        option_list.add(&cfg_option_idx_var(option.id, idx));
    }

    let mut result = ProtocolServerResult::new(0);
    {
        let pack = protocol_server_result_data(&mut result);
        let json = json_from_var(Some(&var_new_var_lst(&option_list)));
        pack.write_str(Some(json.bytes()), WriteParam::Default)?;
    }

    Ok(Some(result))
}

/// The remote command handler list (`commandRemoteHandlerList`, `remote.c:31-35`).
fn command_remote_handler_list() -> Vec<ProtocolServerHandler> {
    let mut handlers = vec![ProtocolServerHandler {
        command: PROTOCOL_COMMAND_CONFIG_OPTION,
        open: None,
        process: Some(Box::new(config_option_protocol)),
        process_session: None,
        close: None,
    }];

    // `PROTOCOL_SERVER_HANDLER_STORAGE_REMOTE_LIST`: the storage requests a remote repository
    // serves, so a repository behind the remote role works for the ported commands.
    handlers.extend(storage_remote_handler_list());

    handlers
}

/// The remote filter handler list (`storageRemoteFilterHandler`, `remote.c:40-51`).
///
/// These are the filter handlers this port has: block-checksum, block-increment, page-checksum,
/// the cipher-block-format pair (both live in `crate-format`), and the sink/size filters. The
/// crypto-hash filter arrives with its `Filter` implementation.
fn storage_remote_filter_handler() -> Vec<StorageRemoteFilterHandler> {
    vec![
        StorageRemoteFilterHandler {
            filter_type: BLOCK_CHECKSUM_FILTER_TYPE,
            handler_param: Some(Box::new(block_checksum_new_pack)),
            handler_no_param: None,
        },
        StorageRemoteFilterHandler {
            filter_type: BLOCK_INCR_FILTER_TYPE,
            handler_param: Some(Box::new(block_incr_new_pack)),
            handler_no_param: None,
        },
        StorageRemoteFilterHandler {
            filter_type: PAGE_CHECKSUM_FILTER_TYPE,
            handler_param: Some(Box::new(page_checksum_new_pack)),
            handler_no_param: None,
        },
        StorageRemoteFilterHandler {
            filter_type: CIPHER_BLOCK_FORMAT_FILTER_TYPE,
            handler_param: Some(Box::new(cipher_block_format_new_pack)),
            handler_no_param: None,
        },
        StorageRemoteFilterHandler {
            filter_type: CIPHER_BLOCK_FORMAT_HEADER_FILTER_TYPE,
            handler_param: Some(Box::new(cipher_block_format_header_new_pack)),
            handler_no_param: None,
        },
        StorageRemoteFilterHandler {
            filter_type: SINK_FILTER_TYPE,
            handler_param: None,
            handler_no_param: Some(Box::new(|| -> Box<dyn Filter> {
                Box::new(SinkFilter::new())
            })),
        },
        StorageRemoteFilterHandler {
            filter_type: SIZE_FILTER_TYPE,
            handler_param: None,
            handler_no_param: Some(Box::new(|| -> Box<dyn Filter> {
                Box::new(SizeFilter::new())
            })),
        },
    ]
}

/// The handshake half of `cmdRemote()`: read the first request, take the lock when required, and
/// answer.
///
/// # Errors
/// `FormatError` when the first request is not `noop`, and any lock/stop-file error.
fn remote_handshake(server: &mut ProtocolServer) -> Result<()> {
    // Get the command. No need to check parameters since we know this is the first noop.
    let request = protocol_server_request(server)?;

    if request.id != PROTOCOL_COMMAND_NOOP {
        return Err(Error::throw(error_type("format"), "noop expected"));
    }

    // Only try the lock if this is process 0, i.e. the remote started from the main process.
    if cfg_option_uint(ConfigOption::Process) == 0 && cfg_lock_remote_required() {
        // Make sure the local host is not stopped.
        lock_stop_test()?;

        // Acquire the lock.
        cmd_lock_acquire_p()?;
    }

    // Notify the client of success.
    protocol_server_response(server, ProtocolServerResponseParam::default())?;

    Ok(())
}

/// Remote command (`cmdRemote()`, `remote.c:70-120`).
///
/// # Errors
/// Any IO error writing the handshake error, and any non-fatal error from the request loop.
pub fn cmd_remote(server: &mut ProtocolServer) -> Result<()> {
    // Set filter handlers (`storageRemoteFilterHandlerSet`), exactly as upstream does before it
    // serves the first request.
    storage_remote_filter_handler_set(storage_remote_filter_handler());

    // Acquire a lock if this command needs one. The noop that is always sent from the client right
    // after the handshake is used to return an error. The lock cannot be taken earlier because the
    // error must go back through the protocol layer.
    let mut success = false;

    match remote_handshake(server) {
        Ok(()) => success = true,
        // `CATCH_ANY()` does not catch a fatal error, so it keeps propagating.
        Err(error) if error.fatal() => return Err(error),
        Err(error) => {
            protocol_server_error(server, error.code(), error.message(), &error.stack_trace())?;
        }
    }

    // If not successful we'll just exit.
    if success {
        protocol_server_process(server, None, &command_remote_handler_list())?;
    }

    Ok(())
}
