//! The protocol server, ported from `src/protocol/server.c`.
//!
//! The server is the peer of [`crate::client::ProtocolClient`]: it sends the greeting the client
//! checks, then loops reading requests, dispatching each to a command handler, and writing the
//! response (or an error) back over the same IO pair. See the crate docs for the ownership
//! adaptation; the request/response framing, the error classes and messages, and the session state
//! machine follow upstream exactly.
//!
//! ## Session data
//!
//! Upstream stores a `void *` per session and moves it in and out of the server's memory context.
//! Rust has no such pointer, so the session payload is a `Box<dyn Any + Send>`: a handler that
//! opens a session hands one to [`ProtocolServerResult::session_data_set`], the server keeps it in
//! its session list, and the process/close handlers receive it back as `&mut (dyn Any + Send)`.
//! The `Send` bound is what lets the server run on its own thread in the tests, exactly as the
//! upstream fork-based harness runs it in a child process.

use std::any::Any;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate_error::{Error, ErrorTypeDef, error_type, name};
use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_io::io::io_buffer_size;
use crate_io::{IoRead, IoWrite};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::json::JsonWrite;
use crate_types::string_id::str_id_to_bytes;

use crate::client::{PackIoReadAdapter, PackIoWriteAdapter};
use crate::protocol::{
    PROTOCOL_COMMAND_EXIT, PROTOCOL_COMMAND_NOOP, PROTOCOL_GREETING_NAME,
    PROTOCOL_GREETING_SERVICE, PROTOCOL_GREETING_VERSION, PROTOCOL_MESSAGE_TYPE_REQUEST,
    PROTOCOL_PACK_DEFAULT_SIZE, ProtocolCommandType, ProtocolMessageType,
};

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn protocol_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::PROTOCOL), message)
}

fn format_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::FORMAT), message)
}

/// Current epoch time in milliseconds (`timeMSec()`).
fn now_msec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Render a `StringId` as its text (`zNewStrId`), for error messages.
fn str_id_name(id: u64) -> String {
    String::from_utf8_lossy(&str_id_to_bytes(id)).into_owned()
}

/// `cvtBoolToConstZ` as a `&str` for logging.
fn cvt_bool(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

// ---------------------------------------------------------------------------
// Handler types
// ---------------------------------------------------------------------------

/// Open handler (`ProtocolServerCommandOpenHandler`).
pub type ProtocolServerCommandOpenHandler =
    Box<dyn for<'a> Fn(Option<PackRead<'a>>) -> crate_error::Result<ProtocolServerResult>>;

/// Standalone process handler (`ProtocolServerCommandProcessHandler`).
///
/// Returns `None` for the upstream `NULL` result, which the server answers with an empty response.
pub type ProtocolServerCommandProcessHandler =
    Box<dyn for<'a> Fn(Option<PackRead<'a>>) -> crate_error::Result<Option<ProtocolServerResult>>>;

/// Session process handler (`ProtocolServerCommandProcessSessionHandler`).
///
/// Returns `None` for the upstream `NULL` result, which the server answers with an empty response.
pub type ProtocolServerCommandProcessSessionHandler = Box<
    dyn for<'a> Fn(
        Option<PackRead<'a>>,
        &mut (dyn Any + Send + 'static),
    ) -> crate_error::Result<Option<ProtocolServerResult>>,
>;

/// Session close handler (`ProtocolServerCommandCloseHandler`).
pub type ProtocolServerCommandCloseHandler = Box<
    dyn for<'a> Fn(
        Option<PackRead<'a>>,
        &mut (dyn Any + Send + 'static),
    ) -> crate_error::Result<ProtocolServerResult>,
>;

/// One command handler (`ProtocolServerHandler`).
///
/// An array of these is passed to [`protocol_server_process`]. Each handler implements a single
/// command, identified by the 5-bit `StringId` in `command`.
pub struct ProtocolServerHandler {
    /// `StringId` that identifies the protocol command.
    pub command: u64,
    /// Function that opens the protocol session.
    pub open: Option<ProtocolServerCommandOpenHandler>,
    /// Function that processes the protocol command.
    pub process: Option<ProtocolServerCommandProcessHandler>,
    /// Function that processes the protocol command for a session.
    pub process_session: Option<ProtocolServerCommandProcessSessionHandler>,
    /// Function that closes the protocol session.
    pub close: Option<ProtocolServerCommandCloseHandler>,
}

impl fmt::Debug for ProtocolServerHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtocolServerHandler")
            .field("command", &self.command)
            .field("open", &self.open.is_some())
            .field("process", &self.process.is_some())
            .field("process_session", &self.process_session.is_some())
            .field("close", &self.close.is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Object types
// ---------------------------------------------------------------------------

/// A session tracked by the server (`ProtocolServerSession`).
struct ProtocolServerSession {
    /// Session id.
    id: u64,
    /// Data for the session.
    data: Box<dyn Any + Send>,
}

/// Protocol server object (`ProtocolServer`).
pub struct ProtocolServer {
    /// Read interface.
    read: Box<dyn IoRead + Send>,
    /// Write interface.
    write: Box<dyn IoWrite + Send>,
    /// Name displayed in logging.
    name: String,
    /// List of active sessions.
    session_list: Vec<ProtocolServerSession>,
    /// Current session being processed.
    session_id: u64,
}

impl fmt::Debug for ProtocolServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.to_log(&mut out);
        f.write_str(&out)
    }
}

/// Result object a command handler fills in (`ProtocolServerResult`).
pub struct ProtocolServerResult {
    /// Session data.
    session_data: Option<Box<dyn Any + Send>>,
    /// Result data.
    data: Option<PackWrite<'static>>,
    /// Extra bytes for initializing data.
    extra: usize,
    /// Close session?
    close: bool,
}

impl fmt::Debug for ProtocolServerResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.to_log(&mut out);
        f.write_str(&out)
    }
}

/// Result of reading a request (`ProtocolServerRequestResult`).
#[derive(Debug)]
pub struct ProtocolServerRequestResult {
    /// Command identifier.
    pub id: u64,
    /// Command type.
    pub command_type: u64,
    /// Session with more than one command.
    pub session_required: bool,
    /// Parameter pack.
    pub param: Option<Vec<u8>>,
}

/// Parameters for [`protocol_server_response`] (`ProtocolServerResponseParam`).
#[derive(Debug, Default)]
pub struct ProtocolServerResponseParam {
    /// Has the session been closed?
    pub close: bool,
    /// Message type.
    pub msg_type: ProtocolMessageType,
    /// Response data.
    pub data: Option<PackWrite<'static>>,
}

// ---------------------------------------------------------------------------
// ProtocolServer
// ---------------------------------------------------------------------------

impl ProtocolServer {
    /// Server constructor (`protocolServerNew`).
    ///
    /// Sends the protocol greeting the client checks: `{"name":..,"service":..,"version":..}`.
    ///
    /// # Errors
    /// Any IO error writing or flushing the greeting.
    pub fn new(
        name: &str,
        service: &str,
        read: Box<dyn IoRead + Send>,
        write: Box<dyn IoWrite + Send>,
    ) -> crate_error::Result<Self> {
        let mut server = Self {
            read,
            write,
            name: name.to_string(),
            session_list: Vec::new(),
            session_id: 0,
        };

        // Send the protocol greeting.
        let mut json = JsonWrite::new();
        json.object_begin();
        json.key_str_id(PROTOCOL_GREETING_NAME);
        json.write_z(Some(PROJECT_NAME.as_bytes()));
        json.key_str_id(PROTOCOL_GREETING_SERVICE);
        json.write_z(Some(service.as_bytes()));
        json.key_str_id(PROTOCOL_GREETING_VERSION);
        json.write_z(Some(PROJECT_VERSION.as_bytes()));
        json.object_end();

        let greeting = String::from_utf8_lossy(json.result().bytes()).into_owned();
        server.write.write_str_line(&greeting)?;
        server.write.flush()?;

        Ok(server)
    }

    /// Render the server for logging (`protocolServerToLog`).
    pub fn to_log(&self, debug_log: &mut String) {
        use std::fmt::Write as _;
        let _ = write!(debug_log, "{{name: {}}}", self.name);
    }

    /// The number of sessions currently tracked (test/diagnostic helper).
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.session_list.len()
    }
}

// ---------------------------------------------------------------------------
// ProtocolServerResult
// ---------------------------------------------------------------------------

impl ProtocolServerResult {
    /// Result constructor (`protocolServerResultNew`).
    #[must_use]
    pub fn new(extra: usize) -> Self {
        Self {
            session_data: None,
            data: None,
            extra,
            close: false,
        }
    }

    /// Create the pack writer used to send data to the client (`protocolServerResultData`).
    #[must_use]
    pub fn data(&mut self) -> &mut PackWrite<'static> {
        if self.data.is_none() {
            self.data = Some(PackWrite::new(PROTOCOL_PACK_DEFAULT_SIZE + self.extra));
        }

        self.data.as_mut().expect("data pack was just created")
    }

    /// Set session data (`protocolServerResultSessionDataSet`).
    pub fn session_data_set(&mut self, session_data: Box<dyn Any + Send>) {
        self.session_data = Some(session_data);
    }

    /// Close the session (`protocolServerResultCloseSet`).
    pub fn close_set(&mut self) {
        self.close = true;
    }

    /// Render the result for logging (`protocolServerResultToLog`).
    pub fn to_log(&self, debug_log: &mut String) {
        use std::fmt::Write as _;
        let _ = write!(
            debug_log,
            "{{data: {}, sessionData: {}, close: {}}}",
            cvt_bool(self.data.is_some()),
            cvt_bool(self.session_data.is_some()),
            cvt_bool(self.close)
        );
    }
}

// ---------------------------------------------------------------------------
// Request / response / error
// ---------------------------------------------------------------------------

/// Get a command from the client (`protocolServerRequest`).
///
/// # Errors
/// `FormatError` when the message is not a request, and any pack/IO error.
pub fn protocol_server_request(
    this: &mut ProtocolServer,
) -> crate_error::Result<ProtocolServerRequestResult> {
    let mut adapter = PackIoReadAdapter {
        read: &mut *this.read,
    };
    let mut request = PackRead::new_io(&mut adapter, io_buffer_size());

    let msg_type = request.read_u32(ReadParam::Default)?;

    if msg_type != PROTOCOL_MESSAGE_TYPE_REQUEST {
        return Err(format_error("expected request message"));
    }

    let id = request.read_str_id(ReadParam::Default)?;
    let command_type = request.read_str_id(ReadParam::Default)?;
    this.session_id = request.read_u64(ReadParam::Default)?;
    let session_required = request.read_bool(ReadParam::Default)?;
    let param = request.read_pack(IdParam::Default)?;
    request.read_end()?;

    assert!(this.session_id != 0, "assertion 'sessionId != 0' failed");

    Ok(ProtocolServerRequestResult {
        id,
        command_type,
        session_required,
        param,
    })
}

/// Send a response to the client (`protocolServerResponse`).
///
/// # Errors
/// Any IO error writing or flushing the response.
pub fn protocol_server_response(
    this: &mut ProtocolServer,
    param: ProtocolServerResponseParam,
) -> crate_error::Result<()> {
    // End the data pack, then take its bytes.
    let data = match param.data {
        Some(mut data) => {
            data.write_end()?;
            Some(data.result().to_vec())
        }
        None => None,
    };

    let mut adapter = PackIoWriteAdapter {
        write: &mut *this.write,
    };
    let mut result_message = PackWrite::new_io(&mut adapter, io_buffer_size());

    result_message.write_u64(this.session_id, WriteParam::Default)?;
    result_message.write_u32(param.msg_type as u32, WriteParam::DefaultWrite)?;
    result_message.write_bool(param.close, WriteParam::Default)?;
    result_message.write_pack(data.as_deref(), IdParam::Default)?;
    result_message.write_end()?;

    this.write.flush()?;

    Ok(())
}

/// Send an error to the client (`protocolServerError`).
///
/// # Errors
/// Any IO error writing or flushing the error response.
pub fn protocol_server_error(
    this: &mut ProtocolServer,
    code: i32,
    message: &str,
    stack: &str,
) -> crate_error::Result<()> {
    assert!(code != 0, "assertion 'code != 0' failed");

    let mut pack_write = crate::client::pack_new();

    pack_write.write_i32(code, WriteParam::Default)?;
    pack_write.write_str(Some(message.as_bytes()), WriteParam::Default)?;
    pack_write.write_str(Some(stack.as_bytes()), WriteParam::Default)?;

    protocol_server_response(
        this,
        ProtocolServerResponseParam {
            close: false,
            msg_type: ProtocolMessageType::Error,
            data: Some(pack_write),
        },
    )
}

// ---------------------------------------------------------------------------
// Error retry accumulator (`src/common/error/retry.c`)
// ---------------------------------------------------------------------------

/// One aggregated retry error (`ErrorRetryItem`).
struct ErrorRetryItem {
    /// Error message.
    message: String,
    /// Total errors with this message.
    total: u32,
    /// Error type.
    error_type: ErrorTypeDef,
    /// First retry.
    retry_first: u64,
    /// Last retry.
    retry_last: u64,
}

/// Accumulate errors during retries (`ErrorRetry`).
struct ErrorRetry {
    /// Error type of the first error.
    error_type: Option<ErrorTypeDef>,
    /// First error message.
    message: Option<String>,
    /// List of retry errors.
    list: Vec<ErrorRetryItem>,
    /// Time error retries began.
    time_begin: u64,
}

impl ErrorRetry {
    fn new() -> Self {
        Self {
            error_type: None,
            message: None,
            list: Vec::new(),
            time_begin: now_msec(),
        }
    }

    /// Add an error (`errRetryAdd`).
    fn add(&mut self, error: &Error) {
        if self.error_type.is_none() {
            self.error_type = Some(error.error_type());
            self.message = Some(error.message().to_string());
            return;
        }

        let retry_time = now_msec().saturating_sub(self.time_begin);

        if let Some(item) = self
            .list
            .iter_mut()
            .find(|item| item.message == error.message())
        {
            item.total += 1;
            item.retry_last = retry_time;
        } else {
            self.list.push(ErrorRetryItem {
                message: error.message().to_string(),
                total: 1,
                error_type: error.error_type(),
                retry_first: retry_time,
                retry_last: retry_time,
            });
        }
    }

    /// Error type of the first error (`errRetryType`).
    fn type_code(&self) -> i32 {
        self.error_type
            .expect("retry error type is set on the first error")
            .code
    }

    /// Render the accumulated message (`errRetryMessage`).
    fn message(&self) -> String {
        let mut result = self
            .message
            .clone()
            .expect("retry message is set on the first error");

        // The upstream list is sorted by message (`lstComparatorStr`).
        let mut items: Vec<&ErrorRetryItem> = self.list.iter().collect();
        items.sort_by(|left, right| left.message.cmp(&right.message));

        for item in items {
            result.push_str(&format!("\n    [{}] ", item.error_type.ident));

            if item.retry_first == item.retry_last {
                result.push_str(&format!(
                    "on retry at {}ms: {}",
                    item.retry_first, item.message
                ));
            } else {
                result.push_str(&format!(
                    "on {} retries from {}-{}ms: {}",
                    item.total, item.retry_first, item.retry_last, item.message
                ));
            }
        }

        result
    }
}

// ---------------------------------------------------------------------------
// Process
// ---------------------------------------------------------------------------

/// Send a keep-alive to remote clients (`protocolKeepAlive`, `src/protocol/helper.c`).
///
/// The server half of the protocol owns no remote clients: the helper's client list is populated
/// by the local/remote protocol pair, which is a later slice. With an empty list the keep-alive is
/// a no-op, so this is the server's exact behavior.
fn protocol_keep_alive() {}

/// Dispatch one request to its handler (`protocolServerProcess` inner switch).
fn dispatch(
    this: &mut ProtocolServer,
    handler: &ProtocolServerHandler,
    request: &ProtocolServerRequestResult,
) -> crate_error::Result<()> {
    if request.command_type == ProtocolCommandType::Open as u64 {
        let open = handler
            .open
            .as_ref()
            .ok_or_else(|| protocol_error("open handler is not set"))?;

        let mut open_result = open(request.param.as_deref().map(PackRead::new))?;

        // ASSERT(!openResult->close)
        assert!(!open_result.close, "assertion '!openResult->close' failed");

        let session_data = open_result.session_data.take();

        protocol_server_response(
            this,
            ProtocolServerResponseParam {
                close: session_data.is_none(),
                msg_type: ProtocolMessageType::Response,
                data: open_result.data.take(),
            },
        )?;

        // Create session if open returned session data.
        if let Some(data) = session_data {
            this.session_list.push(ProtocolServerSession {
                id: this.session_id,
                data,
            });
        }

        return Ok(());
    }

    // Find session data.
    let session_list_idx = if request.session_required {
        this.session_list
            .iter()
            .position(|session| session.id == this.session_id)
    } else {
        None
    };

    // Error when session not found.
    if request.session_required
        && session_list_idx.is_none()
        && request.command_type != ProtocolCommandType::Cancel as u64
    {
        return Err(protocol_error(format!(
            "unable to find session id {} for request {}:{}",
            this.session_id,
            str_id_name(request.id),
            str_id_name(request.command_type)
        )));
    }

    if request.command_type == ProtocolCommandType::Process as u64 {
        let process_result = if let Some(process_session) = handler.process_session.as_ref() {
            assert!(
                handler.process.is_none(),
                "assertion 'handler->process == NULL' failed"
            );

            if this.session_id == 0 {
                return Err(protocol_error(format!(
                    "no session id for request {}:{}",
                    str_id_name(request.id),
                    str_id_name(request.command_type)
                )));
            }

            let idx = session_list_idx.ok_or_else(|| {
                protocol_error(format!(
                    "unable to find session id {} for request {}:{}",
                    this.session_id,
                    str_id_name(request.id),
                    str_id_name(request.command_type)
                ))
            })?;

            let data: &mut (dyn Any + Send + 'static) = this.session_list[idx].data.as_mut();
            process_session(request.param.as_deref().map(PackRead::new), data)?
        } else {
            assert!(
                !request.session_required,
                "assertion '!request.sessionRequired' failed"
            );

            let process = handler
                .process
                .as_ref()
                .ok_or_else(|| protocol_error("process handler is not set"))?;
            process(request.param.as_deref().map(PackRead::new))?
        };

        match process_result {
            None => {
                protocol_server_response(this, ProtocolServerResponseParam::default())?;
            }
            Some(mut result) => {
                let close = result.close;

                // ASSERT(processResult->sessionData == NULL)
                assert!(
                    result.session_data.is_none(),
                    "assertion 'processResult->sessionData == NULL' failed"
                );
                // ASSERT(handler->processSession != NULL || !processResult->close)
                assert!(
                    handler.process_session.is_some() || !close,
                    "assertion 'handler->processSession != NULL || !processResult->close' failed"
                );

                protocol_server_response(
                    this,
                    ProtocolServerResponseParam {
                        close,
                        msg_type: ProtocolMessageType::Response,
                        data: result.data.take(),
                    },
                )?;

                // Free session when close is true. This optimization allows an explicit close to
                // be skipped.
                if close && let Some(idx) = session_list_idx {
                    this.session_list.remove(idx);
                }
            }
        }
    } else if request.command_type == ProtocolCommandType::Close as u64 {
        let data = if let Some(close_handler) = handler.close.as_ref() {
            let idx = session_list_idx.ok_or_else(|| {
                protocol_error(format!(
                    "unable to find session id {} for request {}:{}",
                    this.session_id,
                    str_id_name(request.id),
                    str_id_name(request.command_type)
                ))
            })?;

            let data: &mut (dyn Any + Send + 'static) = this.session_list[idx].data.as_mut();
            let mut close_result =
                close_handler(request.param.as_deref().map(PackRead::new), data)?;

            // ASSERT(closeResult->sessionData == NULL)
            assert!(
                close_result.session_data.is_none(),
                "assertion 'closeResult->sessionData == NULL' failed"
            );
            // ASSERT(!closeResult->close)
            assert!(
                !close_result.close,
                "assertion '!closeResult->close' failed"
            );

            close_result.data.take()
        } else {
            None
        };

        protocol_server_response(
            this,
            ProtocolServerResponseParam {
                close: true,
                msg_type: ProtocolMessageType::Response,
                data,
            },
        )?;

        if let Some(idx) = session_list_idx {
            this.session_list.remove(idx);
        }
    } else {
        // Cancel protocol session.
        if request.command_type != ProtocolCommandType::Cancel as u64 {
            return Err(protocol_error(format!(
                "unknown request type '{}'",
                str_id_name(request.command_type)
            )));
        }

        protocol_server_response(
            this,
            ProtocolServerResponseParam {
                close: true,
                msg_type: ProtocolMessageType::Response,
                data: None,
            },
        )?;

        if let Some(idx) = session_list_idx {
            this.session_list.remove(idx);
        }
    }

    Ok(())
}

/// Process one request. Returns `true` when an exit request was received.
fn process_request(
    this: &mut ProtocolServer,
    retry_interval: Option<&[u64]>,
    handler_list: &[ProtocolServerHandler],
) -> crate_error::Result<bool> {
    let request = protocol_server_request(this)?;

    let handler = handler_list
        .iter()
        .find(|handler| handler.command == request.id);

    if let Some(handler) = handler {
        // Variables to store first error message and retry messages.
        let mut err_retry = ErrorRetry::new();
        let mut err_stack_trace: Option<String> = None;

        // Initialize retries in case of request failure.
        let mut retry_remaining = retry_interval.map_or(0, <[u64]>::len);

        // Handler retry loop.
        loop {
            match dispatch(this, handler, &request) {
                Ok(()) => break,
                Err(error) if !error.fatal() => {
                    // Add the error retry info.
                    err_retry.add(&error);

                    // On first error record the stack trace. Only the first error will contain a
                    // stack trace since the first error is most likely to contain valuable
                    // information.
                    if err_stack_trace.is_none() {
                        err_stack_trace = Some(error.stack_trace());
                    }

                    // Are there retries remaining?
                    if retry_remaining > 0 {
                        let interval =
                            retry_interval.expect("retry interval is present when retries remain");
                        let retry_sleep_ms = interval[interval.len() - retry_remaining];

                        std::thread::sleep(Duration::from_millis(retry_sleep_ms));

                        retry_remaining -= 1;

                        // Send keep-alive to remotes.
                        protocol_keep_alive();
                    } else {
                        protocol_server_error(
                            this,
                            err_retry.type_code(),
                            &err_retry.message(),
                            err_stack_trace.as_deref().unwrap_or(""),
                        )?;
                        break;
                    }
                }
                Err(error) => return Err(error),
            }
        }
    } else {
        // Check built-in requests.
        match request.id {
            PROTOCOL_COMMAND_EXIT => return Ok(true),
            PROTOCOL_COMMAND_NOOP => {
                protocol_server_response(this, ProtocolServerResponseParam::default())?;
            }
            _ => {
                return Err(protocol_error(format!(
                    "invalid request '{}' (0x{:x})",
                    str_id_name(request.id),
                    request.id
                )));
            }
        }
    }

    protocol_keep_alive();

    Ok(false)
}

/// Process requests (`protocolServerProcess`).
///
/// # Errors
/// Any non-fatal error thrown outside a command handler (e.g. an invalid request) propagates to
/// the caller. A fatal error is reported to the client with session id 0 and then rethrown.
pub fn protocol_server_process(
    this: &mut ProtocolServer,
    retry_interval: Option<&[u64]>,
    handler_list: &[ProtocolServerHandler],
) -> crate_error::Result<()> {
    assert!(
        !handler_list.is_empty(),
        "assertion '!lstEmpty(handlerList)' failed"
    );

    loop {
        match process_request(this, retry_interval, handler_list) {
            Ok(true) => break,
            Ok(false) => {}
            Err(error) if error.fatal() => {
                // Zero session id so a fatal error will be handled by the first client that sees
                // it.
                this.session_id = 0;

                protocol_server_error(this, error.code(), error.message(), &error.stack_trace())?;

                // Rethrow so the process exits with an error.
                return Err(error);
            }
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// C-named free functions
// ---------------------------------------------------------------------------
//
// `server.h` declares `protocolServer*` functions in a file named `server.h`, so the parity
// checker maps each FN_EXTERN to its full snake_case name (`protocolServerNew` ->
// `protocol_server_new`). These free functions are the C surface; the idiomatic `ProtocolServer::*`
// / `ProtocolServerResult::*` methods above are the same behaviour.

/// Server constructor (`protocolServerNew`). See [`ProtocolServer::new`].
///
/// # Errors
/// Any IO error writing or flushing the greeting.
pub fn protocol_server_new(
    name: &str,
    service: &str,
    read: Box<dyn IoRead + Send>,
    write: Box<dyn IoWrite + Send>,
) -> crate_error::Result<ProtocolServer> {
    ProtocolServer::new(name, service, read, write)
}

/// Result constructor (`protocolServerResultNew`). See [`ProtocolServerResult::new`].
#[must_use]
pub fn protocol_server_result_new(extra: usize) -> ProtocolServerResult {
    ProtocolServerResult::new(extra)
}

/// Create the pack writer used to send data to the client (`protocolServerResultData`). See
/// [`ProtocolServerResult::data`].
#[must_use]
pub fn protocol_server_result_data(this: &mut ProtocolServerResult) -> &mut PackWrite<'static> {
    this.data()
}

/// Set session data (`protocolServerResultSessionDataSet`). See
/// [`ProtocolServerResult::session_data_set`].
pub fn protocol_server_result_session_data_set(
    this: &mut ProtocolServerResult,
    session_data: Box<dyn Any + Send>,
) {
    this.session_data_set(session_data);
}

/// Close the session (`protocolServerResultCloseSet`). See [`ProtocolServerResult::close_set`].
pub fn protocol_server_result_close_set(this: &mut ProtocolServerResult) {
    this.close_set();
}

/// Render the server for logging (`protocolServerToLog`). See [`ProtocolServer::to_log`].
pub fn protocol_server_to_log(this: &ProtocolServer, debug_log: &mut String) {
    this.to_log(debug_log);
}

/// Render the result for logging (`protocolServerResultToLog`). See
/// [`ProtocolServerResult::to_log`].
pub fn protocol_server_result_to_log(this: &ProtocolServerResult, debug_log: &mut String) {
    this.to_log(debug_log);
}

#[cfg(test)]
mod tests;
