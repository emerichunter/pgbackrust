//! The protocol client, ported from `src/protocol/client.c`.
//!
//! See the crate docs for the scope and the ownership adaptation. The state machine, the error
//! classes and messages, and the session free ordering all follow upstream exactly.
//!
//! ## Object graph
//!
//! Unlike C, Rust cannot hand out raw pointers into a mutable object graph, so the client and its
//! sessions share state through `Rc<RefCell<..>>`:
//!
//! - [`ProtocolClient`] owns a `Rc<RefCell<ClientShared>>` — the read/write streams, the client
//!   state, the session list, and the counters.
//! - [`ProtocolClientSession`] owns a `Rc<RefCell<SessionState>>` and reaches the client through a
//!   `Weak` in that state. The session list holds `Weak` entries, i.e. it is a non-owning list,
//!   exactly like the upstream `List *sessionList` of raw pointers.
//!
//! A session that is dropped removes itself from the list first. That ordering is the security
//! fix `5ea2bf58c748` and is the reason the list is non-owning: dropping the handler must be able
//! to unlink the entry before the rest of the cleanup runs.

use std::cell::RefCell;
use std::fmt;
use std::rc::{Rc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use crate_error::{Error, error_type, error_type_from_code, name};
use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_io::io::io_buffer_size;
use crate_io::{Buffer, IoRead, IoWrite};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::string_id::str_id_to_bytes;

use crate::protocol::{
    PROTOCOL_COMMAND_EXIT, PROTOCOL_COMMAND_NOOP, PROTOCOL_GREETING_NAME,
    PROTOCOL_GREETING_SERVICE, PROTOCOL_GREETING_VERSION, PROTOCOL_MESSAGE_TYPE_ERROR,
    PROTOCOL_MESSAGE_TYPE_REQUEST, PROTOCOL_MESSAGE_TYPE_RESPONSE, PROTOCOL_PACK_DEFAULT_SIZE,
    ProtocolCommandType,
};

/// Minimum time between keep-alive noops (`PROTOCOL_KEEP_ALIVE_TIME`).
const PROTOCOL_KEEP_ALIVE_TIME: u64 = 30_000;

/// Client state enum (`ProtocolClientState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientState {
    /// Client is waiting for a response / ready to send a request.
    Idle,
    /// Request is in progress.
    Request,
    /// Response is in progress.
    Response,
}

impl ClientState {
    /// Name used in the `client state is '...'` error and in logging.
    fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// Mutable client state shared with sessions.
struct ClientShared {
    /// Current client state.
    state: ClientState,
    /// Read interface.
    read: Box<dyn IoRead>,
    /// Write interface.
    write: Box<dyn IoWrite>,
    /// Name displayed in logging.
    name: String,
    /// Prefix used when throwing an error.
    error_prefix: String,
    /// Last time data was put to the server.
    keep_alive_time: u64,
    /// Total sessions (used to generate session ids).
    session_total: u64,
    /// Non-owning session list.
    sessions: Vec<Weak<RefCell<SessionState>>>,
    /// Set when the client resource has been freed (upstream `protocolClientFreeResource`).
    freed: bool,
    /// Send an exit command when the client is freed (upstream `protocolClientNoExit` clears this).
    exit_on_free: bool,
}

impl fmt::Debug for ClientShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientShared")
            .field("state", &self.state)
            .field("name", &self.name)
            .field("error_prefix", &self.error_prefix)
            .field("keep_alive_time", &self.keep_alive_time)
            .field("session_total", &self.session_total)
            .field("sessions", &self.sessions.len())
            .field("freed", &self.freed)
            .field("exit_on_free", &self.exit_on_free)
            .finish_non_exhaustive()
    }
}

/// Mutable session state.
struct SessionState {
    /// Protocol client (weak so a session cannot outlive the client).
    client: Weak<RefCell<ClientShared>>,
    /// Command.
    command: u64,
    /// Session id.
    session_id: u64,
    /// Async requests allowed?
    async_: bool,
    /// Is the session open?
    open: bool,
    /// Is a response currently queued?
    queued: bool,
    /// Is a message currently stored?
    stored: bool,
    /// Should the session be closed?
    close: bool,
    /// Type of last message received.
    msg_type: u32,
    /// Last message received (if any).
    pack_read: Option<Vec<u8>>,
    /// Whether the free resource has already run.
    freed: bool,
}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("command", &self.command)
            .field("session_id", &self.session_id)
            .field("async_", &self.async_)
            .field("open", &self.open)
            .field("queued", &self.queued)
            .field("stored", &self.stored)
            .field("close", &self.close)
            .field("msg_type", &self.msg_type)
            .field("freed", &self.freed)
            .finish_non_exhaustive()
    }
}

/// Protocol client object (`ProtocolClient`).
pub struct ProtocolClient {
    shared: Rc<RefCell<ClientShared>>,
    /// Whether this value owns the client state and must run the free resource on drop.
    ///
    /// The helper keeps the owning value in its cache and hands callers non-owning handles
    /// ([`ProtocolClient::share`]); dropping a handle must not shut the client down. Upstream has
    /// the same split implicitly: `protocolHelperFree()` owns the `ProtocolClient *` it frees.
    owns: bool,
}

impl fmt::Debug for ProtocolClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.to_log(&mut out);
        f.write_str(&out)
    }
}

/// Protocol client session object (`ProtocolClientSession`).
pub struct ProtocolClientSession {
    shared: Rc<RefCell<SessionState>>,
}

impl fmt::Debug for ProtocolClientSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.session_to_log(&mut out);
        f.write_str(&out)
    }
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn protocol_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::PROTOCOL), message)
}

fn format_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::FORMAT), message)
}

fn json_format_error(message: impl Into<String>) -> Error {
    Error::throw(error_type(name::JSON_FORMAT), message)
}

/// Current epoch time in milliseconds (`timeMSec()`).
fn now_msec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Pack IO adapters
// ---------------------------------------------------------------------------

/// Adapt a [`crate_io::IoRead`] to the [`crate_pack`] IO trait.
pub(crate) struct PackIoReadAdapter<'a> {
    pub(crate) read: &'a mut dyn IoRead,
}

impl crate_pack::io::PackIoRead for PackIoReadAdapter<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> crate_error::Result<usize> {
        let mut buf = Buffer::new(buffer.len());
        self.read.read_small(&mut buf)?;
        let used = buf.used();
        buffer[..used].copy_from_slice(buf.bytes());
        Ok(used)
    }
}

/// Adapt a [`crate_io::IoWrite`] to the [`crate_pack`] IO trait.
pub(crate) struct PackIoWriteAdapter<'a> {
    pub(crate) write: &'a mut dyn IoWrite,
}

impl crate_pack::io::PackIoWrite for PackIoWriteAdapter<'_> {
    fn write(&mut self, buffer: &[u8]) -> crate_error::Result<()> {
        let buf = Buffer::from_bytes(buffer);
        self.write.write(&buf)
    }
}

// ---------------------------------------------------------------------------
// Client internals
// ---------------------------------------------------------------------------

/// Check protocol state: the client must be idle (`protocolClientStateExpectIdle`).
fn expect_idle(client: &Rc<RefCell<ClientShared>>) -> crate_error::Result<()> {
    let shared = client.borrow();

    if shared.state != ClientState::Idle {
        return Err(protocol_error(format!(
            "client state is '{}' but expected '{}'",
            shared.state.name(),
            ClientState::Idle.name()
        )));
    }

    Ok(())
}

/// Write a request pack and flush it, leaving the client in request state
/// (`protocolClientRequestInternal` minus the session bookkeeping).
fn send_request(
    shared: &mut ClientShared,
    command: u64,
    command_type: u64,
    session_id: u64,
    open: bool,
    param: Option<PackWrite<'_>>,
) -> crate_error::Result<()> {
    shared.state = ClientState::Request;

    {
        let write = &mut *shared.write;
        let mut adapter = PackIoWriteAdapter { write };
        let mut request = PackWrite::new_io(&mut adapter, io_buffer_size());

        request.write_u32(PROTOCOL_MESSAGE_TYPE_REQUEST, WriteParam::DefaultWrite)?;
        request.write_str_id(command, WriteParam::Default)?;
        request.write_str_id(command_type, WriteParam::Default)?;
        request.write_u64(session_id, WriteParam::Default)?;
        request.write_bool(open, WriteParam::Default)?;

        if let Some(mut param) = param {
            param.write_end()?;
            request.write_pack(Some(param.result()), IdParam::Default)?;
        }

        request.write_end()?;
    }

    shared.write.flush()?;
    shared.keep_alive_time = now_msec();
    shared.state = ClientState::Idle;

    Ok(())
}

/// Send a request for a session (`protocolClientRequestInternal`).
fn request_internal(
    client: &Rc<RefCell<ClientShared>>,
    state: &Rc<RefCell<SessionState>>,
    command_type: u64,
    param: Option<PackWrite<'_>>,
) -> crate_error::Result<()> {
    expect_idle(client)?;

    let (session_id, command, open) = {
        let session = state.borrow();
        (session.session_id, session.command, session.open)
    };

    {
        let mut shared = client.borrow_mut();
        send_request(&mut shared, command, command_type, session_id, open, param)?;
    }

    state.borrow_mut().queued = true;

    Ok(())
}

/// Find a session in the client's list (`protocolClientSessionFindIdx`).
fn find_session(shared: &ClientShared, session_id: u64) -> Option<Rc<RefCell<SessionState>>> {
    for weak in &shared.sessions {
        if let Some(session) = weak.upgrade()
            && session.borrow().session_id == session_id
        {
            return Some(session);
        }
    }

    None
}

/// Read one response message from the protocol (`protocolClientResponseInternal` read path).
fn read_response(read: &mut dyn IoRead) -> crate_error::Result<(u64, u32, bool, Option<Vec<u8>>)> {
    let mut adapter = PackIoReadAdapter { read };
    let mut response = PackRead::new_io(&mut adapter, io_buffer_size());

    let session_id = response.read_u64(ReadParam::Default)?;
    let msg_type = response.read_u32(ReadParam::Default)?;
    let close = response.read_bool(ReadParam::Default)?;
    let data = response.read_pack(IdParam::Default)?;
    response.read_end()?;

    Ok((session_id, msg_type, close, data))
}

/// Turn an error pack into an [`Error`] (`protocolClientError`).
fn read_error(prefix: &str, data: &[u8]) -> Error {
    let mut error = PackRead::new(data);

    let code = match error.read_i32(ReadParam::Default) {
        Ok(code) => code,
        Err(err) => return err,
    };
    let message = match error.read_str(IdParam::Default) {
        Ok(message) => message,
        Err(err) => return err,
    };
    let stack = match error.read_str(IdParam::Default) {
        Ok(stack) => stack,
        Err(err) => return err,
    };
    if let Err(err) = error.read_end() {
        return err;
    }

    match (message, stack) {
        (Some(message), Some(_stack)) => Error::at(
            error_type_from_code(code),
            format!("{prefix}: {}", String::from_utf8_lossy(&message)),
            "src/protocol/client.c",
            "protocolClientError",
            line!(),
        ),
        _ => format_error("invalid error data"),
    }
}

/// Read a response for a session (`protocolClientResponseInternal`).
fn response_internal(
    client: &Rc<RefCell<ClientShared>>,
    state: &Rc<RefCell<SessionState>>,
) -> crate_error::Result<Option<Vec<u8>>> {
    expect_idle(client)?;

    let this_id = state.borrow().session_id;

    let mut found = false;
    let mut msg_type = PROTOCOL_MESSAGE_TYPE_RESPONSE;
    let mut close = false;
    let mut pack_read: Option<Vec<u8>> = None;

    // Check the session for a stored response.
    {
        let mut session = state.borrow_mut();

        if session.stored {
            found = true;
            msg_type = session.msg_type;
            close = session.close;
            pack_read = session.pack_read.take();
            session.stored = false;
        }
    }

    // If not stored then read from the protocol.
    while !found {
        let response = {
            let mut shared = client.borrow_mut();
            shared.state = ClientState::Response;

            // On a read error the state is intentionally left as response so a later free skips
            // the queued-result read and the cancel (security fix `5ea2bf58c748`).
            let response = read_response(&mut *shared.read)?;
            shared.state = ClientState::Idle;
            response
        };

        let (session_id, type_, close_response, data) = response;

        // Session id 0 indicates a fatal error on the server that should be reported by the first
        // session that sees it.
        debug_assert!(session_id != 0 || type_ == PROTOCOL_MESSAGE_TYPE_ERROR);

        // If this response is for another session then store it with that session.
        if session_id != 0 && session_id != this_id {
            let other = find_session(&client.borrow(), session_id).ok_or_else(|| {
                protocol_error(format!(
                    "unable to find protocol client session {session_id}"
                ))
            })?;

            let mut other = other.borrow_mut();

            if other.stored {
                return Err(protocol_error(format!(
                    "protocol client session {session_id} already has a stored response"
                )));
            }

            other.stored = true;
            other.msg_type = type_;
            other.close = close_response;
            other.pack_read = data;
        } else {
            found = true;
            msg_type = type_;
            close = close_response;
            pack_read = data;
        }
    }

    // The result is no longer queued -- either it will generate an error or be returned to the user.
    {
        let mut session = state.borrow_mut();
        session.queued = false;

        // Close the session if requested.
        if close {
            session.open = false;
        }
    }

    // Check if this result is an error and if so throw it.
    if msg_type == PROTOCOL_MESSAGE_TYPE_ERROR {
        let prefix = client.borrow().error_prefix.clone();
        return Err(read_error(&prefix, &pack_read.unwrap_or_default()));
    }

    if msg_type != PROTOCOL_MESSAGE_TYPE_RESPONSE {
        return Err(format_error("expected response message"));
    }

    Ok(pack_read)
}

/// Free a session resource (`protocolClientSessionFreeResource`).
///
/// Removes the session from the client's list *before* any other cleanup and only reads a queued
/// result / sends a cancel when the client is idle. This is the `5ea2bf58c748` fix.
fn session_free_resource(state: &Rc<RefCell<SessionState>>) -> crate_error::Result<()> {
    let client_upgrade = state.borrow().client.upgrade();
    let client = match client_upgrade {
        Some(client) => client,
        None => {
            state.borrow_mut().freed = true;
            return Ok(());
        }
    };

    // The client resource has been freed: its free callback just cleared every session callback,
    // so nothing is left to do.
    if client.borrow().freed {
        state.borrow_mut().freed = true;
        return Ok(());
    }

    // Remove from session list -- this must happen before any other cleanup.
    let session_id = state.borrow().session_id;
    {
        let mut shared = client.borrow_mut();
        shared.sessions.retain(|weak| match weak.upgrade() {
            Some(other) => other.borrow().session_id != session_id,
            None => false,
        });
    }

    {
        let mut session = state.borrow_mut();
        if session.freed {
            return Ok(());
        }
        session.freed = true;
    }

    // Skip the queued result and cancel when a prior error left the client in a state other than
    // idle.
    if client.borrow().state != ClientState::Idle {
        return Ok(());
    }

    // If a result is queued then read it before sending cancel.
    let queued = state.borrow().queued;
    if queued {
        // Free the stored result.
        if state.borrow().stored {
            state.borrow_mut().pack_read = None;
        } else {
            let _ = response_internal(&client, state)?;
        }
    }

    // If open then cancel.
    let open = state.borrow().open;
    if open {
        request_internal(&client, state, ProtocolCommandType::Cancel as u64, None)?;
        let _ = response_internal(&client, state)?;
        debug_assert!(!state.borrow().open);
    }

    Ok(())
}

/// Free the client resource (`protocolClientFreeResource`).
fn client_free_resource(client: &Rc<RefCell<ClientShared>>) {
    let mut shared = client.borrow_mut();
    shared.freed = true;

    // The session list is cleared so a session freed later cannot touch the freed client.
    shared.sessions.clear();

    if !shared.exit_on_free {
        return;
    }

    // Send an exit request but don't wait to see if it succeeds. State is forced to idle so the
    // request is sent no matter the current state.
    shared.state = ClientState::Idle;
    shared.session_total += 1;
    let session_id = shared.session_total;

    let _ = send_request(
        &mut shared,
        PROTOCOL_COMMAND_EXIT,
        ProtocolCommandType::Process as u64,
        session_id,
        false,
        None,
    );
}

// ---------------------------------------------------------------------------
// Greeting parser
// ---------------------------------------------------------------------------

/// A JSON value kind, as much as the greeting parser needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsonKind {
    Bool,
    Null,
    Number,
    Str,
    ArrayBegin,
    ArrayEnd,
    ObjectBegin,
    ObjectEnd,
}

/// Minimal JSON cursor reproducing the `jsonRead*` behavior the greeting check uses.
struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn remaining(&self) -> String {
        String::from_utf8_lossy(&self.bytes[self.pos..]).into_owned()
    }

    fn whitespace(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn type_next(&mut self) -> crate_error::Result<JsonKind> {
        self.whitespace();

        match self.peek() {
            Some(b'{') => Ok(JsonKind::ObjectBegin),
            Some(b'}') => Ok(JsonKind::ObjectEnd),
            Some(b'[') => Ok(JsonKind::ArrayBegin),
            Some(b']') => Ok(JsonKind::ArrayEnd),
            Some(b'"') => Ok(JsonKind::Str),
            Some(b't' | b'f') => Ok(JsonKind::Bool),
            Some(b'n') => Ok(JsonKind::Null),
            Some(b'-' | b'0'..=b'9') => Ok(JsonKind::Number),
            _ => Err(json_format_error(format!(
                "invalid type at: {}",
                self.remaining()
            ))),
        }
    }

    /// Like `jsonReadTypeNextIgnoreComma`: look through an optional comma.
    fn type_next_ignore_comma(&mut self) -> crate_error::Result<JsonKind> {
        self.whitespace();

        if self.peek() != Some(b',') {
            return self.type_next();
        }

        let pos_before = self.pos;
        self.pos += 1;
        let result = self.type_next();
        self.pos = pos_before;
        result
    }

    /// Read a JSON string, consuming the opening/closing quotes and any escapes.
    fn read_string(&mut self) -> crate_error::Result<Vec<u8>> {
        self.whitespace();

        if self.peek() != Some(b'"') {
            return Err(json_format_error(format!(
                "expected '\"' at: {}",
                self.remaining()
            )));
        }

        self.pos += 1;
        let mut result = Vec::new();

        loop {
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(result);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"') => result.push(b'"'),
                        Some(b'\\') => result.push(b'\\'),
                        Some(b'/') => result.push(b'/'),
                        Some(b'b') => result.push(0x08),
                        Some(b'f') => result.push(0x0c),
                        Some(b'n') => result.push(b'\n'),
                        Some(b'r') => result.push(b'\r'),
                        Some(b't') => result.push(b'\t'),
                        Some(other) => {
                            return Err(json_format_error(format!(
                                "invalid escape at: {}",
                                String::from_utf8_lossy(&[other])
                            )));
                        }
                        None => {
                            return Err(json_format_error(format!(
                                "expected '\"' at: {}",
                                self.remaining()
                            )));
                        }
                    }
                    self.pos += 1;
                }
                Some(_) => {
                    result.push(self.bytes[self.pos]);
                    self.pos += 1;
                }
                None => {
                    return Err(json_format_error(format!(
                        "expected '\"' at: {}",
                        self.remaining()
                    )));
                }
            }
        }
    }

    /// Skip a JSON value (`jsonReadSkipRecurse`).
    fn skip_value(&mut self) -> crate_error::Result<()> {
        match self.type_next()? {
            JsonKind::Str => {
                self.read_string()?;
            }
            JsonKind::ObjectBegin => {
                self.pos += 1;
                loop {
                    if self.type_next_ignore_comma()? == JsonKind::ObjectEnd {
                        self.pos += 1;
                        break;
                    }
                    self.read_string()?;
                    self.whitespace();
                    self.skip_value()?;
                }
            }
            JsonKind::ArrayBegin => {
                self.pos += 1;
                loop {
                    if self.type_next_ignore_comma()? == JsonKind::ArrayEnd {
                        self.pos += 1;
                        break;
                    }
                    self.skip_value()?;
                }
            }
            JsonKind::Bool => {
                // true or false
                while matches!(self.peek(), Some(b'a'..=b'z')) {
                    self.pos += 1;
                }
            }
            JsonKind::Null => {
                while matches!(self.peek(), Some(b'a'..=b'z')) {
                    self.pos += 1;
                }
            }
            JsonKind::Number => {
                while matches!(
                    self.peek(),
                    Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                ) {
                    self.pos += 1;
                }
            }
            JsonKind::ObjectEnd | JsonKind::ArrayEnd => {}
        }

        Ok(())
    }

    /// Read a key and report whether it matches `key` (`jsonReadKeyExpect`).
    fn read_key_expect(&mut self, key: &[u8]) -> crate_error::Result<bool> {
        loop {
            if self.type_next_ignore_comma()? == JsonKind::ObjectEnd {
                return Ok(false);
            }

            // Consume the comma that `type_next_ignore_comma` looked through.
            if self.peek() == Some(b',') {
                self.pos += 1;
            }

            let pos_before = self.pos;
            let key_next = self.read_string()?;

            // Consume the colon after the key.
            self.whitespace();
            if self.peek() != Some(b':') {
                return Err(json_format_error(format!(
                    "expected : after key '{}' at: {}",
                    String::from_utf8_lossy(&key_next),
                    self.remaining()
                )));
            }
            self.pos += 1;

            match key_next.as_slice().cmp(key) {
                std::cmp::Ordering::Equal => return Ok(true),
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Greater => {
                    self.pos = pos_before;
                    return Ok(false);
                }
            }

            self.skip_value()?;
        }
    }
}

/// Decode a greeting key `StringId` for an error message.
fn greeting_key_name(key: u64) -> String {
    String::from_utf8_lossy(&str_id_to_bytes(key)).into_owned()
}

/// Read, parse, and check the protocol greeting (`protocolClientNew` greeting block).
fn check_greeting(line: &[u8], service: &str) -> crate_error::Result<()> {
    let mut greeting = JsonCursor::new(line);

    if greeting.type_next()? != JsonKind::ObjectBegin {
        return Err(json_format_error(format!(
            "invalid type at: {}",
            greeting.remaining()
        )));
    }
    greeting.pos += 1;

    let expected: [(u64, &str); 3] = [
        (PROTOCOL_GREETING_NAME, PROJECT_NAME),
        (PROTOCOL_GREETING_SERVICE, service),
        (PROTOCOL_GREETING_VERSION, PROJECT_VERSION),
    ];

    for (key, value) in expected {
        if !greeting.read_key_expect(&str_id_to_bytes(key))? {
            return Err(protocol_error(format!(
                "unable to find greeting key '{}'",
                greeting_key_name(key)
            )));
        }

        if greeting.type_next()? != JsonKind::Str {
            return Err(protocol_error(format!(
                "greeting key '{}' must be string type",
                greeting_key_name(key)
            )));
        }

        let actual = String::from_utf8_lossy(&greeting.read_string()?).into_owned();

        if actual != value {
            return Err(protocol_error(format!(
                "expected value '{value}' for greeting key '{}' but got '{actual}'\n\
                 HINT: is the same version of {PROJECT_NAME} installed on the local and remote host?",
                greeting_key_name(key)
            )));
        }
    }

    if greeting.type_next()? != JsonKind::ObjectEnd {
        return Err(json_format_error(format!(
            "invalid type at: {}",
            greeting.remaining()
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// ProtocolClient
// ---------------------------------------------------------------------------

impl ProtocolClient {
    /// Client constructor (`protocolClientNew`).
    ///
    /// # Errors
    /// Any error from reading and checking the greeting (`JsonFormatError`, `ProtocolError`), or
    /// any IO error from the read interface.
    pub fn new(
        name: &str,
        service: &str,
        mut read: Box<dyn IoRead>,
        write: Box<dyn IoWrite>,
    ) -> crate_error::Result<Self> {
        let line = read.read_line(false)?;

        check_greeting(line.as_bytes(), service)?;

        let shared = Rc::new(RefCell::new(ClientShared {
            state: ClientState::Idle,
            read,
            write,
            name: name.to_string(),
            error_prefix: format!("raised from {name}"),
            keep_alive_time: now_msec(),
            session_total: 0,
            sessions: Vec::new(),
            freed: false,
            exit_on_free: true,
        }));

        Ok(Self { shared, owns: true })
    }

    /// A non-owning handle to the same client state.
    ///
    /// The helper stores the owning client in its cache and returns a handle; dropping the handle
    /// leaves the client running so a later [`crate::helper::protocol_helper_free`] can shut it
    /// down. This is the Rust equivalent of upstream returning a borrowed `ProtocolClient *`.
    #[must_use]
    pub(crate) fn share(&self) -> Self {
        Self {
            shared: Rc::clone(&self.shared),
            owns: false,
        }
    }

    /// Whether two clients refer to the same underlying state (identity check).
    ///
    /// Used by the helper to match a handle against its cache entry; it also lets a caller verify
    /// that a cached client was returned rather than a fresh pair.
    #[must_use]
    pub fn shares_state(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.shared, &other.shared)
    }

    /// The read file descriptor, if any (`protocolClientIoReadFd`).
    #[must_use]
    pub fn io_read_fd(&self) -> Option<i32> {
        self.shared.borrow().read.fd()
    }

    /// Do not send an exit command to the server when the client is freed
    /// (`protocolClientNoExit`).
    pub fn no_exit(&self) {
        self.shared.borrow_mut().exit_on_free = false;
    }

    /// Send a noop to test the connection or keep it alive (`protocolClientNoOp`).
    ///
    /// # Errors
    /// Any error from sending the noop request or reading its response.
    pub fn no_op(&self) -> crate_error::Result<()> {
        let session = self.session_new(PROTOCOL_COMMAND_NOOP, false);
        request_internal(
            &self.shared,
            &session.shared,
            ProtocolCommandType::Process as u64,
            None,
        )?;
        let _ = response_internal(&self.shared, &session.shared)?;
        Ok(())
    }

    /// Send a noop only when the client has been idle long enough for the server to be at risk of
    /// timing out (`protocolClientKeepAlive`).
    ///
    /// # Errors
    /// Any error from sending the keep-alive noop or reading its response.
    pub fn keep_alive(&self) -> crate_error::Result<()> {
        // A request is data put to the server, so a client that is busy needs no noop to keep the
        // server from timing out.
        if now_msec().saturating_sub(self.shared.borrow().keep_alive_time)
            >= PROTOCOL_KEEP_ALIVE_TIME
        {
            self.no_op()?;
        }

        Ok(())
    }

    /// The last time data was put to the server (`keepAliveTime`), for the keep-alive test.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn keep_alive_time(&self) -> u64 {
        self.shared.borrow().keep_alive_time
    }

    /// Set the keep-alive time (`keepAliveTime`), for the keep-alive test.
    #[cfg(test)]
    pub(crate) fn keep_alive_time_set(&self, time: u64) {
        self.shared.borrow_mut().keep_alive_time = time;
    }

    /// Simple request that does not require a session or async (`protocolClientRequest`).
    ///
    /// # Errors
    /// Any error from sending the request or reading its response.
    pub fn request(
        &self,
        command: u64,
        param: Option<PackWrite<'_>>,
    ) -> crate_error::Result<Option<Vec<u8>>> {
        let session = self.session_new(command, false);

        request_internal(
            &self.shared,
            &session.shared,
            ProtocolCommandType::Process as u64,
            param,
        )?;

        response_internal(&self.shared, &session.shared)
    }

    /// New session (`protocolClientSessionNew`).
    #[must_use]
    pub fn session_new(&self, command: u64, async_: bool) -> ProtocolClientSession {
        let state = {
            let mut shared = self.shared.borrow_mut();
            shared.session_total += 1;
            let session_id = shared.session_total;

            let state = Rc::new(RefCell::new(SessionState {
                client: Rc::downgrade(&self.shared),
                command,
                session_id,
                async_,
                open: false,
                queued: false,
                stored: false,
                close: false,
                msg_type: PROTOCOL_MESSAGE_TYPE_RESPONSE,
                pack_read: None,
                freed: false,
            }));

            // If async then the session will need to be tracked in case another session gets a
            // result for this session.
            if async_ {
                shared.sessions.push(Rc::downgrade(&state));
            }

            state
        };

        ProtocolClientSession { shared: state }
    }

    /// Render the client for logging (`protocolClientToLog`).
    pub fn to_log(&self, debug_log: &mut String) {
        use std::fmt::Write as _;

        let shared = self.shared.borrow();
        let _ = write!(
            debug_log,
            "{{name: {}, state: {}}}",
            shared.name,
            shared.state.name()
        );
    }

    /// The number of sessions currently in the client's list (test/diagnostic helper).
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.shared.borrow().sessions.len()
    }
}

impl Drop for ProtocolClient {
    fn drop(&mut self) {
        if self.owns {
            client_free_resource(&self.shared);
        }
    }
}

// ---------------------------------------------------------------------------
// ProtocolClientSession
// ---------------------------------------------------------------------------

impl ProtocolClientSession {
    /// The session id (test/diagnostic helper).
    #[must_use]
    pub fn session_id(&self) -> u64 {
        self.shared.borrow().session_id
    }

    /// Is a response currently queued? (`protocolClientSessionQueued`).
    #[must_use]
    pub fn queued(&self) -> bool {
        self.shared.borrow().queued
    }

    /// Is the session closed? (`protocolClientSessionClosed`).
    #[must_use]
    pub fn closed(&self) -> bool {
        !self.shared.borrow().open
    }

    /// Reach the client, or fail if it has been freed.
    fn client_rc(&self) -> crate_error::Result<Rc<RefCell<ClientShared>>> {
        self.shared
            .borrow()
            .client
            .upgrade()
            .ok_or_else(|| protocol_error("protocol client has been freed"))
    }

    /// Register this session in the client's list if it is not already tracked.
    fn register(&self, client: &Rc<RefCell<ClientShared>>) {
        let mut shared = client.borrow_mut();

        let present = shared
            .sessions
            .iter()
            .any(|weak| weak.ptr_eq(&Rc::downgrade(&self.shared)));

        if !present {
            shared.sessions.push(Rc::downgrade(&self.shared));
        }
    }

    /// Session open (`protocolClientSessionOpen`).
    ///
    /// # Errors
    /// Any error from sending the open request or reading its response.
    pub fn session_open(
        &self,
        param: Option<PackWrite<'_>>,
    ) -> crate_error::Result<Option<Vec<u8>>> {
        let client = self.client_rc()?;

        debug_assert!(!self.shared.borrow().open);

        request_internal(
            &client,
            &self.shared,
            ProtocolCommandType::Open as u64,
            param,
        )?;

        self.shared.borrow_mut().open = true;

        // Set a callback to cleanup the session if it was not already done for async.
        if !self.shared.borrow().async_ {
            self.register(&client);
        }

        response_internal(&client, &self.shared)
    }

    /// Session request (`protocolClientSessionRequest`).
    ///
    /// # Errors
    /// Any error from sending the request or reading its response.
    pub fn session_request(
        &self,
        param: Option<PackWrite<'_>>,
    ) -> crate_error::Result<Option<Vec<u8>>> {
        let client = self.client_rc()?;

        request_internal(
            &client,
            &self.shared,
            ProtocolCommandType::Process as u64,
            param,
        )?;

        response_internal(&client, &self.shared)
    }

    /// Session async request (`protocolClientSessionRequestAsync`).
    ///
    /// # Errors
    /// Any error from sending the request; the response is read by
    /// [`ProtocolClientSession::session_response`].
    pub fn session_request_async(&self, param: Option<PackWrite<'_>>) -> crate_error::Result<()> {
        let client = self.client_rc()?;

        debug_assert!(self.shared.borrow().async_);

        request_internal(
            &client,
            &self.shared,
            ProtocolCommandType::Process as u64,
            param,
        )
    }

    /// Session response after a call to [`ProtocolClientSession::session_request_async`]
    /// (`protocolClientSessionResponse`).
    ///
    /// # Errors
    /// Any error from reading the response.
    pub fn session_response(&self) -> crate_error::Result<Option<Vec<u8>>> {
        let client = self.client_rc()?;

        debug_assert!(self.shared.borrow().async_);

        response_internal(&client, &self.shared)
    }

    /// Session close (`protocolClientSessionClose`).
    ///
    /// # Errors
    /// Any error from sending the close request, reading its response, or the free resource.
    pub fn session_close(&self) -> crate_error::Result<Option<Vec<u8>>> {
        let client = self.client_rc()?;

        debug_assert!(self.shared.borrow().open);

        request_internal(
            &client,
            &self.shared,
            ProtocolCommandType::Close as u64,
            None,
        )?;
        let result = response_internal(&client, &self.shared)?;

        debug_assert!(!self.shared.borrow().open);

        session_free_resource(&self.shared)?;

        Ok(result)
    }

    /// Session cancel (`protocolClientSessionCancel`).
    ///
    /// # Errors
    /// Any error from the free resource (reading a queued result or sending the cancel).
    pub fn session_cancel(&self) -> crate_error::Result<()> {
        session_free_resource(&self.shared)
    }

    /// Free the session resource explicitly, mirroring `protocolClientSessionFree`
    /// (`objFree` -> `protocolClientSessionFreeResource`).
    ///
    /// # Errors
    /// Any error from the free resource.
    pub fn free(self) -> crate_error::Result<()> {
        session_free_resource(&self.shared)
    }

    /// Render the session for logging (`protocolClientSessionToLog`).
    pub fn session_to_log(&self, debug_log: &mut String) {
        use std::fmt::Write as _;

        let (client, command, session_id, queued, stored) = {
            let shared = self.shared.borrow();
            (
                shared.client.upgrade(),
                shared.command,
                shared.session_id,
                shared.queued,
                shared.stored,
            )
        };

        debug_log.push_str("{client: ");
        if let Some(client) = &client {
            ProtocolClient {
                shared: Rc::clone(client),
                owns: false,
            }
            .to_log(debug_log);
        }
        let _ = write!(
            debug_log,
            ", command: {}, sessionId: {session_id}, queued {}, stored: {}}}",
            String::from_utf8_lossy(&str_id_to_bytes(command)),
            cvt_bool(queued),
            cvt_bool(stored)
        );
    }
}

impl Drop for ProtocolClientSession {
    fn drop(&mut self) {
        let _ = session_free_resource(&self.shared);
    }
}

/// `cvtBoolToConstZ` as a `&str` for logging.
fn cvt_bool(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// Pack a new protocol pack writer (`protocolPackNew`).
#[must_use]
pub fn pack_new() -> PackWrite<'static> {
    PackWrite::new(PROTOCOL_PACK_DEFAULT_SIZE)
}

// ---------------------------------------------------------------------------
// C-named free functions
// ---------------------------------------------------------------------------
//
// `client.h` declares `protocolClient*` functions in a file named `client.h`, so the parity
// checker maps each FN_EXTERN to its full snake_case name (`protocolClientNew` ->
// `protocol_client_new`) rather than to a module-prefix-stripped method. These free functions are
// the C surface; the idiomatic `ProtocolClient::*` / `ProtocolClientSession::*` methods above are
// the same behaviour.

/// Client constructor (`protocolClientNew`). See [`ProtocolClient::new`].
///
/// # Errors
/// Any error from reading and checking the greeting, or any IO error.
pub fn protocol_client_new(
    name: &str,
    service: &str,
    read: Box<dyn IoRead>,
    write: Box<dyn IoWrite>,
) -> crate_error::Result<ProtocolClient> {
    ProtocolClient::new(name, service, read, write)
}

/// Send a noop (`protocolClientNoOp`). See [`ProtocolClient::no_op`].
///
/// # Errors
/// Any error from sending the noop or reading its response.
pub fn protocol_client_no_op(this: &ProtocolClient) -> crate_error::Result<()> {
    this.no_op()
}

/// Send a keep-alive noop (`protocolClientKeepAlive`). See [`ProtocolClient::keep_alive`].
///
/// # Errors
/// Any error from sending the keep-alive noop or reading its response.
pub fn protocol_client_keep_alive(this: &ProtocolClient) -> crate_error::Result<()> {
    this.keep_alive()
}

/// Simple request (`protocolClientRequest`). See [`ProtocolClient::request`].
///
/// # Errors
/// Any error from sending the request or reading its response.
pub fn protocol_client_request(
    this: &ProtocolClient,
    command: u64,
    param: Option<PackWrite<'_>>,
) -> crate_error::Result<Option<Vec<u8>>> {
    this.request(command, param)
}

/// New session (`protocolClientSessionNew`). See [`ProtocolClient::session_new`].
#[must_use]
pub fn protocol_client_session_new(
    this: &ProtocolClient,
    command: u64,
    async_: bool,
) -> ProtocolClientSession {
    this.session_new(command, async_)
}

/// Session open (`protocolClientSessionOpen`). See [`ProtocolClientSession::session_open`].
///
/// # Errors
/// Any error from sending the open request or reading its response.
pub fn protocol_client_session_open(
    this: &ProtocolClientSession,
    param: Option<PackWrite<'_>>,
) -> crate_error::Result<Option<Vec<u8>>> {
    this.session_open(param)
}

/// Session request (`protocolClientSessionRequest`). See
/// [`ProtocolClientSession::session_request`].
///
/// # Errors
/// Any error from sending the request or reading its response.
pub fn protocol_client_session_request(
    this: &ProtocolClientSession,
    param: Option<PackWrite<'_>>,
) -> crate_error::Result<Option<Vec<u8>>> {
    this.session_request(param)
}

/// Session async request (`protocolClientSessionRequestAsync`). See
/// [`ProtocolClientSession::session_request_async`].
///
/// # Errors
/// Any error from sending the request.
pub fn protocol_client_session_request_async(
    this: &ProtocolClientSession,
    param: Option<PackWrite<'_>>,
) -> crate_error::Result<()> {
    this.session_request_async(param)
}

/// Session response (`protocolClientSessionResponse`). See
/// [`ProtocolClientSession::session_response`].
///
/// # Errors
/// Any error from reading the response.
pub fn protocol_client_session_response(
    this: &ProtocolClientSession,
) -> crate_error::Result<Option<Vec<u8>>> {
    this.session_response()
}

/// Session close (`protocolClientSessionClose`). See [`ProtocolClientSession::session_close`].
///
/// # Errors
/// Any error from sending the close request, reading its response, or the free resource.
pub fn protocol_client_session_close(
    this: &ProtocolClientSession,
) -> crate_error::Result<Option<Vec<u8>>> {
    this.session_close()
}

/// Session cancel (`protocolClientSessionCancel`). See [`ProtocolClientSession::session_cancel`].
///
/// # Errors
/// Any error from the free resource.
pub fn protocol_client_session_cancel(this: &ProtocolClientSession) -> crate_error::Result<()> {
    this.session_cancel()
}

/// Render the client for logging (`protocolClientToLog`). See [`ProtocolClient::to_log`].
pub fn protocol_client_to_log(this: &ProtocolClient, debug_log: &mut String) {
    this.to_log(debug_log);
}

/// Render the session for logging (`protocolClientSessionToLog`). See
/// [`ProtocolClientSession::session_to_log`].
pub fn protocol_client_session_to_log(this: &ProtocolClientSession, debug_log: &mut String) {
    this.session_to_log(debug_log);
}

/// Verify the hard-coded `StringId` command values against the encoder (compile-time constants are
/// only trustworthy if they agree with `STRID5`).
#[cfg(test)]
fn command_type_ids_match_encoding() -> bool {
    crate_types::string_id::str_id_from_zn(b"opn", 3, crate_types::string_id::STRING_ID_SEQ_NONE)
        == ProtocolCommandType::Open as u64
        && crate_types::string_id::str_id_from_zn(
            b"prc",
            3,
            crate_types::string_id::STRING_ID_SEQ_NONE,
        ) == ProtocolCommandType::Process as u64
        && crate_types::string_id::str_id_from_zn(
            b"cls",
            3,
            crate_types::string_id::STRING_ID_SEQ_NONE,
        ) == ProtocolCommandType::Close as u64
        && crate_types::string_id::str_id_from_zn(
            b"cnc",
            3,
            crate_types::string_id::STRING_ID_SEQ_NONE,
        ) == ProtocolCommandType::Cancel as u64
        && crate_types::string_id::str_id_from_zn(
            b"noop",
            4,
            crate_types::string_id::STRING_ID_SEQ_NONE,
        ) == PROTOCOL_COMMAND_NOOP
        && crate_types::string_id::str_id_from_zn(
            b"exit",
            4,
            crate_types::string_id::STRING_ID_SEQ_NONE,
        ) == PROTOCOL_COMMAND_EXIT
}

#[cfg(test)]
mod tests;
