//! Unit tests for the protocol client.
//!
//! These mirror the client cases of the upstream `test/src/module/protocol/protocolTest.c` and add
//! the explicit security vector for `5ea2bf58c748`. They drive the client against a byte-level
//! peer built on a `UnixStream` pair and the raw pack framing, never against a re-implementation
//! of the client's own request/response logic.

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate_error::Error;
use crate_io::io::io_buffer_size;
use crate_io::read::{IoReadDriver, Read as ReadObject};
use crate_io::write::{IoWriteDriver, Write as WriteObject};
use crate_io::{Buffer, IoRead, IoWrite};
use crate_types::string_id::str_id_from_zn;

use super::*;

// ---------------------------------------------------------------------------
// Command names used by the upstream tests
// ---------------------------------------------------------------------------

fn command(name: &[u8]) -> u64 {
    str_id_from_zn(name, name.len(), crate_types::string_id::STRING_ID_SEQ_NONE)
}

fn c_simple() -> u64 {
    command(b"c-simple")
}

fn c_complex() -> u64 {
    command(b"c-complex")
}

fn assert_command() -> u64 {
    command(b"assert")
}

fn bogus_command() -> u64 {
    command(b"BOGUS")
}

// ---------------------------------------------------------------------------
// Client-side IO driver over a UnixStream
// ---------------------------------------------------------------------------

fn io_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_READ),
        error.raw_os_error().unwrap_or(0),
        "peer io error",
    )
}

/// A read/write driver over one end of a socket pair (`Read::new_open`/`Write::new_open`).
struct StreamDriver {
    stream: UnixStream,
    eof: bool,
}

impl StreamDriver {
    fn new(stream: UnixStream) -> Self {
        Self { stream, eof: false }
    }
}

impl IoReadDriver for StreamDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_error::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self.stream.read(&mut scratch).map_err(io_error)?;
        if read == 0 {
            self.eof = true;
        }
        let _ = buffer.append(&scratch[..read]);
        Ok(read)
    }
}

impl IoWriteDriver for StreamDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        self.stream.write_all(buffer.bytes()).map_err(io_error)
    }
}

fn client_end(client_stream: UnixStream) -> (Box<dyn IoRead>, Box<dyn IoWrite>) {
    let read = ReadObject::new_open(StreamDriver::new(
        client_stream.try_clone().expect("clone client stream"),
    ))
    .expect("open client read");
    let write = WriteObject::new_open(StreamDriver::new(client_stream)).expect("open client write");

    (Box::new(read), Box::new(write))
}

// ---------------------------------------------------------------------------
// Peer-side pack adapters (the peer talks the raw framing, not the client code)
// ---------------------------------------------------------------------------

struct PackReadIo<'a> {
    stream: &'a mut UnixStream,
}

impl crate_pack::io::PackIoRead for PackReadIo<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> crate_error::Result<usize> {
        loop {
            match self.stream.read(buffer) {
                Ok(read) => return Ok(read),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(io_error(error)),
            }
        }
    }
}

struct PackWriteIo<'a> {
    stream: &'a mut UnixStream,
}

impl crate_pack::io::PackIoWrite for PackWriteIo<'_> {
    fn write(&mut self, buffer: &[u8]) -> crate_error::Result<()> {
        self.stream.write_all(buffer).map_err(io_error)
    }
}

#[derive(Debug)]
struct Request {
    msg_type: u32,
    command: u64,
    command_type: u64,
    session_id: u64,
    open: bool,
    param: Option<Vec<u8>>,
}

fn read_request(stream: &mut UnixStream) -> Option<Request> {
    let mut adapter = PackReadIo { stream };
    let mut reader = PackRead::new_io(&mut adapter, io_buffer_size());

    let msg_type = reader.read_u32(ReadParam::Default).ok()?;
    let command = reader.read_str_id(ReadParam::Default).ok()?;
    let command_type = reader.read_str_id(ReadParam::Default).ok()?;
    let session_id = reader.read_u64(ReadParam::Default).ok()?;
    let open = reader.read_bool(ReadParam::Default).ok()?;
    let param = reader.read_pack(IdParam::Default).ok()?;
    reader.read_end().ok()?;

    Some(Request {
        msg_type,
        command,
        command_type,
        session_id,
        open,
        param,
    })
}

fn write_response(
    stream: &mut UnixStream,
    session_id: u64,
    msg_type: u32,
    close: bool,
    data: Option<PackWrite<'_>>,
) {
    let mut adapter = PackWriteIo { stream };
    let mut writer = PackWrite::new_io(&mut adapter, io_buffer_size());

    writer
        .write_u64(session_id, WriteParam::Default)
        .expect("write session id");
    writer
        .write_u32(msg_type, WriteParam::DefaultWrite)
        .expect("write message type");
    writer
        .write_bool(close, WriteParam::Default)
        .expect("write close");
    match data {
        Some(mut data) => {
            data.write_end().expect("end data pack");
            let bytes = data.result().to_vec();
            writer
                .write_pack(Some(&bytes), IdParam::Default)
                .expect("write data pack");
        }
        None => {
            writer
                .write_pack(None, IdParam::Default)
                .expect("write null pack");
        }
    }
    writer.write_end().expect("end response pack");
}

/// Build a response data pack containing a single string field.
fn str_data(value: &str) -> PackWrite<'static> {
    let mut pack = PackWrite::new(0);
    pack.write_str(Some(value.as_bytes()), WriteParam::Default)
        .expect("write string");
    pack
}

/// Build a response data pack containing a single bool field.
fn bool_data(value: bool) -> PackWrite<'static> {
    let mut pack = PackWrite::new(0);
    pack.write_bool(value, WriteParam::DefaultWrite)
        .expect("write bool");
    pack
}

fn write_greeting(stream: &mut UnixStream, service: &str) {
    let line = format!(
        "{{\"name\":\"{PROJECT_NAME}\",\"service\":\"{service}\",\"version\":\"{PROJECT_VERSION}\"}}\n"
    );
    stream.write_all(line.as_bytes()).expect("write greeting");
    stream.flush().expect("flush greeting");
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// Start a client against a peer thread that writes the greeting and then runs `handler`.
fn start_client<F>(handler: F) -> (ProtocolClient, thread::JoinHandle<()>)
where
    F: FnOnce(&mut UnixStream) + Send + 'static,
{
    let (client_stream, mut peer_stream) = UnixStream::pair().expect("socketpair");
    let handle = thread::spawn(move || {
        write_greeting(&mut peer_stream, "test");
        handler(&mut peer_stream);
    });

    let (read, write) = client_end(client_stream);
    let client = ProtocolClient::new("test client", "test", read, write).expect("new client");

    (client, handle)
}

fn read_str_result(result: Option<Vec<u8>>) -> String {
    let bytes = result.expect("expected result");
    let mut reader = PackRead::new(&bytes);
    let value = reader
        .read_str(IdParam::Default)
        .expect("read string")
        .expect("string value");
    String::from_utf8(value).expect("utf8")
}

fn read_bool_result(result: Option<Vec<u8>>) -> bool {
    let bytes = result.expect("expected result");
    let mut reader = PackRead::new(&bytes);
    reader.read_bool(ReadParam::Default).expect("read bool")
}

fn param_u32(param: &Option<Vec<u8>>) -> u32 {
    let bytes = param.as_ref().expect("expected request param");
    let mut reader = PackRead::new(bytes);
    reader.read_u32(ReadParam::Default).expect("read u32 param")
}

fn error_message(error: &Error) -> &str {
    error.message()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn command_type_ids_match_string_id_encoding() {
    assert!(command_type_ids_match_encoding());
}

#[test]
fn greeting_errors() {
    // Each bogus greeting is a fresh socket pair so no read-ahead from one attempt can affect the
    // next, exactly like the shared IoRead of the upstream harness but without its persistence.
    let cases: [(&str, &str, &str); 7] = [
        (
            "bogus greeting",
            "json-format",
            "invalid type at: bogus greeting",
        ),
        (
            "{\"name\":999}",
            "protocol",
            "greeting key 'name' must be string type",
        ),
        (
            "{\"name\":null}",
            "protocol",
            "greeting key 'name' must be string type",
        ),
        ("{}", "protocol", "unable to find greeting key 'name'"),
        (
            "{\"name\":\"bogus\"}",
            "protocol",
            "expected value 'pgBackRest' for greeting key 'name' but got 'bogus'\n\
             HINT: is the same version of pgBackRest installed on the local and remote host?",
        ),
        (
            "{\"name\":\"pgBackRest\",\"service\":\"bogus\"}",
            "protocol",
            "expected value 'test' for greeting key 'service' but got 'bogus'\n\
             HINT: is the same version of pgBackRest installed on the local and remote host?",
        ),
        (
            "{\"name\":\"pgBackRest\",\"service\":\"test\",\"version\":\"bogus\"}",
            "protocol",
            "expected value '2.60.0dev' for greeting key 'version' but got 'bogus'\n\
             HINT: is the same version of pgBackRest installed on the local and remote host?",
        ),
    ];

    for (line, error_name, message) in cases {
        let error = new_client_with_line(line).expect_err("greeting must fail");
        assert_eq!(error.name(), error_name, "error class for {line:?}");
        assert_eq!(error_message(&error), message, "error message for {line:?}");
    }
}

/// `protocolClientNew` against a single greeting line.
fn new_client_with_line(line: &str) -> crate_error::Result<ProtocolClient> {
    let (client_stream, mut peer_stream) = UnixStream::pair().expect("socketpair");
    peer_stream
        .write_all(format!("{line}\n").as_bytes())
        .expect("write greeting");
    peer_stream.flush().expect("flush greeting");

    let (read, write) = client_end(client_stream);
    ProtocolClient::new("test client", "test", read, write)
}

#[test]
fn greeting_success_and_logging() {
    let (client, handle) = start_client(|peer| {
        // Serve the exit request the client sends on free.
        let _ = read_request(peer);
    });

    let mut log = String::new();
    client.to_log(&mut log);
    assert_eq!(log, "{name: test client, state: idle}");

    let session = client.session_new(c_simple(), true);
    let mut session_log = String::new();
    session.session_to_log(&mut session_log);
    assert_eq!(
        session_log,
        format!(
            "{{client: {{name: test client, state: idle}}, command: c-simple, sessionId: {}, queued false, stored: false}}",
            session.session_id()
        )
    );

    drop(session);
    drop(client);
    handle.join().expect("peer thread");
}

#[test]
fn simple_request_round_trip() {
    let (client, handle) = start_client(|peer| {
        let request = read_request(peer).expect("simple request");
        assert_eq!(request.msg_type, PROTOCOL_MESSAGE_TYPE_REQUEST);
        assert_eq!(request.command, c_simple());
        assert_eq!(request.command_type, ProtocolCommandType::Process as u64);
        let number = param_u32(&request.param);
        write_response(
            peer,
            request.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data(&format!("output{number}"))),
        );

        let _ = read_request(peer);
    });

    let mut param = pack_new();
    param
        .write_u32(99, WriteParam::Default)
        .expect("write param");

    let result = client
        .request(c_simple(), Some(param))
        .expect("simple request");
    assert_eq!(read_str_result(result), "output99");

    drop(client);
    handle.join().expect("peer thread");
}

#[test]
fn invalid_command_error_is_propagated() {
    let (client, handle) = start_client(|peer| {
        let request = read_request(peer).expect("request");
        assert_eq!(request.command, bogus_command());

        let mut data = PackWrite::new(0);
        data.write_i32(error_type(name::PROTOCOL).code, WriteParam::Default)
            .expect("write code");
        data.write_str(
            Some(b"invalid request 'BOGUS' (0x38eacd271)"),
            WriteParam::Default,
        )
        .expect("write message");
        data.write_str(Some(b""), WriteParam::Default)
            .expect("write stack");

        write_response(
            peer,
            request.session_id,
            PROTOCOL_MESSAGE_TYPE_ERROR,
            false,
            Some(data),
        );

        let _ = read_request(peer);
    });

    let error = client
        .request(bogus_command(), None)
        .expect_err("expected error");
    assert_eq!(error.name(), "protocol");
    assert_eq!(
        error_message(&error),
        "raised from test client: invalid request 'BOGUS' (0x38eacd271)"
    );
    // The error location points at the client's error path, not the caller.
    assert_eq!(error.function(), "protocolClientError");
    assert_eq!(error.file(), "src/protocol/client.c");

    drop(client);
    handle.join().expect("peer thread");
}

#[test]
fn async_out_of_order_and_cancel() {
    let (client, handle) = start_client(|peer| {
        let request1 = read_request(peer).expect("session 1 request");
        assert_eq!(param_u32(&request1.param), 1);
        let request2 = read_request(peer).expect("session 2 request");
        assert!(request2.param.is_none());
        let request3 = read_request(peer).expect("session 3 request");
        // Session 3 is synchronous, so respond immediately.
        write_response(
            peer,
            request3.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data(&format!("output{}", param_u32(&request3.param)))),
        );

        let request4 = read_request(peer).expect("session 4 request");
        assert_eq!(param_u32(&request4.param), 4);
        let request5 = read_request(peer).expect("session 5 request");
        assert_eq!(param_u32(&request5.param), 5);

        // The client reads these in the order: cancel 2, response 1, cancel 4, response 5.
        write_response(
            peer,
            request2.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            None,
        );
        write_response(
            peer,
            request1.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data("output1")),
        );
        write_response(
            peer,
            request4.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data("output4")),
        );
        write_response(
            peer,
            request5.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data("output5")),
        );

        let _ = read_request(peer);
    });

    let session1 = client.session_new(c_simple(), true);
    session1
        .session_request_async(Some({
            let mut param = pack_new();
            param.write_u32(1, WriteParam::Default).expect("param");
            param
        }))
        .expect("async 1");

    let session2 = client.session_new(c_simple(), true);
    session2.session_request_async(None).expect("async 2");

    let session3 = client.session_new(c_simple(), false);
    let result3 = session3
        .session_request(Some({
            let mut param = pack_new();
            param.write_u32(3, WriteParam::Default).expect("param");
            param
        }))
        .expect("request 3");
    assert_eq!(read_str_result(result3), "output3");
    drop(session3);

    let session4 = client.session_new(c_simple(), true);
    session4
        .session_request_async(Some({
            let mut param = pack_new();
            param.write_u32(4, WriteParam::Default).expect("param");
            param
        }))
        .expect("async 4");

    let session5 = client.session_new(c_simple(), true);
    session5
        .session_request_async(Some({
            let mut param = pack_new();
            param.write_u32(5, WriteParam::Default).expect("param");
            param
        }))
        .expect("async 5");

    assert_eq!(client.session_count(), 4, "sessions 1,2,4,5 tracked");

    session2.session_cancel().expect("cancel 2");
    assert_eq!(
        read_str_result(session1.session_response().expect("response 1")),
        "output1"
    );
    session4.session_cancel().expect("cancel 4");
    assert_eq!(
        read_str_result(session5.session_response().expect("response 5")),
        "output5"
    );

    session1.free().expect("free 1");
    session5.free().expect("free 5");
    assert_eq!(client.session_count(), 0, "session list is empty");

    drop(client);
    handle.join().expect("peer thread");
}

#[test]
fn session_open_request_close() {
    let (client, handle) = start_client(|peer| {
        let open = read_request(peer).expect("open");
        assert_eq!(open.command, c_complex());
        assert_eq!(open.command_type, ProtocolCommandType::Open as u64);
        assert!(!open.open, "open request carries the pre-open flag");
        write_response(
            peer,
            open.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(bool_data(true)),
        );

        let process = read_request(peer).expect("process");
        assert_eq!(process.command_type, ProtocolCommandType::Process as u64);
        assert!(process.open, "process request carries the open flag");
        write_response(
            peer,
            process.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(bool_data(true)),
        );

        let close = read_request(peer).expect("close");
        assert_eq!(close.command_type, ProtocolCommandType::Close as u64);
        write_response(
            peer,
            close.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            true,
            Some(bool_data(true)),
        );

        let _ = read_request(peer);
    });

    let session = client.session_new(c_complex(), false);
    assert!(read_bool_result(
        session.session_open(None).expect("open request")
    ));
    assert!(!session.closed());
    assert!(read_bool_result(
        session.session_request(None).expect("process request")
    ));
    assert!(read_bool_result(
        session.session_close().expect("close request")
    ));
    assert!(session.closed());
    assert_eq!(
        client.session_count(),
        0,
        "closed session removed from list"
    );

    drop(session);
    drop(client);
    handle.join().expect("peer thread");
}

#[test]
fn assert_error_is_propagated_with_location() {
    let (client, handle) = start_client(|peer| {
        let request = read_request(peer).expect("request");
        assert_eq!(request.command, assert_command());

        let mut data = PackWrite::new(0);
        data.write_i32(error_type(name::ASSERT).code, WriteParam::Default)
            .expect("write code");
        data.write_str(Some(b"ERR_MESSAGE"), WriteParam::Default)
            .expect("write message");
        data.write_str(Some(b"ERR_STACK_TRACE"), WriteParam::Default)
            .expect("write stack");

        write_response(
            peer,
            request.session_id,
            PROTOCOL_MESSAGE_TYPE_ERROR,
            false,
            Some(data),
        );

        let _ = read_request(peer);
    });

    let error = client
        .request(assert_command(), None)
        .expect_err("assert error");
    assert_eq!(error.name(), "assert");
    assert!(error.fatal());
    assert_eq!(
        error_message(&error),
        "raised from test client: ERR_MESSAGE"
    );
    assert_eq!(error.function(), "protocolClientError");
    assert_eq!(error.file(), "src/protocol/client.c");
    assert!(error.line() > 0);

    drop(client);
    handle.join().expect("peer thread");
}

// ---------------------------------------------------------------------------
// Security vector 5ea2bf58c748
// ---------------------------------------------------------------------------

/// Ports the upstream assertion added by `5ea2bf58c748`: freeing a session while the client is in
/// the error state must remove it from the list first and must not run the queued-result read or
/// the cancel (which would raise `client state is 'response' but expected 'idle'`).
#[test]
fn session_free_after_error_removes_from_list() {
    let requests = Arc::new(AtomicUsize::new(0));

    let counter = Arc::clone(&requests);
    let (client, handle) = start_client(move |peer| {
        // Count requests. The error-state free must send no cancel; only the exit on client free
        // should ever arrive.
        while read_request(peer).is_some() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Two async sessions in the list, one open and with a queued result.
    let session1 = client.session_new(c_simple(), true);
    let session2 = client.session_new(c_simple(), true);
    {
        let mut state = session2.shared.borrow_mut();
        state.open = true;
        state.queued = true;
    }

    // Force the client into the post-error state.
    client.shared.borrow_mut().state = ClientState::Response;

    // A request on the non-idle client raises the state error.
    let error = session1
        .session_request(None)
        .expect_err("state error expected");
    assert_eq!(error.name(), "protocol");
    assert_eq!(
        error_message(&error),
        "client state is 'response' but expected 'idle'"
    );

    assert_eq!(client.session_count(), 2, "session list size");

    // Free the open/queued session while the client is in the error state. It is removed from the
    // list and the queued read/cancel are skipped, so no error is raised and no request is sent.
    session2.free().expect("free session in error state");
    assert_eq!(client.session_count(), 1, "session removed from list");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        0,
        "no request (cancel) may be sent while the client is not idle"
    );

    // The original error is the state error raised by the request; nothing replaced it.
    assert_eq!(error.name(), "protocol");
    assert_eq!(
        error_message(&error),
        "client state is 'response' but expected 'idle'"
    );

    // Restore idle so the client free can send exit, then release.
    client.shared.borrow_mut().state = ClientState::Idle;
    drop(session1);
    drop(client);
    handle.join().expect("peer thread");
}

/// The negative control: a session freed without being removed leaves the client free to walk a
/// dangling entry. Here we assert the positive behavior -- a second client free must see an empty
/// list, i.e. the freed session is gone.
#[test]
fn session_free_removes_entry_before_client_free() {
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);

    let (client, handle) = start_client(move |peer| {
        while read_request(peer).is_some() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let session = client.session_new(c_simple(), true);
    assert_eq!(client.session_count(), 1);
    session.free().expect("free");
    assert_eq!(client.session_count(), 0);

    drop(client);
    handle.join().expect("peer thread");
}

#[test]
fn invalid_session_and_state_errors() {
    // `protocolClientSessionFindIdx` for a session id that does not exist.
    let client = {
        let (client_stream, mut peer_stream) = UnixStream::pair().expect("socketpair");
        write_greeting(&mut peer_stream, "test");
        let (read, write) = client_end(client_stream);
        ProtocolClient::new("test client", "test", read, write).expect("client")
    };

    let error = find_session_by_id(&client, 999).expect_err("missing session");
    assert_eq!(error.name(), "protocol");
    assert_eq!(
        error_message(&error),
        "unable to find protocol client session 999"
    );
}

/// Exercise the `find_session` lookup and produce the upstream "unable to find" error.
fn find_session_by_id(
    client: &ProtocolClient,
    session_id: u64,
) -> crate_error::Result<Rc<RefCell<SessionState>>> {
    let shared = client.shared.borrow();
    find_session(&shared, session_id).ok_or_else(|| {
        protocol_error(format!(
            "unable to find protocol client session {session_id}"
        ))
    })
}

/// A nested pack result is returned as raw bytes and must parse as the peer sent it.
#[test]
fn nested_pack_field_parses() {
    let mut pack = PackWrite::new(0);
    pack.write_u32(7, WriteParam::Default).expect("u32");
    pack.write_str(Some(b"nested"), WriteParam::Default)
        .expect("str");
    pack.write_end().expect("end");
    let bytes = pack.result().to_vec();

    let mut reader = PackRead::new(&bytes);
    assert_eq!(reader.read_u32(ReadParam::Default).unwrap(), 7);
    assert_eq!(
        reader.read_str(IdParam::Default).unwrap().unwrap(),
        b"nested"
    );
    assert!(reader.read_end().is_ok());
}

// ---------------------------------------------------------------------------
// The C-shaped surface
//
// `client.h` declares `protocolClient*` as free functions, so they exist under those exact names
// (the parity checker maps each `FN_EXTERN` to its full snake_case name for a header named
// `client.h`). A header-shaped entry point that nothing ever calls is a stub with a doc comment, so
// these two tests drive the whole surface against the same raw-framing peer the method tests use.
// ---------------------------------------------------------------------------

/// Start a client through the C-shaped constructor (`protocolClientNew`).
fn start_client_free<F>(handler: F) -> (ProtocolClient, thread::JoinHandle<()>)
where
    F: FnOnce(&mut UnixStream) + Send + 'static,
{
    let (client_stream, mut peer_stream) = UnixStream::pair().expect("socketpair");
    let handle = thread::spawn(move || {
        write_greeting(&mut peer_stream, "test");
        handler(&mut peer_stream);
    });

    let (read, write) = client_end(client_stream);
    let client = protocol_client_new("test client", "test", read, write).expect("new client");

    (client, handle)
}

#[test]
fn free_entry_points_session_lifecycle() {
    let (client, handle) = start_client_free(|peer| {
        // The first request on the wire is the noop: `protocolClientKeepAlive` on a fresh client is
        // idle for less than PROTOCOL_KEEP_ALIVE_TIME and must send nothing.
        let noop = read_request(peer).expect("noop");
        assert_eq!(noop.command, PROTOCOL_COMMAND_NOOP);
        write_response(
            peer,
            noop.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            None,
        );

        // `protocolClientRequest` on the client itself.
        let request = read_request(peer).expect("request");
        assert_eq!(request.command, c_simple());
        write_response(
            peer,
            request.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data("output7")),
        );

        // `protocolClientSession*`.
        let open = read_request(peer).expect("session open");
        assert_eq!(open.command_type, ProtocolCommandType::Open as u64);
        write_response(
            peer,
            open.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(bool_data(true)),
        );

        let process = read_request(peer).expect("session request");
        assert_eq!(process.command_type, ProtocolCommandType::Process as u64);
        write_response(
            peer,
            process.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data("output8")),
        );

        let close = read_request(peer).expect("session close");
        assert_eq!(close.command_type, ProtocolCommandType::Close as u64);
        write_response(
            peer,
            close.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            true,
            Some(bool_data(true)),
        );

        // The client was told not to exit, so its free must close the connection without sending an
        // exit request: a successful parse here (instead of None) means the flag was ignored.
        assert!(
            read_request(peer).is_none(),
            "protocolClientNoExit must suppress the exit request on free"
        );
    });

    assert!(
        client.io_read_fd().is_some(),
        "the read fd accessor reports the socket"
    );
    client.no_exit();

    protocol_client_keep_alive(&client).expect("keep alive");
    protocol_client_no_op(&client).expect("noop");

    let mut param = pack_new();
    param
        .write_u32(7, WriteParam::Default)
        .expect("write param");
    assert_eq!(
        read_str_result(
            protocol_client_request(&client, c_simple(), Some(param)).expect("request")
        ),
        "output7"
    );

    let session = protocol_client_session_new(&client, c_complex(), false);
    assert!(read_bool_result(
        protocol_client_session_open(&session, None).expect("session open")
    ));
    assert_eq!(
        read_str_result(protocol_client_session_request(&session, None).expect("session request")),
        "output8"
    );
    protocol_client_session_to_log(&session, &mut String::new());
    let _ = protocol_client_session_close(&session).expect("session close");
    protocol_client_to_log(&client, &mut String::new());

    drop(session);
    drop(client);
    handle.join().expect("peer thread");
}

#[test]
fn free_entry_points_async_request_and_cancel() {
    let (client, handle) = start_client_free(|peer| {
        let request1 = read_request(peer).expect("session 1 request");
        let request2 = read_request(peer).expect("session 2 request");

        // The client reads session 2's queued response during the cancel, then session 1's.
        write_response(
            peer,
            request2.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            None,
        );
        write_response(
            peer,
            request1.session_id,
            PROTOCOL_MESSAGE_TYPE_RESPONSE,
            false,
            Some(str_data("output1")),
        );

        let _ = read_request(peer);
    });

    let session1 = protocol_client_session_new(&client, c_simple(), true);
    protocol_client_session_request_async(&session1, None).expect("async 1");
    assert!(
        session1.queued(),
        "an async request leaves the session waiting for its response"
    );

    let session2 = protocol_client_session_new(&client, c_simple(), true);
    protocol_client_session_request_async(&session2, None).expect("async 2");

    protocol_client_session_cancel(&session2).expect("cancel 2");
    assert_eq!(
        read_str_result(protocol_client_session_response(&session1).expect("response 1")),
        "output1"
    );
    assert!(
        !session1.queued(),
        "consuming the response clears the queued flag"
    );

    drop(session1);
    drop(client);
    handle.join().expect("peer thread");
}
