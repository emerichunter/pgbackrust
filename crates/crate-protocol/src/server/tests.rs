//! Unit tests for the protocol server.
//!
//! These mirror the server cases of the upstream `test/src/module/protocol/protocolTest.c`. Two
//! styles are used:
//!
//! - **Raw peer** — a `UnixStream` speaking the pack framing directly, so the server's request /
//!   response bytes and its error classes can be asserted without a client in the way.
//! - **Real client** — a [`ProtocolClient`] wired to a server running [`protocol_server_process`]
//!   on its own thread, which is what makes the upstream client/server vectors runnable now.
//!
//! The free-function surface (`protocol_server_*`) is exercised throughout, since that is the C
//! shape the parity checker measures for a header named `server.h`.

use std::any::Any;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate_error::{Error, error_type, name};
use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_io::io::io_buffer_size;
use crate_io::read::{IoReadDriver, Read as ReadObject};
use crate_io::write::{IoWriteDriver, Write as WriteObject};
use crate_io::{Buffer, IoRead, IoWrite};
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::string_id::str_id_from_zn;

use crate::client::{ProtocolClient, pack_new};
use crate::protocol::{PROTOCOL_MESSAGE_TYPE_ERROR, PROTOCOL_MESSAGE_TYPE_RESPONSE};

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

fn retry_command() -> u64 {
    command(b"retry")
}

fn bogus_command() -> u64 {
    command(b"BOGUS")
}

// ---------------------------------------------------------------------------
// IO drivers over a UnixStream
// ---------------------------------------------------------------------------

fn io_error(error: std::io::Error) -> Error {
    Error::throw_sys(
        error_type(name::FILE_READ),
        error.raw_os_error().unwrap_or(0),
        "peer io error",
    )
}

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

/// Server-side IO. The `Send` bound is what lets the server run on its own thread.
fn server_io(stream: UnixStream) -> (Box<dyn IoRead + Send>, Box<dyn IoWrite + Send>) {
    let read = ReadObject::new_open(StreamDriver::new(
        stream.try_clone().expect("clone server stream"),
    ))
    .expect("open server read");
    let write = WriteObject::new_open(StreamDriver::new(stream)).expect("open server write");

    (Box::new(read), Box::new(write))
}

/// Client-side IO.
fn client_io(stream: UnixStream) -> (Box<dyn IoRead>, Box<dyn IoWrite>) {
    let read = ReadObject::new_open(StreamDriver::new(
        stream.try_clone().expect("clone client stream"),
    ))
    .expect("open client read");
    let write = WriteObject::new_open(StreamDriver::new(stream)).expect("open client write");

    (Box::new(read), Box::new(write))
}

// ---------------------------------------------------------------------------
// Raw-framing peer helpers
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

/// Read one newline-terminated line (the greeting).
fn read_line(stream: &mut UnixStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];

    loop {
        let read = stream.read(&mut byte).expect("read greeting byte");
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }

    String::from_utf8(line).expect("greeting utf8")
}

fn write_request(
    stream: &mut UnixStream,
    command: u64,
    command_type: u64,
    session_id: u64,
    open: bool,
    param: Option<&[u8]>,
) {
    let mut adapter = PackWriteIo { stream };
    let mut writer = PackWrite::new_io(&mut adapter, io_buffer_size());

    writer
        .write_u32(PROTOCOL_MESSAGE_TYPE_REQUEST, WriteParam::DefaultWrite)
        .expect("write message type");
    writer
        .write_str_id(command, WriteParam::Default)
        .expect("write command");
    writer
        .write_str_id(command_type, WriteParam::Default)
        .expect("write command type");
    writer
        .write_u64(session_id, WriteParam::Default)
        .expect("write session id");
    writer
        .write_bool(open, WriteParam::Default)
        .expect("write open");
    writer
        .write_pack(param, IdParam::Default)
        .expect("write param");
    writer.write_end().expect("end request");
}

fn read_response(stream: &mut UnixStream) -> (u64, u32, bool, Option<Vec<u8>>) {
    let mut adapter = PackReadIo { stream };
    let mut reader = PackRead::new_io(&mut adapter, io_buffer_size());

    let session_id = reader
        .read_u64(ReadParam::Default)
        .expect("read session id");
    let msg_type = reader
        .read_u32(ReadParam::Default)
        .expect("read message type");
    let close = reader.read_bool(ReadParam::Default).expect("read close");
    let data = reader.read_pack(IdParam::Default).expect("read data");
    reader.read_end().expect("end response");

    (session_id, msg_type, close, data)
}

/// Build a response data pack containing a single string field.
fn str_data(value: &str) -> PackWrite<'static> {
    let mut pack = PackWrite::new(0);
    pack.write_str(Some(value.as_bytes()), WriteParam::Default)
        .expect("write string");
    pack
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

/// Read an error data pack: (code, message, stack).
fn read_error_data(data: Option<Vec<u8>>) -> (i32, String, String) {
    let bytes = data.expect("expected error data");
    let mut reader = PackRead::new(&bytes);

    let code = reader.read_i32(ReadParam::Default).expect("read code");
    let message = reader
        .read_str(IdParam::Default)
        .expect("read message")
        .expect("message value");
    let stack = reader
        .read_str(IdParam::Default)
        .expect("read stack")
        .expect("stack value");
    reader.read_end().expect("end error data");

    (
        code,
        String::from_utf8(message).expect("message utf8"),
        String::from_utf8(stack).expect("stack utf8"),
    )
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `c-simple`: echo `output<N>` for a u32 param, or a null result when there is no param.
fn simple_handler() -> ProtocolServerHandler {
    ProtocolServerHandler {
        command: c_simple(),
        open: None,
        process: Some(Box::new(|param| {
            let result = match param {
                Some(mut param) => {
                    let number = param.read_u32(ReadParam::Default)?;
                    let mut result = ProtocolServerResult::new(0);
                    protocol_server_result_data(&mut result).write_str(
                        Some(format!("output{number}").as_bytes()),
                        WriteParam::Default,
                    )?;
                    Some(result)
                }
                None => None,
            };

            Ok(result)
        })),
        process_session: None,
        close: None,
    }
}

/// `c-complex`: open with session data, process without close, close with a bool.
fn complex_handler() -> ProtocolServerHandler {
    ProtocolServerHandler {
        command: c_complex(),
        open: Some(Box::new(|param| {
            let mut param = param.expect("open param");
            assert_eq!(param.read_u32(ReadParam::Default)?, 87);
            assert_eq!(
                param.read_str(IdParam::Default)?.as_deref(),
                Some(b"data".as_slice())
            );

            let mut result = ProtocolServerResult::new(0);
            protocol_server_result_data(&mut result).write_bool(true, WriteParam::DefaultWrite)?;
            protocol_server_result_session_data_set(&mut result, Box::new(String::from("DATA")));

            Ok(result)
        })),
        process: None,
        process_session: Some(Box::new(|param, data| {
            assert!(param.is_none());
            assert_eq!(data.downcast_ref::<String>().expect("session data"), "DATA");

            let mut result = ProtocolServerResult::new(0);
            protocol_server_result_data(&mut result).write_bool(false, WriteParam::DefaultWrite)?;

            Ok(Some(result))
        })),
        close: Some(Box::new(|param, data| {
            assert!(param.is_none());
            assert_eq!(data.downcast_ref::<String>().expect("session data"), "DATA");

            let mut result = ProtocolServerResult::new(0);
            protocol_server_result_data(&mut result).write_bool(true, WriteParam::DefaultWrite)?;

            Ok(result)
        })),
    }
}

fn open_param() -> Vec<u8> {
    let mut pack = pack_new();
    pack.write_u32(87, WriteParam::Default).expect("write u32");
    pack.write_str(Some(b"data"), WriteParam::Default)
        .expect("write string");
    pack.write_end().expect("end param");
    pack.result().to_vec()
}

// ---------------------------------------------------------------------------
// Server/client harness
// ---------------------------------------------------------------------------

/// Start a server on its own thread running [`protocol_server_process`].
///
/// The server is constructed (and the greeting written) on the calling thread, then moved into the
/// thread. `handler_builder` runs inside the thread so the handler list never has to cross a
/// `Send` boundary.
fn start_server<F>(
    retry_interval: Option<Vec<u64>>,
    handler_builder: F,
) -> (UnixStream, thread::JoinHandle<crate_error::Result<()>>)
where
    F: FnOnce() -> Vec<ProtocolServerHandler> + Send + 'static,
{
    let (server_stream, client_stream) = UnixStream::pair().expect("socketpair");
    let (read, write) = server_io(server_stream);
    let mut server = protocol_server_new("test server", "test", read, write).expect("new server");

    let handle = thread::spawn(move || {
        let handlers = handler_builder();
        protocol_server_process(&mut server, retry_interval.as_deref(), &handlers)
    });

    (client_stream, handle)
}

fn start_client(stream: UnixStream) -> ProtocolClient {
    let (read, write) = client_io(stream);
    ProtocolClient::new("test client", "test", read, write).expect("new client")
}

// ---------------------------------------------------------------------------
// Greeting and manual request/response
// ---------------------------------------------------------------------------

#[test]
fn server_greeting_and_manual_round_trip() {
    let (server_stream, mut peer) = UnixStream::pair().expect("socketpair");
    let (read, write) = server_io(server_stream);
    let mut server = protocol_server_new("test server", "test", read, write).expect("new server");

    // The greeting is the exact JSON shape the client checks.
    assert_eq!(
        read_line(&mut peer),
        format!(
            "{{\"name\":\"{PROJECT_NAME}\",\"service\":\"test\",\"version\":\"{PROJECT_VERSION}\"}}"
        )
    );

    let mut log = String::new();
    protocol_server_to_log(&server, &mut log);
    assert_eq!(log, "{name: test server}");

    // Peer writes a request; server reads it through the free function.
    write_request(
        &mut peer,
        c_simple(),
        ProtocolCommandType::Process as u64,
        7,
        false,
        None,
    );

    let request = protocol_server_request(&mut server).expect("request");
    assert_eq!(request.id, c_simple());
    assert_eq!(request.command_type, ProtocolCommandType::Process as u64);
    assert!(!request.session_required);
    assert!(request.param.is_none());

    protocol_server_response(
        &mut server,
        ProtocolServerResponseParam {
            close: false,
            msg_type: ProtocolMessageType::Response,
            data: Some(str_data("output")),
        },
    )
    .expect("response");

    let (session_id, msg_type, close, data) = read_response(&mut peer);
    assert_eq!(session_id, 7);
    assert_eq!(msg_type, PROTOCOL_MESSAGE_TYPE_RESPONSE);
    assert!(!close);
    assert_eq!(read_str_result(data), "output");
}

/// A write driver that always fails, used to exercise the greeting write error path.
struct FailingWriteDriver;

impl IoWriteDriver for FailingWriteDriver {
    fn write(&mut self, _buffer: &Buffer) -> crate_error::Result<()> {
        Err(Error::throw_sys(
            error_type(name::FILE_WRITE),
            9,
            "unable to write greeting",
        ))
    }
}

#[test]
fn server_greeting_write_error_is_returned() {
    let (server_stream, _peer) = UnixStream::pair().expect("socketpair");
    let read = ReadObject::new_open(StreamDriver::new(server_stream)).expect("open read");
    let write = WriteObject::new_open(FailingWriteDriver).expect("open write");

    let error = protocol_server_new("test server", "test", Box::new(read), Box::new(write))
        .expect_err("greeting write must fail");
    assert_eq!(error.name(), "file-write");
}

#[test]
fn server_request_rejects_non_request_message() {
    let (server_stream, mut peer) = UnixStream::pair().expect("socketpair");
    let (read, write) = server_io(server_stream);
    let mut server = protocol_server_new("test server", "test", read, write).expect("new server");
    let _ = read_line(&mut peer);

    // Write a response message (type 0) where a request is expected.
    {
        let mut adapter = PackWriteIo { stream: &mut peer };
        let mut writer = PackWrite::new_io(&mut adapter, io_buffer_size());
        writer
            .write_u32(PROTOCOL_MESSAGE_TYPE_RESPONSE, WriteParam::DefaultWrite)
            .expect("write message type");
        writer.write_end().expect("end");
    }

    let error = protocol_server_request(&mut server).expect_err("expected format error");
    assert_eq!(error.name(), "format");
    assert_eq!(error.message(), "expected request message");
}

#[test]
fn server_error_response_has_session_id_zero() {
    let (server_stream, mut peer) = UnixStream::pair().expect("socketpair");
    let (read, write) = server_io(server_stream);
    let mut server = protocol_server_new("test server", "test", read, write).expect("new server");
    let _ = read_line(&mut peer);

    // A fatal error is reported with session id 0 (see `protocol_server_process`).
    server.session_id = 0;
    protocol_server_error(
        &mut server,
        error_type(name::ASSERT).code,
        "ERR_MESSAGE",
        "stack",
    )
    .expect("error response");

    let (session_id, msg_type, close, data) = read_response(&mut peer);
    assert_eq!(session_id, 0);
    assert_eq!(msg_type, PROTOCOL_MESSAGE_TYPE_ERROR);
    assert!(!close);

    let (code, message, stack) = read_error_data(data);
    assert_eq!(code, error_type(name::ASSERT).code);
    assert_eq!(message, "ERR_MESSAGE");
    assert_eq!(stack, "stack");
}

// ---------------------------------------------------------------------------
// Result helpers and logging
// ---------------------------------------------------------------------------

#[test]
fn server_result_helpers_and_logging() {
    let mut result = protocol_server_result_new(16);

    let mut log = String::new();
    protocol_server_result_to_log(&result, &mut log);
    assert_eq!(log, "{data: false, sessionData: false, close: false}");

    protocol_server_result_data(&mut result)
        .write_u32(7, WriteParam::Default)
        .expect("write data");
    protocol_server_result_session_data_set(&mut result, Box::new(String::from("DATA")));
    protocol_server_result_close_set(&mut result);

    let mut log = String::new();
    protocol_server_result_to_log(&result, &mut log);
    assert_eq!(log, "{data: true, sessionData: true, close: true}");

    // The data pack is the one the handler filled in.
    let pack = protocol_server_result_data(&mut result);
    pack.write_end().expect("end data");
    let mut reader = PackRead::new(pack.result());
    assert_eq!(reader.read_u32(ReadParam::Default).unwrap(), 7);
}

// ---------------------------------------------------------------------------
// Session list: open, process, close, and a double close
// ---------------------------------------------------------------------------

#[test]
fn server_session_list_removes_on_close_and_rejects_double_close() {
    let (server_stream, mut peer) = UnixStream::pair().expect("socketpair");
    let (read, write) = server_io(server_stream);
    let mut server = protocol_server_new("test server", "test", read, write).expect("new server");
    let _ = read_line(&mut peer);

    let handler = complex_handler();

    // Open creates the session.
    write_request(
        &mut peer,
        c_complex(),
        ProtocolCommandType::Open as u64,
        1,
        false,
        Some(&open_param()),
    );
    let request = protocol_server_request(&mut server).expect("open request");
    dispatch(&mut server, &handler, &request).expect("open dispatch");
    assert_eq!(server.session_count(), 1, "session created on open");
    let (_, _, close, _) = read_response(&mut peer);
    assert!(!close, "open response does not close");

    // Process keeps the session.
    write_request(
        &mut peer,
        c_complex(),
        ProtocolCommandType::Process as u64,
        1,
        true,
        None,
    );
    let request = protocol_server_request(&mut server).expect("process request");
    dispatch(&mut server, &handler, &request).expect("process dispatch");
    assert_eq!(server.session_count(), 1, "session kept on process");
    let (_, _, close, _) = read_response(&mut peer);
    assert!(!close);

    // Close removes the session.
    write_request(
        &mut peer,
        c_complex(),
        ProtocolCommandType::Close as u64,
        1,
        true,
        None,
    );
    let request = protocol_server_request(&mut server).expect("close request");
    dispatch(&mut server, &handler, &request).expect("close dispatch");
    assert_eq!(server.session_count(), 0, "session removed on close");
    let (_, _, close, _) = read_response(&mut peer);
    assert!(close);

    // A second close must fail: the freed session is not left in the list.
    write_request(
        &mut peer,
        c_complex(),
        ProtocolCommandType::Close as u64,
        1,
        true,
        None,
    );
    let request = protocol_server_request(&mut server).expect("second close request");
    let error = dispatch(&mut server, &handler, &request).expect_err("double close must fail");
    assert_eq!(error.name(), "protocol");
    assert_eq!(
        error.message(),
        "unable to find session id 1 for request c-complex:cls"
    );
    assert_eq!(server.session_count(), 0, "session list still empty");
}

#[test]
fn server_cancel_removes_session_and_succeeds_without_one() {
    let (server_stream, mut peer) = UnixStream::pair().expect("socketpair");
    let (read, write) = server_io(server_stream);
    let mut server = protocol_server_new("test server", "test", read, write).expect("new server");
    let _ = read_line(&mut peer);

    let handler = complex_handler();

    // Cancel on a session that was never opened succeeds and does not touch the list.
    write_request(
        &mut peer,
        c_complex(),
        ProtocolCommandType::Cancel as u64,
        99,
        true,
        None,
    );
    let request = protocol_server_request(&mut server).expect("cancel request");
    dispatch(&mut server, &handler, &request).expect("cancel dispatch");
    assert_eq!(server.session_count(), 0);
    let (session_id, _, close, _) = read_response(&mut peer);
    assert_eq!(session_id, 99);
    assert!(close);

    // Open then cancel removes the session.
    write_request(
        &mut peer,
        c_complex(),
        ProtocolCommandType::Open as u64,
        5,
        false,
        Some(&open_param()),
    );
    let request = protocol_server_request(&mut server).expect("open request");
    dispatch(&mut server, &handler, &request).expect("open dispatch");
    let _ = read_response(&mut peer);
    assert_eq!(server.session_count(), 1);

    write_request(
        &mut peer,
        c_complex(),
        ProtocolCommandType::Cancel as u64,
        5,
        true,
        None,
    );
    let request = protocol_server_request(&mut server).expect("cancel request");
    dispatch(&mut server, &handler, &request).expect("cancel dispatch");
    assert_eq!(server.session_count(), 0, "cancel removed the session");
    let _ = read_response(&mut peer);
}

// ---------------------------------------------------------------------------
// protocol_server_process: request/response round trip
// ---------------------------------------------------------------------------

#[test]
fn server_process_round_trip() {
    let (client_stream, handle) = start_server(None, || vec![simple_handler()]);
    let client = start_client(client_stream);

    let mut param = pack_new();
    param
        .write_u32(99, WriteParam::Default)
        .expect("write param");

    let result = client
        .request(c_simple(), Some(param))
        .expect("simple request");
    assert_eq!(read_str_result(result), "output99");

    drop(client);
    handle.join().expect("server thread").expect("server ok");
}

#[test]
fn server_process_noop_and_exit() {
    let (mut peer, handle) = start_server(None, || vec![simple_handler()]);
    let _ = read_line(&mut peer);

    write_request(
        &mut peer,
        PROTOCOL_COMMAND_NOOP,
        ProtocolCommandType::Process as u64,
        1,
        false,
        None,
    );
    let (_, msg_type, close, data) = read_response(&mut peer);
    assert_eq!(msg_type, PROTOCOL_MESSAGE_TYPE_RESPONSE);
    assert!(!close);
    assert!(data.is_none());

    write_request(
        &mut peer,
        PROTOCOL_COMMAND_EXIT,
        ProtocolCommandType::Process as u64,
        2,
        false,
        None,
    );

    handle.join().expect("server thread").expect("server ok");
}

#[test]
fn server_process_invalid_request() {
    let (mut peer, handle) = start_server(None, || vec![simple_handler()]);
    let _ = read_line(&mut peer);

    write_request(
        &mut peer,
        bogus_command(),
        ProtocolCommandType::Process as u64,
        1,
        false,
        None,
    );

    let error = handle
        .join()
        .expect("server thread")
        .expect_err("invalid request must propagate");
    assert_eq!(error.name(), "protocol");
    assert_eq!(error.message(), "invalid request 'BOGUS' (0x38eacd271)");
}

// ---------------------------------------------------------------------------
// protocol_server_process: async ordering and cancel with a real client/server
// ---------------------------------------------------------------------------

#[test]
fn server_process_async_out_of_order_and_cancel() {
    let (client_stream, handle) = start_server(None, || vec![simple_handler()]);
    let client = start_client(client_stream);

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
    handle.join().expect("server thread").expect("server ok");
}

#[test]
fn server_process_session_open_request_close() {
    let (client_stream, handle) = start_server(None, || vec![complex_handler()]);
    let client = start_client(client_stream);

    let session = client.session_new(c_complex(), false);
    assert!(read_bool_result(
        session
            .session_open(Some({
                let mut param = pack_new();
                param.write_u32(87, WriteParam::Default).expect("param");
                param
                    .write_str(Some(b"data"), WriteParam::Default)
                    .expect("str");
                param
            }))
            .expect("open request")
    ));
    assert!(!session.closed());

    assert!(!read_bool_result(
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
    handle.join().expect("server thread").expect("server ok");
}

// ---------------------------------------------------------------------------
// protocol_server_process: error propagation and retries
// ---------------------------------------------------------------------------

#[test]
fn server_process_error_propagation() {
    let (client_stream, handle) = start_server(None, || {
        vec![ProtocolServerHandler {
            command: c_simple(),
            open: None,
            process: Some(Box::new(|_param| {
                Err(Error::throw(error_type(name::FORMAT), "ERR_MESSAGE"))
            })),
            process_session: None,
            close: None,
        }]
    });
    let client = start_client(client_stream);

    let error = client
        .request(c_simple(), None)
        .expect_err("server error must propagate");
    assert_eq!(error.name(), "format");
    assert_eq!(error.message(), "raised from test client: ERR_MESSAGE");

    drop(client);
    handle.join().expect("server thread").expect("server ok");
}

#[test]
fn server_process_fatal_error_reports_to_client() {
    let (mut peer, handle) = start_server(None, || {
        vec![ProtocolServerHandler {
            command: assert_command(),
            open: None,
            process: Some(Box::new(|_param| {
                Err(Error::throw(error_type(name::ASSERT), "ERR_MESSAGE"))
            })),
            process_session: None,
            close: None,
        }]
    });
    let _ = read_line(&mut peer);

    write_request(
        &mut peer,
        assert_command(),
        ProtocolCommandType::Process as u64,
        1,
        false,
        None,
    );

    // A fatal error is reported with session id 0, then rethrown.
    let (session_id, msg_type, close, data) = read_response(&mut peer);
    assert_eq!(session_id, 0);
    assert_eq!(msg_type, PROTOCOL_MESSAGE_TYPE_ERROR);
    assert!(!close);
    let (code, message, _stack) = read_error_data(data);
    assert_eq!(code, error_type(name::ASSERT).code);
    assert_eq!(message, "ERR_MESSAGE");

    let error = handle
        .join()
        .expect("server thread")
        .expect_err("fatal error must rethrow");
    assert_eq!(error.name(), "assert");
    assert_eq!(error.message(), "ERR_MESSAGE");
}

#[test]
fn server_process_retry_then_success() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts);

    let (client_stream, handle) = start_server(Some(vec![0, 500]), move || {
        vec![ProtocolServerHandler {
            command: retry_command(),
            open: None,
            process: Some(Box::new(move |_param| {
                let attempt = counter.fetch_add(1, Ordering::SeqCst);
                if attempt < 2 {
                    Err(Error::throw(error_type(name::FORMAT), "error-until-0"))
                } else {
                    let mut result = ProtocolServerResult::new(0);
                    protocol_server_result_data(&mut result)
                        .write_bool(true, WriteParam::DefaultWrite)?;
                    Ok(Some(result))
                }
            })),
            process_session: None,
            close: None,
        }]
    });
    let client = start_client(client_stream);

    let result = client
        .request(retry_command(), None)
        .expect("retry then success");
    assert!(read_bool_result(result));
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        3,
        "two retries then success"
    );

    drop(client);
    handle.join().expect("server thread").expect("server ok");
}

#[test]
fn server_process_retries_exhausted_reports_retry_message() {
    // The second retry sleeps long enough that the two retries land in different milliseconds, so
    // the aggregated message uses the "on N retries from A-Bms" form rather than "on retry at".
    let (client_stream, handle) = start_server(Some(vec![0, 20]), || {
        vec![ProtocolServerHandler {
            command: retry_command(),
            open: None,
            process: Some(Box::new(|_param| {
                Err(Error::throw(error_type(name::FORMAT), "ERR_MESSAGE"))
            })),
            process_session: None,
            close: None,
        }]
    });
    let client = start_client(client_stream);

    let error = client
        .request(retry_command(), None)
        .expect_err("retries exhausted");
    assert_eq!(error.name(), "format");
    assert!(
        error.message().starts_with(
            "raised from test client: ERR_MESSAGE\n    [FormatError] on 2 retries from "
        ),
        "unexpected retry message: {}",
        error.message()
    );
    assert!(
        error.message().ends_with("ms: ERR_MESSAGE"),
        "unexpected retry message: {}",
        error.message()
    );

    drop(client);
    handle.join().expect("server thread").expect("server ok");
}

// ---------------------------------------------------------------------------
// Result null handling
// ---------------------------------------------------------------------------

#[test]
fn server_process_null_result_sends_empty_response() {
    let (mut peer, handle) = start_server(None, || vec![simple_handler()]);
    let _ = read_line(&mut peer);

    // `c-simple` with no param returns a null result, which the server answers with an empty
    // response.
    write_request(
        &mut peer,
        c_simple(),
        ProtocolCommandType::Process as u64,
        1,
        false,
        None,
    );
    let (_, msg_type, close, data) = read_response(&mut peer);
    assert_eq!(msg_type, PROTOCOL_MESSAGE_TYPE_RESPONSE);
    assert!(!close);
    assert!(data.is_none());

    write_request(
        &mut peer,
        PROTOCOL_COMMAND_EXIT,
        ProtocolCommandType::Process as u64,
        2,
        false,
        None,
    );
    handle.join().expect("server thread").expect("server ok");
}

/// The `Send` boundary the threaded harness relies on: a `ProtocolServer` can be moved across
/// threads, which is what lets the server run on its own thread exactly like the upstream child
/// process.
#[test]
fn server_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<ProtocolServer>();
    assert_send::<Box<dyn Any + Send>>();
}
