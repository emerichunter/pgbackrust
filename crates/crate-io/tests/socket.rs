//! Socket transport integration tests.
//!
//! A real round trip over the loopback interface (server on one thread, client on another, one
//! message each way, clean shutdown) and the failure path (connecting to a port nobody listens on
//! returns upstream's error instead of hanging). The address-resolution and preference vectors are
//! unit tests in `src/socket/address.rs`; the string renderers they assert are byte-exact forms of
//! `addrInfoToStr`/`addrInfoToName`/`addrInfoToLog`.

use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::thread;

use crate_error::error_type;
use crate_error::name::{FILE_OPEN, HOST_CONNECT};
use crate_io::socket::client::sck_client_new;
use crate_io::socket::server::sck_server_new;
use crate_io::socket::session::{IoSession, IoSessionRole, SocketStream, sck_session_new};

/// Bind port 0 to have the OS pick a free port, then release it for the caller.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

#[test]
fn tcp_round_trip_on_loopback() {
    let port = u32::from(free_port());
    let server = sck_server_new("127.0.0.1", port, 5000).expect("create server");

    let server_thread = thread::spawn(move || {
        let mut server = server;
        let mut session = server.accept_session().expect("accept");

        let request = session.io_read(false).read_line(true).expect("server read");
        assert_eq!(request, "hello from client");

        session
            .io_write()
            .write_str_line("hello from server")
            .expect("server write");
        session.io_write().flush().expect("server flush");

        // Server session role and peer name.
        assert_eq!(session.role(), IoSessionRole::Server);
        assert_eq!(session.peer_name(), None);

        session.close();
    });

    let mut client = sck_client_new("127.0.0.1", port, 5000, 5000);
    let mut session = client.open().expect("client connect");

    session
        .io_write()
        .write_str_line("hello from client")
        .expect("client write");
    session.io_write().flush().expect("client flush");

    let response = session.io_read(false).read_line(true).expect("client read");
    assert_eq!(response, "hello from server");

    assert_eq!(session.role(), IoSessionRole::Client);
    assert!(session.fd() >= 0);
    session.close();
    session.close(); // idempotent
    assert_eq!(session.fd(), -1);

    server_thread.join().expect("server thread");
}

#[test]
fn connect_refused_reports_upstream_error() {
    // Bind and release a port so nobody is listening on it.
    let port = u32::from(free_port());

    let mut client = sck_client_new("127.0.0.1", port, 100, 100);
    let error = client.open().expect_err("connection must be refused");

    assert_eq!(error.error_type(), error_type(HOST_CONNECT));
    assert!(
        error.message().contains("unable to connect to '127.0.0.1:"),
        "unexpected message: {}",
        error.message()
    );
    assert!(
        error.message().contains("Connection refused"),
        "unexpected message: {}",
        error.message()
    );
}

#[test]
fn server_bind_failure_reports_error_and_reuse_succeeds() {
    let port = u32::from(free_port());
    let server = sck_server_new("127.0.0.1", port, 5000).expect("first bind");

    // A second bind on the same address:port must fail once the bind retries run out.
    let error = sck_server_new("127.0.0.1", port, 100).expect_err("bind must fail while held");
    assert_eq!(error.error_type(), error_type(FILE_OPEN));
    assert!(
        error.message().contains("unable to bind socket"),
        "unexpected message: {}",
        error.message()
    );
    assert!(
        error.message().contains("Address already in use"),
        "unexpected message: {}",
        error.message()
    );

    // Once the first server is gone the address is reusable.
    drop(server);
    let _server = sck_server_new("127.0.0.1", port, 5000).expect("rebind after release");
}

#[test]
fn unix_socket_session_round_trip() {
    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");

    let mut client = sck_session_new(
        IoSessionRole::Client,
        SocketStream::Unix(client_stream),
        "/tmp/pgbackrust-test.sock",
        0,
        5000,
    )
    .expect("client session");
    let mut server = sck_session_new(
        IoSessionRole::Server,
        SocketStream::Unix(server_stream),
        "/tmp/pgbackrust-test.sock",
        0,
        5000,
    )
    .expect("server session");

    assert_eq!(client.role(), IoSessionRole::Client);
    assert_eq!(server.role(), IoSessionRole::Server);
    assert_eq!(client.peer_name(), None);

    client
        .io_write()
        .write_str_line("ping")
        .expect("client write");
    client.io_write().flush().expect("client flush");

    assert_eq!(server.io_read(false).read_line(true).expect("read"), "ping");

    server
        .io_write()
        .write_str_line("pong")
        .expect("server write");
    server.io_write().flush().expect("server flush");

    assert_eq!(client.io_read(false).read_line(true).expect("read"), "pong");

    client.close();
    assert_eq!(client.fd(), -1);
}
