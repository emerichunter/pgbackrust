//! HTTP layer tests, upstream `test/src/module/common/io/httpTest.c`.
//!
//! The pure-function vectors (URI encode/decode, HTTP dates, headers, queries, URLs, request
//! rendering, multipart) are asserted byte-for-byte. The response parser and the client are driven
//! against a plain-socket server in the test process, so the suite is local and deterministic; a
//! TLS variant lives in `tests/tls.rs` where the certificate fixture already exists.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use crate_error::error_type;
use crate_error::name::{ASSERT, FILE_READ, FORMAT, PROTOCOL, SERVICE};
use crate_io::Buffer;
use crate_io::http::client::{HttpClient, http_client_new};
use crate_io::http::common::{
    http_date_from_time, http_date_to_time, http_uri_decode, http_uri_encode,
};
use crate_io::http::header::{
    http_header_add, http_header_dup, http_header_get, http_header_list, http_header_new,
    http_header_put, http_header_put_range, http_header_redact,
};
use crate_io::http::query::{
    http_query_add, http_query_dup, http_query_get, http_query_list, http_query_merge,
    http_query_new, http_query_new_str, http_query_put, http_query_render,
};
use crate_io::http::request::{
    HTTP_VERB_GET, HTTP_VERB_POST, http_request_error, http_request_fmt, http_request_multi_add,
    http_request_multi_content, http_request_multi_header_add, http_request_multi_new,
    http_request_new, http_request_response,
};
use crate_io::http::response::{
    http_response_code, http_response_content, http_response_header, http_response_multi_new,
    http_response_multi_next, http_response_reason,
};
use crate_io::http::url::{
    HttpProtocolType, http_url, http_url_host, http_url_new_parse, http_url_path, http_url_port,
    http_url_protocol_type,
};
use crate_io::socket::client::sck_client_new;
use crate_types::{String, StringList};

fn s(text: &str) -> String {
    String::from_str(text)
}

/// Render a StringList the way upstream `TEST_RESULT_STRLST_Z` does: one item per line with a
/// trailing newline.
fn strlst_z(list: &StringList) -> String {
    let mut result = list.join(b"\n");
    result.cat_z(b"\n");
    result
}

/// Bind an ephemeral port and serve one request with `response`.
fn spawn_server(response: Vec<u8>) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();

    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");

        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        while !data.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buf).expect("server read");
            if read == 0 {
                break;
            }
            data.extend_from_slice(&buf[..read]);
        }

        stream.write_all(&response).expect("server write");
        stream.flush().expect("server flush");
    });

    (port, handle)
}

/// Send one GET and return the response, or the error.
fn exchange(
    response: Vec<u8>,
    timeout: u64,
) -> crate_io::Result<crate_io::http::response::HttpResponse> {
    exchange_with(response, timeout, true)
}

/// Send one GET with an explicit content-cache flag.
fn exchange_with(
    response: Vec<u8>,
    timeout: u64,
    content_cache: bool,
) -> crate_io::Result<crate_io::http::response::HttpResponse> {
    let (port, handle) = spawn_server(response);
    let client = http_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        timeout,
    );
    let mut request = http_request_new(&client, &s("GET"), &s("/"), None, None, None)?;
    let result = http_request_response(&mut request, content_cache);
    let _ = handle.join();
    result
}

#[test]
fn uri_encode_decode_vectors() {
    assert!(http_uri_encode(None, false).is_none());
    assert_eq!(
        http_uri_encode(Some(&s("0-9_~/A Z.az")), false)
            .unwrap()
            .log_text(),
        "0-9_~%2FA%20Z.az"
    );
    assert_eq!(
        http_uri_encode(Some(&s("0-9_~/A Z.az")), true)
            .unwrap()
            .log_text(),
        "0-9_~/A%20Z.az"
    );

    assert!(http_uri_decode(None).unwrap().is_none());
    assert_eq!(
        http_uri_decode(Some(&s("0-9_~%2FA%20Z.az")))
            .unwrap()
            .unwrap()
            .log_text(),
        "0-9_~/A Z.az"
    );

    let error = http_uri_decode(Some(&s("%A"))).unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(error.message(), "invalid escape sequence length in '%A'");

    let error = http_uri_decode(Some(&s("%XX"))).unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(
        error.message(),
        "unable to convert base 16 string 'XX' to unsigned int"
    );
}

#[test]
fn http_date_vectors() {
    let error = http_date_to_time(&s("Wed, 21 Bog 2015 07:28:00 GMT")).unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(error.message(), "invalid month 'Bog'");

    let error = http_date_to_time(&s("Wed,  1 Oct 2015 07:28:00 GMT")).unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(
        error.message(),
        "unable to convert base 10 string ' 1' to int"
    );

    assert_eq!(
        http_date_to_time(&s("Wed, 21 Oct 2015 07:28:00 GMT")).unwrap(),
        1_445_412_480
    );
    assert_eq!(
        http_date_from_time(1_592_743_579).log_text(),
        "Sun, 21 Jun 2020 12:46:19 GMT"
    );
}

#[test]
fn header_vectors() {
    let mut header = http_header_new(None);

    http_header_add(&mut header, &s("key2"), &s("value2"));
    http_header_put(&mut header, &s("key2"), &s("value2a"));
    http_header_add(&mut header, &s("key2"), &s("value2b"));
    http_header_add(&mut header, &s("key1"), &s("value1"));

    assert_eq!(
        strlst_z(&http_header_list(&header)).log_text(),
        "key1\nkey2\n"
    );
    assert_eq!(
        http_header_get(&header, &s("key1")).unwrap().log_text(),
        "value1"
    );
    assert_eq!(
        http_header_get(&header, &s("key2")).unwrap().log_text(),
        "value2a, value2b"
    );
    assert!(http_header_get(&header, &s("bogus")).is_none());

    http_header_put_range(&mut header, 0, None);
    assert!(http_header_get(&header, &s("range")).is_none());
    http_header_put_range(&mut header, 1, Some(21));
    assert_eq!(
        http_header_get(&header, &s("range")).unwrap().log_text(),
        "bytes=1-21"
    );
    http_header_put_range(&mut header, 0, Some(21));
    assert_eq!(
        http_header_get(&header, &s("range")).unwrap().log_text(),
        "bytes=0-20"
    );
    http_header_put_range(&mut header, 44, None);
    assert_eq!(
        http_header_get(&header, &s("range")).unwrap().log_text(),
        "bytes=44-"
    );

    assert_eq!(
        format!("{header}"),
        "{key2: 'value2a, value2b', key1: 'value1', range: 'bytes=44-'}"
    );
}

#[test]
fn header_redaction() {
    let mut redact = StringList::new();
    redact.add_z(b"secret");

    let mut header = http_header_new(Some(&redact));
    http_header_add(&mut header, &s("secret"), &s("secret-value"));
    http_header_add(&mut header, &s("public"), &s("public-value"));

    assert!(http_header_redact(&header, &s("secret")));
    assert!(!http_header_redact(&header, &s("public")));
    assert_eq!(
        format!("{header}"),
        "{secret: <redacted>, public: 'public-value'}"
    );

    // The value never appears in any stringified form.
    assert!(!format!("{header}").contains("secret-value"));

    let dup = http_header_dup(Some(&header), None).unwrap();
    assert_eq!(
        format!("{dup}"),
        "{secret: <redacted>, public: 'public-value'}"
    );

    let mut redact_public = StringList::new();
    redact_public.add_z(b"public");
    let dup = http_header_dup(Some(&header), Some(&redact_public)).unwrap();
    assert_eq!(
        format!("{dup}"),
        "{secret: 'secret-value', public: <redacted>}"
    );

    assert!(http_header_dup(None, None).is_none());
}

#[test]
fn query_vectors() {
    let mut redact = StringList::new();
    redact.add_z(b"key2");

    let mut query = http_query_new(None, Some(&redact));

    assert!(http_query_render(&query, false).is_none());

    http_query_add(&mut query, &s("key2"), &s("value2")).unwrap();
    let error = http_query_add(&mut query, &s("key2"), &s("value2")).unwrap_err();
    assert_eq!(error.error_type(), error_type(ASSERT));
    assert_eq!(error.message(), "key 'key2' already exists");

    http_query_put(&mut query, &s("key2"), &s("value2a"));
    assert_eq!(
        http_query_render(&query, false).unwrap().log_text(),
        "key2=value2a"
    );

    http_query_add(&mut query, &s("key1"), &s("value 1?")).unwrap();
    assert_eq!(
        strlst_z(&http_query_list(&query)).log_text(),
        "key1\nkey2\n"
    );
    assert_eq!(
        http_query_render(&query, false).unwrap().log_text(),
        "key1=value%201%3F&key2=value2a"
    );
    assert_eq!(
        http_query_render(&query, true).unwrap().log_text(),
        "key1=value%201%3F&key2=<redacted>"
    );

    assert_eq!(
        http_query_get(&query, &s("key1")).unwrap().log_text(),
        "value 1?"
    );
    assert_eq!(
        http_query_get(&query, &s("key2")).unwrap().log_text(),
        "value2a"
    );
    assert!(http_query_get(&query, &s("bogus")).is_none());

    assert_eq!(format!("{query}"), "{key2: <redacted>, key1: 'value 1?'}");
    // The redacted value is never stringified.
    assert!(!format!("{query}").contains("value2a"));

    let mut redact_key1 = StringList::new();
    redact_key1.add_z(b"key1");
    let dup = http_query_dup(Some(&query), Some(&redact_key1)).unwrap();
    assert_eq!(format!("{dup}"), "{key2: 'value2a', key1: <redacted>}");

    let error = http_query_new_str(&s("a=b&c")).unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(error.message(), "invalid key/value 'c' in query 'a=b&c'");

    let query2 = http_query_new_str(&s("?a%2F=%2Bb&c=d%3D")).unwrap();
    assert_eq!(format!("{query2}"), "{a/: '+b', c: 'd='}");

    // Merge.
    let mut merged = http_query_dup(Some(&query), None).unwrap();
    http_query_merge(&mut merged, &query2).unwrap();
    assert_eq!(
        http_query_render(&merged, false).unwrap().log_text(),
        "a%2F=%2Bb&c=d%3D&key1=value%201%3F&key2=value2a"
    );
}

#[test]
fn url_vectors() {
    let error = http_url_new_parse(
        &s("ftp://bogus"),
        HttpProtocolType::Any,
        HttpProtocolType::Any,
    )
    .unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(error.message(), "invalid URL 'ftp://bogus'");

    let url = http_url_new_parse(
        &s("http://test"),
        HttpProtocolType::Http,
        HttpProtocolType::Any,
    )
    .unwrap();
    assert_eq!(http_url(&url).log_text(), "http://test");
    assert_eq!(http_url_host(&url).log_text(), "test");
    assert_eq!(http_url_path(&url).log_text(), "/");
    assert_eq!(http_url_port(&url), 80);
    assert_eq!(http_url_protocol_type(&url), HttpProtocolType::Http);
    assert_eq!(format!("{url}"), "{http://test:80/}");

    let url = http_url_new_parse(
        &s("gcs:4443"),
        HttpProtocolType::Https,
        HttpProtocolType::Any,
    )
    .unwrap();
    assert_eq!(http_url_port(&url), 4443);
    assert_eq!(http_url_protocol_type(&url), HttpProtocolType::Https);
    assert_eq!(format!("{url}"), "{https://gcs:4443/}");

    let error = http_url_new_parse(
        &s("http://test"),
        HttpProtocolType::Https,
        HttpProtocolType::Any,
    )
    .unwrap_err();
    assert_eq!(
        error.message(),
        "expected protocol 'https' in URL 'http://test'"
    );

    let url = http_url_new_parse(
        &s("https://test.com:445/path"),
        HttpProtocolType::Any,
        HttpProtocolType::Any,
    )
    .unwrap();
    assert_eq!(http_url_host(&url).log_text(), "test.com");
    assert_eq!(http_url_path(&url).log_text(), "/path");
    assert_eq!(http_url_port(&url), 445);
    assert_eq!(format!("{url}"), "{https://test.com:445/path}");

    let url = http_url_new_parse(
        &s("test.com"),
        HttpProtocolType::Https,
        HttpProtocolType::Any,
    )
    .unwrap();
    assert_eq!(http_url_port(&url), 443);
    assert_eq!(format!("{url}"), "{https://test.com:443/}");

    // Detected protocol wins over the default.
    let url = http_url_new_parse(
        &s("http://test.com"),
        HttpProtocolType::Any,
        HttpProtocolType::Https,
    )
    .unwrap();
    assert_eq!(http_url_protocol_type(&url), HttpProtocolType::Http);
    assert_eq!(http_url_port(&url), 80);

    let url = http_url_new_parse(
        &s("https://test.com"),
        HttpProtocolType::Any,
        HttpProtocolType::Http,
    )
    .unwrap();
    assert_eq!(http_url_protocol_type(&url), HttpProtocolType::Https);
    assert_eq!(http_url_port(&url), 443);

    // No protocol uses the default.
    let url = http_url_new_parse(
        &s("test.com:4443"),
        HttpProtocolType::Any,
        HttpProtocolType::Https,
    )
    .unwrap();
    assert_eq!(http_url_protocol_type(&url), HttpProtocolType::Https);
    assert_eq!(http_url_port(&url), 4443);

    let url = http_url_new_parse(
        &s("test.com"),
        HttpProtocolType::Any,
        HttpProtocolType::Http,
    )
    .unwrap();
    assert_eq!(http_url_protocol_type(&url), HttpProtocolType::Http);
    assert_eq!(http_url_port(&url), 80);

    // IPv6.
    let url = http_url_new_parse(
        &s("http://[2001:db8::ff00:42:8329]:81"),
        HttpProtocolType::Http,
        HttpProtocolType::Any,
    )
    .unwrap();
    assert_eq!(http_url_host(&url).log_text(), "2001:db8::ff00:42:8329");
    assert_eq!(http_url_port(&url), 81);
    assert_eq!(format!("{url}"), "{http://[2001:db8::ff00:42:8329]:81/}");

    let url = http_url_new_parse(
        &s("http://[2001:db8::ff00:42:8329]/url"),
        HttpProtocolType::Http,
        HttpProtocolType::Any,
    )
    .unwrap();
    assert_eq!(http_url_path(&url).log_text(), "/url");
    assert_eq!(http_url_port(&url), 80);
    assert_eq!(format!("{url}"), "{http://[2001:db8::ff00:42:8329]:80/url}");
}

#[test]
fn request_rendering_vector() {
    let mut query = http_query_new(None, None);
    http_query_add(&mut query, &s("name"), &s("/path/A Z.txt")).unwrap();
    http_query_add(&mut query, &s("type"), &s("test")).unwrap();

    let mut header = http_header_new(None);
    http_header_add(&mut header, &s("host"), &s("myhost.com"));

    let rendered = http_request_fmt(&s("GET"), &s("/"), Some(&query), &header, true, false);
    assert_eq!(
        rendered.log_text(),
        "GET /?name=%2Fpath%2FA%20Z.txt&type=test HTTP/1.1\r\n\
         user-agent:pgBackRest/2.61.0dev\r\n\
         host:myhost.com\r\n\r\n"
    );
}

#[test]
fn multipart_request_vector() {
    let mut request_multi = http_request_multi_new();

    http_request_multi_add(
        &mut request_multi,
        &s("0"),
        &s(HTTP_VERB_GET),
        &s("/"),
        None,
        Some(&http_header_new(None)),
        None,
    )
    .unwrap();

    let mut part_header = http_header_new(None);
    http_header_add(&mut part_header, &s("content-length"), &s("3"));
    http_request_multi_add(
        &mut request_multi,
        &s("1"),
        &s(HTTP_VERB_POST),
        &s("/ack"),
        None,
        Some(&part_header),
        Some(&Buffer::from_bytes(b"QKX4EYg4")),
    )
    .unwrap();

    let mut header = http_header_new(None);
    http_header_add(&mut header, &s("hdr1"), &s("1"));
    http_request_multi_header_add(&request_multi, &mut header);

    assert_eq!(
        http_header_get(&header, &s("content-type"))
            .unwrap()
            .log_text(),
        "multipart/mixed; boundary=QKX4EYg4LARJ"
    );

    let content = http_request_multi_content(&mut request_multi);
    assert_eq!(
        content.to_string_lossy(),
        "--QKX4EYg4LARJ\r\n\
         Content-Type: application/http\r\n\
         Content-Transfer-Encoding: binary\r\n\
         Content-ID: 0\r\n\r\n\
         GET / HTTP/1.1\r\n\r\n\
         \r\n--QKX4EYg4LARJ\r\n\
         Content-Type: application/http\r\n\
         Content-Transfer-Encoding: binary\r\n\
         Content-ID: 1\r\n\r\n\
         POST /ack HTTP/1.1\r\n\
         content-length: 3\r\n\r\n\
         QKX4EYg4\r\n\
         --QKX4EYg4LARJ--\r\n"
    );

    // A boundary that cannot be made unique is an assert error.
    let mut failing = http_request_multi_new();
    let mut header = http_header_new(None);
    http_header_add(
        &mut header,
        &s("content-length"),
        &s(&format!(
            "{}{}",
            crate_io::http::request::HTTP_MULTIPART_BOUNDARY_INIT,
            crate_io::http::request::HTTP_MULTIPART_BOUNDARY_EXTRA
        )),
    );
    let error = http_request_multi_add(
        &mut failing,
        &s("0"),
        &s("GET"),
        &s("/"),
        None,
        Some(&header),
        None,
    )
    .unwrap_err();
    assert_eq!(error.error_type(), error_type(ASSERT));
    assert_eq!(error.message(), "unable to construct unique boundary");
}

#[test]
fn response_with_content_length() {
    let mut response = exchange(
        b"HTTP/1.1 200 OK\r\nkey1:0\r\n key2 : value2\r\nConnection:ack\r\ncontent-length:5\r\n\r\nhello".to_vec(),
        5000,
    )
    .unwrap();

    assert_eq!(http_response_code(&response), 200);
    assert!(response.http_response_code_ok());
    assert_eq!(http_response_reason(&response).log_text(), "OK");
    assert_eq!(
        format!("{}", http_response_header(&response)),
        "{key1: '0', key2: 'value2', connection: 'ack', content-length: '5'}"
    );
    assert_eq!(
        http_response_content(&mut response)
            .unwrap()
            .to_string_lossy(),
        "hello"
    );
}

#[test]
fn response_chunked() {
    let mut response = exchange(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding:chunked\r\n\r\n20\r\n01234567890123456789012345678901\r\n10\r\n0123456789012345\r\n0\r\n\r\n".to_vec(),
        5000,
    )
    .unwrap();

    assert_eq!(
        format!("{}", http_response_header(&response)),
        "{transfer-encoding: 'chunked'}"
    );
    assert_eq!(
        http_response_content(&mut response)
            .unwrap()
            .to_string_lossy(),
        "012345678901234567890123456789010123456789012345"
    );
}

#[test]
fn response_malformed_status_variants() {
    // No CR at end of status.
    let error = exchange(b"HTTP/1.0 200 OK\n".to_vec(), 0).unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(
        error.message(),
        "HTTP response status 'HTTP/1.0 200 OK' should be CR-terminated"
    );

    // Status too short.
    let error = exchange(b"HTTP/1.0 200\r\n".to_vec(), 0).unwrap_err();
    assert_eq!(
        error.message(),
        "HTTP response 'HTTP/1.0 200' has invalid length"
    );

    // Invalid HTTP version.
    let error = exchange(b"HTTP/1 200 OK\r\n".to_vec(), 0).unwrap_err();
    assert_eq!(
        error.message(),
        "HTTP version of response 'HTTP/1 200 OK' must be HTTP/1.1 or HTTP/1.0"
    );

    // No space after the status code.
    let error = exchange(b"HTTP/1.1 200OK\r\n".to_vec(), 0).unwrap_err();
    assert_eq!(
        error.message(),
        "response status '200OK' must have a space after the status code"
    );

    // Missing colon in a header.
    let error = exchange(b"HTTP/1.1 200 OK\r\nheader-value\r\n".to_vec(), 0).unwrap_err();
    assert_eq!(error.message(), "header 'header-value' missing colon");

    // Invalid transfer encoding.
    let error = exchange(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding:bogus\r\n".to_vec(),
        0,
    )
    .unwrap_err();
    assert_eq!(
        error.message(),
        "only 'chunked' is supported for 'transfer-encoding' header"
    );

    // Transfer encoding and content length both set.
    let error = exchange(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding:chunked\r\ncontent-length:777\r\n\r\n".to_vec(),
        0,
    )
    .unwrap_err();
    assert_eq!(
        error.message(),
        "'transfer-encoding' and 'content-length' headers are both set"
    );
}

#[test]
fn response_5xx_is_service_error() {
    let error = exchange(b"HTTP/1.1 503 Slow Down\r\n\r\n".to_vec(), 0).unwrap_err();
    assert_eq!(error.error_type(), error_type(SERVICE));
    assert_eq!(error.message(), "[503] Slow Down");
}

#[test]
fn response_truncated_body_is_transport_error() {
    // content-length says 32, the server sends 31 and closes.
    let error = exchange(
        b"HTTP/1.1 200 OK\r\ncontent-length:32\r\n\r\n0123456789012345678901234567890".to_vec(),
        0,
    )
    .unwrap_err();

    // A dropped connection mid-body is a transport (file-read) error, not a silent short read.
    assert_eq!(error.error_type(), error_type(FILE_READ));
    assert_eq!(error.message(), "unexpected EOF reading HTTP content");
}

#[test]
fn request_error_message_with_redaction() {
    let mut redact = StringList::new();
    redact.add_z(b"hdr2");

    let (port, handle) = spawn_server(
        b"HTTP/1.1 403 \r\nconnection:close\r\ncontent-type:application/json\r\n\r\nCONTENT"
            .to_vec(),
    );
    let client = http_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        5000,
    );

    let mut query = http_query_new(None, None);
    http_query_add(&mut query, &s("a"), &s("b")).unwrap();

    let mut header = http_header_new(Some(&redact));
    http_header_add(&mut header, &s("hdr1"), &s("1"));
    http_header_add(&mut header, &s("hdr2"), &s("2"));

    let mut request = http_request_new(
        &client,
        &s("GET"),
        &s("/"),
        Some(&query),
        Some(&header),
        None,
    )
    .unwrap();
    let mut response = http_request_response(&mut request, true).unwrap();
    let _ = handle.join();

    assert_eq!(http_response_code(&response), 403);
    assert_eq!(http_response_reason(&response).log_text(), "");
    assert_eq!(
        http_response_content(&mut response)
            .unwrap()
            .to_string_lossy(),
        "CONTENT"
    );

    let error = http_request_error(&request, &mut response);
    assert_eq!(error.error_type(), error_type(PROTOCOL));
    assert_eq!(
        error.message(),
        "HTTP request failed with 403:\n\
         *** Path/Query ***:\n\
         GET /?a=b\n\
         *** Request Headers ***:\n\
         hdr1: 1\n\
         hdr2: <redacted>\n\
         *** Response Headers ***:\n\
         connection: close\n\
         content-type: application/json\n\
         *** Response Content ***:\n\
         CONTENT"
    );
}

#[test]
fn client_reuses_a_session() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();

    // Accept exactly one connection and serve two request/response cycles on it. If the client did
    // not reuse the session the second request would have to open a new connection and fail.
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");

        for _ in 0..2 {
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            while !data.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).expect("read");
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..read]);
            }

            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length:2\r\n\r\nOK")
                .expect("write");
            stream.flush().expect("flush");
        }
    });

    let client: std::rc::Rc<std::cell::RefCell<HttpClient>> = http_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        5000,
    );

    let mut request = http_request_new(&client, &s("GET"), &s("/"), None, None, None).unwrap();
    let mut response = http_request_response(&mut request, true).unwrap();
    assert_eq!(
        http_response_content(&mut response)
            .unwrap()
            .to_string_lossy(),
        "OK"
    );
    drop(response);

    let mut request = http_request_new(&client, &s("GET"), &s("/"), None, None, None).unwrap();
    let mut response = http_request_response(&mut request, true).unwrap();
    assert_eq!(
        http_response_content(&mut response)
            .unwrap()
            .to_string_lossy(),
        "OK"
    );
    drop(response);

    let _ = handle.join();
}

/// Two requests through one client must reuse a single connection. The server accepts and counts
/// connections: if the second request opened a new one, the count would be 2.
#[test]
fn client_keep_alive_reuses_one_connection() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));

    let accepted_server = Arc::clone(&accepted);
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        accepted_server.fetch_add(1, Ordering::SeqCst);

        // Serve two request/response cycles on this one connection.
        for _ in 0..2 {
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            while !data.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).expect("server read");
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..read]);
            }

            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length:2\r\n\r\nOK")
                .expect("server write");
            stream.flush().expect("server flush");
        }

        // The client is done; any further connection is a reuse failure. Poll without blocking so
        // the test cannot hang waiting for a connection that must never arrive.
        listener.set_nonblocking(true).expect("nonblocking");
        if listener.accept().is_ok() {
            accepted_server.fetch_add(1, Ordering::SeqCst);
        }
    });

    let client = http_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        5000,
    );

    for _ in 0..2 {
        let mut request = http_request_new(&client, &s("GET"), &s("/"), None, None, None).unwrap();
        let mut response = http_request_response(&mut request, true).unwrap();
        assert_eq!(
            http_response_content(&mut response)
                .unwrap()
                .to_string_lossy(),
            "OK"
        );
    }

    let _ = handle.join();
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn response_streams_body_through_io_read() {
    // content_cache=false so the body is not read until the caller streams it.
    let mut response = exchange_with(
        b"HTTP/1.1 200 OK\r\ncontent-length:11\r\n\r\nhello world".to_vec(),
        5000,
        false,
    )
    .unwrap();

    let mut buffer = Buffer::new(64);
    response.http_response_io_read().read(&mut buffer).unwrap();
    assert_eq!(buffer.to_string_lossy(), "hello world");
    assert!(response.http_response_io_read().eof());
}

#[test]
fn multipart_response_vector() {
    let content = Buffer::from_bytes(
        b"PREAMBLE JUNK\r\n\
          --XXX\r\n\
          content-type:application/http\r\n\
          content-id:0\r\n\r\n\
          HTTP/1.1 200 OK\r\n\
          \r\n--XXX\r\n\
          content-type:application/http\r\n\
          content-id:1\r\n\
          \r\n\
          HTTP/1.1 200 OK\r\n\
          content-length:3\r\n\
          \r\n\
          123\
          \r\n--XXX\n\
          EPILOGUE JUNK",
    );

    let mut multi =
        http_response_multi_new(&content, Some(&s("multipart/mixed; boundary=\"XXX\""))).unwrap();

    let mut part = http_response_multi_next(&mut multi).unwrap().unwrap();
    assert_eq!(http_response_code(&part), 200);
    assert_eq!(
        http_response_content(&mut part).unwrap().to_string_lossy(),
        ""
    );

    let mut part = http_response_multi_next(&mut multi).unwrap().unwrap();
    assert_eq!(
        http_response_content(&mut part).unwrap().to_string_lossy(),
        "123"
    );

    assert!(http_response_multi_next(&mut multi).unwrap().is_none());
    assert!(http_response_multi_next(&mut multi).unwrap().is_none());

    // A missing boundary is a format error.
    let error = http_response_multi_new(
        &Buffer::from_bytes(b"--YYY"),
        Some(&s("multipart/mixed; boundary=\"XXX\"")),
    )
    .unwrap_err();
    assert_eq!(error.error_type(), error_type(FORMAT));
    assert_eq!(error.message(), "multipart boundary 'XXX' not found");

    let error = http_response_multi_new(&Buffer::from_bytes(b""), None).unwrap_err();
    assert_eq!(error.message(), "expected multipart content type");
}

/// A request header and a query value marked sensitive both render as `<redacted>` in the
/// `http_request_error` body, and neither secret appears anywhere in the message.
#[test]
fn request_error_redacts_query_and_header_values() {
    let mut header_redact = StringList::new();
    header_redact.add_z(b"authorization");
    let mut query_redact = StringList::new();
    query_redact.add_z(b"token");

    let (port, handle) = spawn_server(
        b"HTTP/1.1 403 \r\nconnection:close\r\ncontent-type:application/json\r\n\r\nCONTENT"
            .to_vec(),
    );
    let client = http_client_new(
        Box::new(sck_client_new("127.0.0.1", u32::from(port), 5000, 5000)),
        5000,
    );

    let mut query = http_query_new(None, Some(&query_redact));
    http_query_add(&mut query, &s("token"), &s("query-secret")).unwrap();
    http_query_add(&mut query, &s("public"), &s("visible")).unwrap();

    let mut header = http_header_new(Some(&header_redact));
    http_header_add(&mut header, &s("authorization"), &s("header-secret"));
    http_header_add(&mut header, &s("public"), &s("visible"));

    let mut request = http_request_new(
        &client,
        &s("GET"),
        &s("/path"),
        Some(&query),
        Some(&header),
        None,
    )
    .unwrap();
    let mut response = http_request_response(&mut request, true).unwrap();
    let _ = handle.join();

    let error = http_request_error(&request, &mut response);
    assert_eq!(error.error_type(), error_type(PROTOCOL));
    assert_eq!(
        error.message(),
        "HTTP request failed with 403:\n\
         *** Path/Query ***:\n\
         GET /path?public=visible&token=<redacted>\n\
         *** Request Headers ***:\n\
         authorization: <redacted>\n\
         public: visible\n\
         *** Response Headers ***:\n\
         connection: close\n\
         content-type: application/json\n\
         *** Response Content ***:\n\
         CONTENT"
    );
    assert!(!error.message().contains("query-secret"));
    assert!(!error.message().contains("header-secret"));
}
