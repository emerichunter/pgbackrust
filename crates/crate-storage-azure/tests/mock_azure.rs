//! Azure driver tests against a local mock server, plus the oracle differential.
//!
//! Everything here is offline and deterministic: the mock is a plain `TcpListener` in the test
//! process that parses one request per connection and replies from a scripted queue. The mock
//! recomputes every `SharedKey` signature from the captured bytes and the shared key, so a wrongly
//! signed request cannot pass.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate_io::http::client::http_client_new;
use crate_io::http::url::HttpProtocolType;
use crate_io::socket::client::sck_client_new;
use crate_storage::storage::{InfoLevel, Storage};
use crate_storage_azure::storage::{
    AzureKeyType, AzureNewParam, AzureUriStyle, StorageAzure, storage_azure_new,
};

const ACCOUNT: &str = "account";
const CONTAINER: &str = "container";
const KEY_B64: &str = "YXpLZXk=";
const KEY_RAW: &[u8] = b"azKey";

// ─── Mock server ──────────────────────────────────────────────────────────

/// A mock server: accepts connections until stopped, records each request and replies with the next
/// scripted response (cycling the last one so retries always get an answer).
struct MockServer {
    port: u16,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("addr").port();

        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let requests_thread = Arc::clone(&requests);
        let stop_thread = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut served = 0usize;
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                            .ok();
                        let request = read_request(&mut stream);
                        requests_thread.lock().unwrap().push(request);

                        let response = if served < responses.len() {
                            responses[served].clone()
                        } else {
                            responses.last().cloned().unwrap_or_default()
                        };
                        served += 1;

                        let _ = stream.write_all(&response);
                        let _ = stream.flush();
                    }
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        MockServer {
            port,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn attempts(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn request(&self, index: usize) -> Vec<u8> {
        self.requests.lock().unwrap()[index].clone()
    }

    fn request_text(&self, index: usize) -> String {
        String::from_utf8_lossy(&self.request(index)).into_owned()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Read one HTTP request (headers plus content-length body) from a stream.
fn read_request<S: Read>(stream: &mut S) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];

    loop {
        if data.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return data,
            Ok(read) => data.extend_from_slice(&buf[..read]),
        }
    }

    let header_end = data
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let header_text = String::from_utf8_lossy(&data[..header_end]).to_lowercase();
    let content_length = header_text
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);

    while data.len() < header_end + content_length {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(read) => data.extend_from_slice(&buf[..read]),
        }
    }

    data
}

/// A response with a content-length body.
fn response(code: u32, reason: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut text = format!("HTTP/1.1 {code} {reason}\r\n");
    let mut has_length = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_length = true;
        }
        text.push_str(&format!("{name}:{value}\r\n"));
    }
    if !has_length {
        text.push_str(&format!("content-length:{}\r\n", body.len()));
    }
    text.push_str(&format!("\r\n{body}"));
    text.into_bytes()
}

/// A 200 response with an XML body.
fn xml_200(body: &str) -> Vec<u8> {
    response(200, "OK", &[], body)
}

/// Build a driver pointed at the mock with the shared key, path style.
fn driver(port: u16) -> StorageAzure {
    storage_azure_new(AzureNewParam {
        path: "/".to_string(),
        write: true,
        container: CONTAINER.to_string(),
        account: ACCOUNT.to_string(),
        key_type: AzureKeyType::Shared,
        key: Some(KEY_B64.to_string()),
        block_size: 16,
        tag: Vec::new(),
        endpoint: "127.0.0.1".to_string(),
        uri_style: AzureUriStyle::Path,
        port: u32::from(port),
        timeout_ms: 1000,
        protocol_type: HttpProtocolType::Http,
        verify_peer: false,
        ca_file: None,
        ca_path: None,
        prefetch: 0,
        read_over: 0,
    })
    .expect("build driver")
}

/// Build a driver pointed at the mock with a SAS token.
fn sas_driver(port: u16, sas: &str) -> StorageAzure {
    storage_azure_new(AzureNewParam {
        path: "/".to_string(),
        write: true,
        container: CONTAINER.to_string(),
        account: ACCOUNT.to_string(),
        key_type: AzureKeyType::Sas,
        key: Some(sas.to_string()),
        block_size: 16,
        tag: Vec::new(),
        endpoint: "127.0.0.1".to_string(),
        uri_style: AzureUriStyle::Path,
        port: u32::from(port),
        timeout_ms: 1000,
        protocol_type: HttpProtocolType::Http,
        verify_peer: false,
        ca_file: None,
        ca_path: None,
        prefetch: 0,
        read_over: 0,
    })
    .expect("build sas driver")
}

// ─── Signature verification ───────────────────────────────────────────────

/// Percent-decode a query component (the example forms the driver emits are all ASCII).
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' && idx + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[idx + 1..idx + 3]).unwrap_or("00");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'?'));
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Recompute the `SharedKey` authorization from a captured request's own canonical request, date,
/// account and key, so normalising the signature for the oracle comparison cannot hide a bug.
fn recompute_authorization(request: &[u8]) -> String {
    let text = std::str::from_utf8(request).expect("request is ASCII");
    let (head, _) = text.split_once("\r\n\r\n").expect("header terminator");
    let mut lines = head.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut parts = request_line.split(' ');
    let method = parts.next().expect("method");
    let target = parts.next().expect("target");
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').expect("header line");
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    let get = |name: &str| -> Option<String> {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };

    // Canonical headers: x-ms-* in sorted order (already the rendered order).
    let mut header_canonical = String::new();
    let mut sorted: Vec<&(String, String)> = headers
        .iter()
        .filter(|(name, _)| name.starts_with("x-ms-"))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, value) in sorted {
        header_canonical.push_str(&format!("{name}:{value}\n"));
    }

    // Canonical query: decoded key/value pairs in the rendered (sorted) order.
    let mut query_canonical = String::new();
    if !query.is_empty() {
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            query_canonical.push_str(&format!(
                "\n{}:{}",
                percent_decode(key),
                percent_decode(value)
            ));
        }
    }

    let content_length = get("content-length").unwrap_or_default();
    let content_length_part = if content_length == "0" {
        ""
    } else {
        &content_length
    };

    let string_to_sign = format!(
        "{method}\n\
         \n\
         \n\
         {content_length_part}\n\
         {md5}\n\
         {ct}\n\
         {date}\n\
         \n\
         \n\
         \n\
         \n\
         {range}\n\
         {header_canonical}/{ACCOUNT}{path}{query_canonical}",
        md5 = get("content-md5").unwrap_or_default(),
        ct = get("content-type").unwrap_or_default(),
        date = get("date").unwrap_or_default(),
        range = get("range").unwrap_or_default(),
    );

    let signature = crate_storage_azure::common::base64_encode(
        &crate_storage_azure::common::hmac_sha256(KEY_RAW, string_to_sign.as_bytes()).unwrap(),
    );

    format!("SharedKey {ACCOUNT}:{signature}")
}

/// Assert the captured request carries a valid `SharedKey` authorization.
fn assert_signature_recomputes(request: &[u8]) {
    let text = String::from_utf8_lossy(request);
    let authorization = text
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .starts_with("authorization:")
                .then(|| line.to_string())
        })
        .expect("authorization header");
    let value = authorization
        .split_once(':')
        .map(|(_, value)| value.trim())
        .expect("authorization value");
    assert_eq!(
        value,
        recompute_authorization(request),
        "recomputed SharedKey authorization mismatch"
    );
}

/// Recompute the `SharedKey` authorization of a multipart sub-request, whose headers are rendered
/// with a space after the colon (`httpRequestFmt(..., headerSpace = true)`).
fn assert_sub_request_recomputes(batch: &str, request_line: &str) {
    let start = batch.find(request_line).expect("sub-request request line");
    let block = &batch[start..];
    let end = block.find("\r\n\r\n").expect("sub-request terminator") + 4;
    assert_signature_recomputes(&block.as_bytes()[..end]);
}

/// Normalise the variable fields of a rendered request so it can be compared to the oracle: the
/// `date` value and the `SharedKey` signature.
fn normalize(request: &[u8]) -> String {
    let text = String::from_utf8_lossy(request).into_owned();
    let mut result = String::new();
    for (idx, line) in text.split('\n').enumerate() {
        if idx != 0 {
            result.push('\n');
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("date:") {
            result.push_str("date:???, ?? ??? ???? ??:??:?? GMT\r");
        } else if lower.starts_with("authorization:sharedkey account:") {
            result.push_str(&format!(
                "authorization:SharedKey account:{}",
                "?".repeat(44)
            ));
        } else {
            result.push_str(line);
        }
    }
    result
}

fn assert_request_matches(oracle: &[u8], ours: &[u8]) {
    assert_eq!(normalize(oracle), normalize(ours));
    assert_signature_recomputes(ours);
}

// ─── Requests and error bodies ────────────────────────────────────────────

fn list_body(next_marker: &str, blobs: &[&str], prefixes: &[&str]) -> String {
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <EnumerationResults ServiceEndpoint=\"https://account.blob.core.windows.net/\"><Blobs>",
    );
    for prefix in prefixes {
        body.push_str(&format!("<BlobPrefix><Name>{prefix}</Name></BlobPrefix>"));
    }
    for blob in blobs {
        body.push_str(&format!(
            "<Blob><Name>{blob}</Name><Properties><Content-Length>3</Content-Length>\
             <Last-Modified>Mon, 12 Oct 2009 17:50:30 GMT</Last-Modified></Properties></Blob>"
        ));
    }
    body.push_str(&format!(
        "</Blobs><NextMarker>{next_marker}</NextMarker></EnumerationResults>"
    ));
    body
}

#[test]
fn list_request_and_paging_signature() {
    let page1 = list_body("marker1", &["a"], &[]);
    let page2 = list_body("", &["b"], &[]);
    let server = MockServer::start(vec![xml_200(&page1), xml_200(&page2)]);

    let driver = driver(server.port);
    let list = driver.list("/", InfoLevel::Basic, None, 0).unwrap();
    let names: Vec<&str> = list
        .iter()
        .map(|info| info.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, vec!["a", "b"]);
    assert_eq!(server.attempts(), 2);

    let first = server.request_text(0);
    assert!(
        first.starts_with(
            "GET /account/container?comp=list&delimiter=%2F&restype=container HTTP/1.1\r\n"
        ),
        "first: {first}"
    );
    assert_signature_recomputes(&server.request(0));

    let second = server.request_text(1);
    assert!(
        second.starts_with(
            "GET /account/container?comp=list&delimiter=%2F&marker=marker1&restype=container HTTP/1.1\r\n"
        ),
        "second: {second}"
    );
    assert_signature_recomputes(&server.request(1));
}

#[test]
fn get_range_and_missing_file() {
    // 404 with a range request is returned as "missing" rather than an error.
    let server = MockServer::start(vec![response(404, "Not Found", &[], "")]);
    let driver = driver(server.port);
    let mut read = driver.new_read("/file.txt", 20, None, None);
    read.open().unwrap();
    assert!(!read.open_async().unwrap());
    let request = server.request_text(0);
    assert!(
        request.starts_with("GET /account/container/file.txt HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("range:bytes=20-\r\n"),
        "request: {request}"
    );
    assert_signature_recomputes(&server.request(0));
}

#[test]
fn error_body_is_included_in_message() {
    let body = "<Error><Code>BlobNotFound</Code><Message>The specified blob does not exist.</Message></Error>";
    let server = MockServer::start(vec![response(403, "Forbidden", &[], body)]);
    let driver = driver(server.port);

    let error = Storage::open_read(&driver, "/missing.txt", 0, None).unwrap_err();
    assert_eq!(error.name(), "protocol");
    assert!(
        error
            .message()
            .contains("HTTP request failed with 403 (Forbidden)"),
        "message: {}",
        error.message()
    );
    assert!(
        error.message().contains("<Code>BlobNotFound</Code>"),
        "message: {}",
        error.message()
    );
}

#[test]
fn retryable_code_is_retried() {
    let body = list_body("", &["a"], &[]);
    let server = MockServer::start(vec![
        response(503, "Service Unavailable", &[], ""),
        xml_200(&body),
    ]);
    let driver = driver(server.port);
    driver.list("/", InfoLevel::Exists, None, 0).unwrap();
    assert_eq!(server.attempts(), 2, "the 503 must be retried once");
}

// ─── Uploads ──────────────────────────────────────────────────────────────

#[test]
fn single_block_put_carries_blob_type() {
    let server = MockServer::start(vec![response(201, "Created", &[], "")]);
    let driver = driver(server.port);
    Storage::write_file(
        &driver,
        "/file.txt",
        b"ABCD",
        &crate_storage::storage::write_options_default(),
    )
    .unwrap();

    let request = server.request_text(0);
    assert!(
        request.starts_with("PUT /account/container/file.txt HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("x-ms-blob-type:BlockBlob\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("content-md5:ywjKSnu1+Wg8GRM6hIcspw==\r\n"),
        "request: {request}"
    );
    assert_signature_recomputes(&server.request(0));
}

#[test]
fn multi_block_put_and_blocklist() {
    let server = MockServer::start(vec![
        response(201, "Created", &[], ""),
        response(201, "Created", &[], ""),
        response(201, "Created", &[], ""),
    ]);
    let mut driver = driver(server.port);
    driver.set_block_size(16);
    driver.set_file_id(0x1234_5678_90AB_CDEF);

    // 20 bytes -> two blocks of 16/4 plus a final blocklist.
    Storage::write_file(
        &driver,
        "/file.txt",
        &[b'a'; 20],
        &crate_storage::storage::write_options_default(),
    )
    .unwrap();
    assert_eq!(server.attempts(), 3);

    let block0 = server.request_text(0);
    assert!(
        block0.starts_with(
            "PUT /account/container/file.txt?blockid=1234567890ABCDEFx0000000&comp=block HTTP/1.1\r\n"
        ),
        "block0: {block0}"
    );
    assert_signature_recomputes(&server.request(0));

    let block1 = server.request_text(1);
    assert!(
        block1.starts_with(
            "PUT /account/container/file.txt?blockid=1234567890ABCDEFx0000001&comp=block HTTP/1.1\r\n"
        ),
        "block1: {block1}"
    );

    let blocklist = server.request_text(2);
    assert!(
        blocklist.starts_with("PUT /account/container/file.txt?comp=blocklist HTTP/1.1\r\n"),
        "blocklist: {blocklist}"
    );
    assert!(
        blocklist.contains(
            "<BlockList><Uncommitted>1234567890ABCDEFx0000000</Uncommitted>\
             <Uncommitted>1234567890ABCDEFx0000001</Uncommitted></BlockList>"
        ),
        "blocklist: {blocklist}"
    );
    assert_signature_recomputes(&server.request(2));
}

// ─── Batched delete ───────────────────────────────────────────────────────

#[test]
fn batch_delete_sub_requests_and_retry() {
    // One batch of three files; the middle part fails with 300 and is retried individually.
    let batch_body = "\r\n--QKX4EYg4\r\n\
        content-type:application/http\r\n\
        content-id:0\r\n\
        \r\n\
        HTTP/1.1 404 Missing\r\n\r\n\
        \r\n--QKX4EYg4\r\n\
        content-type:application/http\r\n\
        content-id:1\r\n\
        \r\n\
        HTTP/1.1 200 OK\r\n\r\n\
        \r\n--QKX4EYg4\r\n\
        content-type:application/http\r\n\
        content-id:2\r\n\
        \r\n\
        HTTP/1.1 300 Error\r\n\r\n\
        \r\n--QKX4EYg4--\r\n";

    let list = list_body(
        "",
        &["test1.txt", "path1/xxx.zzz", "path2/file2"],
        &["not-deleted/"],
    );
    let server = MockServer::start(vec![
        xml_200(&list),
        response(
            200,
            "OK",
            &[("content-type", "multipart/mixed; boundary=QKX4EYg4")],
            batch_body,
        ),
        response(202, "Accepted", &[], ""),
    ]);

    let driver = driver(server.port);
    driver.path_remove("/", true).unwrap();
    assert_eq!(server.attempts(), 3);

    let list_request = server.request_text(0);
    assert!(
        list_request.starts_with("GET /account/container?comp=list&restype=container HTTP/1.1\r\n"),
        "list: {list_request}"
    );

    let batch = server.request_text(1);
    assert!(
        batch.starts_with("POST /account/container?comp=batch&restype=container HTTP/1.1\r\n"),
        "batch: {batch}"
    );

    // The three sub-requests, each with its own signed request and no x-ms-version of its own.
    let (_, body) = batch.split_once("\r\n\r\n").expect("batch body");
    assert!(
        body.contains("DELETE /account/container/test1.txt HTTP/1.1\r\n"),
        "batch: {batch}"
    );
    assert!(
        body.contains("DELETE /account/container/path1/xxx.zzz HTTP/1.1\r\n"),
        "batch: {batch}"
    );
    assert!(
        body.contains("DELETE /account/container/path2/file2 HTTP/1.1\r\n"),
        "batch: {batch}"
    );
    assert!(
        !body.contains("x-ms-version"),
        "sub-requests must not carry x-ms-version: {batch}"
    );
    // Each sub-request still carries its own authorization signature.
    assert_eq!(body.matches("authorization: SharedKey account:").count(), 3);
    // Each sub-request signature is over a different header set (no host, no x-ms-version), so
    // recompute it from the sub-request bytes alone.
    for path in ["test1.txt", "path1/xxx.zzz", "path2/file2"] {
        assert_sub_request_recomputes(
            &batch,
            &format!("DELETE /account/container/{path} HTTP/1.1"),
        );
    }
    // The envelope itself is signed and recomputes.
    assert_signature_recomputes(&server.request(1));

    // The failing part is retried individually, in request order.
    let retry = server.request_text(2);
    assert!(
        retry.starts_with("DELETE /account/container/path2/file2 HTTP/1.1\r\n"),
        "retry: {retry}"
    );
    assert_signature_recomputes(&server.request(2));
}

#[test]
fn batch_delete_splits_on_delete_max() {
    // A batch of two 200 parts, then a second batch with one 200 part.
    let full = |parts: usize| {
        let mut body = String::new();
        for idx in 0..parts {
            body.push_str(&format!(
                "\r\n--QKX4EYg4\r\ncontent-type:application/http\r\ncontent-id:{idx}\r\n\r\n\
                 HTTP/1.1 200 OK\r\n\r\n"
            ));
        }
        body.push_str("\r\n--QKX4EYg4--\r\n");
        body
    };

    let list = list_body("", &["a", "b", "c"], &[]);
    let server = MockServer::start(vec![
        xml_200(&list),
        response(
            200,
            "OK",
            &[("content-type", "multipart/mixed; boundary=QKX4EYg4")],
            &full(2),
        ),
        response(
            200,
            "OK",
            &[("content-type", "multipart/mixed; boundary=QKX4EYg4")],
            &full(1),
        ),
    ]);

    let mut driver = driver(server.port);
    driver.set_delete_max(2);
    driver.path_remove("/", true).unwrap();
    assert_eq!(server.attempts(), 3);

    let first = server.request_text(1);
    assert!(
        first.contains("DELETE /account/container/a HTTP/1.1\r\n"),
        "first batch: {first}"
    );
    assert!(
        first.contains("DELETE /account/container/b HTTP/1.1\r\n"),
        "first batch: {first}"
    );

    let second = server.request_text(2);
    assert!(
        second.contains("DELETE /account/container/c HTTP/1.1\r\n"),
        "second batch: {second}"
    );
    assert!(
        !second.contains("DELETE /account/container/a HTTP/1.1\r\n"),
        "second batch: {second}"
    );
}

// ─── Redaction ────────────────────────────────────────────────────────────
#[test]
fn sas_token_is_redacted() {
    let token = "?sv=2019-12-12&sig=SuperSecretSignature&se=2030-01-01";
    let server = MockServer::start(vec![response(403, "Forbidden", &[], "denied")]);
    let driver = sas_driver(server.port, token);

    let error = driver
        .storage_azure_request(
            "GET",
            crate_storage_azure::storage::RequestParam {
                path: Some("/file.txt"),
                ..Default::default()
            },
        )
        .unwrap_err();

    assert_eq!(error.name(), "protocol");
    assert!(
        error.message().contains("sig=<redacted>"),
        "message: {}",
        error.message()
    );
    assert!(
        !error.message().contains("SuperSecretSignature"),
        "the SAS signature leaked: {}",
        error.message()
    );

    // The request line still carries the merged SAS query (a live request must), but with sig
    // intact for the mock; redaction is only for rendering.
    let request = server.request_text(0);
    assert!(
        request.contains("sig=SuperSecretSignature"),
        "request: {request}"
    );
}

// ─── Managed identity (auto) ──────────────────────────────────────────────

#[test]
fn auto_auth_fetches_and_reuses_token() {
    // First response is the managed-identity token, then two service responses.
    let token = response(
        200,
        "OK",
        &[("content-type", "application/json")],
        "{\"access_token\":\"test-access-token-12345\",\"expires_in\":3600}",
    );
    let list = list_body("", &["a"], &[]);
    let server = MockServer::start(vec![token, xml_200(&list), xml_200(&list)]);

    let mut driver = storage_azure_new(AzureNewParam {
        path: "/".to_string(),
        write: false,
        container: CONTAINER.to_string(),
        account: ACCOUNT.to_string(),
        key_type: AzureKeyType::Auto,
        key: None,
        block_size: 16,
        tag: Vec::new(),
        endpoint: "127.0.0.1".to_string(),
        uri_style: AzureUriStyle::Path,
        port: u32::from(server.port),
        timeout_ms: 1000,
        protocol_type: HttpProtocolType::Http,
        verify_peer: false,
        ca_file: None,
        ca_path: None,
        prefetch: 0,
        read_over: 0,
    })
    .expect("build auto driver");

    // The managed-identity endpoint is fixed at 169.254.169.254, so inject a client for the mock.
    driver.set_cred_http_client(http_client_new(
        Box::new(sck_client_new(
            "127.0.0.1",
            u32::from(server.port),
            1000,
            1000,
        )),
        1000,
    ));

    driver.list("/", InfoLevel::Exists, None, 0).unwrap();
    driver.list("/", InfoLevel::Exists, None, 0).unwrap();

    assert_eq!(server.attempts(), 3, "one token fetch then two list calls");

    let token_request = server.request_text(0);
    assert!(
        token_request.starts_with("GET /metadata/identity/oauth2/token?")
            && token_request.contains("api-version=2018-02-01"),
        "token request: {token_request}"
    );

    for idx in 1..=2 {
        let request = server.request_text(idx);
        assert!(
            request.contains("authorization:Bearer test-access-token-12345\r\n"),
            "request {idx}: {request}"
        );
    }
    assert_eq!(driver.access_token(), "test-access-token-12345");
}

// ─── Oracle differential ──────────────────────────────────────────────────

const ORACLE: &str = "/root/.hermes/tools/pgbackrest-oracle-8a411902";

fn oracle_available() -> bool {
    std::path::Path::new(ORACLE).exists()
}

struct OracleRun {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Run the pinned reference binary against the mock with a config equivalent to `driver()`.
fn run_oracle(name: &str, port: u16, repo_path: &str, args: &[&str]) -> OracleRun {
    let unique = format!(
        "pgbr-azure-oracle-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(root.join("log")).expect("create log dir");
    std::fs::create_dir_all(root.join("lock")).expect("create lock dir");
    let conf = root.join("pgbackrest.conf");
    std::fs::write(
        &conf,
        format!(
            "[global]\n\
             repo1-type=azure\n\
             repo1-azure-account={ACCOUNT}\n\
             repo1-azure-container={CONTAINER}\n\
             repo1-azure-key-type=shared\n\
             repo1-azure-key={KEY_B64}\n\
             repo1-storage-host=http://127.0.0.1\n\
             repo1-storage-port={port}\n\
             repo1-storage-verify-tls=n\n\
             repo1-path={repo_path}\n\
             io-timeout=1\n\
             log-path={}\n\
             lock-path={}\n\
             log-level-console=info\n\
             log-level-file=off\n\
             log-level-stderr=off\n",
            root.join("log").display(),
            root.join("lock").display(),
        ),
    )
    .expect("write oracle config");

    let mut command = std::process::Command::new(ORACLE);
    command
        .arg(format!("--config={}", conf.display()))
        .arg("--allow-root")
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().expect("spawn oracle");
    let started = std::time::Instant::now();
    loop {
        if child.try_wait().expect("poll oracle").is_some() {
            break;
        }
        if started.elapsed() > std::time::Duration::from_secs(15) {
            let _ = child.kill();
            panic!("oracle `{}` timed out", args.join(" "));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output().expect("collect oracle output");
    let _ = std::fs::remove_dir_all(&root);

    OracleRun {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[test]
fn oracle_list_request_matches_driver_bytes() {
    if !oracle_available() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let body = list_body("", &["file.txt"], &[]);
    let oracle_server = MockServer::start(vec![xml_200(&body)]);
    let oracle = run_oracle("list", oracle_server.port, "/", &["repo-ls", "/"]);
    assert_eq!(
        oracle.code, 0,
        "oracle failed: {}{}",
        oracle.stdout, oracle.stderr
    );
    assert_eq!(oracle_server.attempts(), 1);

    let our_server = MockServer::start(vec![xml_200(&body)]);
    let driver = driver(our_server.port);
    let list = driver.list("/", InfoLevel::Basic, None, 0).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(our_server.attempts(), 1);

    assert_request_matches(&oracle_server.request(0), &our_server.request(0));
}

#[test]
fn oracle_get_request_matches_driver_bytes() {
    if !oracle_available() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let oracle_server = MockServer::start(vec![response(200, "OK", &[], "this is a sample file")]);
    let oracle = run_oracle(
        "get",
        oracle_server.port,
        "/",
        &["repo-get", "/file.txt", "--raw"],
    );
    assert_eq!(
        oracle.code, 0,
        "oracle failed: {}{}",
        oracle.stdout, oracle.stderr
    );
    assert_eq!(oracle.stdout, "this is a sample file");
    assert_eq!(oracle_server.attempts(), 1);

    let our_server = MockServer::start(vec![response(200, "OK", &[], "this is a sample file")]);
    let driver = driver(our_server.port);
    let data = Storage::open_read(&driver, "/file.txt", 0, None).expect("read");
    assert_eq!(data, b"this is a sample file");
    assert_eq!(our_server.attempts(), 1);

    assert_request_matches(&oracle_server.request(0), &our_server.request(0));
}

#[test]
fn oracle_remove_request_matches_driver_bytes() {
    if !oracle_available() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let head = response(
        200,
        "OK",
        &[
            ("content-length", "4"),
            ("Last-Modified", "Mon, 12 Oct 2009 17:50:30 GMT"),
        ],
        "",
    );
    let delete = response(202, "Accepted", &[], "");

    let oracle_server = MockServer::start(vec![head.clone(), delete.clone()]);
    let oracle = run_oracle("remove", oracle_server.port, "/", &["repo-rm", "/file.txt"]);
    assert_eq!(
        oracle.code, 0,
        "oracle failed: {}{}",
        oracle.stdout, oracle.stderr
    );

    let our_server = MockServer::start(vec![head, delete]);
    let driver = driver(our_server.port);
    let info = Storage::info(&driver, "/file.txt", InfoLevel::Basic, false).expect("info");
    assert!(info.exists);
    assert_eq!(info.size, 4);
    Storage::remove_file(&driver, "/file.txt", false).expect("remove");

    assert_eq!(
        oracle_server.attempts(),
        our_server.attempts(),
        "oracle and driver issued a different number of requests"
    );
    for idx in 0..our_server.attempts() {
        assert_request_matches(&oracle_server.request(idx), &our_server.request(idx));
    }
}
