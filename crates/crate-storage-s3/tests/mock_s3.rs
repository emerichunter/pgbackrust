//! S3 driver tests against a local mock server, plus the AWS SigV4 vectors.
//!
//! Everything here is offline and deterministic: the mock is a plain `TcpListener` in the test
//! process that parses one request per connection and replies from a scripted queue. The expected
//! request bytes are the ones upstream asserts in `test/src/module/storage/s3Test.c`, with the only
//! variable fields — `x-amz-date`, the credential-scope date and the signature — normalised. The
//! signatures themselves are checked separately against the fixed vectors in that same file, which
//! are independent of our own arithmetic.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate_io::http::client::http_client_new;
use crate_io::http::header::{HttpHeader, http_header_get, http_header_new, http_header_put};
use crate_io::http::query::{http_query_add, http_query_new};
use crate_io::http::url::HttpProtocolType;
use crate_io::socket::client::sck_client_new;
use crate_storage::storage::{InfoLevel, Storage};
use crate_storage_s3::common::sha256_zero_hex;
use crate_storage_s3::storage::{S3KeyType, S3NewParam, S3UriStyle, StorageS3, storage_s3_new};

const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// The unified mock server: accepts connections until stopped, records each request and replies
/// with the next scripted response (cycling the last one so retries always get an answer).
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
fn read_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];

    // Headers.
    loop {
        if data.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return data,
            Ok(read) => data.extend_from_slice(&buf[..read]),
        }
    }

    // Body.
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

/// Build a driver pointed at the mock with shared keys.
fn driver(port: u16, uri_style: S3UriStyle, token: Option<&str>) -> StorageS3 {
    storage_s3_new(S3NewParam {
        path: "/".to_string(),
        write: true,
        bucket: "bucket".to_string(),
        endpoint: "s3.amazonaws.com".to_string(),
        region: "us-east-1".to_string(),
        service: "s3".to_string(),
        key_type: S3KeyType::Shared,
        uri_style,
        access_key: Some(ACCESS_KEY.to_string()),
        secret_access_key: Some(SECRET_KEY.to_string()),
        security_token: token.map(str::to_string),
        kms_key_id: None,
        kms_context: Vec::new(),
        sse_customer_key: None,
        cred_role: None,
        token_file: None,
        cred_url: None,
        cred_cmd: Vec::new(),
        sts_host: None,
        part_size: 16,
        tag: Vec::new(),
        host: Some("127.0.0.1".to_string()),
        port: u32::from(port),
        timeout_ms: 1000,
        protocol_type: HttpProtocolType::Http,
        verify_peer: false,
        ca_file: None,
        ca_path: None,
        requester_pays: false,
        prefetch: 0,
        read_over: 0,
    })
    .expect("build driver")
}

/// Normalise the variable fields of a rendered request so it can be compared to the upstream test
/// expectations, which carry `?` placeholders for `x-amz-date`, the credential date and the
/// signature.
fn normalize(request: &[u8]) -> String {
    let text = String::from_utf8_lossy(request).into_owned();

    // x-amz-date value -> 16 placeholder chars (`????????T??????Z`).
    let text = replace_after(&text, "x-amz-date:", "????????T??????Z", 16);
    // Credential scope date -> 8 placeholder chars.
    let text = replace_credential_date(&text);
    // Signature -> 64 placeholder chars.
    replace_after(&text, "Signature=", &"?".repeat(64), 64)
}

/// Replace `prefix` followed by exactly `len` non-CRLF characters with `replacement`.
fn replace_after(text: &str, prefix: &str, replacement: &str, len: usize) -> String {
    let mut result = String::new();
    let mut rest = text;

    while let Some(pos) = rest.find(prefix) {
        let after = pos + prefix.len();
        result.push_str(&rest[..after]);
        let value: String = rest[after..]
            .chars()
            .take_while(|c| *c != '\r' && *c != '\n')
            .collect();
        if value.len() >= len {
            result.push_str(replacement);
            rest = &rest[after + len..];
        } else {
            result.push_str(&rest[after..]);
            rest = "";
        }
    }
    result.push_str(rest);
    result
}

/// Replace the 8-character date in `Credential=<access>/<date>/...`.
fn replace_credential_date(text: &str) -> String {
    let Some(cred_pos) = text.find("Credential=") else {
        return text.to_string();
    };
    let after = cred_pos + "Credential=".len();
    let Some(slash) = text[after..].find('/') else {
        return text.to_string();
    };
    let date_start = after + slash + 1;
    let date_end = date_start + 8;
    if date_end > text.len() {
        return text.to_string();
    }
    format!("{}????????{}", &text[..date_start], &text[date_end..])
}

// ─── SigV4 vectors (test/src/module/storage/s3Test.c:366) ────────────────

fn auth_header(driver: &StorageS3, date: &str) -> HttpHeader {
    let mut header = http_header_new(None);
    let mut query = http_query_new(None, None);
    http_query_add(
        &mut query,
        &crate_types::String::from_str("list-type"),
        &crate_types::String::from_str("2"),
    )
    .unwrap();

    driver
        .storage_s3_auth(
            "GET",
            "/",
            Some(&query),
            date,
            &mut header,
            &sha256_zero_hex().unwrap(),
        )
        .unwrap();
    header
}

#[test]
fn sigv4_vectors_match_upstream() {
    let driver = driver(443, S3UriStyle::Host, None);

    let header = auth_header(&driver, "20170606T121212Z");
    assert_eq!(
        http_header_get(&header, &crate_types::String::from_str("authorization"))
            .unwrap()
            .log_text(),
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20170606/us-east-1/s3/aws4_request\
         ,SignedHeaders=host;x-amz-content-sha256;x-amz-date\
         ,Signature=cb03bf1d575c1f8904dabf0e573990375340ab293ef7ad18d049fc1338fd89b3"
    );

    // The signing key is reused for the same date.
    let key_first = driver.signing_key();
    let _ = auth_header(&driver, "20170606T121212Z");
    assert_eq!(driver.signing_key(), key_first);

    // A new date regenerates it.
    let header = auth_header(&driver, "20180814T080808Z");
    assert_eq!(
        http_header_get(&header, &crate_types::String::from_str("authorization"))
            .unwrap()
            .log_text(),
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20180814/us-east-1/s3/aws4_request\
         ,SignedHeaders=host;x-amz-content-sha256;x-amz-date\
         ,Signature=d0fa9c36426eb94cdbaf287a7872c7a3b6c913f523163d0d7debba0758e36f49"
    );
    assert_ne!(driver.signing_key(), key_first);
}

#[test]
fn sigv4_vector_with_token_and_outposts_service() {
    // The token vector is the "custom.endpoint:333" case (s3Test.c:445), so the host header is
    // `bucket.custom.endpoint`.
    let driver = storage_s3_new(S3NewParam {
        endpoint: "custom.endpoint".to_string(),
        ..base_param(443, S3UriStyle::Host, Some(
            "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==",
        ))
    })
    .unwrap();

    let header = auth_header(&driver, "20170606T121212Z");
    assert_eq!(
        http_header_get(&header, &crate_types::String::from_str("authorization"))
            .unwrap()
            .log_text(),
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20170606/us-east-1/s3/aws4_request\
         ,SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token\
         ,Signature=85278841678ccbc0f137759265030d7b5e237868dd36eea658426b18344d1685"
    );

    // s3-outposts signing service (upstream s3Test.c:483).
    let outposts = storage_s3_new(S3NewParam {
        endpoint: "s3-outposts.us-east-1.amazonaws.com".to_string(),
        service: "s3-outposts".to_string(),
        ..base_param(443, S3UriStyle::Host, None)
    })
    .unwrap();
    let header = auth_header(&outposts, "20170606T121212Z");
    assert_eq!(
        http_header_get(&header, &crate_types::String::from_str("authorization"))
            .unwrap()
            .log_text(),
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20170606/us-east-1/s3-outposts/aws4_request\
         ,SignedHeaders=host;x-amz-content-sha256;x-amz-date\
         ,Signature=f1845d56d10e6fea0702f4dc45ab7431da492e12eb81c5abc9eb72e3a01aadf6"
    );
    assert_eq!(
        outposts.bucket_endpoint(),
        "bucket.s3-outposts.us-east-1.amazonaws.com"
    );
}

/// A shared-key constructor parameter set, for struct-update tests.
fn base_param(port: u16, uri_style: S3UriStyle, token: Option<&str>) -> S3NewParam {
    S3NewParam {
        path: "/".to_string(),
        write: true,
        bucket: "bucket".to_string(),
        endpoint: "s3.amazonaws.com".to_string(),
        region: "us-east-1".to_string(),
        service: "s3".to_string(),
        key_type: S3KeyType::Shared,
        uri_style,
        access_key: Some(ACCESS_KEY.to_string()),
        secret_access_key: Some(SECRET_KEY.to_string()),
        security_token: token.map(str::to_string),
        kms_key_id: None,
        kms_context: Vec::new(),
        sse_customer_key: None,
        cred_role: None,
        token_file: None,
        cred_url: None,
        cred_cmd: Vec::new(),
        sts_host: None,
        part_size: 16,
        tag: Vec::new(),
        host: Some("127.0.0.1".to_string()),
        port: u32::from(port),
        timeout_ms: 1000,
        protocol_type: HttpProtocolType::Http,
        verify_peer: false,
        ca_file: None,
        ca_path: None,
        requester_pays: false,
        prefetch: 0,
        read_over: 0,
    }
}

// ─── Request bytes against the mock ──────────────────────────────────────

#[test]
fn list_request_matches_upstream_path_style() {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
        <IsTruncated>false</IsTruncated>\
        <Contents><Key>test1.txt</Key></Contents>\
        <CommonPrefixes><Prefix>path1/</Prefix></CommonPrefixes>\
        </ListBucketResult>";
    let server = MockServer::start(vec![xml_200(body)]);

    let driver = driver(server.port, S3UriStyle::Path, None);
    let list = driver.list("/", InfoLevel::Exists, None, 0).unwrap();

    let names: Vec<String> = list.iter().map(|info| info.name.clone().unwrap()).collect();
    // The server order is CommonPrefixes then Contents per page.
    assert_eq!(names, vec!["path1".to_string(), "test1.txt".to_string()]);

    let request = normalize(&server.request(0));
    // Path style: the bucket is in the path.
    assert!(
        request.starts_with("GET /bucket/?delimiter=%2F&list-type=2 HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("host:s3.amazonaws.com\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("x-amz-date:????????T??????Z\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains(
            "Signature=????????????????????????????????????????????????????????????????\r\n"
        ),
        "request: {request}"
    );
}

#[test]
fn get_request_with_range_matches_upstream() {
    let server = MockServer::start(vec![response(200, "OK", &[], "this is a sample file")]);
    let driver = driver(server.port, S3UriStyle::Host, None);

    let data = driver.open_read("file.txt", 1, Some(21)).unwrap();
    assert_eq!(data, b"this is a sample file");

    let request = normalize(&server.request(0));
    assert!(
        request.starts_with("GET /file.txt HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("range:bytes=1-21\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("host:bucket.s3.amazonaws.com\r\n"),
        "request: {request}"
    );
}

#[test]
fn info_request_and_headers() {
    let server = MockServer::start(vec![response(
        200,
        "OK",
        &[
            ("content-length", "9999"),
            ("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ],
        "",
    )]);
    let driver = driver(server.port, S3UriStyle::Host, None);

    let info = Storage::info(&driver, "subdir/file1.txt", InfoLevel::Basic, true).unwrap();
    assert!(info.exists);
    assert_eq!(info.size, 9999);
    assert_eq!(info.time_modified, 1_445_412_480);

    let request = normalize(&server.request(0));
    assert!(
        request.starts_with("HEAD /subdir/file1.txt HTTP/1.1\r\n"),
        "request: {request}"
    );
}

#[test]
fn put_single_request_includes_tag_and_kms() {
    let server = MockServer::start(vec![response(200, "OK", &[], "")]);
    let mut param = base_param(server.port, S3UriStyle::Host, None);
    param.kms_key_id = Some("kmskey1".to_string());
    param.kms_context = vec![
        ("cluster_id".to_string(), "pg-prod-01".to_string()),
        ("tenant_id".to_string(), "tenant-01".to_string()),
    ];
    param.sse_customer_key = Some("rA1P".to_string());
    param.tag = vec![
        ("Key1".to_string(), "Value1".to_string()),
        (" Key 2".to_string(), " Value 2".to_string()),
    ];
    let driver = storage_s3_new(param).unwrap();

    driver
        .write_file(
            "file.txt",
            b"ABCD",
            &crate_storage::storage::write_options_default(),
        )
        .unwrap();

    let request = normalize(&server.request(0));
    assert!(
        request.starts_with("PUT /file.txt HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("content-length:4\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("content-md5:ywjKSnu1+Wg8GRM6hIcspw==\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("x-amz-server-side-encryption:aws:kms\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("x-amz-server-side-encryption-context:eyJjbHVzdGVyX2lkIjoicGctcHJvZC0wMSIsInRlbmFudF9pZCI6InRlbmFudC0wMSJ9\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("x-amz-server-side-encryption-customer-algorithm:AES256\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("x-amz-tagging:%20Key%202=%20Value%202&Key1=Value1\r\n"),
        "request: {request}"
    );
    assert!(request.ends_with("ABCD"), "request: {request}");
}

#[test]
fn multipart_upload_matches_upstream() {
    let part_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
        <Bucket>bucket</Bucket><Key>file.txt</Key><UploadId>RR55</UploadId>\
        </InitiateMultipartUploadResult>";
    let complete_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <CompleteMultipartUploadResult><ETag>XXX</ETag></CompleteMultipartUploadResult>";

    let server = MockServer::start(vec![
        xml_200(part_body),
        response(200, "OK", &[("etag", "RR551")], ""),
        response(200, "OK", &[("etag", "RR552")], ""),
        xml_200(complete_body),
    ]);

    let driver = driver(server.port, S3UriStyle::Host, None);
    // Part size 16: the 18-byte body spans two parts.
    driver
        .write_file(
            "file.txt",
            b"123456789012345678",
            &crate_storage::storage::write_options_default(),
        )
        .unwrap();

    assert_eq!(server.attempts(), 4);

    let initiate = normalize(&server.request(0));
    assert!(
        initiate.starts_with("POST /file.txt?uploads= HTTP/1.1\r\n"),
        "initiate: {initiate}"
    );

    let part1 = normalize(&server.request(1));
    assert!(
        part1.starts_with("PUT /file.txt?partNumber=1&uploadId=RR55 HTTP/1.1\r\n"),
        "part1: {part1}"
    );
    assert!(part1.ends_with("1234567890123456"), "part1: {part1}");

    let part2 = normalize(&server.request(2));
    assert!(
        part2.starts_with("PUT /file.txt?partNumber=2&uploadId=RR55 HTTP/1.1\r\n"),
        "part2: {part2}"
    );
    assert!(part2.ends_with("78"), "part2: {part2}");

    let complete = String::from_utf8_lossy(&server.request(3)).into_owned();
    assert!(
        complete.starts_with("POST /file.txt?uploadId=RR55 HTTP/1.1\r\n"),
        "complete: {complete}"
    );
    let expected_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <CompleteMultipartUpload>\
        <Part><PartNumber>1</PartNumber><ETag>RR551</ETag></Part>\
        <Part><PartNumber>2</PartNumber><ETag>RR552</ETag></Part>\
        </CompleteMultipartUpload>\n";
    assert!(
        complete.ends_with(expected_xml),
        "complete body: {complete}"
    );
}

#[test]
fn path_remove_batches_and_retries_errors() {
    let list_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
        <IsTruncated>false</IsTruncated>\
        <Contents><Key>path/sample.txt</Key></Contents>\
        <Contents><Key>path/sample2.txt</Key></Contents>\
        </ListBucketResult>";
    let delete_result = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
        <Error><Key>path/sample2.txt</Key><Code>AccessDenied</Code><Message>Access Denied</Message></Error>\
        </DeleteResult>";

    let server = MockServer::start(vec![
        xml_200(list_body),
        xml_200(delete_result),
        response(204, "No Content", &[], ""),
    ]);

    let mut driver = driver(server.port, S3UriStyle::Path, None);
    driver.set_delete_max(2);
    driver.path_remove("/path", true).unwrap();

    assert_eq!(server.attempts(), 3);

    let list_req = normalize(&server.request(0));
    assert!(
        list_req.starts_with("GET /bucket/?list-type=2&prefix=path%2F HTTP/1.1\r\n"),
        "list: {list_req}"
    );

    let delete_req = String::from_utf8_lossy(&server.request(1)).into_owned();
    let expected_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <Delete><Quiet>true</Quiet>\
        <Object><Key>path/sample.txt</Key></Object>\
        <Object><Key>path/sample2.txt</Key></Object>\
        </Delete>\n";
    assert!(delete_req.ends_with(expected_xml), "delete: {delete_req}");

    // The errored object is retried one at a time.
    let retry_req = normalize(&server.request(2));
    assert!(
        retry_req.starts_with("DELETE /bucket/path/sample2.txt HTTP/1.1\r\n"),
        "retry: {retry_req}"
    );
}

// ─── Error mapping and retries ────────────────────────────────────────────

#[test]
fn missing_file_is_not_retried() {
    let server = MockServer::start(vec![response(404, "Not Found", &[], "")]);
    let driver = driver(server.port, S3UriStyle::Host, None);

    let error = driver.open_read("file.txt", 0, None).unwrap_err();
    assert_eq!(error.name(), "file-missing");
    assert_eq!(
        error.message(),
        "unable to open missing file '/file.txt' for read"
    );
    assert_eq!(server.attempts(), 1);
}

#[test]
fn protocol_error_includes_xml_body() {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <Error><Code>SomeOtherCode</Code></Error>";
    let server = MockServer::start(vec![
        response(344, "", &[], body),
        response(344, "", &[], body),
        response(344, "", &[], body),
        response(344, "", &[], body),
        response(344, "", &[], body),
        response(344, "", &[], body),
        response(344, "", &[], body),
        response(344, "", &[], body),
    ]);
    let driver = driver(server.port, S3UriStyle::Host, None);

    let error = driver.list("/", InfoLevel::Exists, None, 0).unwrap_err();
    assert_eq!(error.name(), "protocol");
    assert!(
        error.message().contains("HTTP request failed with 344"),
        "{}",
        error.message()
    );
    assert!(
        error.message().contains("*** Response Content ***:\n<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>SomeOtherCode</Code></Error>"),
        "{}",
        error.message()
    );
}

#[test]
fn retryable_status_is_retried() {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <Error><Code>SlowDown</Code></Error>";
    let server = MockServer::start(vec![
        response(503, "Service Unavailable", &[], body),
        response(503, "Service Unavailable", &[], body),
        response(503, "Service Unavailable", &[], body),
        response(503, "Service Unavailable", &[], body),
        response(503, "Service Unavailable", &[], body),
        response(503, "Service Unavailable", &[], body),
        response(503, "Service Unavailable", &[], body),
        response(503, "Service Unavailable", &[], body),
    ]);
    let driver = driver(server.port, S3UriStyle::Host, None);

    let _ = driver.list("/", InfoLevel::Exists, None, 0);
    assert!(
        server.attempts() >= 2,
        "expected a retry, got {} attempt(s)",
        server.attempts()
    );
}

// ─── Redaction ───────────────────────────────────────────────────────────

#[test]
fn secret_and_token_never_appear_in_errors() {
    let token = "SUPERSECRETSESSIONTOKEN";
    let server = MockServer::start(vec![response(403, "Forbidden", &[], "denied")]);
    let driver = driver(server.port, S3UriStyle::Host, Some(token));

    let error = driver.remove("file.txt").unwrap_err();
    assert_eq!(error.name(), "protocol");

    let message = error.message();
    assert!(!message.contains(token), "token leaked: {message}");
    assert!(!message.contains(SECRET_KEY), "secret leaked: {message}");
    assert!(message.contains("authorization: <redacted>"), "{message}");
    assert!(
        message.contains("x-amz-security-token: <redacted>"),
        "{message}"
    );
}

/// The unsigned payload hash is used only where upstream uses it (empty bodies); a non-empty body
/// gets its real SHA-256.
#[test]
fn payload_hash_choice() {
    let server = MockServer::start(vec![response(200, "OK", &[], "")]);
    let driver = driver(server.port, S3UriStyle::Host, None);
    driver.remove("file.txt").unwrap();

    let request = normalize(&server.request(0));
    assert!(
        request.contains("x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n"),
        "{request}"
    );
}

// ─── Credential flow and constructor test hooks ──────────────────────────

/// The IAM-role (`auto`) credential flow, driven against the mock through `set_cred_http_client`,
/// reproduces the requests upstream's `storageS3AuthAuto` makes (s3Test.c:811): a token `PUT`, then
/// the role's credential `GET`, then the signed service request. `cred_role` and `security_token`
/// expose the resolved values the way upstream's `driver->credRole`/`driver->securityToken` do.
#[test]
fn auto_credential_flow_uses_injected_client() {
    let creds = "{\"Code\":\"Success\",\"LastUpdated\":\"2019-01-01T00:00:00Z\",\
        \"Type\":\"AWS-HMAC\",\"AccessKeyId\":\"AUTOACCESS\",\
        \"SecretAccessKey\":\"AUTOSECRET\",\"Token\":\"AUTOTOKEN\",\
        \"Expiration\":\"2999-01-01T00:00:00Z\"}";
    let server = MockServer::start(vec![
        response(200, "OK", &[], "TOKENVALUE"),
        response(200, "OK", &[], creds),
        response(200, "OK", &[], ""),
    ]);

    let mut param = base_param(server.port, S3UriStyle::Host, None);
    param.key_type = S3KeyType::Auto;
    param.cred_role = Some("myrole".to_string());
    let mut driver = storage_s3_new(param).unwrap();

    let cred_client = http_client_new(
        Box::new(sck_client_new(
            "127.0.0.1",
            u32::from(server.port),
            1000,
            1000,
        )),
        1000,
    );
    driver.set_cred_http_client(cred_client);

    assert_eq!(driver.cred_role().as_deref(), Some("myrole"));

    let info = Storage::info(&driver, "file.txt", InfoLevel::Exists, true).unwrap();
    assert!(info.exists);

    // The renewal populated the credentials before the request was signed.
    assert_eq!(driver.security_token().as_deref(), Some("AUTOTOKEN"));
    assert_eq!(driver.access_key().as_deref(), Some("AUTOACCESS"));

    // Token PUT, credential GET, then the service HEAD.
    assert_eq!(server.attempts(), 3);
    let token_req = normalize(&server.request(0));
    assert!(
        token_req.starts_with("PUT /latest/api/token HTTP/1.1\r\n"),
        "token: {token_req}"
    );
    assert!(
        token_req.contains("content-length:0\r\n"),
        "token: {token_req}"
    );
    assert!(
        token_req.contains("host:169.254.169.254\r\n"),
        "token: {token_req}"
    );
    assert!(
        token_req.contains("x-aws-ec2-metadata-token-ttl-seconds:3\r\n"),
        "token: {token_req}"
    );
    let creds_req = normalize(&server.request(1));
    assert!(
        creds_req.starts_with("GET /latest/meta-data/iam/security-credentials/myrole HTTP/1.1\r\n"),
        "creds: {creds_req}"
    );
    assert!(
        creds_req.contains("content-length:0\r\n"),
        "creds: {creds_req}"
    );
    assert!(
        creds_req.contains("host:169.254.169.254\r\n"),
        "creds: {creds_req}"
    );
    assert!(
        creds_req.contains("x-aws-ec2-metadata-token:TOKENVALUE\r\n"),
        "creds: {creds_req}"
    );
    let service_req = normalize(&server.request(2));
    assert!(
        service_req.starts_with("HEAD /file.txt HTTP/1.1\r\n"),
        "service: {service_req}"
    );
    assert!(
        service_req.contains("authorization:AWS4-HMAC-SHA256 Credential=AUTOACCESS/"),
        "service: {service_req}"
    );
    assert!(
        service_req.contains("x-amz-security-token:AUTOTOKEN\r\n"),
        "service: {service_req}"
    );
}

/// `set_part_size` resizes an already-built driver, so the next write to an object past the new part
/// size switches to multipart (initiate, ordered parts, complete).
#[test]
fn set_part_size_switches_to_multipart() {
    let part_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <InitiateMultipartUploadResult><UploadId>PART9</UploadId></InitiateMultipartUploadResult>";
    let complete_body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <CompleteMultipartUploadResult><ETag>XXX</ETag></CompleteMultipartUploadResult>";
    let server = MockServer::start(vec![
        xml_200(part_body),
        response(200, "OK", &[("etag", "E1")], ""),
        response(200, "OK", &[("etag", "E2")], ""),
        xml_200(complete_body),
    ]);

    let mut param = base_param(server.port, S3UriStyle::Host, None);
    param.part_size = 1024 * 1024;
    let mut driver = storage_s3_new(param).unwrap();
    driver.set_part_size(8);

    driver
        .write_file(
            "file.txt",
            b"1234567890",
            &crate_storage::storage::write_options_default(),
        )
        .unwrap();

    // Initiate, part 1, part 2, complete.
    assert_eq!(server.attempts(), 4);
    let initiate = normalize(&server.request(0));
    assert!(
        initiate.starts_with("POST /file.txt?uploads= HTTP/1.1\r\n"),
        "initiate: {initiate}"
    );
}

// ─── Oracle differential ─────────────────────────────────────────────────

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
fn run_oracle(name: &str, port: u16, uri_style: &str, endpoint: &str, args: &[&str]) -> OracleRun {
    run_oracle_with(name, port, uri_style, endpoint, "/", None, args)
}

fn run_oracle_with(
    name: &str,
    port: u16,
    uri_style: &str,
    endpoint: &str,
    repo_path: &str,
    pgdata: Option<&str>,
    args: &[&str],
) -> OracleRun {
    let unique = format!(
        "pgbr-s3-oracle-{name}-{}-{}",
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
             repo1-type=s3\n\
             repo1-s3-endpoint={endpoint}\n\
             repo1-s3-bucket=bucket\n\
             repo1-s3-region=us-east-1\n\
             repo1-s3-key={ACCESS_KEY}\n\
             repo1-s3-key-secret={SECRET_KEY}\n\
             repo1-s3-uri-style={uri_style}\n\
             repo1-storage-host=http://127.0.0.1\n\
             repo1-storage-port={port}\n\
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
    if let Some(pgdata) = pgdata {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&conf)
            .expect("open oracle config");
        std::io::Write::write_all(
            &mut file,
            format!("\n[test]\npg1-path={pgdata}\n").as_bytes(),
        )
        .expect("append stanza config");
    }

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

/// Recompute `Authorization` from the captured request's own canonical request, date and key, so
/// normalising the signature for the oracle comparison cannot hide a signing bug.
fn assert_signature_recomputes(request: &[u8]) {
    let text = std::str::from_utf8(request).expect("request is ASCII");
    let (head, _) = text.split_once("\r\n\r\n").expect("header terminator");
    let mut lines = head.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut request_parts = request_line.split(' ');
    let method = request_parts.next().expect("method");
    let target = request_parts.next().expect("target");
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };

    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').expect("header line");
        headers.insert(name.to_ascii_lowercase(), value.to_string());
    }

    let authorization = headers.get("authorization").expect("authorization header");
    assert!(
        authorization.starts_with("AWS4-HMAC-SHA256 Credential="),
        "{authorization}"
    );
    let credential = authorization
        .split("Credential=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("credential");
    let signed_headers = authorization
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("signed headers");
    let credential_parts: Vec<&str> = credential.split('/').collect();
    assert_eq!(credential_parts.len(), 5);
    assert_eq!(credential_parts[0], ACCESS_KEY);
    let date = credential_parts[1];
    let region = credential_parts[2];
    let service = credential_parts[3];
    assert_eq!(credential_parts[4], "aws4_request");

    let date_time = headers.get("x-amz-date").expect("x-amz-date header");
    assert_eq!(&date_time[..8], date);
    let payload_hash = headers
        .get("x-amz-content-sha256")
        .expect("x-amz-content-sha256 header");

    let mut canonical = format!("{method}\n{path}\n{query}\n");
    for name in signed_headers.split(';') {
        let value = headers
            .get(name)
            .unwrap_or_else(|| panic!("signed header '{name}' missing"));
        canonical.push_str(&format!("{name}:{value}\n"));
    }
    canonical.push('\n');
    canonical.push_str(signed_headers);
    canonical.push('\n');
    canonical.push_str(payload_hash);

    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{date_time}\n{date}/{region}/{service}/aws4_request\n{}",
        crate_storage_s3::common::sha256_hex(canonical.as_bytes()).unwrap()
    );
    let date_key = crate_storage_s3::common::hmac_sha256(
        format!("AWS4{SECRET_KEY}").as_bytes(),
        date.as_bytes(),
    )
    .unwrap();
    let region_key = crate_storage_s3::common::hmac_sha256(&date_key, region.as_bytes()).unwrap();
    let service_key =
        crate_storage_s3::common::hmac_sha256(&region_key, service.as_bytes()).unwrap();
    let signing_key = crate_storage_s3::common::hmac_sha256(&service_key, b"aws4_request").unwrap();
    let signature = crate_storage_s3::common::hex_encode(
        &crate_storage_s3::common::hmac_sha256(&signing_key, string_to_sign.as_bytes()).unwrap(),
    );
    let expected = format!(
        "AWS4-HMAC-SHA256 Credential={credential},SignedHeaders={signed_headers},Signature={signature}"
    );
    assert_eq!(
        authorization, &expected,
        "recomputed Authorization mismatch"
    );
}

/// Assert byte-for-byte request equality after normalising only date-bearing fields, then verify
/// our own signature recomputes.
fn assert_request_matches(oracle: &[u8], ours: &[u8]) {
    assert_eq!(normalize(oracle), normalize(ours));
    assert_signature_recomputes(ours);
}

fn list_body(truncated: bool, next_token: Option<&str>, keys: &[&str]) -> String {
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    body.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
    if let Some(token) = next_token {
        body.push_str(&format!(
            "<NextContinuationToken>{token}</NextContinuationToken>"
        ));
    }
    for key in keys {
        body.push_str(&format!(
            "<Contents><Key>{key}</Key>\
             <LastModified>2024-01-01T00:00:00.000Z</LastModified>\
             <Size>3</Size></Contents>"
        ));
    }
    body.push_str("</ListBucketResult>");
    body
}

#[test]
fn oracle_list_request_matches_driver_bytes() {
    if !oracle_available() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let body = list_body(false, None, &["file.txt"]);
    let oracle_server = MockServer::start(vec![xml_200(&body)]);
    let oracle = run_oracle(
        "list",
        oracle_server.port,
        "path",
        "http://s3.amazonaws.com",
        &["repo-ls", "/"],
    );
    assert_eq!(
        oracle.code, 0,
        "oracle failed: {}{}",
        oracle.stdout, oracle.stderr
    );
    assert_eq!(oracle_server.attempts(), 1);

    let our_server = MockServer::start(vec![xml_200(&body)]);
    let driver = driver(our_server.port, S3UriStyle::Path, None);
    let list = driver.list("/", InfoLevel::Basic, None, 0).expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(oracle_server.attempts(), 1);
    assert_eq!(our_server.attempts(), 1);
    assert_request_matches(&oracle_server.request(0), &our_server.request(0));
}

#[test]
fn oracle_list_paging_matches_driver_bytes() {
    if !oracle_available() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }

    let page1 = list_body(
        true,
        Some("1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM="),
        &["a"],
    );
    let page2 = list_body(false, None, &["b"]);
    let oracle_server = MockServer::start(vec![xml_200(&page1), xml_200(&page2)]);
    let oracle = run_oracle(
        "list-page",
        oracle_server.port,
        "path",
        "http://s3.amazonaws.com",
        &["repo-ls", "/"],
    );
    assert_eq!(
        oracle.code, 0,
        "oracle failed: {}{}",
        oracle.stdout, oracle.stderr
    );
    assert_eq!(oracle_server.attempts(), 2);

    let our_server = MockServer::start(vec![xml_200(&page1), xml_200(&page2)]);
    let driver = driver(our_server.port, S3UriStyle::Path, None);
    let list = driver.list("/", InfoLevel::Exists, None, 0).expect("list");
    let names: Vec<&str> = list
        .iter()
        .map(|info| info.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, vec!["a", "b"]);
    assert_eq!(our_server.attempts(), 2);

    for idx in 0..2 {
        assert_request_matches(&oracle_server.request(idx), &our_server.request(idx));
    }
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
        "host",
        "http://s3.amazonaws.com",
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
    let driver = driver(our_server.port, S3UriStyle::Host, None);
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
            ("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ],
        "",
    );
    let delete = response(204, "No Content", &[], "");

    let oracle_server = MockServer::start(vec![head.clone(), delete.clone()]);
    let oracle = run_oracle(
        "remove",
        oracle_server.port,
        "host",
        "http://s3.amazonaws.com",
        &["repo-rm", "/file.txt"],
    );
    assert_eq!(
        oracle.code, 0,
        "oracle failed: {}{}",
        oracle.stdout, oracle.stderr
    );
    assert_eq!(oracle_server.attempts(), 2);

    let our_server = MockServer::start(vec![head, delete]);
    let driver = driver(our_server.port, S3UriStyle::Host, None);
    let info = Storage::info(&driver, "/file.txt", InfoLevel::Detail, false).expect("info");
    assert!(info.exists);
    assert_eq!(info.size, 4);
    Storage::remove_file(&driver, "/file.txt", false).expect("remove");
    assert_eq!(our_server.attempts(), 2);

    for idx in 0..2 {
        assert_request_matches(&oracle_server.request(idx), &our_server.request(idx));
    }
}

/// Virtual-hosted style with a custom endpoint (the helper strips the endpoint port into the
/// connection port, leaving only the host in `Host`), plus a key prefix in the object path.
#[test]
fn uri_style_and_endpoint_variants() {
    let body = list_body(false, None, &["prefix/file.txt"]);

    // Host style, custom endpoint and an object key prefix: Host is bucket.endpoint, path keeps
    // the prefix.
    let server = MockServer::start(vec![response(200, "OK", &[], "data")]);
    let mut param = base_param(server.port, S3UriStyle::Host, None);
    param.endpoint = "custom.endpoint".to_string();
    let custom = storage_s3_new(param).unwrap();
    assert_eq!(custom.bucket_endpoint(), "bucket.custom.endpoint");
    let data = Storage::open_read(&custom, "/prefix/file.txt", 0, None).unwrap();
    assert_eq!(data, b"data");
    let request = normalize(&server.request(0));
    assert!(
        request.starts_with("GET /prefix/file.txt HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("host:bucket.custom.endpoint\r\n"),
        "request: {request}"
    );
    assert_signature_recomputes(&server.request(0));

    // Path style: bucket precedes the key prefix in the URI and Host is the endpoint host.
    let server = MockServer::start(vec![xml_200(&body)]);
    let path_driver = driver(server.port, S3UriStyle::Path, None);
    path_driver
        .list("/prefix", InfoLevel::Exists, None, 0)
        .unwrap();
    let request = normalize(&server.request(0));
    assert!(
        request.starts_with("GET /bucket/?delimiter=%2F&list-type=2&prefix=prefix%2F HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert!(
        request.contains("host:s3.amazonaws.com\r\n"),
        "request: {request}"
    );
    assert_signature_recomputes(&server.request(0));

    // Path style with a key prefix: /bucket/{prefix}/{key}.
    let server = MockServer::start(vec![response(200, "OK", &[], "data")]);
    let path_driver = driver(server.port, S3UriStyle::Path, None);
    let data = Storage::open_read(&path_driver, "/prefix/file.txt", 0, None).unwrap();
    assert_eq!(data, b"data");
    let request = normalize(&server.request(0));
    assert!(
        request.starts_with("GET /bucket/prefix/file.txt HTTP/1.1\r\n"),
        "request: {request}"
    );
    assert_signature_recomputes(&server.request(0));
}

// ─── XML error mapping, retry classification and attempt counts ──────────

#[test]
fn missing_file_bodies_are_not_retried() {
    for body in [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code>\
         <Message>The specified key does not exist.</Message></Error>",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchBucket</Code>\
         <Message>The specified bucket does not exist.</Message></Error>",
    ] {
        let server = MockServer::start(vec![response(404, "Not Found", &[], body)]);
        let driver = driver(server.port, S3UriStyle::Host, None);
        let error = Storage::open_read(&driver, "/file.txt", 0, None).unwrap_err();
        assert_eq!(error.name(), "file-missing");
        assert_eq!(
            error.message(),
            "unable to open missing file '/file.txt' for read"
        );
        assert_eq!(server.attempts(), 1, "404 must not be retried: {body}");

        if oracle_available() {
            let oracle_server = MockServer::start(vec![response(404, "Not Found", &[], body)]);
            let oracle = run_oracle(
                "missing",
                oracle_server.port,
                "host",
                "http://s3.amazonaws.com",
                &["repo-get", "/file.txt", "--raw"],
            );
            assert_eq!(oracle.code, 55, "oracle stdout: {}", oracle.stdout);
            assert!(
                oracle
                    .stdout
                    .contains("unable to open missing file '/file.txt' for read"),
                "{}",
                oracle.stdout
            );
            assert_eq!(oracle_server.attempts(), 1);
        }
    }
}

#[test]
fn error_bodies_are_protocol_errors_and_not_retried() {
    let cases = [
        (
            "NoSuchBucket",
            404u32,
            "Not Found",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchBucket</Code>\
             <Message>The specified bucket does not exist.</Message></Error>",
        ),
        (
            "AccessDenied",
            403u32,
            "Forbidden",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>AccessDenied</Code>\
             <Message>Access Denied</Message></Error>",
        ),
        ("EmptyBody", 403u32, "Forbidden", ""),
    ];

    for (name, code, reason, body) in cases {
        let server = MockServer::start(vec![response(code, reason, &[], body)]);
        let driver = driver(server.port, S3UriStyle::Host, None);
        let error = driver.list("/", InfoLevel::Exists, None, 0).unwrap_err();
        assert_eq!(error.name(), "protocol", "case {name}");
        let message = error.message();
        assert!(
            message.starts_with(&format!("HTTP request failed with {code} ({reason}):")),
            "case {name}: {message}"
        );
        assert!(
            message.contains("GET /?delimiter=%2F&list-type=2"),
            "{message}"
        );
        assert!(message.contains("authorization: <redacted>"), "{message}");
        if body.is_empty() {
            assert!(!message.contains("*** Response Content ***"), "{message}");
        } else {
            assert!(message.contains("*** Response Content ***:"), "{message}");
            assert!(message.contains(body), "{message}");
        }
        assert_eq!(server.attempts(), 1, "case {name}: non-retryable status");

        if oracle_available() {
            let oracle_server = MockServer::start(vec![response(code, reason, &[], body)]);
            let oracle = run_oracle(
                "protocol",
                oracle_server.port,
                "host",
                "http://s3.amazonaws.com",
                &["repo-ls", "/"],
            );
            assert_eq!(oracle.code, 39, "case {name}: {}", oracle.stdout);
            assert!(
                oracle
                    .stdout
                    .contains(&format!("HTTP request failed with {code} ({reason}):")),
                "case {name}: {}",
                oracle.stdout
            );
            assert_eq!(oracle_server.attempts(), 1, "case {name}");
        }
    }
}

#[test]
fn malformed_or_empty_xml_is_a_format_error() {
    for (body, expected) in [
        (
            "<ListBucketResult><IsTruncated>maybe",
            "invalid xml in 36 byte(s):\n<ListBucketResult><IsTruncated>maybe",
        ),
        ("", "invalid xml in 0 byte(s):\n"),
    ] {
        let server = MockServer::start(vec![xml_200(body)]);
        let driver = driver(server.port, S3UriStyle::Host, None);
        let error = driver.list("/", InfoLevel::Basic, None, 0).unwrap_err();
        assert_eq!(error.name(), "format");
        assert_eq!(error.message(), expected);
        assert_eq!(server.attempts(), 1);

        if oracle_available() {
            let oracle_server = MockServer::start(vec![xml_200(body)]);
            let oracle = run_oracle(
                "bad-xml",
                oracle_server.port,
                "host",
                "http://s3.amazonaws.com",
                &["repo-ls", "/"],
            );
            assert_eq!(oracle.code, 29, "oracle stdout: {}", oracle.stdout);
            let prefix = expected.split('\n').next().unwrap();
            assert!(oracle.stdout.contains(prefix), "{}", oracle.stdout);
            if !body.is_empty() {
                assert!(oracle.stdout.contains(body), "{}", oracle.stdout);
            }
            assert_eq!(oracle_server.attempts(), 1);
        }
    }
}

#[test]
fn retryable_statuses_retry_same_signed_bytes_then_succeed() {
    let body = list_body(false, None, &["file.txt"]);
    for (code, reason, error_code) in [
        (503u32, "Service Unavailable", "SlowDown"),
        (408u32, "Request Timeout", "RequestTimeout"),
        (500u32, "Internal Server Error", "InternalError"),
    ] {
        let failure = response(
            code,
            reason,
            &[],
            &format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{error_code}</Code></Error>"
            ),
        );

        let server = MockServer::start(vec![failure.clone(), xml_200(&body)]);
        let driver = driver(server.port, S3UriStyle::Host, None);
        let list = driver
            .list("/", InfoLevel::Exists, None, 0)
            .expect("retry should succeed");
        assert_eq!(list.len(), 1, "status {code}");
        assert_eq!(server.attempts(), 2, "status {code}");
        // The retry resends the exact signed request (including date and signature).
        assert_eq!(server.request(0), server.request(1), "status {code}");
        assert_signature_recomputes(&server.request(0));

        if oracle_available() {
            let oracle_server = MockServer::start(vec![failure, xml_200(&body)]);
            let oracle = run_oracle(
                "retry",
                oracle_server.port,
                "host",
                "http://s3.amazonaws.com",
                &["repo-ls", "/"],
            );
            assert_eq!(oracle.code, 0, "status {code}: {}", oracle.stdout);
            assert_eq!(oracle_server.attempts(), 2, "status {code}");
            assert_eq!(oracle_server.request(0), oracle_server.request(1));
            assert_request_matches(&oracle_server.request(0), &server.request(0));
        }
    }
}

#[test]
fn retry_limit_is_bounded() {
    let failure = response(
        503,
        "Service Unavailable",
        &[],
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>SlowDown</Code></Error>",
    );
    let server = MockServer::start(vec![failure.clone(); 10]);
    let driver = driver(server.port, S3UriStyle::Host, None);
    let error = driver.list("/", InfoLevel::Exists, None, 0).unwrap_err();
    assert_eq!(error.name(), "service");
    assert!(
        error.message().starts_with("[503] Service Unavailable"),
        "{}",
        error.message()
    );
    let attempts = server.attempts();
    assert!(
        (3..=5).contains(&attempts),
        "expected the bounded retry count (3..=5), got {attempts}"
    );
    // Every retry resent the same signed bytes.
    for idx in 1..attempts {
        assert_eq!(server.request(0), server.request(idx));
    }

    if oracle_available() {
        let oracle_server = MockServer::start(vec![failure; 10]);
        let oracle = run_oracle(
            "retry-limit",
            oracle_server.port,
            "host",
            "http://s3.amazonaws.com",
            &["repo-ls", "/"],
        );
        assert_eq!(oracle.code, 101, "oracle stdout: {}", oracle.stdout);
        assert!(
            oracle.stdout.contains("[503] Service Unavailable"),
            "{}",
            oracle.stdout
        );
        let oracle_attempts = oracle_server.attempts();
        assert!(
            (3..=5).contains(&oracle_attempts),
            "unexpected oracle attempt count {oracle_attempts}"
        );
    }
}

// ─── Multipart failure paths ──────────────────────────────────────────────

fn initiate_body(upload_id: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Bucket>bucket</Bucket><Key>file.txt</Key><UploadId>{upload_id}</UploadId>\
         </InitiateMultipartUploadResult>"
    )
}

#[test]
fn multipart_failed_part_never_completes() {
    let denial = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
    let server = MockServer::start(vec![
        xml_200(&initiate_body("RR55")),
        response(403, "Forbidden", &[], denial),
    ]);

    let driver = driver(server.port, S3UriStyle::Host, None);
    let error = driver
        .write_file(
            "file.txt",
            b"123456789012345678",
            &crate_storage::storage::write_options_default(),
        )
        .unwrap_err();
    assert_eq!(error.name(), "protocol");
    assert!(
        error
            .message()
            .contains("HTTP request failed with 403 (Forbidden)"),
        "{}",
        error.message()
    );
    assert!(error.message().contains(denial), "{}", error.message());
    // Initiate + part 1 only: a failed part aborts the upload, no part 2 and no completion.
    assert_eq!(server.attempts(), 2);
    for idx in 0..server.attempts() {
        let request = String::from_utf8_lossy(&server.request(idx)).into_owned();
        assert!(
            !request.contains("?uploadId=RR55 HTTP"),
            "complete was sent: {request}"
        );
        assert!(
            !request.contains("partNumber=2"),
            "part 2 was sent: {request}"
        );
    }
}

#[test]
fn multipart_complete_error_body_is_reported() {
    let complete_error = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
    let server = MockServer::start(vec![
        xml_200(&initiate_body("WxRt")),
        response(200, "OK", &[("etag", "WxRt1")], ""),
        response(200, "OK", &[("etag", "WxRt2")], ""),
        xml_200(complete_error),
    ]);

    let driver = driver(server.port, S3UriStyle::Host, None);
    let error = driver
        .write_file(
            "file.txt",
            b"123456789012345678",
            &crate_storage::storage::write_options_default(),
        )
        .unwrap_err();
    assert_eq!(error.name(), "protocol");
    let message = error.message();
    assert!(
        message.starts_with("HTTP request failed with 200 (OK):"),
        "{message}"
    );
    assert!(
        message.contains("POST /file.txt?uploadId=WxRt"),
        "{message}"
    );
    assert!(message.contains("*** Response Content ***:"), "{message}");
    assert!(message.contains(complete_error), "{message}");
    assert_eq!(server.attempts(), 4);
}

// ─── Redaction in logs and debug renders ──────────────────────────────────

#[test]
fn secrets_never_appear_in_debug_or_header_logs() {
    let token = "SUPERSECRETSESSIONTOKEN";
    let sse_key = "rA1P";
    let server = MockServer::start(vec![response(200, "OK", &[], "")]);
    let mut param = base_param(server.port, S3UriStyle::Host, Some(token));
    param.sse_customer_key = Some(sse_key.to_string());
    let driver = storage_s3_new(param).unwrap();

    let driver_debug = format!("{driver:?}");
    assert!(!driver_debug.contains(SECRET_KEY), "{driver_debug}");
    assert!(!driver_debug.contains(token), "{driver_debug}");
    assert!(!driver_debug.contains(sse_key), "{driver_debug}");

    let request = driver
        .storage_s3_request_async(
            "GET",
            "/file.txt",
            crate_storage_s3::storage::RequestAsyncParam {
                sse_c: true,
                ..crate_storage_s3::storage::RequestAsyncParam::default()
            },
        )
        .unwrap();
    let request_debug = format!("{request:?}");
    assert!(!request_debug.contains(SECRET_KEY), "{request_debug}");
    assert!(!request_debug.contains(token), "{request_debug}");
    assert!(!request_debug.contains(sse_key), "{request_debug}");
    assert!(request_debug.contains("<redacted>"), "{request_debug}");

    // Every redacted header in the driver list is rendered redacted by the header log form.
    let redact = crate_storage_s3::header_redact_list();
    let mut header = http_header_new(Some(&redact));
    for (name, value) in [
        ("authorization", "AWS4-HMAC-SHA256 secret"),
        ("x-amz-date", "20261224T000000Z"),
        ("x-amz-security-token", token),
        ("x-amz-server-side-encryption-customer-key", sse_key),
        ("x-amz-server-side-encryption-customer-key-md5", "md5value"),
    ] {
        http_header_put(
            &mut header,
            &crate_types::String::from_str(name),
            &crate_types::String::from_str(value),
        );
    }
    let mut rendered = std::string::String::new();
    crate_io::http::header::http_header_to_log(&header, &mut rendered);
    assert!(!rendered.contains(token), "{rendered}");
    assert!(!rendered.contains("secret"), "{rendered}");
    assert!(!rendered.contains("md5value"), "{rendered}");
    assert!(!rendered.contains("20261224T000000Z"), "{rendered}");
    assert_eq!(rendered.matches("<redacted>").count(), 5, "{rendered}");
}

/// Drive the oracle's single-PUT path through `stanza-create` and compare each PUT byte for byte
/// with our driver writing the same object body.
#[test]
fn oracle_put_request_matches_driver_bytes() {
    if !oracle_available() {
        eprintln!("skipping: oracle missing at {ORACLE}");
        return;
    }
    let pgdata =
        std::env::var("PGBR_PGDATA").unwrap_or_else(|_| "/var/lib/postgresql/16/main".to_string());
    if !std::path::Path::new(&pgdata)
        .join("global/pg_control")
        .exists()
    {
        eprintln!("skipping: no pg_control under PGBR_PGDATA={pgdata}");
        return;
    }

    let list = list_body(false, None, &[]);
    let head_not_found = response(404, "Not Found", &[], "");
    let mut responses = Vec::new();
    responses.extend(std::iter::repeat_n(head_not_found, 4));
    responses.push(xml_200(&list));
    responses.push(xml_200(&list));
    responses.extend(std::iter::repeat_n(response(200, "OK", &[], ""), 4));

    let oracle_server = MockServer::start(responses);
    let oracle = run_oracle_with(
        "put",
        oracle_server.port,
        "host",
        "http://s3.amazonaws.com",
        "/repo",
        Some(&pgdata),
        &["--stanza=test", "--no-online", "stanza-create"],
    );
    assert_eq!(
        oracle.code, 0,
        "oracle failed: {}{}",
        oracle.stdout, oracle.stderr
    );
    assert_eq!(
        oracle_server.attempts(),
        10,
        "oracle request sequence changed"
    );

    let put_indices: Vec<usize> = (0..oracle_server.attempts())
        .filter(|idx| oracle_server.request(*idx).starts_with(b"PUT "))
        .collect();
    assert_eq!(put_indices.len(), 4, "expected four stanza-create writes");

    let our_server = MockServer::start(vec![response(200, "OK", &[], "")]);
    let mut param = base_param(our_server.port, S3UriStyle::Host, None);
    param.path = "/repo".to_string();
    param.part_size = 5 * 1024 * 1024;
    let driver = storage_s3_new(param).unwrap();

    for (our_idx, oracle_idx) in put_indices.iter().enumerate() {
        let oracle_request = oracle_server.request(*oracle_idx);
        let header_end = oracle_request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("oracle request header terminator")
            + 4;
        let header = String::from_utf8_lossy(&oracle_request[..header_end]).into_owned();
        let target = header
            .split_whitespace()
            .nth(1)
            .expect("request target")
            .to_string();
        let rel = target
            .strip_prefix("/repo/")
            .expect("oracle target under repo path")
            .to_string();
        let body = oracle_request[header_end..].to_vec();

        Storage::write_file(
            &driver,
            &rel,
            &body,
            &crate_storage::storage::write_options_default(),
        )
        .expect("our PUT");
        assert_eq!(our_server.attempts(), our_idx + 1);
        assert_request_matches(&oracle_request, &our_server.request(our_idx));
    }
}
