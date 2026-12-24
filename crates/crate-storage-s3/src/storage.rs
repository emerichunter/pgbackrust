//! S3 storage driver.
//!
//! Parity: `src/storage/s3/storage.c` (`StorageS3`, `storageS3New`, `storageS3Auth`,
//! `storageS3RequestAsync`/`storageS3Response`/`storageS3Request`, the list/info/remove core and
//! the credential flows), plus `read.c` and `write.c` in the sibling modules.
//!
//! The driver is a faithful port: it signs its own requests with `AWS4-HMAC-SHA256` (there is no
//! SDK, exactly as upstream links none), it speaks the crate's own HTTP/1.1 client, and it maps a
//! failed request through `httpRequestError()` so the error text — request dump, redacted headers
//! and XML body — is byte-identical. Retries, including the "the same signed bytes are resent"
//! contract, live in the HTTP layer the previous round delivered.
//!
//! # Redaction
//!
//! The secret access key and session token are held in [`AuthState`], which deliberately does not
//! implement a logging form. Every render of a request or error goes through the header redact
//! list ([`HEADER_REDACT_LIST`]), so `authorization`, `x-amz-date` and `x-amz-security-token` — and
//! the SSE-C key headers — become `<redacted>` in any error or debug dump.

use std::cell::RefCell;
use std::rc::Rc;

use crate_error::name::{ASSERT, FORMAT, OPTION_INVALID, PROTOCOL, SERVICE};
use crate_error::{Error, error_type};
use crate_io::http::client::{HttpClient, http_client_new};
use crate_io::http::header::{
    HttpHeader, http_header_add, http_header_dup, http_header_get, http_header_list,
    http_header_new, http_header_put,
};
use crate_io::http::query::{HttpQuery, http_query_add, http_query_new, http_query_render};
use crate_io::http::request::{
    HTTP_VERB_GET, HTTP_VERB_HEAD, HTTP_VERB_POST, HttpRequest, http_request_error,
    http_request_new, http_request_response,
};
use crate_io::http::response::{
    HttpResponse, http_response_code, http_response_content, http_response_header,
};
use crate_io::http::url::{
    HttpProtocolType, http_url_host, http_url_new_parse, http_url_path, http_url_port,
};
use crate_io::socket::client::sck_client_new;
use crate_io::tls::client::{TlsClientNewParam, tls_client_new};
use crate_storage::storage::{FileType, InfoLevel, Storage, StorageInfo, WriteOptions, level_ge};
use crate_types::buffer::Buffer;
use crate_types::{String as CString, StringList};

use crate::common::{
    base64_decode, cvt_time, format_utc, hmac_sha256, kms_context_base64, md5_base64, sha256_hex,
    sha256_zero_hex,
};
use crate::read::{S3Read, storage_read_s3_new};
use crate::xml::XmlDocument;

// The upstream `Storage` trait uses `&self` for every operation, so the mutable authentication
// state lives behind a `RefCell` and the driver is shared between the trait methods and the read
// and write objects.
use crate::write::{S3Write, storage_write_s3_new};

/// `STORAGE_S3_TYPE` (`STRID6("s3", 0x7d31)`).
pub const STORAGE_S3_TYPE: u64 = 0x7d31;

// ─── S3 query tokens ─────────────────────────────────────────────────────

const QUERY_CONTINUATION_TOKEN: &str = "continuation-token";
const QUERY_DELETE: &str = "delete";
const QUERY_DELIMITER: &str = "delimiter";
const QUERY_KEY_MARKER: &str = "key-marker";
const QUERY_LIST_TYPE: &str = "list-type";
const QUERY_PREFIX: &str = "prefix";
const QUERY_VERSION_ID_MARKER: &str = "version-id-marker";
const QUERY_VERSIONS: &str = "versions";
const QUERY_VALUE_LIST_TYPE_2: &str = "2";

// ─── S3 headers ──────────────────────────────────────────────────────────

const HEADER_CONTENT_SHA256: &str = "x-amz-content-sha256";
const HEADER_DATE: &str = "x-amz-date";
const HEADER_TOKEN: &str = "x-amz-security-token";
const HEADER_SRVSDENC: &str = "x-amz-server-side-encryption";
const HEADER_SRVSDENC_KMS: &str = "aws:kms";
const HEADER_SRVSDENC_KMSKEYID: &str = "x-amz-server-side-encryption-aws-kms-key-id";
const HEADER_SRVSDENC_CONTEXT: &str = "x-amz-server-side-encryption-context";
const HEADER_SSECUSTKEY_ALGO: &str = "x-amz-server-side-encryption-customer-algorithm";
const HEADER_SSECUSTKEY_AES256: &str = "AES256";
const HEADER_SSECUSTKEY_KEY: &str = "x-amz-server-side-encryption-customer-key";
const HEADER_SSECUSTKEY_KEY_MD5: &str = "x-amz-server-side-encryption-customer-key-md5";
const HEADER_TAGGING: &str = "x-amz-tagging";
const HEADER_REQUEST_PAYER: &str = "x-amz-request-payer";
const HEADER_REQUEST_PAYER_VALUE: &str = "requester";

const HEADER_AUTHORIZATION: &str = "authorization";
const HEADER_CONTENT_LENGTH: &str = "content-length";
const HEADER_CONTENT_MD5: &str = "content-md5";
const HEADER_HOST: &str = "host";
const HEADER_LAST_MODIFIED: &str = "last-modified";

// ─── AWS4 constants ──────────────────────────────────────────────────────

const AWS4: &str = "AWS4";
const AWS4_REQUEST: &str = "aws4_request";
const AWS4_HMAC_SHA256: &str = "AWS4-HMAC-SHA256";

// ─── Credential defaults ─────────────────────────────────────────────────

const S3_CREDENTIAL_HOST: &str = "169.254.169.254";
const S3_CREDENTIAL_PORT: u32 = 80;
const S3_CREDENTIAL_PATH: &str = "/latest/meta-data/iam/security-credentials";
const S3_CREDENTIAL_RENEW_SEC: i64 = 5 * 60;

/// Headers redacted from every log line, request dump and error message (`storage.c:1315`).
#[must_use]
pub fn header_redact_list() -> StringList {
    let mut list = StringList::new();
    for name in [
        HEADER_AUTHORIZATION,
        HEADER_DATE,
        HEADER_SSECUSTKEY_KEY,
        HEADER_SSECUSTKEY_KEY_MD5,
        HEADER_TOKEN,
    ] {
        list.add(&crate::ts(name));
    }
    list
}

/// Key type, upstream `StorageS3KeyType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3KeyType {
    /// Explicit shared key.
    Shared = 0,
    /// IAM role on an EC2 instance.
    Auto = 1,
    /// Web identity (EKS IRSA).
    WebId = 2,
    /// Pod identity (EKS Pod Identity).
    PodId = 3,
    /// External credential process.
    Process = 4,
}

impl S3KeyType {
    /// Map the config sequence value, defaulting to `Shared` for an out-of-range value.
    #[must_use]
    pub fn from_seq(seq: u32) -> Self {
        match seq {
            1 => S3KeyType::Auto,
            2 => S3KeyType::WebId,
            3 => S3KeyType::PodId,
            4 => S3KeyType::Process,
            _ => S3KeyType::Shared,
        }
    }
}

/// URI style, upstream `StorageS3UriStyle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3UriStyle {
    /// Virtual-hosted style (`bucket.endpoint`).
    Host = 0,
    /// Path style (`endpoint/bucket`).
    Path = 1,
}

impl S3UriStyle {
    /// Map the config sequence value, defaulting to `Host`.
    #[must_use]
    pub fn from_seq(seq: u32) -> Self {
        match seq {
            1 => S3UriStyle::Path,
            _ => S3UriStyle::Host,
        }
    }
}

/// A reference-counted HTTP client, as the crate's HTTP layer requires.
type HttpClientRef = Rc<RefCell<HttpClient>>;

/// S3 constructor parameters, grouping upstream's positional arguments.
#[derive(Clone, Debug)]
pub struct S3NewParam {
    /// Repository path.
    pub path: String,
    /// Is the storage writable?
    pub write: bool,
    /// Bucket name.
    pub bucket: String,
    /// Endpoint host (no scheme), as resolved by the helper.
    pub endpoint: String,
    /// Signing region.
    pub region: String,
    /// Signing service (default `s3`).
    pub service: String,
    /// Key type.
    pub key_type: S3KeyType,
    /// URI style.
    pub uri_style: S3UriStyle,
    /// Access key (shared key type).
    pub access_key: Option<String>,
    /// Secret access key (shared key type).
    pub secret_access_key: Option<String>,
    /// Session token.
    pub security_token: Option<String>,
    /// Server-side encryption key id (KMS).
    pub kms_key_id: Option<String>,
    /// KMS encryption context (ordered pairs).
    pub kms_context: Vec<(String, String)>,
    /// Base64 SSE-C customer key.
    pub sse_customer_key: Option<String>,
    /// Role for the temporary credential flows.
    pub cred_role: Option<String>,
    /// Token file for the web-id/pod-id flows.
    pub token_file: Option<String>,
    /// Credential URL for the pod-id flow.
    pub cred_url: Option<String>,
    /// Command for the process flow.
    pub cred_cmd: Vec<String>,
    /// STS host for the web-id flow.
    pub sts_host: Option<String>,
    /// Multipart part size.
    pub part_size: usize,
    /// Object tags (ordered pairs).
    pub tag: Vec<(String, String)>,
    /// Explicit connection host (upstream `host`).
    pub host: Option<String>,
    /// Connection port.
    pub port: u32,
    /// Timeout in milliseconds.
    pub timeout_ms: u64,
    /// Protocol type.
    pub protocol_type: HttpProtocolType,
    /// Verify the TLS peer?
    pub verify_peer: bool,
    /// CA file.
    pub ca_file: Option<String>,
    /// CA path.
    pub ca_path: Option<String>,
    /// Requester pays?
    pub requester_pays: bool,
    /// Prefetch flag.
    pub prefetch: u32,
    /// Read-over amount.
    pub read_over: u64,
}

/// The mutable authentication state (credentials plus the cached signing key).
///
/// Kept out of [`StorageS3`]'s public surface and without a logging form, so a secret cannot be
/// rendered by accident.
struct AuthState {
    access_key: Option<String>,
    secret_access_key: Option<String>,
    security_token: Option<String>,
    cred_expiration_time: i64,
    signing_key_date: String,
    signing_key: Option<Vec<u8>>,
}

impl std::fmt::Debug for AuthState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret key or the token.
        f.debug_struct("AuthState")
            .field("access_key", &self.access_key)
            .field("cred_expiration_time", &self.cred_expiration_time)
            .field("signing_key_date", &self.signing_key_date)
            .finish_non_exhaustive()
    }
}

/// The credential-flow endpoints.
#[derive(Debug)]
struct CredState {
    http_client: Option<HttpClientRef>,
    host: Option<String>,
    path: Option<String>,
    role: RefCell<Option<String>>,
    token_file: Option<String>,
    cmd: Vec<String>,
}

/// The S3 storage driver.
pub struct StorageS3 {
    http_client: HttpClientRef,
    header_redact_list: StringList,
    bucket: String,
    region: String,
    signing_service: String,
    key_type: S3KeyType,
    auth: RefCell<AuthState>,
    kms_key_id: Option<String>,
    kms_context: Option<String>,
    sse_customer_key: Option<String>,
    sse_customer_key_md5: Option<String>,
    part_size: usize,
    tag: Option<String>,
    delete_max: usize,
    uri_style: S3UriStyle,
    bucket_endpoint: String,
    requester_pays: bool,
    cred: CredState,
    base_path: String,
    write: bool,
    prefetch: u32,
    read_over: u64,
}

impl std::fmt::Debug for StorageS3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageS3")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("signing_service", &self.signing_service)
            .field("key_type", &self.key_type)
            .field("uri_style", &self.uri_style)
            .field("bucket_endpoint", &self.bucket_endpoint)
            .field("base_path", &self.base_path)
            .finish_non_exhaustive()
    }
}

/// Parameters for an asynchronous request, upstream `StorageS3RequestAsyncParam`.
#[derive(Debug, Default)]
pub struct RequestAsyncParam<'a> {
    /// Headers.
    pub header: Option<&'a HttpHeader>,
    /// Query parameters.
    pub query: Option<&'a HttpQuery>,
    /// Request content.
    pub content: Option<&'a [u8]>,
    /// Enable server-side encryption?
    pub sse_kms: bool,
    /// Enable SSE-C?
    pub sse_c: bool,
    /// Add tags when available?
    pub tag: bool,
}

/// Parameters for a synchronous request, upstream `StorageS3RequestParam`.
#[derive(Debug, Default)]
pub struct RequestParam<'a> {
    /// Headers.
    pub header: Option<&'a HttpHeader>,
    /// Query parameters.
    pub query: Option<&'a HttpQuery>,
    /// Request content.
    pub content: Option<&'a [u8]>,
    /// Allow a missing file (the caller checks the code)?
    pub allow_missing: bool,
    /// Return a response whose body is streamable?
    pub content_io: bool,
    /// Enable server-side encryption?
    pub sse_kms: bool,
    /// Enable SSE-C?
    pub sse_c: bool,
    /// Add tags when available?
    pub tag: bool,
}

impl StorageS3 {
    /// The public HTTP verb `DELETE`, upstream `HTTP_VERB_DELETE`.
    pub const VERB_DELETE: &'static str = "DELETE";
    /// The public HTTP verb `PUT`, upstream `HTTP_VERB_PUT`.
    pub const VERB_PUT: &'static str = "PUT";

    /// The bucket endpoint (`bucket.endpoint` for host style, else `endpoint`).
    #[must_use]
    pub fn bucket_endpoint(&self) -> &str {
        &self.bucket_endpoint
    }

    /// The part size.
    #[must_use]
    pub fn part_size(&self) -> usize {
        self.part_size
    }

    /// Set the delete batch size (test hook, upstream `driver->deleteMax`).
    pub fn set_delete_max(&mut self, value: usize) {
        self.delete_max = value;
    }

    /// Set the part size (test hook, upstream `driver->partSize`).
    pub fn set_part_size(&mut self, value: usize) {
        self.part_size = value;
    }

    /// The configured prefetch count (upstream `interface.prefetch`).
    #[must_use]
    pub fn prefetch(&self) -> u32 {
        self.prefetch
    }

    /// The configured read-over amount (upstream `interface.readOver`).
    #[must_use]
    pub fn read_over(&self) -> u64 {
        self.read_over
    }

    /// The current credential role (test hook, upstream `driver->credRole`).
    #[must_use]
    pub fn cred_role(&self) -> Option<String> {
        self.cred.role.borrow().clone()
    }

    /// The current access key (test hook, upstream `driver->accessKey`).
    #[must_use]
    pub fn access_key(&self) -> Option<String> {
        self.auth.borrow().access_key.clone()
    }

    /// The current security token (test hook, upstream `driver->securityToken`).
    #[must_use]
    pub fn security_token(&self) -> Option<String> {
        self.auth.borrow().security_token.clone()
    }

    /// The cached signing key (test hook, upstream `driver->signingKey`).
    #[must_use]
    pub fn signing_key(&self) -> Option<Vec<u8>> {
        self.auth.borrow().signing_key.clone()
    }

    /// Override the credential HTTP client (test hook, upstream `driver->credHttpClient`).
    pub fn set_cred_http_client(&mut self, client: HttpClientRef) {
        self.cred.http_client = Some(client);
    }

    /// Absolute request path for a relative name, mirroring the generic storage join.
    fn abs(&self, path: &str) -> String {
        if path.starts_with('/') || self.base_path.is_empty() {
            path.to_string()
        } else if self.base_path == "/" {
            format!("/{path}")
        } else {
            format!("{}/{}", self.base_path.trim_end_matches('/'), path)
        }
    }

    /// Process a request asynchronously, upstream `storageS3RequestAsync()`.
    ///
    /// # Errors
    /// Any credential, signing or transport error.
    pub fn storage_s3_request_async(
        &self,
        verb: &str,
        path: &str,
        param: RequestAsyncParam<'_>,
    ) -> Result<HttpRequest, Error> {
        let request_header = match param.header {
            Some(header) => http_header_dup(Some(header), Some(&self.header_redact_list))
                .expect("header duplicate of Some is Some"),
            None => http_header_new(Some(&self.header_redact_list)),
        };
        let mut request_header = request_header;

        // Set content length.
        let content_length = match param.content {
            Some(content) if !content.is_empty() => content.len().to_string(),
            _ => "0".to_string(),
        };
        http_header_add(
            &mut request_header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts(&content_length),
        );

        // Calculate content-md5 when there is content.
        if let Some(content) = param.content {
            let md5 = md5_base64(content)?;
            http_header_add(
                &mut request_header,
                &crate::ts(HEADER_CONTENT_MD5),
                &crate::ts(&md5),
            );
        }

        if self.requester_pays {
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_REQUEST_PAYER),
                &crate::ts(HEADER_REQUEST_PAYER_VALUE),
            );
        }

        if param.sse_kms
            && let Some(kms_key_id) = &self.kms_key_id
        {
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_SRVSDENC),
                &crate::ts(HEADER_SRVSDENC_KMS),
            );
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_SRVSDENC_KMSKEYID),
                &crate::ts(kms_key_id),
            );

            if let Some(context) = &self.kms_context {
                http_header_put(
                    &mut request_header,
                    &crate::ts(HEADER_SRVSDENC_CONTEXT),
                    &crate::ts(context),
                );
            }
        }

        if param.sse_c
            && let Some(customer_key) = &self.sse_customer_key
        {
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_SSECUSTKEY_ALGO),
                &crate::ts(HEADER_SSECUSTKEY_AES256),
            );
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_SSECUSTKEY_KEY),
                &crate::ts(customer_key),
            );
            let key_md5 = self.sse_customer_key_md5.clone().unwrap_or_default();
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_SSECUSTKEY_KEY_MD5),
                &crate::ts(&key_md5),
            );
        }

        if param.tag
            && let Some(tag) = &self.tag
        {
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_TAGGING),
                &crate::ts(tag),
            );
        }

        // Path-style URIs carry the bucket in the path.
        let path = if self.uri_style == S3UriStyle::Path {
            format!("/{}{}", self.bucket, path)
        } else {
            path.to_string()
        };

        // Renew temporary credentials when they are close to expiry.
        self.maybe_renew_credentials()?;

        // Encode the path.
        let encoded = crate_io::http::common::http_uri_encode(Some(&crate::ts(&path)), true)
            .map(|encoded| encoded.log_text())
            .unwrap_or(path);

        let date_time = format_utc(now_epoch());
        let payload_hash = match param.content {
            Some(content) if !content.is_empty() => sha256_hex(content)?,
            _ => sha256_zero_hex()?,
        };

        self.storage_s3_auth(
            verb,
            &encoded,
            param.query,
            &date_time,
            &mut request_header,
            &payload_hash,
        )?;

        let content_buffer = param.content.map(Buffer::from_bytes);

        http_request_new(
            &self.http_client,
            &crate::ts(verb),
            &crate::ts(&encoded),
            param.query,
            Some(&request_header),
            content_buffer.as_ref(),
        )
    }

    /// Get the response for an asynchronous request, upstream `storageS3Response()`.
    ///
    /// # Errors
    /// The transport error, or a `protocol` error for a non-OK response that is not an allowed
    /// missing file.
    pub fn storage_s3_response(
        request: &mut HttpRequest,
        allow_missing: bool,
        content_io: bool,
    ) -> Result<HttpResponse, Error> {
        let mut response = http_request_response(request, !content_io)?;

        if !response.http_response_code_ok()
            && (!allow_missing || http_response_code(&response) != 404)
        {
            return Err(http_request_error(request, &mut response));
        }

        Ok(response)
    }

    /// Perform a synchronous request, upstream `storageS3Request()`.
    ///
    /// # Errors
    /// Any credential, signing, transport or response error.
    pub fn storage_s3_request(
        &self,
        verb: &str,
        path: &str,
        param: RequestParam<'_>,
    ) -> Result<HttpResponse, Error> {
        let mut request = self.storage_s3_request_async(
            verb,
            path,
            RequestAsyncParam {
                header: param.header,
                query: param.query,
                content: param.content,
                sse_kms: param.sse_kms,
                sse_c: param.sse_c,
                tag: param.tag,
            },
        )?;

        Self::storage_s3_response(&mut request, param.allow_missing, param.content_io)
    }

    /// Generate the `Authorization` header, upstream `storageS3Auth()` (`storage.c:148`).
    ///
    /// # Errors
    /// An `assert` error only for an unknown hash type in the HMAC/SHA helpers.
    pub fn storage_s3_auth(
        &self,
        verb: &str,
        path: &str,
        query: Option<&HttpQuery>,
        date_time: &str,
        http_header: &mut HttpHeader,
        payload_hash: &str,
    ) -> Result<(), Error> {
        if date_time.len() < 8 {
            return Err(Error::throw(
                error_type(FORMAT),
                format!("invalid date/time '{date_time}'"),
            ));
        }

        let date = &date_time[..8];

        http_header_put(
            http_header,
            &crate::ts(HEADER_CONTENT_SHA256),
            &crate::ts(payload_hash),
        );
        http_header_put(http_header, &crate::ts(HEADER_DATE), &crate::ts(date_time));
        http_header_put(
            http_header,
            &crate::ts(HEADER_HOST),
            &crate::ts(&self.bucket_endpoint),
        );

        if let Some(token) = &self.auth.borrow().security_token {
            http_header_put(http_header, &crate::ts(HEADER_TOKEN), &crate::ts(token));
        }

        let header_list = http_header_list(http_header);

        let query_render = query
            .and_then(|query| http_query_render(query, false))
            .map_or_else(std::string::String::new, |rendered| rendered.log_text());

        let mut canonical_request = format!("{verb}\n{path}\n{query_render}\n");
        let mut signed_headers = std::string::String::new();

        for header_idx in 0..header_list.size() {
            let header_key = header_list.get(header_idx);
            let lower = header_key.log_text().to_lowercase();

            // Authorization (present on retry) and content-length are not signed.
            if lower == HEADER_AUTHORIZATION || lower == HEADER_CONTENT_LENGTH {
                continue;
            }

            let value = http_header_get(http_header, header_key)
                .map_or_else(std::string::String::new, CString::log_text);
            canonical_request.push_str(&format!("{lower}:{value}\n"));

            if signed_headers.is_empty() {
                signed_headers = lower;
            } else {
                signed_headers.push(';');
                signed_headers.push_str(&lower);
            }
        }

        canonical_request.push_str(&format!("\n{signed_headers}\n{payload_hash}"));

        let string_to_sign = format!(
            "{AWS4_HMAC_SHA256}\n{date_time}\n{date}/{}/{}/\
             {AWS4_REQUEST}\n{}",
            self.region,
            self.signing_service,
            sha256_hex(canonical_request.as_bytes())?
        );

        // Regenerate the signing key once a day.
        {
            let mut auth = self.auth.borrow_mut();

            if auth.signing_key_date != date {
                let date_key = hmac_sha256(
                    format!("{AWS4}{}", auth.secret_access_key.as_deref().unwrap_or("")).as_bytes(),
                    date.as_bytes(),
                )?;
                let region_key = hmac_sha256(&date_key, self.region.as_bytes())?;
                let service_key = hmac_sha256(&region_key, self.signing_service.as_bytes())?;
                auth.signing_key = Some(hmac_sha256(&service_key, AWS4_REQUEST.as_bytes())?);
                auth.signing_key_date = date.to_string();
            }
        }

        let (access_key, signature) = {
            let auth = self.auth.borrow();
            let signing_key = auth
                .signing_key
                .as_ref()
                .expect("signing key generated above");
            let signature =
                crate::common::hex_encode(&hmac_sha256(signing_key, string_to_sign.as_bytes())?);
            (auth.access_key.clone().unwrap_or_default(), signature)
        };

        let authorization = format!(
            "{AWS4_HMAC_SHA256} Credential={access_key}/{date}/{}/{}/\
             {AWS4_REQUEST},SignedHeaders={signed_headers},Signature={signature}",
            self.region, self.signing_service
        );

        http_header_put(
            http_header,
            &crate::ts(HEADER_AUTHORIZATION),
            &crate::ts(&authorization),
        );

        Ok(())
    }

    /// Renew temporary credentials if they are within the renewal window, upstream the block at
    /// `storage.c:626`.
    fn maybe_renew_credentials(&self) -> Result<(), Error> {
        let expiring = {
            let auth = self.auth.borrow();
            auth.cred_expiration_time != 0
                && (auth.cred_expiration_time - now_epoch()) < S3_CREDENTIAL_RENEW_SEC
        };

        if !expiring {
            return Ok(());
        }

        // Free the old credentials.
        {
            let mut auth = self.auth.borrow_mut();
            auth.access_key = None;
            auth.secret_access_key = None;
            auth.security_token = None;
        }

        match self.key_type {
            S3KeyType::Process => self.auth_process()?,
            S3KeyType::Auto | S3KeyType::PodId | S3KeyType::WebId => {
                // Upstream sets content-length and host on the shared credential header before
                // handing it to the flow (`storage.c:636`).
                let mut cred_header = http_header_new(None);
                http_header_add(
                    &mut cred_header,
                    &crate::ts(HEADER_CONTENT_LENGTH),
                    &crate::ts("0"),
                );
                http_header_add(
                    &mut cred_header,
                    &crate::ts(HEADER_HOST),
                    &crate::ts(self.cred.host.as_deref().unwrap_or("")),
                );

                match self.key_type {
                    S3KeyType::Auto => self.auth_auto(&mut cred_header)?,
                    S3KeyType::PodId => self.auth_pod_id(&cred_header)?,
                    S3KeyType::WebId => self.auth_web_id(&cred_header)?,
                    S3KeyType::Process | S3KeyType::Shared => {}
                }
            }
            S3KeyType::Shared => {}
        }

        // Reset the signing-key date so it is regenerated with the new credentials.
        self.auth.borrow_mut().signing_key_date = "YYYYMMDD".to_string();

        Ok(())
    }

    /// Process credential provider, upstream `storageS3AuthProcess()`.
    fn auth_process(&self) -> Result<(), Error> {
        let mut cmd_list = StringList::new();
        for part in &self.cred.cmd {
            cmd_list.add(&crate::ts(part));
        }
        let output = crate_system::exec::exec_one(&cmd_list);
        let value = crate_types::json::json_to_var(&output).ok_or_else(|| {
            Error::throw(
                error_type(FORMAT),
                "invalid JSON in process credential output",
            )
        })?;
        let kv = crate_types::variant::var_kv(&value);

        let access_key = kv_str(kv, "AccessKeyId");
        let secret_key = kv_str(kv, "SecretAccessKey");
        let token = kv_str(kv, "SessionToken");
        let expiration = kv_str(kv, "Expiration");

        check_credential(access_key.as_ref(), "access key missing")?;
        check_credential(secret_key.as_ref(), "secret access key missing")?;
        check_credential(token.as_ref(), "session token missing")?;
        let expiration =
            expiration.ok_or_else(|| Error::throw(error_type(FORMAT), "expiration missing"))?;

        let mut auth = self.auth.borrow_mut();
        auth.access_key = access_key;
        auth.secret_access_key = secret_key;
        auth.security_token = token;
        auth.cred_expiration_time = cvt_time(&expiration)?;
        Ok(())
    }

    /// IAM-role credential flow, upstream `storageS3AuthAuto()`.
    fn auth_auto(&self, header: &mut HttpHeader) -> Result<(), Error> {
        let client = self.require_cred_client()?;
        let timeout = client.borrow().http_client_timeout();

        let mut token_header =
            http_header_dup(Some(header), None).expect("credential header is present");
        http_header_add(
            &mut token_header,
            &crate::ts("x-aws-ec2-metadata-token-ttl-seconds"),
            &crate::ts(&format!("{}", timeout / 1000 * 3)),
        );

        let mut request = http_request_new(
            &client,
            &crate::ts(Self::VERB_PUT),
            &crate::ts("/latest/api/token"),
            None,
            Some(&token_header),
            None,
        )?;
        let mut response = http_request_response(&mut request, true)?;

        if response.http_response_code_ok() {
            let token =
                String::from_utf8_lossy(http_response_content(&mut response)?.bytes()).into_owned();
            http_header_add(
                header,
                &crate::ts("x-aws-ec2-metadata-token"),
                &crate::ts(&token),
            );
        }

        let role = self.cred.role.borrow().clone();
        let role = match role {
            Some(role) => role,
            None => {
                let mut request = http_request_new(
                    &client,
                    &crate::ts(HTTP_VERB_GET),
                    &crate::ts(S3_CREDENTIAL_PATH),
                    None,
                    Some(header),
                    None,
                )?;
                let mut response = http_request_response(&mut request, true)?;

                if http_response_code(&response) == 404 {
                    return Err(Error::throw(
                        error_type(PROTOCOL),
                        "role to retrieve temporary credentials not found\n\
                         HINT: is a valid IAM role associated with this instance?",
                    ));
                } else if !response.http_response_code_ok() {
                    return Err(http_request_error(&request, &mut response));
                }

                let role = String::from_utf8_lossy(http_response_content(&mut response)?.bytes())
                    .into_owned();
                *self.cred.role.borrow_mut() = Some(role.clone());
                role
            }
        };

        let mut request = http_request_new(
            &client,
            &crate::ts(HTTP_VERB_GET),
            &crate::ts(&format!("{S3_CREDENTIAL_PATH}/{role}")),
            None,
            Some(header),
            None,
        )?;
        let mut response = http_request_response(&mut request, true)?;

        if http_response_code(&response) == 404 {
            return Err(Error::throw(
                error_type(PROTOCOL),
                format!(
                    "role '{role}' not found\n\
                     HINT: is '{role}' a valid IAM role associated with this instance?"
                ),
            ));
        } else if !response.http_response_code_ok() {
            return Err(http_request_error(&request, &mut response));
        }

        let body =
            String::from_utf8_lossy(http_response_content(&mut response)?.bytes()).into_owned();
        let value = crate_types::json::json_to_var(&crate::ts(&body)).ok_or_else(|| {
            Error::throw(error_type(FORMAT), "invalid JSON in credential response")
        })?;
        let kv = crate_types::variant::var_kv(&value);

        let code = kv_str(kv, "Code");
        let code = code.ok_or_else(|| Error::throw(error_type(FORMAT), "error code missing"))?;
        if code != "Success" {
            return Err(Error::throw(
                error_type(FORMAT),
                format!("unable to retrieve temporary credentials: {code}"),
            ));
        }

        let access_key = kv_str(kv, "AccessKeyId");
        let secret_key = kv_str(kv, "SecretAccessKey");
        let token = kv_str(kv, "Token");
        check_credential(access_key.as_ref(), "access key missing")?;
        check_credential(secret_key.as_ref(), "secret access key missing")?;
        check_credential(token.as_ref(), "token missing")?;
        let expiration = kv_str(kv, "Expiration")
            .ok_or_else(|| Error::throw(error_type(FORMAT), "expiration missing"))?;

        let mut auth = self.auth.borrow_mut();
        auth.access_key = access_key;
        auth.secret_access_key = secret_key;
        auth.security_token = token;
        auth.cred_expiration_time = cvt_time(&expiration)?;
        Ok(())
    }

    /// Web identity credential flow, upstream `storageS3AuthWebId()`.
    fn auth_web_id(&self, header: &HttpHeader) -> Result<(), Error> {
        let client = self.require_cred_client()?;
        let token_file = self.cred.token_file.clone().ok_or_else(|| {
            Error::throw(
                error_type(OPTION_INVALID),
                "web identity token file missing",
            )
        })?;
        let web_id_token = read_token_file(&token_file)?;
        let role =
            self.cred.role.borrow().clone().ok_or_else(|| {
                Error::throw(error_type(OPTION_INVALID), "web identity role missing")
            })?;

        let mut redact_list = StringList::new();
        redact_list.add(&crate::ts("WebIdentityToken"));

        let mut query = http_query_new(None, Some(&redact_list));
        http_query_add(
            &mut query,
            &crate::ts("Action"),
            &crate::ts("AssumeRoleWithWebIdentity"),
        )?;
        http_query_add(&mut query, &crate::ts("RoleArn"), &crate::ts(&role))?;
        http_query_add(
            &mut query,
            &crate::ts("RoleSessionName"),
            &crate::ts("pgBackRest"),
        )?;
        http_query_add(&mut query, &crate::ts("Version"), &crate::ts("2011-06-15"))?;
        http_query_add(
            &mut query,
            &crate::ts("WebIdentityToken"),
            &crate::ts(&web_id_token),
        )?;

        let mut request = http_request_new(
            &client,
            &crate::ts(HTTP_VERB_GET),
            &crate::ts("/"),
            Some(&query),
            Some(header),
            None,
        )?;
        let mut response = http_request_response(&mut request, true)?;

        if !response.http_response_code_ok() {
            return Err(http_request_error(&request, &mut response));
        }

        let body = http_response_content(&mut response)?.bytes().to_vec();
        let doc = XmlDocument::from_buffer(&body)?;

        let result_node = doc
            .root()
            .child("AssumeRoleWithWebIdentityResult", true)?
            .ok_or_else(|| {
                Error::throw(
                    error_type(ASSERT),
                    "AssumeRoleWithWebIdentityResult missing",
                )
            })?;
        let cred = result_node
            .child("Credentials", true)?
            .ok_or_else(|| Error::throw(error_type(ASSERT), "Credentials missing"))?;

        let access_key = cred
            .child("AccessKeyId", true)?
            .map(|node| node.content().log_text());
        let secret_key = cred
            .child("SecretAccessKey", true)?
            .map(|node| node.content().log_text());
        let token = cred
            .child("SessionToken", true)?
            .map(|node| node.content().log_text());
        check_credential(access_key.as_ref(), "access key missing")?;
        check_credential(secret_key.as_ref(), "secret access key missing")?;
        check_credential(token.as_ref(), "token missing")?;
        let expiration = cred
            .child("Expiration", true)?
            .map(|node| node.content().log_text())
            .ok_or_else(|| Error::throw(error_type(FORMAT), "expiration missing"))?;

        let mut auth = self.auth.borrow_mut();
        auth.access_key = access_key;
        auth.secret_access_key = secret_key;
        auth.security_token = token;
        auth.cred_expiration_time = cvt_time(&expiration)?;
        Ok(())
    }

    /// Pod identity credential flow, upstream `storageS3AuthPodId()`.
    fn auth_pod_id(&self, credential_header: &HttpHeader) -> Result<(), Error> {
        let client = self.require_cred_client()?;
        let token_file = self.cred.token_file.clone().ok_or_else(|| {
            Error::throw(
                error_type(OPTION_INVALID),
                "pod identity token file missing",
            )
        })?;
        let token = read_token_file(&token_file)?;
        let path =
            self.cred.path.clone().ok_or_else(|| {
                Error::throw(error_type(OPTION_INVALID), "pod identity url missing")
            })?;

        let mut header = http_header_dup(Some(credential_header), Some(&self.header_redact_list))
            .expect("credential header is present");
        http_header_add(
            &mut header,
            &crate::ts(HEADER_AUTHORIZATION),
            &crate::ts(&token),
        );

        let mut request = http_request_new(
            &client,
            &crate::ts(HTTP_VERB_GET),
            &crate::ts(&path),
            None,
            Some(&header),
            None,
        )?;
        let mut response = http_request_response(&mut request, true)?;

        if !response.http_response_code_ok() {
            return Err(http_request_error(&request, &mut response));
        }

        let body =
            String::from_utf8_lossy(http_response_content(&mut response)?.bytes()).into_owned();
        let value = crate_types::json::json_to_var(&crate::ts(&body)).ok_or_else(|| {
            Error::throw(error_type(FORMAT), "invalid JSON in credential response")
        })?;
        let kv = crate_types::variant::var_kv(&value);

        let access_key = kv_str(kv, "AccessKeyId");
        let secret_key = kv_str(kv, "SecretAccessKey");
        let token = kv_str(kv, "Token");
        check_credential(access_key.as_ref(), "access key missing")?;
        check_credential(secret_key.as_ref(), "secret access key missing")?;
        check_credential(token.as_ref(), "token missing")?;
        let expiration = kv_str(kv, "Expiration")
            .ok_or_else(|| Error::throw(error_type(FORMAT), "expiration missing"))?;

        let mut auth = self.auth.borrow_mut();
        auth.access_key = access_key;
        auth.secret_access_key = secret_key;
        auth.security_token = token;
        auth.cred_expiration_time = cvt_time(&expiration)?;
        Ok(())
    }

    fn require_cred_client(&self) -> Result<HttpClientRef, Error> {
        self.cred.http_client.clone().ok_or_else(|| {
            Error::throw(error_type(SERVICE), "credential HTTP client not configured")
        })
    }

    /// Get info for a file, upstream `storageS3Info()`.
    ///
    /// # Errors
    /// A transport or protocol error, or a `format` error when a required header is missing.
    pub fn info(&self, file: &str, level: InfoLevel) -> Result<StorageInfo, Error> {
        let response = self.storage_s3_request(
            HTTP_VERB_HEAD,
            file,
            RequestParam {
                allow_missing: true,
                sse_c: true,
                ..RequestParam::default()
            },
        )?;

        let mut result = StorageInfo {
            name: None,
            level,
            exists: response.http_response_code_ok(),
            file_type: FileType::File,
            size: 0,
            time_modified: 0,
            version_id: None,
            mode: 0,
            user_id: 0,
            group_id: 0,
            user: None,
            group: None,
            link_destination: None,
        };

        if level_ge(level, InfoLevel::Basic) && result.exists {
            let header = http_response_header(&response);

            let content_length = http_header_get(header, &crate::ts(HEADER_CONTENT_LENGTH));
            let content_length = content_length
                .ok_or_else(|| Error::throw(error_type(FORMAT), "content length missing"))?;
            result.size = content_length
                .log_text()
                .parse::<u64>()
                .map_err(|_| Error::throw(error_type(FORMAT), "invalid content length"))?;

            let last_modified = http_header_get(header, &crate::ts(HEADER_LAST_MODIFIED));
            let last_modified = last_modified
                .ok_or_else(|| Error::throw(error_type(FORMAT), "last modified missing"))?;
            result.time_modified = crate_io::http::common::http_date_to_time(last_modified)?;
        }

        Ok(result)
    }

    /// List a path, upstream `storageS3List()`.
    ///
    /// # Errors
    /// A transport, protocol or `format` error, including the truncation-marker checks.
    pub fn list(
        &self,
        path: &str,
        level: InfoLevel,
        expression: Option<&str>,
        target_time: i64,
    ) -> Result<Vec<StorageInfo>, Error> {
        self.list_internal(path, level, expression, false, target_time)
    }

    /// Recursive list used by path removal.
    fn list_internal(
        &self,
        path: &str,
        level: InfoLevel,
        expression: Option<&str>,
        recurse: bool,
        target_time: i64,
    ) -> Result<Vec<StorageInfo>, Error> {
        let base_prefix = if path.len() == 1 {
            std::string::String::new()
        } else {
            format!("{}/", path.trim_start_matches('/'))
        };

        let expression_prefix = expression
            .and_then(|expr| crate_system::reg_exp::reg_exp_prefix(Some(&crate::ts(expr))))
            .map(|prefix| prefix.log_text());

        let query_prefix = match &expression_prefix {
            None => base_prefix.clone(),
            Some(prefix) => {
                if base_prefix.is_empty() {
                    prefix.clone()
                } else {
                    format!("{base_prefix}{prefix}")
                }
            }
        };

        let mut base_query = http_query_new(None, None);
        if !recurse {
            http_query_add(
                &mut base_query,
                &crate::ts(QUERY_DELIMITER),
                &crate::ts("/"),
            )?;
        }
        if target_time != 0 {
            http_query_add(&mut base_query, &crate::ts(QUERY_VERSIONS), &crate::ts(""))?;
        } else {
            http_query_add(
                &mut base_query,
                &crate::ts(QUERY_LIST_TYPE),
                &crate::ts(QUERY_VALUE_LIST_TYPE_2),
            )?;
        }
        if !query_prefix.is_empty() {
            http_query_add(
                &mut base_query,
                &crate::ts(QUERY_PREFIX),
                &crate::ts(&query_prefix),
            )?;
        }

        let mut result = Vec::new();
        let mut name_last = std::string::String::new();
        let mut info_last: Option<StorageInfo> = None;

        let mut pending: Option<HttpRequest> = None;

        loop {
            let mut response = match pending.take() {
                Some(mut request) => Self::storage_s3_response(&mut request, false, false)?,
                None => self.storage_s3_request(
                    HTTP_VERB_GET,
                    "/",
                    RequestParam {
                        query: Some(&base_query),
                        ..RequestParam::default()
                    },
                )?,
            };

            let body = http_response_content(&mut response)?.bytes().to_vec();
            let doc = XmlDocument::from_buffer(&body)?;
            let root = doc.root();

            let next_query = if root
                .child("IsTruncated", true)?
                .map(|node| node.content().log_text())
                .as_deref()
                == Some("true")
            {
                let mut query_next = http_query_new(None, None);
                clone_query(&base_query, &mut query_next)?;

                if target_time != 0 {
                    let next_key = root
                        .child("NextKeyMarker", true)?
                        .map(|node| node.content().log_text())
                        .unwrap_or_default();
                    if next_key.is_empty() {
                        return Err(Error::throw(
                            error_type(FORMAT),
                            "NextKeyMarker may not be empty",
                        ));
                    }
                    http_query_add(
                        &mut query_next,
                        &crate::ts(QUERY_KEY_MARKER),
                        &crate::ts(&next_key),
                    )?;

                    let next_version = root
                        .child("NextVersionIdMarker", false)?
                        .map(|node| node.content().log_text())
                        .unwrap_or_default();
                    if !next_version.is_empty() {
                        http_query_add(
                            &mut query_next,
                            &crate::ts(QUERY_VERSION_ID_MARKER),
                            &crate::ts(&next_version),
                        )?;
                    }
                } else {
                    let token = root
                        .child("NextContinuationToken", true)?
                        .map(|node| node.content().log_text())
                        .unwrap_or_default();
                    if token.is_empty() {
                        return Err(Error::throw(
                            error_type(FORMAT),
                            "NextContinuationToken may not be empty",
                        ));
                    }
                    http_query_add(
                        &mut query_next,
                        &crate::ts(QUERY_CONTINUATION_TOKEN),
                        &crate::ts(&token),
                    )?;
                }

                Some(query_next)
            } else {
                None
            };

            // Common prefixes (paths).
            for sub_path in root.child_list("CommonPrefixes") {
                let mut name = sub_path
                    .child("Prefix", true)?
                    .map(|node| node.content().log_text())
                    .unwrap_or_default();
                name = name[base_prefix.len()..name.len() - 1].to_string();

                result.push(StorageInfo {
                    name: Some(name),
                    level,
                    exists: true,
                    file_type: if level_ge(level, InfoLevel::Type) {
                        FileType::Path
                    } else {
                        FileType::File
                    },
                    size: 0,
                    time_modified: 0,
                    version_id: None,
                    mode: 0,
                    user_id: 0,
                    group_id: 0,
                    user: None,
                    group: None,
                    link_destination: None,
                });
            }

            // Files (contents / versions).
            let file_nodes: Vec<&crate::xml::XmlNode> = if target_time != 0 {
                root.child_list_multi(&["Version", "DeleteMarker"])
            } else {
                root.child_list("Contents")
            };

            for file_node in file_nodes {
                let mut name = file_node
                    .child("Key", true)?
                    .map(|node| node.content().log_text())
                    .unwrap_or_default();
                if !base_prefix.is_empty() {
                    name = name[base_prefix.len()..].to_string();
                }

                if let Some(previous) = info_last.as_ref() {
                    if previous.exists && previous.name.as_deref() != Some(&name) {
                        result.push(previous.clone());
                        info_last = None;
                    }
                }

                if target_time != 0 {
                    let modified = cvt_time(
                        &file_node
                            .child("LastModified", true)?
                            .map(|node| node.content().log_text())
                            .unwrap_or_default(),
                    )?;

                    if modified > target_time {
                        continue;
                    }
                    if name_last == name {
                        continue;
                    }
                    if file_node.name() == "DeleteMarker" {
                        name_last = name;
                        info_last = None;
                        continue;
                    }
                }

                name_last = name.clone();
                let mut info = StorageInfo {
                    name: Some(name),
                    level,
                    exists: true,
                    file_type: FileType::File,
                    size: 0,
                    time_modified: 0,
                    version_id: None,
                    mode: 0,
                    user_id: 0,
                    group_id: 0,
                    user: None,
                    group: None,
                    link_destination: None,
                };

                if level_ge(level, InfoLevel::Basic) {
                    if target_time != 0 {
                        info.version_id = Some(
                            file_node
                                .child("VersionId", true)?
                                .map(|node| node.content().log_text())
                                .unwrap_or_default(),
                        );
                    } else {
                        info.time_modified = cvt_time(
                            &file_node
                                .child("LastModified", true)?
                                .map(|node| node.content().log_text())
                                .unwrap_or_default(),
                        )?;
                    }

                    info.size = file_node
                        .child("Size", true)?
                        .map(|node| node.content().log_text())
                        .unwrap_or_default()
                        .parse::<u64>()
                        .map_err(|_| Error::throw(error_type(FORMAT), "invalid size"))?;
                }

                info_last = Some(info);
            }

            match next_query {
                Some(query_next) => {
                    pending = Some(self.storage_s3_request_async(
                        HTTP_VERB_GET,
                        "/",
                        RequestAsyncParam {
                            query: Some(&query_next),
                            ..RequestAsyncParam::default()
                        },
                    )?);
                }
                None => break,
            }
        }

        if let Some(info) = info_last
            && info.exists
        {
            result.push(info);
        }

        Ok(result)
    }

    /// Remove a single file, upstream `storageS3Remove()`.
    ///
    /// # Errors
    /// A transport or protocol error.
    pub fn remove(&self, file: &str) -> Result<(), Error> {
        self.storage_s3_request(StorageS3::VERB_DELETE, file, RequestParam::default())?;
        Ok(())
    }

    /// Remove a path recursively, upstream `storageS3PathRemove()`.
    ///
    /// The batch is built up to `delete_max` objects, posted as an S3 multi-object delete, and any
    /// per-object error in the result is retried one at a time.
    ///
    /// # Errors
    /// A transport or protocol error.
    pub fn path_remove(&self, path: &str, _recurse: bool) -> Result<bool, Error> {
        let list_path = self.abs(path);
        let remove_prefix = if list_path == "/" {
            std::string::String::new()
        } else {
            format!("{}/", list_path.trim_start_matches('/'))
        };

        let entries = self.list_internal(&list_path, InfoLevel::Type, None, true, 0)?;

        let mut pending: Option<HttpRequest> = None;
        let mut object_count = 0usize;
        let mut xml = XmlDocument::new("Delete");
        xml.root_mut().add("Quiet").set_content("true");

        for entry in entries {
            if entry.file_type != FileType::File {
                continue;
            }

            let name = entry.name.as_deref().unwrap_or("");
            xml.root_mut()
                .add("Object")
                .add("Key")
                .set_content(&format!("{remove_prefix}{name}"));
            object_count += 1;

            if object_count == self.delete_max {
                pending = Some(self.path_remove_internal(pending.take(), &xml)?);
                xml = XmlDocument::new("Delete");
                xml.root_mut().add("Quiet").set_content("true");
                object_count = 0;
            }
        }

        if object_count > 0 {
            pending = Some(self.path_remove_internal(pending.take(), &xml)?);
        }

        self.path_remove_internal(pending.take(), &XmlDocument::new("Delete"))?;

        Ok(true)
    }

    /// Perform one delete-batch request, checking the prior one's response, upstream
    /// `storageS3PathRemoveInternal()`.
    fn path_remove_internal(
        &self,
        request: Option<HttpRequest>,
        xml: &XmlDocument,
    ) -> Result<HttpRequest, Error> {
        if let Some(mut request) = request {
            let mut response = Self::storage_s3_response(&mut request, false, false)?;
            let body = http_response_content(&mut response)?.bytes().to_vec();

            if !body.is_empty() {
                let doc = XmlDocument::from_buffer(&body)?;
                for error in doc.root().child_list("Error") {
                    let key = error
                        .child("Key", true)?
                        .map(|node| node.content().log_text())
                        .unwrap_or_default();
                    self.storage_s3_request(
                        StorageS3::VERB_DELETE,
                        &format!("/{key}"),
                        RequestParam::default(),
                    )?;
                }
            }
        }

        let mut query = http_query_new(None, None);
        http_query_add(&mut query, &crate::ts(QUERY_DELETE), &crate::ts(""))?;
        let content = xml.to_buffer();

        self.storage_s3_request_async(
            HTTP_VERB_POST,
            "/",
            RequestAsyncParam {
                query: Some(&query),
                content: Some(&content),
                ..RequestAsyncParam::default()
            },
        )
    }

    /// Create a write object, upstream `storageS3NewWrite()`.
    #[must_use]
    pub fn new_write(&self, file: &str, part_size: usize) -> S3Write<'_> {
        storage_write_s3_new(self, file, part_size)
    }

    /// Create a read object, upstream `storageS3NewRead()`.
    #[must_use]
    pub fn new_read(
        &self,
        file: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> S3Read<'_> {
        storage_read_s3_new(self, file, offset, limit, version_id)
    }
}

impl Storage for StorageS3 {
    fn mode_file(&self) -> u32 {
        0
    }

    fn mode_path(&self) -> u32 {
        0
    }

    fn is_write(&self) -> bool {
        self.write
    }

    fn base_path(&self) -> &str {
        &self.base_path
    }

    fn open_read(&self, path: &str, offset: u64, limit: Option<u64>) -> Result<Vec<u8>, Error> {
        let abs = self.abs(path);
        let mut reader = storage_read_s3_new(self, &abs, offset, limit, None);
        reader.open()?;
        if !reader.open_async()? {
            return Err(Error::throw(
                error_type(crate_error::name::FILE_MISSING),
                format!("unable to open missing file '{abs}' for read"),
            ));
        }

        let mut out = Vec::new();
        reader.read_into(&mut out)?;
        reader.close();
        Ok(out)
    }

    fn open_write(&self, path: &str, _opts: &WriteOptions) -> Result<(), Error> {
        let mut writer = self.new_write(&self.abs(path), self.part_size);
        writer.close()
    }

    fn open_append(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        // S3 has no append; the generic layer overwrites, which is what `write_file` does.
        self.open_write(path, opts)
    }

    fn write_file(&self, path: &str, content: &[u8], _opts: &WriteOptions) -> Result<(), Error> {
        let mut writer = self.new_write(&self.abs(path), self.part_size);
        writer.write(content)?;
        writer.close()
    }

    fn remove_file(&self, path: &str, _error_on_missing: bool) -> Result<(), Error> {
        self.remove(&self.abs(path))
    }

    fn exists(&self, path: &str) -> Result<bool, Error> {
        let info = StorageS3::info(self, &self.abs(path), InfoLevel::Exists)?;
        Ok(info.exists && info.file_type == FileType::File)
    }

    fn info(&self, path: &str, level: InfoLevel, _follow_link: bool) -> Result<StorageInfo, Error> {
        StorageS3::info(self, &self.abs(path), level)
    }

    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        self.list(&self.abs(path), level, None, 0)
    }

    fn rename_file(&self, _source: &str, _destination: &str) -> Result<bool, Error> {
        Err(feature_not_supported(
            "rename is not supported by the s3 storage driver",
        ))
    }

    fn copy_file(&self, source: &str, destination: &str) -> Result<bool, Error> {
        let content = self.open_read(source, 0, None)?;
        let opts = crate_storage::storage::write_options_default();
        self.write_file(destination, &content, &opts)?;
        Ok(true)
    }

    fn create_dir(
        &self,
        _path: &str,
        _mode: u32,
        _error_on_exists: bool,
        _no_parent_create: bool,
    ) -> Result<(), Error> {
        Err(feature_not_supported(
            "path creation is not supported by the s3 storage driver",
        ))
    }

    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error> {
        self.path_remove(&self.abs(path), recursive)
    }

    fn sync_dir(&self, _path: &str) -> Result<(), Error> {
        // Upstream's S3 interface does not implement pathSync; the generic layer is a no-op.
        Ok(())
    }

    fn symlink(&self, _target: &str, _link: &str) -> Result<(), Error> {
        Err(feature_not_supported(
            "link creation is not supported by the s3 storage driver",
        ))
    }

    fn hardlink(&self, _target: &str, _link_path: &str) -> Result<(), Error> {
        Err(feature_not_supported(
            "link creation is not supported by the s3 storage driver",
        ))
    }

    fn chmod(&self, _path: &str, _mode: u32) -> Result<(), Error> {
        Err(feature_not_supported(
            "chmod is not supported by the s3 storage driver",
        ))
    }
}

/// The `feature-not-supported` error the generic storage layer raises for an S3 operation with no
/// interface function.
fn feature_not_supported(message: &str) -> Error {
    Error::throw(error_type("feature-not-supported"), message)
}

/// Clone one query into another preserving rendered order, used for paged list queries.
fn clone_query(source: &HttpQuery, destination: &mut HttpQuery) -> Result<(), Error> {
    let key_list = crate_io::http::query::http_query_list(source);
    for key_idx in 0..key_list.size() {
        let key = key_list.get(key_idx);
        if let Some(value) = crate_io::http::query::http_query_get(source, key) {
            http_query_add(destination, key, value)?;
        }
    }
    Ok(())
}

/// Fail with upstream's message when a required credential field is absent.
fn check_credential(value: Option<&std::string::String>, message: &str) -> Result<(), Error> {
    if value.is_none() {
        return Err(Error::throw(error_type(FORMAT), message));
    }
    Ok(())
}

/// Read a string field from a parsed credential JSON object.
fn kv_str(kv: &crate_types::KeyValue, key: &str) -> Option<std::string::String> {
    kv.get(&crate::ts(key)).map(CString::log_text)
}

/// Read a token file, upstream `storageGetP(storageNewReadP(storagePosixNewP(...), tokenFile))`.
fn read_token_file(path: &str) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|error| {
        Error::throw(
            error_type(crate_error::name::FILE_READ),
            format!("unable to open file '{path}' for read: {error}"),
        )
    })
}

/// Current epoch seconds as `time_t`.
fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Create an S3 storage, upstream `storageS3New()`.
///
/// # Errors
/// A `config`-class error when a required parameter is missing, an `option-invalid` error when a
/// credential-flow environment variable is missing, or a transport error building the HTTP client.
pub fn storage_s3_new(param: S3NewParam) -> Result<StorageS3, Error> {
    assert!(
        !param.bucket.is_empty(),
        "assertion 'bucket != NULL' failed"
    );
    assert!(
        !param.endpoint.is_empty(),
        "assertion 'endPoint != NULL' failed"
    );
    assert!(
        !param.region.is_empty(),
        "assertion 'region != NULL' failed"
    );
    assert!(
        !param.service.is_empty(),
        "assertion 'service != NULL' failed"
    );
    assert!(param.part_size != 0, "assertion 'partSize != 0' failed");

    let bucket_endpoint = if param.uri_style == S3UriStyle::Host {
        format!("{}.{}", param.bucket, param.endpoint)
    } else {
        param.endpoint.clone()
    };

    let kms_context = if param.write && !param.kms_context.is_empty() {
        Some(kms_context_base64(&param.kms_context))
    } else {
        None
    };

    let tag = if param.write && !param.tag.is_empty() {
        let mut query = http_query_new(None, None);
        for (key, value) in &param.tag {
            http_query_add(&mut query, &crate::ts(key), &crate::ts(value))?;
        }
        http_query_render(&query, false).map(|rendered| rendered.log_text())
    } else {
        None
    };

    // Build the service HTTP client.
    let host = param
        .host
        .clone()
        .unwrap_or_else(|| bucket_endpoint.clone());
    let io_client: Box<dyn crate_io::socket::client::IoClient> =
        if param.protocol_type == HttpProtocolType::Http {
            Box::new(sck_client_new(
                &host,
                param.port,
                param.timeout_ms,
                param.timeout_ms,
            ))
        } else {
            Box::new(tls_client_new(
                Box::new(sck_client_new(
                    &host,
                    param.port,
                    param.timeout_ms,
                    param.timeout_ms,
                )),
                &host,
                param.timeout_ms,
                param.timeout_ms,
                param.verify_peer,
                TlsClientNewParam {
                    ca_file: param.ca_file.clone(),
                    ca_path: param.ca_path.clone(),
                    cert_file: None,
                    key_file: None,
                },
            )?)
        };
    let http_client = http_client_new(io_client, param.timeout_ms);

    // Initialize authentication.
    let mut cred = CredState {
        http_client: None,
        host: None,
        path: None,
        role: RefCell::new(None),
        token_file: None,
        cmd: Vec::new(),
    };
    let mut auth = AuthState {
        access_key: None,
        secret_access_key: None,
        security_token: None,
        cred_expiration_time: 0,
        signing_key_date: "YYYYMMDD".to_string(),
        signing_key: None,
    };

    match param.key_type {
        S3KeyType::Auto => {
            *cred.role.borrow_mut() = param.cred_role.clone();
            cred.host = Some(S3_CREDENTIAL_HOST.to_string());
            auth.cred_expiration_time = now_epoch();
            cred.http_client = Some(http_client_new(
                Box::new(sck_client_new(
                    S3_CREDENTIAL_HOST,
                    S3_CREDENTIAL_PORT,
                    param.timeout_ms,
                    param.timeout_ms,
                )),
                param.timeout_ms,
            ));
        }
        S3KeyType::WebId => {
            let sts_host = param
                .sts_host
                .clone()
                .unwrap_or_else(|| "https://sts.amazonaws.com".to_string());
            let url = http_url_new_parse(
                &crate::ts(&sts_host),
                HttpProtocolType::Https,
                HttpProtocolType::Https,
            )?;
            *cred.role.borrow_mut() = param.cred_role.clone();
            cred.token_file = param.token_file.clone();
            cred.host = Some(http_url_host(&url).log_text());
            auth.cred_expiration_time = now_epoch();
            let cred_host = http_url_host(&url).log_text();
            cred.http_client = Some(http_client_new(
                Box::new(tls_client_new(
                    Box::new(sck_client_new(
                        &cred_host,
                        http_url_port(&url),
                        param.timeout_ms,
                        param.timeout_ms,
                    )),
                    &cred_host,
                    param.timeout_ms,
                    param.timeout_ms,
                    param.verify_peer,
                    TlsClientNewParam {
                        ca_file: param.ca_file.clone(),
                        ca_path: param.ca_path.clone(),
                        cert_file: None,
                        key_file: None,
                    },
                )?),
                param.timeout_ms,
            ));
        }
        S3KeyType::PodId => {
            let cred_url = param.cred_url.clone().ok_or_else(|| {
                Error::throw(error_type(OPTION_INVALID), "pod identity url missing")
            })?;
            let url = http_url_new_parse(
                &crate::ts(&cred_url),
                HttpProtocolType::Any,
                HttpProtocolType::Http,
            )?;
            cred.token_file = param.token_file.clone();
            cred.host = Some(http_url_host(&url).log_text());
            cred.path = Some(http_url_path(&url).log_text());
            auth.cred_expiration_time = now_epoch();
            let cred_host = http_url_host(&url).log_text();
            cred.http_client = Some(http_client_new(
                Box::new(sck_client_new(
                    &cred_host,
                    http_url_port(&url),
                    param.timeout_ms,
                    param.timeout_ms,
                )),
                param.timeout_ms,
            ));
        }
        S3KeyType::Process => {
            cred.cmd = param.cred_cmd.clone();
            auth.cred_expiration_time = now_epoch();
        }
        S3KeyType::Shared => {
            assert!(
                param.access_key.is_some() && param.secret_access_key.is_some(),
                "assertion 'accessKey != NULL && secretAccessKey != NULL' failed"
            );
            auth.access_key = param.access_key.clone();
            auth.secret_access_key = param.secret_access_key.clone();
            auth.security_token = param.security_token.clone();
        }
    }

    let sse_customer_key_md5 = match &param.sse_customer_key {
        Some(key) => Some(md5_base64(&base64_decode(key)?)?),
        None => None,
    };

    Ok(StorageS3 {
        http_client,
        header_redact_list: header_redact_list(),
        bucket: param.bucket,
        region: param.region,
        signing_service: param.service,
        key_type: param.key_type,
        auth: RefCell::new(auth),
        kms_key_id: param.kms_key_id,
        kms_context,
        sse_customer_key: param.sse_customer_key,
        sse_customer_key_md5,
        part_size: param.part_size,
        tag,
        delete_max: 1000,
        uri_style: param.uri_style,
        bucket_endpoint,
        requester_pays: param.requester_pays,
        cred,
        base_path: param.path,
        write: param.write,
        prefetch: param.prefetch,
        read_over: param.read_over,
    })
}
