//! Azure Blob storage driver.
//!
//! Parity: `src/storage/azure/storage.c` (`StorageAzure`, `storageAzureNew`, `storageAzureAuth`,
//! `storageAzureRequestAsync`/`storageAzureResponse`/`storageAzureRequest`, the list/info/remove
//! core and the batched delete), plus `read.c` and `write.c` in the sibling modules.
//!
//! The driver is a faithful port: it signs its own `SharedKey` requests (there is no SDK, exactly
//! as upstream links none), it speaks the crate's own HTTP/1.1 client, and it maps a failed request
//! through `httpRequestError()` so the error text — request dump, redacted headers and the XML
//! error body Azure returns — is byte-identical. Retries, including "the same signed bytes are
//! resent", live in the HTTP layer the earlier round delivered.
//!
//! # Redaction
//!
//! The decoded shared key and the SAS token are held in state that deliberately does not implement
//! a logging form. Every render of a request or error goes through the header and query redact
//! lists ([`header_redact_list`], [`query_redact_list`]), so `authorization`, `date` and the `sig`
//! query value become `<redacted>` in any error or debug dump.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate_error::name::{ASSERT, FORMAT, SERVICE};
use crate_error::{Error, error_type};
use crate_io::Buffer;
use crate_io::http::client::{HttpClient, http_client_new};
use crate_io::http::common::{http_date_from_time, http_date_to_time, http_uri_encode};
use crate_io::http::header::{
    HttpHeader, http_header_add, http_header_dup, http_header_get, http_header_list,
    http_header_new, http_header_put,
};
use crate_io::http::query::{
    HttpQuery, http_query_add, http_query_dup, http_query_get, http_query_list, http_query_merge,
    http_query_new, http_query_new_str, http_query_put, http_query_render,
};
use crate_io::http::request::{
    HTTP_VERB_GET, HTTP_VERB_HEAD, HTTP_VERB_POST, HttpRequest, http_request_error,
    http_request_multi_add, http_request_multi_content, http_request_multi_header_add,
    http_request_multi_new, http_request_new, http_request_response,
};
use crate_io::http::response::{
    HttpResponse, http_response_code, http_response_content, http_response_header,
    http_response_multi_new, http_response_multi_next,
};
use crate_io::http::url::HttpProtocolType;
use crate_io::socket::client::sck_client_new;
use crate_io::tls::client::{TlsClientNewParam, tls_client_new};
use crate_storage::storage::{FileType, InfoLevel, Storage, StorageInfo, WriteOptions, level_ge};
use crate_types::variant::var_kv;
use crate_types::{String as CString, StringList, cvt_z_to_uint64};

use crate::common::{base64_decode, hmac_sha256, md5_base64};
use crate::read::{AzureRead, storage_read_azure_new};
use crate::write::{AzureWrite, storage_write_azure_new};
use crate::xml::XmlDocument;

/// `STORAGE_AZURE_TYPE` (`STRID5("azure", 0x5957410)`).
pub const STORAGE_AZURE_TYPE: u64 = 0x5957410;

/// `STORAGE_AZURE_DELETE_MAX` (256), the maximum sub-requests in one batch.
const STORAGE_AZURE_DELETE_MAX: usize = 256;

// ─── Azure HTTP headers ──────────────────────────────────────────────────

const HEADER_TAGS: &str = "x-ms-tags";
const HEADER_VERSION: &str = "x-ms-version";
const HEADER_VERSION_VALUE: &str = "2024-08-04";

const HEADER_AUTHORIZATION: &str = "authorization";
const HEADER_CONTENT_LENGTH: &str = "content-length";
const HEADER_CONTENT_MD5: &str = "content-md5";
const HEADER_CONTENT_TYPE: &str = "content-type";
const HEADER_DATE: &str = "date";
const HEADER_HOST: &str = "host";
const HEADER_LAST_MODIFIED: &str = "last-modified";
const HEADER_RANGE: &str = "range";
const ZERO: &str = "0";

// ─── Azure query tokens ──────────────────────────────────────────────────

const QUERY_MARKER: &str = "marker";
const QUERY_BATCH: &str = "batch";
const QUERY_COMP: &str = "comp";
const QUERY_DELIMITER: &str = "delimiter";
const QUERY_INCLUDE: &str = "include";
const QUERY_PREFIX: &str = "prefix";
const QUERY_RESTYPE: &str = "restype";
const QUERY_SIG: &str = "sig";
const QUERY_VALUE_LIST: &str = "list";
const QUERY_VALUE_CONTAINER: &str = "container";
const QUERY_VALUE_VERSIONS: &str = "versions";
const QUERY_API_VERSION: &str = "api-version";
const QUERY_RESOURCE: &str = "resource";

// ─── XML tags ────────────────────────────────────────────────────────────

const XML_TAG_BLOB_PREFIX: &str = "BlobPrefix";
const XML_TAG_BLOB: &str = "Blob";
const XML_TAG_BLOBS: &str = "Blobs";
const XML_TAG_CONTENT_LENGTH: &str = "Content-Length";
const XML_TAG_LAST_MODIFIED: &str = "Last-Modified";
const XML_TAG_NEXT_MARKER: &str = "NextMarker";
const XML_TAG_NAME: &str = "Name";
const XML_TAG_PROPERTIES: &str = "Properties";
const XML_TAG_VERSION_ID: &str = "VersionId";

// ─── Managed-identity constants ──────────────────────────────────────────

const CREDENTIAL_HOST: &str = "169.254.169.254";
const CREDENTIAL_PORT: u32 = 80;
const CREDENTIAL_PATH: &str = "/metadata/identity/oauth2/token";
const CREDENTIAL_API_VERSION: &str = "2018-02-01";
const JSON_TAG_ACCESS_TOKEN: &str = "access_token";
const JSON_TAG_EXPIRES_IN: &str = "expires_in";

/// Headers redacted from every log line, request dump and error message (`storage.c:1078`).
#[must_use]
pub fn header_redact_list() -> StringList {
    let mut list = StringList::new();
    list.add(&crate::ts(HEADER_AUTHORIZATION));
    list.add(&crate::ts(HEADER_DATE));
    list
}

/// Query keys redacted from every log line, request dump and error message (`storage.c:1083`).
#[must_use]
pub fn query_redact_list() -> StringList {
    let mut list = StringList::new();
    list.add(&crate::ts(QUERY_SIG));
    list
}

/// Key type, upstream `StorageAzureKeyType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AzureKeyType {
    /// Shared key (`SharedKey` authorization).
    Shared = 0,
    /// SAS token.
    Sas = 1,
    /// Managed identity (`auto`).
    Auto = 2,
}

impl AzureKeyType {
    /// Map the config sequence value, defaulting to `Shared` for an out-of-range value.
    #[must_use]
    pub fn from_seq(seq: u32) -> Self {
        match seq {
            1 => AzureKeyType::Sas,
            2 => AzureKeyType::Auto,
            _ => AzureKeyType::Shared,
        }
    }
}

/// URI style, upstream `StorageAzureUriStyle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AzureUriStyle {
    /// Host style (`account.endpoint`).
    Host = 0,
    /// Path style (`endpoint/account/container`).
    Path = 1,
}

impl AzureUriStyle {
    /// Map the config sequence value, defaulting to `Host`.
    #[must_use]
    pub fn from_seq(seq: u32) -> Self {
        match seq {
            1 => AzureUriStyle::Path,
            _ => AzureUriStyle::Host,
        }
    }
}

/// A sub-request of a batched request, upstream `StorageAzureRequestPart`.
#[derive(Clone, Debug)]
pub struct StorageAzureRequestPart {
    /// Request path.
    pub path: std::string::String,
    /// Verb (`DELETE`, `GET`, ...).
    pub verb: std::string::String,
}

/// A reference-counted HTTP client, as the crate's HTTP layer requires.
pub type HttpClientRef = Rc<RefCell<HttpClient>>;

/// Azure constructor parameters, grouping upstream's positional arguments.
#[derive(Clone, Debug)]
pub struct AzureNewParam {
    /// Repository path.
    pub path: std::string::String,
    /// Is the storage writable?
    pub write: bool,
    /// Container name.
    pub container: std::string::String,
    /// Account name.
    pub account: std::string::String,
    /// Key type.
    pub key_type: AzureKeyType,
    /// Key (base64 shared key, `?sig=...` SAS, or unused for `auto`).
    pub key: Option<std::string::String>,
    /// Block size for the chunked upload.
    pub block_size: usize,
    /// Object tags (ordered pairs).
    pub tag: Vec<(std::string::String, std::string::String)>,
    /// Endpoint host (no scheme), as resolved by the helper.
    pub endpoint: std::string::String,
    /// URI style.
    pub uri_style: AzureUriStyle,
    /// Connection port.
    pub port: u32,
    /// Timeout in milliseconds.
    pub timeout_ms: u64,
    /// Protocol type.
    pub protocol_type: HttpProtocolType,
    /// Verify the TLS peer?
    pub verify_peer: bool,
    /// CA file.
    pub ca_file: Option<std::string::String>,
    /// CA path.
    pub ca_path: Option<std::string::String>,
    /// Prefetch flag.
    pub prefetch: u32,
    /// Read-over amount.
    pub read_over: u64,
}

/// Parameters for an asynchronous request, upstream `StorageAzureRequestAsyncParam`.
#[derive(Debug, Default)]
pub struct RequestAsyncParam<'a> {
    /// Request path.
    pub path: Option<&'a str>,
    /// Request headers.
    pub header: Option<&'a HttpHeader>,
    /// Query parameters.
    pub query: Option<&'a HttpQuery>,
    /// Request content.
    pub content: Option<&'a [u8]>,
    /// Request content part list (multipart).
    pub content_list: Option<&'a [StorageAzureRequestPart]>,
    /// Add tags when available?
    pub tag: bool,
}

/// Parameters for a synchronous request, upstream `StorageAzureRequestParam`.
#[derive(Debug, Default)]
pub struct RequestParam<'a> {
    /// Request path.
    pub path: Option<&'a str>,
    /// Request headers.
    pub header: Option<&'a HttpHeader>,
    /// Query parameters.
    pub query: Option<&'a HttpQuery>,
    /// Request content.
    pub content: Option<&'a [u8]>,
    /// Request content part list (multipart).
    pub content_list: Option<&'a [StorageAzureRequestPart]>,
    /// Allow a missing file (the caller checks the code)?
    pub allow_missing: bool,
    /// Return a response whose body is streamable?
    pub content_io: bool,
    /// Add tags when available?
    pub tag: bool,
}

/// The Azure storage driver.
pub struct StorageAzure {
    http_client: HttpClientRef,
    header_redact_list: StringList,
    query_redact_list: StringList,

    key_type: AzureKeyType,
    container: std::string::String,
    account: std::string::String,
    shared_key: Option<Vec<u8>>,
    sas_key: Option<HttpQuery>,
    host: std::string::String,
    block_size: usize,
    delete_max: usize,
    tag: Option<std::string::String>,
    path_prefix: std::string::String,

    file_id: Cell<u64>,

    // Managed-identity authentication.
    cred_http_client: Option<HttpClientRef>,
    cred_host: Option<std::string::String>,
    access_token: RefCell<std::string::String>,
    access_token_expiration_time: Cell<i64>,

    base_path: std::string::String,
    write: bool,
    prefetch: u32,
    read_over: u64,
}

impl std::fmt::Debug for StorageAzure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the shared key or the SAS token.
        f.debug_struct("StorageAzure")
            .field("container", &self.container)
            .field("account", &self.account)
            .field("key_type", &self.key_type)
            .field("host", &self.host)
            .field("path_prefix", &self.path_prefix)
            .field("base_path", &self.base_path)
            .finish_non_exhaustive()
    }
}

impl StorageAzure {
    /// The public HTTP verb `DELETE`, upstream `HTTP_VERB_DELETE`.
    pub const VERB_DELETE: &'static str = "DELETE";
    /// The public HTTP verb `PUT`, upstream `HTTP_VERB_PUT`.
    pub const VERB_PUT: &'static str = "PUT";

    /// The account name.
    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// The container name.
    #[must_use]
    pub fn container(&self) -> &str {
        &self.container
    }

    /// The host (`account.endpoint` for host style, else `endpoint`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The account/container path prefix.
    #[must_use]
    pub fn path_prefix(&self) -> &str {
        &self.path_prefix
    }

    /// The block size.
    #[must_use]
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// Set the batched-delete maximum (test hook, upstream `driver->deleteMax`).
    pub fn set_delete_max(&mut self, value: usize) {
        self.delete_max = value;
    }

    /// Set the block identifier seed (test hook, upstream `driver->fileId`).
    pub fn set_file_id(&mut self, value: u64) {
        self.file_id.set(value);
    }

    /// Set the block size (test hook, upstream `driver->blockSize`).
    pub fn set_block_size(&mut self, value: usize) {
        self.block_size = value;
    }

    /// The cached managed-identity access token (test hook, upstream `driver->accessToken`).
    #[must_use]
    pub fn access_token(&self) -> std::string::String {
        self.access_token.borrow().clone()
    }

    /// Override the credential HTTP client (test hook, upstream `driver->credHttpClient`).
    pub fn set_cred_http_client(&mut self, client: HttpClientRef) {
        self.cred_http_client = Some(client);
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

    /// The next unique file id for block identifiers, upstream `this->fileId++`.
    fn next_file_id(&self) -> u64 {
        let id = self.file_id.get();
        self.file_id.set(id.wrapping_add(1));
        id
    }

    /// Absolute request path for a relative name, mirroring the generic storage join.
    fn abs(&self, path: &str) -> std::string::String {
        if path.starts_with('/') || self.base_path.is_empty() {
            path.to_string()
        } else if self.base_path == "/" {
            format!("/{path}")
        } else {
            format!("{}/{}", self.base_path.trim_end_matches('/'), path)
        }
    }

    /// Generate the authorization header, upstream `storageAzureAuth()` (`storage.c:151`).
    ///
    /// # Errors
    /// A `format`/`assert` error for a malformed request, or the transport error of the
    /// managed-identity token exchange.
    pub fn storage_azure_auth(
        &self,
        verb: &str,
        path: &str,
        query: Option<&mut HttpQuery>,
        date_time: &str,
        http_header: &mut HttpHeader,
        sub_request: bool,
    ) -> Result<(), Error> {
        assert!(
            http_header_get(http_header, &crate::ts(HEADER_CONTENT_LENGTH)).is_some(),
            "assertion 'httpHeaderGet(httpHeader, HTTP_HEADER_CONTENT_LENGTH_STR) != NULL' failed"
        );

        // Host header is required for all authentication types but must not be set on batch
        // sub-requests.
        if !sub_request {
            http_header_put(http_header, &crate::ts(HEADER_HOST), &crate::ts(&self.host));
        }

        // Date header is required for shared key authentication (for signing).
        if self.key_type == AzureKeyType::Shared {
            http_header_put(http_header, &crate::ts(HEADER_DATE), &crate::ts(date_time));
        }

        // Set version header but never on batch sub-requests, which inherit the version from the
        // top-level batch request. SAS specifies a version in the sv parameter, but that is not
        // sufficient for batch, which rejects the request when the version is not set explicitly.
        if !sub_request {
            http_header_put(
                http_header,
                &crate::ts(HEADER_VERSION),
                &crate::ts(HEADER_VERSION_VALUE),
            );
        }

        match self.key_type {
            // Shared key authentication.
            AzureKeyType::Shared => {
                let shared_key = self.shared_key.as_ref().ok_or_else(|| {
                    Error::throw(error_type(ASSERT), "shared key is not configured")
                })?;

                // Generate canonical headers.
                let mut header_canonical = std::string::String::new();
                let header_key_list = http_header_list(http_header);

                for header_idx in 0..header_key_list.size() {
                    let header_key = header_key_list.get(header_idx);
                    if !header_key.log_text().starts_with("x-ms-") {
                        continue;
                    }

                    let value = http_header_get(http_header, header_key)
                        .map_or_else(std::string::String::new, CString::log_text);
                    header_canonical.push_str(&format!("{}:{}\n", header_key.log_text(), value));
                }

                // Generate canonical query.
                let mut query_canonical = std::string::String::new();

                if let Some(query) = query.as_ref() {
                    let query_key_list = http_query_list(query);
                    for query_idx in 0..query_key_list.size() {
                        let query_key = query_key_list.get(query_idx);
                        let value = http_query_get(query, query_key)
                            .map_or_else(std::string::String::new, CString::log_text);
                        query_canonical.push_str(&format!("\n{}:{}", query_key.log_text(), value));
                    }
                }

                // Generate string to sign.
                let content_length =
                    http_header_get(http_header, &crate::ts(HEADER_CONTENT_LENGTH))
                        .map_or_else(std::string::String::new, CString::log_text);
                let content_md5 = http_header_get(http_header, &crate::ts(HEADER_CONTENT_MD5))
                    .map_or_else(std::string::String::new, CString::log_text);
                let content_type = http_header_get(http_header, &crate::ts(HEADER_CONTENT_TYPE))
                    .map_or_else(std::string::String::new, CString::log_text);
                let range = http_header_get(http_header, &crate::ts(HEADER_RANGE))
                    .map_or_else(std::string::String::new, CString::log_text);

                let content_length_part = if content_length == ZERO {
                    ""
                } else {
                    &content_length
                };

                let string_to_sign = format!(
                    "{verb}\n\
                     \n\
                     \n\
                     {cl}\n\
                     {md5}\n\
                     {ct}\n\
                     {date}\n\
                     \n\
                     \n\
                     \n\
                     \n\
                     {range}\n\
                     {canonical}/{account}{path}{query_canonical}",
                    cl = content_length_part,
                    md5 = content_md5,
                    ct = content_type,
                    date = date_time,
                    range = range,
                    canonical = header_canonical,
                    account = self.account,
                    path = path,
                );

                let signature = crate::common::base64_encode(&hmac_sha256(
                    shared_key,
                    string_to_sign.as_bytes(),
                )?);

                http_header_put(
                    http_header,
                    &crate::ts(HEADER_AUTHORIZATION),
                    &crate::ts(&format!("SharedKey {}:{signature}", self.account)),
                );
            }
            // Auto authentication (managed identity).
            AzureKeyType::Auto => {
                let time_begin = now_epoch();

                if time_begin >= self.access_token_expiration_time.get() {
                    self.fetch_access_token(time_begin)?;
                }

                let token = self.access_token.borrow().clone();
                http_header_put(
                    http_header,
                    &crate::ts(HEADER_AUTHORIZATION),
                    &crate::ts(&format!("Bearer {token}")),
                );
            }
            // SAS authentication.
            AzureKeyType::Sas => {
                let sas_key = self
                    .sas_key
                    .as_ref()
                    .ok_or_else(|| Error::throw(error_type(ASSERT), "sas key is not configured"))?;
                let query = query
                    .ok_or_else(|| Error::throw(error_type(ASSERT), "sas auth requires a query"))?;
                http_query_merge(query, sas_key)?;
            }
        }

        Ok(())
    }

    /// Retrieve an access token via the managed-identity endpoint, upstream the block at
    /// `storage.c:243`.
    fn fetch_access_token(&self, time_begin: i64) -> Result<(), Error> {
        let client = self.cred_http_client.as_ref().ok_or_else(|| {
            Error::throw(
                error_type(SERVICE),
                "credential HTTP client is not configured",
            )
        })?;
        let cred_host = self.cred_host.as_deref().unwrap_or("");

        let mut auth_header = http_header_new(None);
        http_header_add(&mut auth_header, &crate::ts("Metadata"), &crate::ts("true"));
        http_header_add(
            &mut auth_header,
            &crate::ts(HEADER_HOST),
            &crate::ts(cred_host),
        );
        http_header_add(
            &mut auth_header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts(ZERO),
        );

        let mut auth_query = http_query_new(None, None);
        http_query_add(
            &mut auth_query,
            &crate::ts(QUERY_API_VERSION),
            &crate::ts(CREDENTIAL_API_VERSION),
        )?;
        http_query_add(
            &mut auth_query,
            &crate::ts(QUERY_RESOURCE),
            &crate::ts(&format!("https://{}", self.host)),
        )?;

        let mut request = http_request_new(
            client,
            &crate::ts(HTTP_VERB_GET),
            &crate::ts(CREDENTIAL_PATH),
            Some(&auth_query),
            Some(&auth_header),
            None,
        )?;
        let mut response = http_request_response(&mut request, true)?;

        if response.http_response_code_ok() {
            let body =
                String::from_utf8_lossy(http_response_content(&mut response)?.bytes()).into_owned();
            let credential =
                crate_types::json::json_to_var(&crate::ts(&body)).ok_or_else(|| {
                    Error::throw(error_type(FORMAT), "invalid JSON in credential response")
                })?;
            let kv = var_kv(&credential);

            let access_token = kv
                .get(&crate::ts(JSON_TAG_ACCESS_TOKEN))
                .map(CString::log_text)
                .ok_or_else(|| Error::throw(error_type(FORMAT), "access token missing"))?;
            let expires_in = kv
                .get_var(&crate::ts(JSON_TAG_EXPIRES_IN))
                .flatten()
                .ok_or_else(|| Error::throw(error_type(FORMAT), "expiry missing"))?;

            *self.access_token.borrow_mut() = access_token;

            // Subtract the http client timeout * 2 so the token does not expire in the middle of
            // http retries (`storage.c:279`).
            let client_timeout_period = (client.borrow().http_client_timeout() / 1000 * 2) as i64;
            let expires_in = crate_types::variant::var_int64_force(expires_in);
            self.access_token_expiration_time
                .set(time_begin + expires_in - client_timeout_period);
        } else {
            return Err(http_request_error(&request, &mut response));
        }

        Ok(())
    }

    /// Process a request asynchronously, upstream `storageAzureRequestAsync()`.
    ///
    /// # Errors
    /// Any authentication, encoding or transport error.
    pub fn storage_azure_request_async(
        &self,
        verb: &str,
        param: RequestAsyncParam<'_>,
    ) -> Result<HttpRequest, Error> {
        // Prepend path prefix.
        let path = match param.path {
            Some(path) => format!("{}{}", self.path_prefix, path),
            None => self.path_prefix.clone(),
        };

        // Create header list.
        let mut request_header = match param.header {
            Some(header) => http_header_dup(Some(header), Some(&self.header_redact_list))
                .expect("header duplicate of Some is Some"),
            None => http_header_new(Some(&self.header_redact_list)),
        };

        let date = http_date_from_time(now_epoch()).log_text();
        let mut content: Option<Vec<u8>> = param.content.map(<[u8]>::to_vec);

        // Construct multipart content.
        if let Some(parts) = param.content_list {
            assert!(
                param.content.is_none(),
                "assertion 'param.content == NULL' failed"
            );

            let mut request_multi = http_request_multi_new();

            for (content_idx, part) in parts.iter().enumerate() {
                let mut part_header = http_header_new(Some(&self.header_redact_list));
                let mut part_query = if self.sas_key.is_some() {
                    Some(http_query_new(None, Some(&self.query_redact_list)))
                } else {
                    None
                };
                let part_path = format!("{}{}", self.path_prefix, part.path);

                http_header_add(
                    &mut part_header,
                    &crate::ts(HEADER_CONTENT_LENGTH),
                    &crate::ts(ZERO),
                );
                self.storage_azure_auth(
                    &part.verb,
                    &part_path,
                    part_query.as_mut(),
                    &date,
                    &mut part_header,
                    true,
                )?;

                http_request_multi_add(
                    &mut request_multi,
                    &crate::ts(&format!("{content_idx}")),
                    &crate::ts(&part.verb),
                    &crate::ts(&part_path),
                    part_query.as_ref(),
                    Some(&part_header),
                    None,
                )?;
            }

            http_request_multi_header_add(&request_multi, &mut request_header);
            content = Some(
                http_request_multi_content(&mut request_multi)
                    .bytes()
                    .to_vec(),
            );
        }

        // Set content length.
        let content_length = match &content {
            Some(content) if !content.is_empty() => content.len().to_string(),
            _ => ZERO.to_string(),
        };
        http_header_add(
            &mut request_header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts(&content_length),
        );

        // Calculate content-md5 header if there is content.
        if let Some(content) = &content {
            let md5 = md5_base64(content)?;
            http_header_add(
                &mut request_header,
                &crate::ts(HEADER_CONTENT_MD5),
                &crate::ts(&md5),
            );
        }

        // Set tags when requested and available.
        if param.tag
            && let Some(tag) = &self.tag
        {
            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_TAGS),
                &crate::ts(tag),
            );
        }

        // Encode path.
        let path = http_uri_encode(Some(&crate::ts(&path)), true)
            .map_or(path, |encoded| encoded.log_text());

        // Make a copy of the query so it can be modified.
        let mut query: Option<HttpQuery> = if self.sas_key.is_some() && param.query.is_none() {
            Some(http_query_new(None, Some(&self.query_redact_list)))
        } else {
            http_query_dup(param.query, Some(&self.query_redact_list))
        };

        // Generate authorization header.
        self.storage_azure_auth(
            verb,
            &path,
            query.as_mut(),
            &date,
            &mut request_header,
            false,
        )?;

        let content_buffer = content.as_ref().map(|content| Buffer::from_bytes(content));

        http_request_new(
            &self.http_client,
            &crate::ts(verb),
            &crate::ts(&path),
            query.as_ref(),
            Some(&request_header),
            content_buffer.as_ref(),
        )
    }

    /// Get the response for an asynchronous request, upstream `storageAzureResponse()`.
    ///
    /// # Errors
    /// The transport error, or a `protocol` error for a non-OK response that is not an allowed
    /// missing file.
    pub fn storage_azure_response(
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

    /// Perform a synchronous request, upstream `storageAzureRequest()`.
    ///
    /// # Errors
    /// Any authentication, encoding, transport or response error.
    pub fn storage_azure_request(
        &self,
        verb: &str,
        param: RequestParam<'_>,
    ) -> Result<HttpResponse, Error> {
        let mut request = self.storage_azure_request_async(
            verb,
            RequestAsyncParam {
                path: param.path,
                header: param.header,
                query: param.query,
                content: param.content,
                content_list: param.content_list,
                tag: param.tag,
            },
        )?;

        Self::storage_azure_response(&mut request, param.allow_missing, param.content_io)
    }

    /// Get info for a file, upstream `storageAzureInfo()`.
    ///
    /// # Errors
    /// A transport, protocol or `format` error.
    pub fn info(&self, file: &str, level: InfoLevel) -> Result<StorageInfo, Error> {
        let response = self.storage_azure_request(
            HTTP_VERB_HEAD,
            RequestParam {
                path: Some(file),
                allow_missing: true,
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

            let content_length = http_header_get(header, &crate::ts(HEADER_CONTENT_LENGTH))
                .ok_or_else(|| Error::throw(error_type(FORMAT), "content length missing"))?;
            result.size = cvt_z_to_uint64(content_length.bytes());

            let last_modified = http_header_get(header, &crate::ts(HEADER_LAST_MODIFIED))
                .ok_or_else(|| Error::throw(error_type(FORMAT), "last modified missing"))?;
            result.time_modified = http_date_to_time(last_modified)?;
        }

        Ok(result)
    }

    /// List a path, upstream `storageAzureList()`.
    ///
    /// # Errors
    /// A transport, protocol or `format` error.
    pub fn list(
        &self,
        path: &str,
        level: InfoLevel,
        expression: Option<&str>,
        target_time: i64,
    ) -> Result<Vec<StorageInfo>, Error> {
        self.list_internal(path, level, expression, false, target_time)
    }

    /// General list used by the public list and by path removal, upstream
    /// `storageAzureListInternal()`.
    fn list_internal(
        &self,
        path: &str,
        level: InfoLevel,
        expression: Option<&str>,
        recurse: bool,
        target_time: i64,
    ) -> Result<Vec<StorageInfo>, Error> {
        // Build the base prefix by stripping off the initial /.
        let base_prefix = if path.len() == 1 {
            std::string::String::new()
        } else {
            format!("{}/", &path[1..])
        };

        // Get the expression prefix when possible to limit initial results.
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

        // Create query.
        let mut query = http_query_new(None, None);

        if !recurse {
            http_query_add(&mut query, &crate::ts(QUERY_DELIMITER), &crate::ts("/"))?;
        }

        http_query_add(
            &mut query,
            &crate::ts(QUERY_RESTYPE),
            &crate::ts(QUERY_VALUE_CONTAINER),
        )?;
        http_query_add(
            &mut query,
            &crate::ts(QUERY_COMP),
            &crate::ts(QUERY_VALUE_LIST),
        )?;

        if !query_prefix.is_empty() {
            http_query_add(
                &mut query,
                &crate::ts(QUERY_PREFIX),
                &crate::ts(&query_prefix),
            )?;
        }

        if target_time != 0 {
            http_query_add(
                &mut query,
                &crate::ts(QUERY_INCLUDE),
                &crate::ts(QUERY_VALUE_VERSIONS),
            )?;
        }

        let mut result = Vec::new();
        let mut info_last = empty_info(level);

        let mut pending: Option<HttpRequest> = None;

        loop {
            let mut response = match pending.take() {
                Some(mut request) => Self::storage_azure_response(&mut request, false, false)?,
                None => self.storage_azure_request(
                    HTTP_VERB_GET,
                    RequestParam {
                        query: Some(&query),
                        ..RequestParam::default()
                    },
                )?,
            };

            let body = http_response_content(&mut response)?.bytes().to_vec();
            let doc = XmlDocument::from_buffer(&body)?;
            let root = doc.root();

            // If a continuation marker exists then send an async request to get more data.
            let continuation_marker = root
                .child(XML_TAG_NEXT_MARKER, false)?
                .map(|node| node.content().log_text())
                .unwrap_or_default();

            if !continuation_marker.is_empty() {
                http_query_put(
                    &mut query,
                    &crate::ts(QUERY_MARKER),
                    &crate::ts(&continuation_marker),
                );
                pending = Some(self.storage_azure_request_async(
                    HTTP_VERB_GET,
                    RequestAsyncParam {
                        query: Some(&query),
                        ..RequestAsyncParam::default()
                    },
                )?);
            }

            // Get prefix list.
            let blobs = root
                .child(XML_TAG_BLOBS, true)?
                .ok_or_else(|| Error::throw(error_type(FORMAT), "Blobs missing"))?;

            for sub_path_node in blobs.child_list(XML_TAG_BLOB_PREFIX) {
                let mut name = sub_path_node
                    .child(XML_TAG_NAME, true)?
                    .map(|node| node.content().log_text())
                    .unwrap_or_default();
                name = name[base_prefix.len()..name.len() - 1].to_string();

                let mut info = empty_info(level);
                info.name = Some(name);
                info.exists = true;
                if level_ge(level, InfoLevel::Type) {
                    info.file_type = FileType::Path;
                }
                result.push(info);
            }

            // Get file list.
            for file_node in blobs.child_list(XML_TAG_BLOB) {
                let property = file_node
                    .child(XML_TAG_PROPERTIES, true)?
                    .ok_or_else(|| Error::throw(error_type(FORMAT), "Properties missing"))?;

                // Get file name and strip off the base prefix when present.
                let mut name = file_node
                    .child(XML_TAG_NAME, true)?
                    .map(|node| node.content().log_text())
                    .unwrap_or_default();
                if !base_prefix.is_empty() {
                    name = name[base_prefix.len()..].to_string();
                }

                // Return info for last file if new file.
                if info_last.exists && info_last.name.as_deref() != Some(&name) {
                    result.push(info_last.clone());
                    info_last.exists = false;
                }

                // If targeting by time exclude versions that are newer than targetTime.
                if target_time != 0 {
                    let last_modified = property
                        .child(XML_TAG_LAST_MODIFIED, true)?
                        .map(|node| node.content())
                        .ok_or_else(|| Error::throw(error_type(FORMAT), "Last-Modified missing"))?;
                    info_last.time_modified = http_date_to_time(&last_modified)?;

                    if info_last.time_modified > target_time {
                        continue;
                    }
                }

                // Update last name and set exists.
                info_last.exists = true;
                info_last.name = Some(name);
                info_last.level = level;
                info_last.file_type = FileType::File;
                info_last.version_id = None;

                // Add basic info if requested (no need to add type info since file is default type).
                if level_ge(level, InfoLevel::Basic) {
                    let content_length = property
                        .child(XML_TAG_CONTENT_LENGTH, true)?
                        .map(|node| node.content().bytes().to_vec())
                        .ok_or_else(|| {
                            Error::throw(error_type(FORMAT), "Content-Length missing")
                        })?;
                    info_last.size = cvt_z_to_uint64(&content_length);

                    if target_time == 0 {
                        let last_modified = property
                            .child(XML_TAG_LAST_MODIFIED, true)?
                            .map(|node| node.content())
                            .ok_or_else(|| {
                                Error::throw(error_type(FORMAT), "Last-Modified missing")
                            })?;
                        info_last.time_modified = http_date_to_time(&last_modified)?;
                    } else {
                        info_last.version_id = Some(
                            file_node
                                .child(XML_TAG_VERSION_ID, true)?
                                .map(|node| node.content().log_text())
                                .unwrap_or_default(),
                        );
                    }
                }
            }

            if pending.is_none() {
                break;
            }
        }

        // Callback with last info if it exists.
        if info_last.exists {
            result.push(info_last);
        }

        Ok(result)
    }

    /// Remove a single file, upstream `storageAzureRemove()`.
    ///
    /// # Errors
    /// A transport or protocol error.
    pub fn remove(&self, file: &str) -> Result<(), Error> {
        self.storage_azure_request(
            Self::VERB_DELETE,
            RequestParam {
                path: Some(file),
                allow_missing: true,
                ..RequestParam::default()
            },
        )?;
        Ok(())
    }

    /// Remove a path recursively, upstream `storageAzurePathRemove()`.
    ///
    /// The objects are collected in batches of `delete_max` and each batch is posted as a multipart
    /// batch request; every sub-request carries its own signed request and a failed part is
    /// retried individually.
    ///
    /// # Errors
    /// A transport, protocol or `format` error.
    pub fn path_remove(&self, path: &str, _recurse: bool) -> Result<bool, Error> {
        let data_path = if path == "/" {
            std::string::String::new()
        } else {
            path.to_string()
        };

        let entries = self.list_internal(path, InfoLevel::Type, None, true, 0)?;

        let mut request: Option<HttpRequest> = None;
        let mut request_content_list: Vec<StorageAzureRequestPart> = Vec::new();
        let mut content_list: Vec<StorageAzureRequestPart> = Vec::new();

        for entry in entries {
            if entry.file_type != FileType::File {
                continue;
            }

            let name = entry.name.as_deref().unwrap_or("");
            content_list.push(StorageAzureRequestPart {
                verb: Self::VERB_DELETE.to_string(),
                path: format!("{data_path}/{name}"),
            });

            if content_list.len() == self.delete_max {
                let batch = std::mem::take(&mut content_list);
                self.path_remove_internal(&mut request, &mut request_content_list, Some(batch))?;
            }
        }

        if !content_list.is_empty() {
            let batch = std::mem::take(&mut content_list);
            self.path_remove_internal(&mut request, &mut request_content_list, Some(batch))?;
        }

        self.path_remove_internal(&mut request, &mut request_content_list, None)?;

        Ok(true)
    }

    /// Perform one batch step, checking the prior response and sending the next batch, upstream
    /// `storageAzurePathRemoveInternal()`.
    fn path_remove_internal(
        &self,
        request: &mut Option<HttpRequest>,
        request_content_list: &mut Vec<StorageAzureRequestPart>,
        content_list: Option<Vec<StorageAzureRequestPart>>,
    ) -> Result<(), Error> {
        // Get response for async request.
        if let Some(mut req) = request.take() {
            let mut response = Self::storage_azure_response(&mut req, false, false)?;
            let body = http_response_content(&mut response)?.bytes().to_vec();
            let content_type = http_header_get(
                http_response_header(&response),
                &crate::ts(HEADER_CONTENT_TYPE),
            )
            .cloned();
            let content_buffer = Buffer::from_bytes(&body);

            let mut response_multi =
                http_response_multi_new(&content_buffer, content_type.as_ref())?;

            let mut response_part = http_response_multi_next(&mut response_multi)?;
            if response_part.is_none() {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "at least one response part is required",
                ));
            }

            // Loop through all sub-requests. Response parts are mapped to the original request by
            // ordinal position since the service returns one response part per sub-request in
            // request order. The echoed content-id is intentionally not used because Azure omits
            // it on some error responses, which would make a failed part impossible to retry.
            for part_idx in 0..request_content_list.len() {
                let retry = match response_part.as_ref() {
                    None => true,
                    Some(part) => !part.http_response_code_ok() && http_response_code(part) != 404,
                };

                if retry {
                    let content = request_content_list
                        .get(part_idx)
                        .expect("part index is in range");
                    self.storage_azure_request(
                        &content.verb,
                        RequestParam {
                            path: Some(&content.path),
                            allow_missing: true,
                            ..RequestParam::default()
                        },
                    )?;
                }

                // Get the next response part.
                response_part = http_response_multi_next(&mut response_multi)?;
            }

            // Error when the service returned more response parts than there were sub-requests.
            if response_part.is_some() {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "more response parts than sub-requests",
                ));
            }
        }

        // Send new async request if there is more to remove.
        if let Some(content_list) = content_list {
            let mut query = http_query_new(None, None);
            http_query_add(&mut query, &crate::ts(QUERY_COMP), &crate::ts(QUERY_BATCH))?;
            http_query_add(
                &mut query,
                &crate::ts(QUERY_RESTYPE),
                &crate::ts(QUERY_VALUE_CONTAINER),
            )?;

            *request = Some(self.storage_azure_request_async(
                HTTP_VERB_POST,
                RequestAsyncParam {
                    query: Some(&query),
                    content_list: Some(&content_list),
                    ..RequestAsyncParam::default()
                },
            )?);
            *request_content_list = content_list;
        }

        Ok(())
    }

    /// Create a write object, upstream `storageAzureNewWrite()`.
    #[must_use]
    pub fn new_write(&self, file: &str) -> AzureWrite<'_> {
        storage_write_azure_new(self, file, self.next_file_id(), self.block_size)
    }

    /// Create a read object, upstream `storageAzureNewRead()`.
    #[must_use]
    pub fn new_read(
        &self,
        file: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> AzureRead<'_> {
        storage_read_azure_new(self, file, offset, limit, version_id)
    }
}

impl Storage for StorageAzure {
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
        let mut reader = storage_read_azure_new(self, &abs, offset, limit, None);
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
        let mut writer = self.new_write(&self.abs(path));
        writer.close()
    }

    fn open_append(&self, path: &str, opts: &WriteOptions) -> Result<(), Error> {
        // Azure has no append; the generic layer overwrites, which is what `write_file` does.
        self.open_write(path, opts)
    }

    fn write_file(&self, path: &str, content: &[u8], _opts: &WriteOptions) -> Result<(), Error> {
        let mut writer = self.new_write(&self.abs(path));
        writer.write(content)?;
        writer.close()
    }

    fn remove_file(&self, path: &str, _error_on_missing: bool) -> Result<(), Error> {
        self.remove(&self.abs(path))
    }

    fn exists(&self, path: &str) -> Result<bool, Error> {
        let info = StorageAzure::info(self, &self.abs(path), InfoLevel::Exists)?;
        Ok(info.exists && info.file_type == FileType::File)
    }

    fn info(&self, path: &str, level: InfoLevel, _follow_link: bool) -> Result<StorageInfo, Error> {
        StorageAzure::info(self, &self.abs(path), level)
    }

    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        self.list(&self.abs(path), level, None, 0)
    }

    fn rename_file(&self, _source: &str, _destination: &str) -> Result<bool, Error> {
        Err(feature_not_supported(
            "rename is not supported by the azure storage driver",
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
            "path creation is not supported by the azure storage driver",
        ))
    }

    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error> {
        self.path_remove(&self.abs(path), recursive)
    }

    fn sync_dir(&self, _path: &str) -> Result<(), Error> {
        // Upstream's Azure interface does not implement pathSync; the generic layer is a no-op.
        Ok(())
    }

    fn symlink(&self, _target: &str, _link: &str) -> Result<(), Error> {
        Err(feature_not_supported(
            "link creation is not supported by the azure storage driver",
        ))
    }

    fn hardlink(&self, _target: &str, _link_path: &str) -> Result<(), Error> {
        Err(feature_not_supported(
            "link creation is not supported by the azure storage driver",
        ))
    }

    fn chmod(&self, _path: &str, _mode: u32) -> Result<(), Error> {
        Err(feature_not_supported(
            "chmod is not supported by the azure storage driver",
        ))
    }
}

/// The `feature-not-supported` error the generic storage layer raises for an Azure operation with
/// no interface function.
fn feature_not_supported(message: &str) -> Error {
    Error::throw(error_type("feature-not-supported"), message)
}

/// A minimal `StorageInfo` at `level`, upstream the `StorageInfo info = {.level = level}` stack
/// initialiser.
fn empty_info(level: InfoLevel) -> StorageInfo {
    StorageInfo {
        name: None,
        level,
        exists: false,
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
    }
}

/// Current epoch seconds as `time_t`.
fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Render the query pairs of a tag as a query string, upstream
/// `httpQueryRenderP(httpQueryNewP(.kv = tag))`.
fn tag_render(
    tag: &[(std::string::String, std::string::String)],
) -> Result<std::string::String, Error> {
    let mut query = http_query_new(None, None);
    for (key, value) in tag {
        http_query_add(&mut query, &crate::ts(key), &crate::ts(value))?;
    }
    Ok(http_query_render(&query, false)
        .map_or_else(std::string::String::new, |rendered| rendered.log_text()))
}

/// Create an Azure storage, upstream `storageAzureNew()`.
///
/// # Errors
/// An `assert` error when a required parameter is missing, a `format` error for a malformed shared
/// key or SAS token, or a transport error building the HTTP client.
pub fn storage_azure_new(param: AzureNewParam) -> Result<StorageAzure, Error> {
    assert!(
        !param.container.is_empty(),
        "assertion 'container != NULL' failed"
    );
    assert!(
        !param.account.is_empty(),
        "assertion 'account != NULL' failed"
    );
    assert!(
        !param.endpoint.is_empty(),
        "assertion 'endpoint != NULL' failed"
    );
    assert!(
        param.key_type == AzureKeyType::Auto || param.key.is_some(),
        "assertion 'keyType == storageAzureKeyTypeAuto || key != NULL' failed"
    );
    assert!(param.block_size != 0, "assertion 'blockSize != 0' failed");

    let (host, path_prefix) = if param.uri_style == AzureUriStyle::Host {
        (
            format!("{}.{}", param.account, param.endpoint),
            format!("/{}", param.container),
        )
    } else {
        (
            param.endpoint.clone(),
            format!("/{}/{}", param.account, param.container),
        )
    };

    // Create tag query string.
    let tag = if param.tag.is_empty() {
        None
    } else {
        Some(tag_render(&param.tag)?)
    };

    // Initialization by key type.
    let mut shared_key = None;
    let mut sas_key = None;
    let mut cred_http_client = None;
    let mut cred_host = None;

    match param.key_type {
        AzureKeyType::Auto => {
            cred_host = Some(CREDENTIAL_HOST.to_string());
            cred_http_client = Some(http_client_new(
                Box::new(sck_client_new(
                    CREDENTIAL_HOST,
                    CREDENTIAL_PORT,
                    param.timeout_ms,
                    param.timeout_ms,
                )),
                param.timeout_ms,
            ));
        }
        AzureKeyType::Shared => {
            let key = param.key.as_deref().expect("key present for shared type");
            shared_key = Some(base64_decode(key)?);
        }
        AzureKeyType::Sas => {
            let key = param.key.as_deref().expect("key present for sas type");
            sas_key = Some(http_query_new_str(&crate::ts(key))?);
        }
    }

    // Create the http client used to service requests. Use plain socket for HTTP, TLS for HTTPS.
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

    // Generate starting file id.
    let mut file_id_bytes = [0u8; 8];
    crate_crypto::common::crypto_random_bytes(&mut file_id_bytes)?;
    let file_id = u64::from_ne_bytes(file_id_bytes);

    Ok(StorageAzure {
        http_client,
        header_redact_list: header_redact_list(),
        query_redact_list: query_redact_list(),
        key_type: param.key_type,
        container: param.container,
        account: param.account,
        shared_key,
        sas_key,
        host,
        block_size: param.block_size,
        delete_max: STORAGE_AZURE_DELETE_MAX,
        tag,
        path_prefix,
        file_id: Cell::new(file_id),
        cred_http_client,
        cred_host,
        access_token: RefCell::new(std::string::String::new()),
        access_token_expiration_time: Cell::new(0),
        base_path: param.path,
        write: param.write,
        prefetch: param.prefetch,
        read_over: param.read_over,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate_io::http::header::http_header_to_log;

    fn auth_driver(key_type: AzureKeyType, key: &str, endpoint: &str) -> StorageAzure {
        storage_azure_new(AzureNewParam {
            path: "/repo".to_string(),
            write: false,
            container: "container".to_string(),
            account: "account".to_string(),
            key_type,
            key: Some(key.to_string()),
            block_size: 16,
            tag: Vec::new(),
            endpoint: endpoint.to_string(),
            uri_style: AzureUriStyle::Host,
            port: 443,
            timeout_ms: 1000,
            protocol_type: HttpProtocolType::Https,
            verify_peer: true,
            ca_file: None,
            ca_path: None,
            prefetch: 1,
            read_over: 0,
        })
        .expect("build auth driver")
    }

    fn auth(
        driver: &StorageAzure,
        verb: &str,
        path: &str,
        query: Option<&mut HttpQuery>,
        header: &mut HttpHeader,
    ) {
        driver
            .storage_azure_auth(
                verb,
                path,
                query,
                "Sun, 21 Jun 2020 12:46:19 GMT",
                header,
                false,
            )
            .expect("auth");
    }

    /// The three `storageAzureAuth()` vectors from `azureTest.c:424`.
    #[test]
    fn shared_key_vectors_match_upstream() {
        let driver = auth_driver(AzureKeyType::Shared, "YXpLZXk=", "blob.core.windows.net");

        // Minimal auth.
        let mut header = http_header_new(None);
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts(ZERO),
        );
        auth(&driver, "GET", "/path", None, &mut header);

        let mut log = std::string::String::new();
        http_header_to_log(&header, &mut log);
        assert_eq!(
            log,
            "{content-length: '0', host: 'account.blob.core.windows.net', \
             date: 'Sun, 21 Jun 2020 12:46:19 GMT', x-ms-version: '2024-08-04', \
             authorization: 'SharedKey account:h9heYMD+ErrcIkJATG97G3L9gwom0TQYx/cEj4lAJG4='}"
        );

        // Auth with md5 and query.
        let mut header = http_header_new(None);
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts("44"),
        );
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_MD5),
            &crate::ts("b64f49553d5c441652e95697a2c5949e"),
        );
        let mut query = http_query_new(None, None);
        http_query_add(&mut query, &crate::ts("a"), &crate::ts("b")).unwrap();

        auth(&driver, "GET", "/path/file", Some(&mut query), &mut header);
        assert_eq!(
            http_header_get(&header, &crate::ts(HEADER_AUTHORIZATION))
                .unwrap()
                .log_text(),
            "SharedKey account:GrE62U88ziaAGq+chejwUKmaBOAsyj+QCjrykcE+O+c="
        );
    }

    /// The SAS vector from `azureTest.c:466`: the SAS query merges into the request and no
    /// `authorization`/`date` header is set.
    #[test]
    fn sas_merges_query_without_signature() {
        let driver = auth_driver(AzureKeyType::Sas, "?sig=key", "blob.core.usgovcloudapi.net");

        let mut header = http_header_new(None);
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts("66"),
        );
        let mut query = http_query_new(None, None);
        http_query_add(&mut query, &crate::ts("a"), &crate::ts("b")).unwrap();

        auth(&driver, "GET", "/path/file", Some(&mut query), &mut header);

        assert_eq!(driver.host(), "account.blob.core.usgovcloudapi.net");
        assert!(http_header_get(&header, &crate::ts(HEADER_AUTHORIZATION)).is_none());
        assert!(http_header_get(&header, &crate::ts(HEADER_DATE)).is_none());
        assert_eq!(
            http_query_render(&query, false).unwrap().log_text(),
            "a=b&sig=key"
        );
    }

    /// The account key and the `sig` query value are on the redact lists.
    #[test]
    fn redact_lists_cover_secrets() {
        let header_list = header_redact_list();
        assert!(header_list.exists(&crate::ts(HEADER_AUTHORIZATION)));
        assert!(header_list.exists(&crate::ts(HEADER_DATE)));

        let query_list = query_redact_list();
        assert!(query_list.exists(&crate::ts(QUERY_SIG)));
    }

    /// Host and path URI styles set host and path prefix as upstream renders them.
    #[test]
    fn uri_style_sets_host_and_prefix() {
        let host = auth_driver(AzureKeyType::Shared, "YXpLZXk=", "blob.core.windows.net");
        assert_eq!(host.host(), "account.blob.core.windows.net");
        assert_eq!(host.path_prefix(), "/container");

        let path = storage_azure_new(AzureNewParam {
            endpoint: "127.0.0.1".to_string(),
            uri_style: AzureUriStyle::Path,
            protocol_type: HttpProtocolType::Http,
            ..AzureNewParam {
                path: "/".to_string(),
                write: false,
                container: "container".to_string(),
                account: "account".to_string(),
                key_type: AzureKeyType::Shared,
                key: Some("YXpLZXk=".to_string()),
                block_size: 16,
                tag: Vec::new(),
                endpoint: String::new(),
                uri_style: AzureUriStyle::Host,
                port: 443,
                timeout_ms: 1000,
                protocol_type: HttpProtocolType::Https,
                verify_peer: false,
                ca_file: None,
                ca_path: None,
                prefetch: 0,
                read_over: 0,
            }
        })
        .expect("build path driver");
        assert_eq!(path.host(), "127.0.0.1");
        assert_eq!(path.path_prefix(), "/account/container");
    }
}
