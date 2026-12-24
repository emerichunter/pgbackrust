//! GCS storage driver.
//!
//! Parity: `src/storage/gcs/storage.c` (`StorageGcs`, `storageGcsNew`, `storageGcsAuth*`,
//! `storageGcsRequestAsync`/`storageGcsResponse`/`storageGcsRequest`, the list/info/remove core and
//! the batched delete), plus `read.c` and `write.c` in the sibling modules.
//!
//! The driver is a faithful port: it builds the GCS JSON API requests itself, signs its own
//! service-account JWT with `RS256` (there is no SDK, exactly as upstream links none), speaks the
//! crate's own HTTP/1.1 client, and maps a failed request through `httpRequestError()` so the error
//! text — request dump, redacted headers and JSON body — is byte-identical. Retries live in the
//! HTTP layer the earlier round delivered.
//!
//! # Redaction
//!
//! The private key, the access token and the resumable upload id are held in state that deliberately
//! does not implement a logging form. Every render of a request or error goes through the header and
//! query redact lists, so `authorization` and `upload_id` become `<redacted>` in any error or debug
//! dump.

use std::cell::RefCell;
use std::rc::Rc;

use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

use crate_error::name::{ASSERT, CRYPTO, FORMAT, OPTION_INVALID, PROTOCOL, SERVICE};
use crate_error::{Error, error_type};
use crate_io::Buffer;
use crate_io::http::client::{HttpClient, http_client_new};
use crate_io::http::header::{
    HttpHeader, http_header_add, http_header_dup, http_header_get, http_header_new, http_header_put,
};
use crate_io::http::query::{
    HttpQuery, http_query_add, http_query_dup, http_query_new, http_query_put, http_query_render,
};
use crate_io::http::request::{
    HTTP_VERB_GET, HTTP_VERB_POST, HttpRequest, http_request_error, http_request_multi_add,
    http_request_multi_content, http_request_multi_header_add, http_request_multi_new,
    http_request_new, http_request_response,
};
use crate_io::http::response::{
    HttpResponse, http_response_code, http_response_content, http_response_header,
    http_response_multi_new, http_response_multi_next,
};
use crate_io::http::url::{
    HttpProtocolType, HttpUrl, http_url, http_url_host, http_url_new_parse, http_url_path,
    http_url_port, http_url_protocol_type,
};
use crate_io::socket::client::sck_client_new;
use crate_io::tls::client::{TlsClientNewParam, tls_client_new};
use crate_storage::storage::{FileType, InfoLevel, Storage, StorageInfo, WriteOptions, level_ge};
use crate_types::variant::{VariantType, var_int64_force, var_kv, var_str, var_type, var_var_lst};
use crate_types::{String as CString, StringList};

use crate::common::{base64url_encode, cvt_time, json_to_variant_checked, tag_json};
use crate::read::{GcsRead, storage_read_gcs_new};
use crate::write::{GcsWrite, storage_write_gcs_new};

/// `STORAGE_GCS_TYPE` (`STRID5("gcs", 0x4c670)`).
pub const STORAGE_GCS_TYPE: u64 = 0x4c670;

/// `STORAGE_GCS_DELETE_MAX` (100), the maximum objects in one batched delete.
pub const STORAGE_GCS_DELETE_MAX: usize = 100;

/// `HTTP_RESPONSE_CODE_PERMANENT_REDIRECT` (308), the "resume incomplete" upload code.
const HTTP_RESPONSE_CODE_PERMANENT_REDIRECT: u32 = 308;

// ─── GCS headers ─────────────────────────────────────────────────────────

const GCS_HEADER_UPLOAD_ID: &str = "x-guploader-uploadid";
const HEADER_METADATA_FLAVOR: &str = "metadata-flavor";
const HEADER_GOOGLE: &str = "Google";
const HEADER_CONTENT_ID: &str = "content-id";
const HEADER_CONTENT_TYPE: &str = "content-type";
const HEADER_CONTENT_LENGTH: &str = "content-length";
const HEADER_HOST: &str = "host";
const HEADER_AUTHORIZATION: &str = "authorization";

// ─── GCS query tokens ────────────────────────────────────────────────────

const QUERY_DELIMITER: &str = "delimiter";
const QUERY_FIELDS: &str = "fields";
const QUERY_KMS_KEY_NAME: &str = "kmsKeyName";
const QUERY_PAGE_TOKEN: &str = "pageToken";
const QUERY_PREFIX: &str = "prefix";
const QUERY_UPLOAD_ID: &str = "upload_id";
const QUERY_VERSIONS: &str = "versions";
const QUERY_USER_PROJECT: &str = "userProject";

// ─── GCS JSON tokens ─────────────────────────────────────────────────────

const JSON_ACCESS_TOKEN: &str = "access_token";
const JSON_AUDIENCE: &str = "audience";
const JSON_CLIENT_EMAIL: &str = "client_email";
const JSON_CREDENTIAL_SOURCE: &str = "credential_source";
const JSON_ERROR: &str = "error";
const JSON_ERROR_DESCRIPTION: &str = "error_description";
const JSON_EXPIRES_IN: &str = "expires_in";
const JSON_FILE: &str = "file";
const JSON_FORMAT: &str = "format";
const JSON_GENERATION: &str = "generation";
const JSON_ITEMS: &str = "items";
const JSON_NAME: &str = "name";
const JSON_NEXT_PAGE_TOKEN: &str = "nextPageToken";
const JSON_PREFIXES: &str = "prefixes";
const JSON_PRIVATE_KEY: &str = "private_key";
const JSON_SA_IMPERSONATION_URL: &str = "service_account_impersonation_url";
const JSON_SIZE: &str = "size";
const JSON_TOKEN_TYPE: &str = "token_type";
const JSON_TOKEN_URI: &str = "token_uri";
const JSON_TOKEN_URL: &str = "token_url";
const JSON_TYPE: &str = "type";
const JSON_UPDATED: &str = "updated";

/// Headers redacted from every log line, request dump and error message (`storage.c:1527`).
#[must_use]
pub fn header_redact_list() -> StringList {
    let mut list = StringList::new();
    list.add(&crate::ts(HEADER_AUTHORIZATION));
    list.add(&crate::ts(GCS_HEADER_UPLOAD_ID));
    list
}

/// Query keys redacted from every log line, request dump and error message (`storage.c:1532`).
#[must_use]
pub fn query_redact_list() -> StringList {
    let mut list = StringList::new();
    list.add(&crate::ts(QUERY_UPLOAD_ID));
    list
}

/// Key type, upstream `StorageGcsKeyType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcsKeyType {
    /// Service account JSON key.
    Service = 0,
    /// Explicit authentication token.
    Token = 1,
    /// Automatic (GCE metadata server).
    Auto = 2,
    /// Web identity token file (workload identity federation).
    WebId = 3,
}

impl GcsKeyType {
    /// Map the config sequence value, defaulting to `Service` for an out-of-range value.
    #[must_use]
    pub fn from_seq(seq: u32) -> Self {
        match seq {
            1 => GcsKeyType::Token,
            2 => GcsKeyType::Auto,
            3 => GcsKeyType::WebId,
            _ => GcsKeyType::Service,
        }
    }
}

/// A part of a batched request, upstream `StorageGcsRequestPart`.
#[derive(Clone, Debug)]
pub struct StorageGcsRequestPart {
    /// Object to include in the URI.
    pub object: std::string::String,
    /// Verb (`DELETE`, `GET`, ...).
    pub verb: std::string::String,
}

/// A reference-counted HTTP client, as the crate's HTTP layer requires.
pub type HttpClientRef = Rc<RefCell<HttpClient>>;

/// The mutable authentication state (the cached authorization value and its expiry).
///
/// Kept without a logging form so the token cannot be rendered by accident.
struct AuthState {
    /// The full `type token` authorization value, upstream `token`.
    token: Option<std::string::String>,
    /// Expiry of the cached token in epoch seconds, upstream `tokenTimeExpire`.
    token_time_expire: i64,
}

impl std::fmt::Debug for AuthState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthState")
            .field("token_time_expire", &self.token_time_expire)
            .finish_non_exhaustive()
    }
}

/// GCS constructor parameters, grouping upstream's positional arguments.
#[derive(Clone, Debug)]
pub struct GcsNewParam {
    /// Repository path.
    pub path: std::string::String,
    /// Is the storage writable?
    pub write: bool,
    /// Bucket name.
    pub bucket: std::string::String,
    /// Key type.
    pub key_type: GcsKeyType,
    /// Key (path to the service/credential file, or the token value).
    pub key: Option<std::string::String>,
    /// Block size for resumable upload.
    pub chunk_size: usize,
    /// Object tags (ordered pairs).
    pub tag: Vec<(std::string::String, std::string::String)>,
    /// Endpoint (host with optional scheme).
    pub endpoint: std::string::String,
    /// Timeout in milliseconds.
    pub timeout_ms: u64,
    /// Verify the TLS peer?
    pub verify_peer: bool,
    /// CA file.
    pub ca_file: Option<std::string::String>,
    /// CA path.
    pub ca_path: Option<std::string::String>,
    /// Project id sent as `userProject`.
    pub user_project: Option<std::string::String>,
    /// KMS key resource name.
    pub kms_key_name: Option<std::string::String>,
    /// Prefetch flag.
    pub prefetch: u32,
    /// Read-over amount.
    pub read_over: u64,
}

/// Parameters for an asynchronous request, upstream `StorageGcsRequestAsyncParam`.
#[derive(Debug, Default)]
pub struct RequestAsyncParam<'a> {
    /// Exclude the bucket from the URI?
    pub no_bucket: bool,
    /// Is an object upload?
    pub upload: bool,
    /// Exclude the authentication header?
    pub no_auth: bool,
    /// Add tags when available?
    pub tag: bool,
    /// Add the KMS key when available?
    pub kms: bool,
    /// URI path (overrides the object-derived path).
    pub path: Option<&'a str>,
    /// Object to include in the URI.
    pub object: Option<&'a str>,
    /// Request headers.
    pub header: Option<&'a HttpHeader>,
    /// Query parameters.
    pub query: Option<&'a HttpQuery>,
    /// Request content.
    pub content: Option<&'a [u8]>,
    /// Request content part list (multipart).
    pub content_list: Option<&'a [StorageGcsRequestPart]>,
}

/// Parameters for a synchronous request, upstream `StorageGcsRequestParam`.
#[derive(Debug, Default)]
pub struct RequestParam<'a> {
    /// Exclude the bucket from the URI?
    pub no_bucket: bool,
    /// Is an object upload?
    pub upload: bool,
    /// Exclude the authentication header?
    pub no_auth: bool,
    /// Add tags when available?
    pub tag: bool,
    /// Add the KMS key when available?
    pub kms: bool,
    /// URI path (overrides the object-derived path).
    pub path: Option<&'a str>,
    /// Object to include in the URI.
    pub object: Option<&'a str>,
    /// Request headers.
    pub header: Option<&'a HttpHeader>,
    /// Query parameters.
    pub query: Option<&'a HttpQuery>,
    /// Request content.
    pub content: Option<&'a [u8]>,
    /// Request content part list (multipart).
    pub content_list: Option<&'a [StorageGcsRequestPart]>,
    /// Allow a missing file (the caller checks the code)?
    pub allow_missing: bool,
    /// Allow an incomplete resume (resumable upload)?
    pub allow_incomplete: bool,
    /// Return a response whose body is streamable?
    pub content_io: bool,
}

/// The result of an authentication exchange, upstream `StorageGcsAuthTokenResult`.
#[derive(Debug)]
struct AuthTokenResult {
    token_type: std::string::String,
    token: std::string::String,
    time_expire: i64,
}

/// The authentication exchange function selected by key type.
type AuthFunction = fn(&StorageGcs, i64) -> Result<AuthTokenResult, Error>;

/// The GCS storage driver.
pub struct StorageGcs {
    http_client: HttpClientRef,
    header_redact_list: StringList,
    query_redact_list: StringList,

    write: bool,
    bucket: std::string::String,
    endpoint: std::string::String,
    chunk_size: usize,
    delete_max: usize,
    tag: Option<Vec<u8>>,
    user_project: Option<std::string::String>,
    kms_key_name: Option<std::string::String>,

    key_type: GcsKeyType,
    key: Option<std::string::String>,
    web_id_token_file: Option<std::string::String>,
    web_id_audience: Option<std::string::String>,
    auth: RefCell<AuthState>,
    auth_url: Option<HttpUrl>,
    auth_client: Option<HttpClientRef>,

    base_path: std::string::String,
    prefetch: u32,
    read_over: u64,
}

impl std::fmt::Debug for StorageGcs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageGcs")
            .field("bucket", &self.bucket)
            .field("endpoint", &self.endpoint)
            .field("key_type", &self.key_type)
            .field("chunk_size", &self.chunk_size)
            .field("base_path", &self.base_path)
            .finish_non_exhaustive()
    }
}

impl StorageGcs {
    /// The public HTTP verb `DELETE`, upstream `HTTP_VERB_DELETE`.
    pub const VERB_DELETE: &'static str = "DELETE";

    /// The public HTTP verb `PUT`, upstream `HTTP_VERB_PUT`.
    pub const VERB_PUT: &'static str = "PUT";

    /// The bucket.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The endpoint host.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The resumable-upload chunk size.
    #[must_use]
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// The cached authorization value (test hook, upstream `driver->token`).
    #[must_use]
    pub fn token(&self) -> Option<std::string::String> {
        self.auth.borrow().token.clone()
    }

    /// The authentication URL (test hook, upstream `driver->authUrl`).
    #[must_use]
    pub fn auth_url(&self) -> Option<&HttpUrl> {
        self.auth_url.as_ref()
    }

    /// The web identity token file (test hook, upstream `driver->webIdTokenFile`).
    #[must_use]
    pub fn web_id_token_file(&self) -> Option<&str> {
        self.web_id_token_file.as_deref()
    }

    /// The web identity audience (test hook, upstream `driver->webIdAudience`).
    #[must_use]
    pub fn web_id_audience(&self) -> Option<&str> {
        self.web_id_audience.as_deref()
    }

    /// Override the authentication HTTP client (test hook, upstream `driver->authClient`).
    pub fn set_auth_client(&mut self, client: HttpClientRef) {
        self.auth_client = Some(client);
    }

    /// Set the chunk size (test hook, upstream `driver->chunkSize`).
    pub fn set_chunk_size(&mut self, value: usize) {
        self.chunk_size = value;
    }

    /// Set the batched-delete size (test hook, upstream `driver->deleteMax`).
    pub fn set_delete_max(&mut self, value: usize) {
        self.delete_max = value;
    }

    /// Set the tag buffer (test hook, upstream `driver->tag`).
    pub fn set_tag(&mut self, tag: Option<Vec<u8>>) {
        self.tag = tag;
    }

    /// Take the tag buffer (test hook, upstream saving/clearing `driver->tag`).
    #[must_use]
    pub fn take_tag(&mut self) -> Option<Vec<u8>> {
        self.tag.take()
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

    /// Generate the request path, upstream `storageGcsRequestPath()`.
    fn request_path(
        &self,
        object: Option<&str>,
        bucket: bool,
        upload: bool,
    ) -> std::string::String {
        let mut result = std::string::String::new();

        result.push_str(if upload {
            "/upload/storage/v1/b"
        } else {
            "/storage/v1/b"
        });

        if bucket {
            result.push_str(&format!("/{}/o", self.bucket));
        }

        if let Some(object) = object {
            let sub = object.strip_prefix('/').unwrap_or(object);
            let encoded = crate_io::http::common::http_uri_encode(Some(&crate::ts(sub)), false)
                .map_or_else(|| sub.to_string(), |value| value.log_text());
            result.push_str(&format!("/{encoded}"));
        }

        result
    }

    /// Generate the authorization header, upstream `storageGcsAuth()`.
    ///
    /// # Errors
    /// Any authentication exchange error.
    pub fn storage_gcs_auth(&self, http_header: &mut HttpHeader) -> Result<(), Error> {
        assert!(
            http_header_get(http_header, &crate::ts(HEADER_CONTENT_LENGTH)).is_some(),
            "assertion 'httpHeaderGet(httpHeader, HTTP_HEADER_CONTENT_LENGTH_STR) != NULL' failed"
        );

        let auth_function: Option<AuthFunction> = match self.key_type {
            GcsKeyType::Auto => Some(StorageGcs::auth_auto),
            GcsKeyType::Service => Some(StorageGcs::auth_service),
            GcsKeyType::WebId => Some(StorageGcs::auth_web_id),
            GcsKeyType::Token => None,
        };

        if let Some(auth_function) = auth_function {
            let time_begin = now_epoch();

            if time_begin >= self.auth.borrow().token_time_expire {
                let token_result = auth_function(self, time_begin)?;

                let timeout_ms = self.http_client.borrow().http_client_timeout();
                self.auth.borrow_mut().token = Some(format!(
                    "{} {}",
                    token_result.token_type, token_result.token
                ));
                // Subtract the http client timeout * 2 so the token does not expire in the middle
                // of http retries (`storage.c:484`).
                self.auth.borrow_mut().token_time_expire =
                    token_result.time_expire - (timeout_ms / 1000 * 2) as i64;
            }
        }

        let token = self.auth.borrow().token.clone().unwrap_or_default();
        http_header_put(
            http_header,
            &crate::ts(HEADER_AUTHORIZATION),
            &crate::ts(&token),
        );
        Ok(())
    }

    /// Build the signed JWT for a service key, upstream `storageGcsAuthJwt()`.
    ///
    /// # Errors
    /// A `format` error when the key file is missing a field, or a `crypto` error when the private
    /// key cannot be read or the signature cannot be produced.
    pub fn storage_gcs_auth_jwt(&self, time_begin: i64) -> Result<std::string::String, Error> {
        let mut result = std::string::String::from("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.");

        let key_path = self.key.as_ref().ok_or_else(|| {
            Error::throw(error_type(ASSERT), "service account key is not configured")
        })?;
        let key_data = std::fs::read_to_string(key_path).map_err(|error| {
            Error::throw(
                error_type(crate_error::name::FILE_READ),
                format!("unable to open file '{key_path}' for read: {error}"),
            )
        })?;
        let variant = json_to_variant_checked(&key_data)?
            .ok_or_else(|| Error::throw(error_type(FORMAT), "credentials missing"))?;
        let kv = var_kv(&variant);

        let client_email = kv.get(&crate::ts(JSON_CLIENT_EMAIL)).map(CString::log_text);
        let private_key_raw = kv.get(&crate::ts(JSON_PRIVATE_KEY)).map(CString::log_text);

        let (client_email, private_key_raw) = match (client_email, private_key_raw) {
            (Some(client_email), Some(private_key_raw)) => (client_email, private_key_raw),
            _ => return Err(Error::throw(error_type(FORMAT), "credentials missing")),
        };

        let auth_url = self
            .auth_url
            .as_ref()
            .ok_or_else(|| Error::throw(error_type(ASSERT), "auth URL is not configured"))?;

        let claims = format!(
            "{{\"iss\":\"{client_email}\",\"scope\":\"https://www.googleapis.com/auth/devstorage.read{}\",\
             \"aud\":\"{}\",\"exp\":{},\"iat\":{}}}",
            if self.write { "_write" } else { "_only" },
            http_url(auth_url).log_text(),
            (time_begin as u64) + 3600,
            time_begin as u64,
        );

        result.push_str(&base64url_encode(claims.as_bytes()));

        let signature = rsa_sha256_sign(private_key_raw.as_bytes(), result.as_bytes())?;
        result.push('.');
        result.push_str(&base64url_encode(&signature));

        Ok(result)
    }

    /// Service-account token exchange, upstream `storageGcsAuthService()`.
    fn auth_service(&self, time_begin: i64) -> Result<AuthTokenResult, Error> {
        assert!(time_begin > 0, "assertion 'timeBegin > 0' failed");

        let jwt = self.storage_gcs_auth_jwt(time_begin)?;
        let content = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={jwt}"
        );

        let auth_url = self.require_auth_url()?;
        let client = self.require_auth_client()?;

        let mut header = http_header_new(None);
        http_header_add(
            &mut header,
            &crate::ts(HEADER_HOST),
            http_url_host(auth_url),
        );
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_TYPE),
            &crate::ts("application/x-www-form-urlencoded"),
        );
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts(&format!("{}", content.len())),
        );

        let content_buffer = Buffer::from_bytes(content.as_bytes());
        let mut request = http_request_new(
            &client,
            &crate::ts(HTTP_VERB_POST),
            http_url_path(auth_url),
            None,
            Some(&header),
            Some(&content_buffer),
        )?;

        self.auth_token(&mut request, time_begin)
    }

    /// Web-identity token exchange, upstream `storageGcsAuthWebId()`.
    fn auth_web_id(&self, time_begin: i64) -> Result<AuthTokenResult, Error> {
        assert!(time_begin > 0, "assertion 'timeBegin > 0' failed");

        let token_file = self.web_id_token_file.as_ref().ok_or_else(|| {
            Error::throw(
                error_type(OPTION_INVALID),
                "web identity token file missing",
            )
        })?;
        let subject_token = std::fs::read_to_string(token_file)
            .map_err(|error| {
                Error::throw(
                    error_type(crate_error::name::FILE_READ),
                    format!("unable to open file '{token_file}' for read: {error}"),
                )
            })?
            .trim()
            .to_string();
        if subject_token.is_empty() {
            return Err(Error::throw(
                error_type(FORMAT),
                "web identity token is empty",
            ));
        }

        let audience = self.web_id_audience.as_ref().ok_or_else(|| {
            Error::throw(error_type(OPTION_INVALID), "web identity audience missing")
        })?;

        let mut content_query = http_query_new(None, None);
        http_query_add(
            &mut content_query,
            &crate::ts(JSON_AUDIENCE),
            &crate::ts(audience),
        )?;
        http_query_add(
            &mut content_query,
            &crate::ts("grant_type"),
            &crate::ts("urn:ietf:params:oauth:grant-type:token-exchange"),
        )?;
        http_query_add(
            &mut content_query,
            &crate::ts("requested_token_type"),
            &crate::ts("urn:ietf:params:oauth:token-type:access_token"),
        )?;
        http_query_add(
            &mut content_query,
            &crate::ts("scope"),
            &crate::ts(&format!(
                "https://www.googleapis.com/auth/devstorage.read{}",
                if self.write { "_write" } else { "_only" }
            )),
        )?;
        http_query_add(
            &mut content_query,
            &crate::ts("subject_token"),
            &crate::ts(&subject_token),
        )?;
        http_query_add(
            &mut content_query,
            &crate::ts("subject_token_type"),
            &crate::ts("urn:ietf:params:oauth:token-type:jwt"),
        )?;

        let content = http_query_render(&content_query, false)
            .map_or_else(std::string::String::new, |value| value.log_text());

        let auth_url = self.require_auth_url()?;
        let client = self.require_auth_client()?;

        let mut header = http_header_new(None);
        http_header_add(
            &mut header,
            &crate::ts(HEADER_HOST),
            http_url_host(auth_url),
        );
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_TYPE),
            &crate::ts("application/x-www-form-urlencoded"),
        );
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts(&format!("{}", content.len())),
        );

        let content_buffer = Buffer::from_bytes(content.as_bytes());
        let mut request = http_request_new(
            &client,
            &crate::ts(HTTP_VERB_POST),
            http_url_path(auth_url),
            None,
            Some(&header),
            Some(&content_buffer),
        )?;

        self.auth_token(&mut request, time_begin)
    }

    /// GCE metadata token fetch, upstream `storageGcsAuthAuto()`.
    fn auth_auto(&self, time_begin: i64) -> Result<AuthTokenResult, Error> {
        assert!(time_begin > 0, "assertion 'timeBegin > 0' failed");

        let auth_url = self.require_auth_url()?;
        let client = self.require_auth_client()?;

        let mut header = http_header_new(None);
        http_header_add(
            &mut header,
            &crate::ts(HEADER_HOST),
            http_url_host(auth_url),
        );
        http_header_add(
            &mut header,
            &crate::ts(HEADER_METADATA_FLAVOR),
            &crate::ts(HEADER_GOOGLE),
        );
        http_header_add(
            &mut header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts("0"),
        );

        let mut request = http_request_new(
            &client,
            &crate::ts(HTTP_VERB_GET),
            http_url_path(auth_url),
            None,
            Some(&header),
            None,
        )?;

        self.auth_token(&mut request, time_begin)
    }

    /// Parse an authentication token response, upstream `storageGcsAuthToken()`.
    fn auth_token(
        &self,
        request: &mut HttpRequest,
        time_begin: i64,
    ) -> Result<AuthTokenResult, Error> {
        let mut response = http_request_response(request, true)?;
        let content_type = http_header_get(
            http_response_header(&response),
            &crate::ts(HEADER_CONTENT_TYPE),
        )
        .map(CString::log_text);

        // Error when the response is not OK and is not JSON, e.g. an HTML error page returned by a
        // misconfigured authentication server.
        if !response.http_response_code_ok()
            && !content_type
                .as_deref()
                .is_some_and(|ct| ct.starts_with("application/json"))
        {
            return Err(http_request_error(request, &mut response));
        }

        let body =
            String::from_utf8_lossy(http_response_content(&mut response)?.bytes()).into_owned();
        let response_variant = json_to_variant_checked(&body)?;

        let kv = match &response_variant {
            Some(variant) if var_type(variant) == VariantType::KeyValue => var_kv(variant),
            _ => {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "token response must be an object",
                ));
            }
        };

        // Check for an error.
        if let Some(Some(error)) = kv.get_var(&crate::ts(JSON_ERROR)) {
            if var_type(error) == VariantType::String {
                let description = match kv.get_var(&crate::ts(JSON_ERROR_DESCRIPTION)) {
                    Some(Some(value)) if var_type(value) == VariantType::String => {
                        var_str(value).log_text()
                    }
                    _ => "null".to_string(),
                };

                return Err(Error::throw(
                    error_type(PROTOCOL),
                    format!(
                        "unable to get authentication token: [{}] {}",
                        var_str(error).log_text(),
                        description
                    ),
                ));
            }

            // Some errors are nested objects, e.g. {"error":{"code":403,...}}.
            return Err(http_request_error(request, &mut response));
        }

        let token_type = kv
            .get(&crate::ts(JSON_TOKEN_TYPE))
            .map(CString::log_text)
            .ok_or_else(|| Error::throw(error_type(FORMAT), "token type missing"))?;
        let token = kv
            .get(&crate::ts(JSON_ACCESS_TOKEN))
            .map(CString::log_text)
            .ok_or_else(|| Error::throw(error_type(FORMAT), "access token missing"))?;
        let expires_in = kv
            .get_var(&crate::ts(JSON_EXPIRES_IN))
            .flatten()
            .ok_or_else(|| Error::throw(error_type(FORMAT), "expiry missing"))?;

        Ok(AuthTokenResult {
            token_type,
            token,
            time_expire: time_begin + var_int64_force(expires_in),
        })
    }

    fn require_auth_url(&self) -> Result<&HttpUrl, Error> {
        self.auth_url.as_ref().ok_or_else(|| {
            Error::throw(error_type(SERVICE), "authentication URL is not configured")
        })
    }

    fn require_auth_client(&self) -> Result<HttpClientRef, Error> {
        self.auth_client.clone().ok_or_else(|| {
            Error::throw(
                error_type(SERVICE),
                "authentication HTTP client is not configured",
            )
        })
    }

    /// Process a request asynchronously, upstream `storageGcsRequestAsync()`.
    ///
    /// # Errors
    /// Any credential, encoding or transport error.
    pub fn storage_gcs_request_async(
        &self,
        verb: &str,
        param: RequestAsyncParam<'_>,
    ) -> Result<HttpRequest, Error> {
        assert!(
            !param.no_bucket || param.object.is_none(),
            "assertion '!param.noBucket || param.object == NULL' failed"
        );

        let path = match param.path {
            Some(path) => path.to_string(),
            None => self.request_path(param.object, !param.no_bucket, param.upload),
        };

        let mut request_header = match param.header {
            Some(header) => http_header_dup(Some(header), Some(&self.header_redact_list))
                .expect("header duplicate of Some is Some"),
            None => http_header_new(Some(&self.header_redact_list)),
        };

        let mut content: Option<Vec<u8>> = param.content.map(<[u8]>::to_vec);

        // Add tags.
        if param.tag {
            assert!(
                content.is_none(),
                "assertion 'param.content == NULL' failed"
            );
            let tag = self
                .tag
                .as_ref()
                .ok_or_else(|| Error::throw(error_type(ASSERT), "tag is not configured"))?;

            http_header_put(
                &mut request_header,
                &crate::ts(HEADER_CONTENT_TYPE),
                &crate::ts("application/json"),
            );
            content = Some(tag.clone());
        }

        // Set host.
        http_header_put(
            &mut request_header,
            &crate::ts(HEADER_HOST),
            &crate::ts(&self.endpoint),
        );

        // Construct multipart content.
        if let Some(parts) = param.content_list {
            assert!(
                content.is_none(),
                "assertion 'param.content == NULL' failed"
            );

            let mut request_multi = http_request_multi_new();

            for (content_idx, part) in parts.iter().enumerate() {
                let mut part_header = http_header_new(Some(&self.header_redact_list));
                http_header_add(
                    &mut part_header,
                    &crate::ts(HEADER_CONTENT_LENGTH),
                    &crate::ts("0"),
                );

                let part_path = self.request_path(Some(&part.object), true, false);
                http_request_multi_add(
                    &mut request_multi,
                    &crate::ts(&format!("{content_idx}")),
                    &crate::ts(&part.verb),
                    &crate::ts(&part_path),
                    None,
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
            _ => "0".to_string(),
        };
        http_header_put(
            &mut request_header,
            &crate::ts(HEADER_CONTENT_LENGTH),
            &crate::ts(&content_length),
        );

        // Add KMS key?
        let kms = param.kms && self.kms_key_name.is_some();

        // Make a copy of the query so it can be modified.
        let mut query: Option<HttpQuery> =
            if (self.user_project.is_some() || kms) && param.query.is_none() {
                Some(http_query_new(None, Some(&self.query_redact_list)))
            } else {
                http_query_dup(param.query, Some(&self.query_redact_list))
            };

        if let Some(user_project) = &self.user_project {
            let query =
                query.get_or_insert_with(|| http_query_new(None, Some(&self.query_redact_list)));
            http_query_add(
                query,
                &crate::ts(QUERY_USER_PROJECT),
                &crate::ts(user_project),
            )?;
        }

        if kms && let Some(kms_key_name) = &self.kms_key_name {
            let query =
                query.get_or_insert_with(|| http_query_new(None, Some(&self.query_redact_list)));
            http_query_add(
                query,
                &crate::ts(QUERY_KMS_KEY_NAME),
                &crate::ts(kms_key_name),
            )?;
        }

        // Generate the authorization header.
        if !param.no_auth {
            self.storage_gcs_auth(&mut request_header)?;
        }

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

    /// Get the response for an asynchronous request, upstream `storageGcsResponse()`.
    ///
    /// # Errors
    /// The transport error, or a `protocol` error for a non-OK response that is not an allowed
    /// missing/incomplete code.
    pub fn storage_gcs_response(
        request: &mut HttpRequest,
        allow_missing: bool,
        allow_incomplete: bool,
        content_io: bool,
    ) -> Result<HttpResponse, Error> {
        assert!(
            !allow_missing || !allow_incomplete,
            "assertion '!param.allowMissing || !param.allowIncomplete' failed"
        );

        let mut response = http_request_response(request, !content_io)?;

        if !response.http_response_code_ok()
            && (!allow_missing || http_response_code(&response) != 404)
            && (!allow_incomplete
                || http_response_code(&response) != HTTP_RESPONSE_CODE_PERMANENT_REDIRECT)
        {
            return Err(http_request_error(request, &mut response));
        }

        Ok(response)
    }

    /// Perform a synchronous request, upstream `storageGcsRequest()`.
    ///
    /// # Errors
    /// Any credential, encoding, transport or response error.
    pub fn storage_gcs_request(
        &self,
        verb: &str,
        param: RequestParam<'_>,
    ) -> Result<HttpResponse, Error> {
        let mut request = self.storage_gcs_request_async(
            verb,
            RequestAsyncParam {
                no_bucket: param.no_bucket,
                upload: param.upload,
                no_auth: param.no_auth,
                tag: param.tag,
                kms: param.kms,
                path: param.path,
                object: param.object,
                header: param.header,
                query: param.query,
                content: param.content,
                content_list: param.content_list,
            },
        )?;

        Self::storage_gcs_response(
            &mut request,
            param.allow_missing,
            param.allow_incomplete,
            param.content_io,
        )
    }

    /// Set the file info from a JSON `items` entry, upstream `storageGcsInfoFile()`.
    fn info_file(info: &mut StorageInfo, file: &crate_types::KeyValue) {
        let size = file
            .get(&crate::ts(JSON_SIZE))
            .map(|value| crate_types::cvt_z_to_uint64(value.bytes()));
        if let Some(size) = size {
            info.size = size;
        }

        if let Some(updated) = file.get(&crate::ts(JSON_UPDATED)) {
            info.time_modified = cvt_time(&updated.log_text());
        }
    }

    /// List files, upstream `storageGcsListInternal()`.
    ///
    /// # Errors
    /// A transport, protocol or `format` error, including the missing-field checks.
    pub fn list_internal(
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

        if !query_prefix.is_empty() {
            http_query_add(
                &mut query,
                &crate::ts(QUERY_PREFIX),
                &crate::ts(&query_prefix),
            )?;
        }

        let mut fields = std::string::String::from("nextPageToken,prefixes,items(name");
        if level_ge(level, InfoLevel::Basic) || target_time != 0 {
            if level_ge(level, InfoLevel::Basic) {
                fields.push_str(",size");
            }
            fields.push_str(",updated");
            if target_time != 0 {
                fields.push_str(",generation");
            }
        }
        fields.push(')');
        http_query_add(&mut query, &crate::ts(QUERY_FIELDS), &crate::ts(&fields))?;

        if target_time != 0 {
            http_query_add(&mut query, &crate::ts(QUERY_VERSIONS), &crate::ts("true"))?;
        }

        let mut result = Vec::new();
        let mut info_last: Option<StorageInfo> = None;

        let mut pending: Option<HttpRequest> = None;

        loop {
            let mut response = match pending.take() {
                Some(mut request) => Self::storage_gcs_response(&mut request, false, false, false)?,
                None => self.storage_gcs_request(
                    HTTP_VERB_GET,
                    RequestParam {
                        query: Some(&query),
                        ..RequestParam::default()
                    },
                )?,
            };

            let body =
                String::from_utf8_lossy(http_response_content(&mut response)?.bytes()).into_owned();
            let content = json_to_variant_checked(&body)?.ok_or_else(|| {
                Error::throw(error_type(FORMAT), "list response must be an object")
            })?;
            let content = var_kv(&content);

            // If a next page token exists then send an async request to get more data.
            let next_page_token = content
                .get(&crate::ts(JSON_NEXT_PAGE_TOKEN))
                .map(CString::log_text);

            if let Some(next_page_token) = next_page_token {
                http_query_put(
                    &mut query,
                    &crate::ts(QUERY_PAGE_TOKEN),
                    &crate::ts(&next_page_token),
                );
                pending = Some(self.storage_gcs_request_async(
                    HTTP_VERB_GET,
                    RequestAsyncParam {
                        query: Some(&query),
                        ..RequestAsyncParam::default()
                    },
                )?);
            }

            // Get the prefix list.
            if let Some(prefix_list) = content.get_var(&crate::ts(JSON_PREFIXES)).flatten() {
                let prefix_list = var_var_lst(prefix_list);
                for prefix_idx in 0..prefix_list.size() {
                    let mut info = StorageInfo {
                        name: Some(var_str(prefix_list.get(prefix_idx)).log_text()),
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

                    // Strip off the base prefix and the final /.
                    let name = info.name.clone().unwrap();
                    info.name = Some(name[base_prefix.len()..name.len() - 1].to_string());

                    if level_ge(level, InfoLevel::Type) {
                        info.file_type = FileType::Path;
                    }

                    result.push(info);
                }
            }

            // Get the file list.
            if let Some(file_list) = content.get_var(&crate::ts(JSON_ITEMS)).flatten() {
                let file_list = var_var_lst(file_list);
                for file_idx in 0..file_list.size() {
                    let file_variant = file_list.get(file_idx);
                    let file = var_kv(file_variant);

                    let mut name = file
                        .get(&crate::ts(JSON_NAME))
                        .map(CString::log_text)
                        .ok_or_else(|| Error::throw(error_type(FORMAT), "file name missing"))?;

                    if !base_prefix.is_empty() {
                        name = name[base_prefix.len()..].to_string();
                    }

                    // Return info for the last file if this is a new file.
                    if let Some(previous) = info_last.as_ref() {
                        if previous.exists && previous.name.as_deref() != Some(&name) {
                            result.push(previous.clone());
                            info_last = None;
                        }
                    }

                    let mut info = info_last.take().unwrap_or(StorageInfo {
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
                    });

                    if target_time != 0 {
                        info.time_modified = file
                            .get(&crate::ts(JSON_UPDATED))
                            .map_or(0, |value| cvt_time(&value.log_text()));

                        // Skip this version if it is newer than the time limit.
                        if info.time_modified > target_time {
                            info_last = Some(info);
                            continue;
                        }
                    }

                    info.exists = true;

                    if level_ge(level, InfoLevel::Basic) {
                        Self::info_file(&mut info, file);

                        if target_time != 0 {
                            info.version_id =
                                file.get(&crate::ts(JSON_GENERATION)).map(CString::log_text);
                        }
                    }

                    info.name = Some(name);
                    info_last = Some(info);
                }
            }

            if pending.is_none() {
                break;
            }
        }

        if let Some(info) = info_last
            && info.exists
        {
            result.push(info);
        }

        Ok(result)
    }

    /// Get info for a file, upstream `storageGcsInfo()`.
    ///
    /// # Errors
    /// A transport, protocol or `format` error.
    pub fn info(&self, file: &str, level: InfoLevel) -> Result<StorageInfo, Error> {
        let mut query = http_query_new(None, None);
        http_query_add(
            &mut query,
            &crate::ts(QUERY_FIELDS),
            &crate::ts(if level_ge(level, InfoLevel::Basic) {
                "size,updated"
            } else {
                ""
            }),
        )?;

        let mut response = self.storage_gcs_request(
            HTTP_VERB_GET,
            RequestParam {
                object: Some(file),
                allow_missing: true,
                query: Some(&query),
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
            let body =
                String::from_utf8_lossy(http_response_content(&mut response)?.bytes()).into_owned();
            if let Some(content) = json_to_variant_checked(&body)? {
                Self::info_file(&mut result, var_kv(&content));
            }
        }

        Ok(result)
    }

    /// List a path, upstream `storageGcsList()`.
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

    /// Remove a single file, upstream `storageGcsRemove()`.
    ///
    /// # Errors
    /// A transport or protocol error.
    pub fn remove(&self, file: &str) -> Result<(), Error> {
        self.storage_gcs_request(
            Self::VERB_DELETE,
            RequestParam {
                object: Some(file),
                allow_missing: true,
                ..RequestParam::default()
            },
        )?;
        Ok(())
    }

    /// Remove a path recursively, upstream `storageGcsPathRemove()`.
    ///
    /// The batch is built up to `delete_max` objects and posted to the GCS batch endpoint; any
    /// per-part error (other than 404) is retried one at a time.
    ///
    /// # Errors
    /// A transport, protocol or `format` error.
    pub fn path_remove(&self, path: &str, _recurse: bool) -> Result<bool, Error> {
        let remove_path = if path == "/" {
            std::string::String::new()
        } else {
            path.to_string()
        };

        let entries = self.list_internal(path, InfoLevel::Type, None, true, 0)?;

        let mut request: Option<HttpRequest> = None;
        let mut request_content_list: Vec<StorageGcsRequestPart> = Vec::new();
        let mut content_list: Vec<StorageGcsRequestPart> = Vec::new();

        for entry in entries {
            if entry.file_type != FileType::File {
                continue;
            }

            let name = entry.name.as_deref().unwrap_or("");
            content_list.push(StorageGcsRequestPart {
                object: format!("{remove_path}/{name}"),
                verb: Self::VERB_DELETE.to_string(),
            });

            if content_list.len() == self.delete_max {
                let to_send = std::mem::take(&mut content_list);
                self.path_remove_internal(&mut request, &mut request_content_list, Some(to_send))?;
            }
        }

        if !content_list.is_empty() {
            let to_send = std::mem::take(&mut content_list);
            self.path_remove_internal(&mut request, &mut request_content_list, Some(to_send))?;
        }

        self.path_remove_internal(&mut request, &mut request_content_list, None)?;

        Ok(true)
    }

    /// Perform one batched-delete step, checking the prior response and sending the next batch,
    /// upstream `storageGcsPathRemoveInternal()`.
    fn path_remove_internal(
        &self,
        request: &mut Option<HttpRequest>,
        request_content_list: &mut Vec<StorageGcsRequestPart>,
        content_list: Option<Vec<StorageGcsRequestPart>>,
    ) -> Result<(), Error> {
        if let Some(mut req) = request.take() {
            let mut response = Self::storage_gcs_response(&mut req, false, false, false)?;
            let content = http_response_content(&mut response)?.bytes().to_vec();
            let content_type = http_header_get(
                http_response_header(&response),
                &crate::ts(HEADER_CONTENT_TYPE),
            )
            .cloned();
            let content_buffer = Buffer::from_bytes(&content);

            let mut response_multi =
                http_response_multi_new(&content_buffer, content_type.as_ref())?;

            let mut response_part = http_response_multi_next(&mut response_multi)?;
            if response_part.is_none() {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "at least one response part is required",
                ));
            }

            while let Some(part) = response_part {
                if !part.http_response_code_ok() && http_response_code(&part) != 404 {
                    let content_id =
                        http_header_get(http_response_header(&part), &crate::ts(HEADER_CONTENT_ID))
                            .cloned()
                            .ok_or_else(|| {
                                Error::throw(
                                    error_type(FORMAT),
                                    format!("{HEADER_CONTENT_ID} header is not present"),
                                )
                            })?;
                    let content_id_text = content_id.log_text();

                    if !content_id_text.starts_with("response-") {
                        return Err(Error::throw(
                            error_type(FORMAT),
                            format!(
                                "{HEADER_CONTENT_ID} header '{content_id_text}' must begin with 'response-'"
                            ),
                        ));
                    }

                    let content_idx: usize = content_id_text["response-".len()..]
                        .parse()
                        .map_err(|_| Error::throw(error_type(FORMAT), "invalid content id"))?;
                    let content = request_content_list.get(content_idx).ok_or_else(|| {
                        Error::throw(error_type(FORMAT), "content id is out of range")
                    })?;

                    // Retry the remove.
                    self.storage_gcs_request(
                        &content.verb,
                        RequestParam {
                            object: Some(&content.object),
                            allow_missing: true,
                            ..RequestParam::default()
                        },
                    )?;
                }

                response_part = http_response_multi_next(&mut response_multi)?;
            }
        }

        // Send a new async request if there is more to remove.
        if let Some(content_list) = content_list {
            *request = Some(self.storage_gcs_request_async(
                HTTP_VERB_POST,
                RequestAsyncParam {
                    path: Some("/batch/storage/v1"),
                    content_list: Some(&content_list),
                    ..RequestAsyncParam::default()
                },
            )?);
            *request_content_list = content_list;
        }

        Ok(())
    }

    /// Create a write object, upstream `storageGcsNewWrite()`.
    #[must_use]
    pub fn new_write(&self, file: &str) -> GcsWrite<'_> {
        storage_write_gcs_new(self, file, self.chunk_size, self.tag.is_some())
    }

    /// Create a read object, upstream `storageGcsNewRead()`.
    #[must_use]
    pub fn new_read(
        &self,
        file: &str,
        offset: u64,
        limit: Option<u64>,
        version_id: Option<&str>,
    ) -> GcsRead<'_> {
        storage_read_gcs_new(self, file, offset, limit, version_id)
    }
}

impl Storage for StorageGcs {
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
        let mut reader = storage_read_gcs_new(self, &abs, offset, limit, None);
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
        // GCS has no append; the generic layer overwrites, which is what `write_file` does.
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
        let info = StorageGcs::info(self, &self.abs(path), InfoLevel::Exists)?;
        Ok(info.exists && info.file_type == FileType::File)
    }

    fn info(&self, path: &str, level: InfoLevel, _follow_link: bool) -> Result<StorageInfo, Error> {
        StorageGcs::info(self, &self.abs(path), level)
    }

    fn info_list(&self, path: &str, level: InfoLevel) -> Result<Vec<StorageInfo>, Error> {
        self.list(&self.abs(path), level, None, 0)
    }

    fn rename_file(&self, _source: &str, _destination: &str) -> Result<bool, Error> {
        Err(feature_not_supported(
            "rename is not supported by the gcs storage driver",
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
            "path creation is not supported by the gcs storage driver",
        ))
    }

    fn remove_dir(&self, path: &str, recursive: bool) -> Result<bool, Error> {
        self.path_remove(&self.abs(path), recursive)
    }

    fn sync_dir(&self, _path: &str) -> Result<(), Error> {
        // Upstream's GCS interface does not implement pathSync; the generic layer is a no-op.
        Ok(())
    }

    fn symlink(&self, _target: &str, _link: &str) -> Result<(), Error> {
        Err(feature_not_supported(
            "link creation is not supported by the gcs storage driver",
        ))
    }

    fn hardlink(&self, _target: &str, _link_path: &str) -> Result<(), Error> {
        Err(feature_not_supported(
            "link creation is not supported by the gcs storage driver",
        ))
    }

    fn chmod(&self, _path: &str, _mode: u32) -> Result<(), Error> {
        Err(feature_not_supported(
            "chmod is not supported by the gcs storage driver",
        ))
    }
}

/// The `feature-not-supported` error the generic storage layer raises for a GCS operation with no
/// interface function.
fn feature_not_supported(message: &str) -> Error {
    Error::throw(error_type("feature-not-supported"), message)
}

/// Sign `data` with an RSA private key using SHA-256, upstream `EVP_DigestSign` with
/// `EVP_sha256()`.
fn rsa_sha256_sign(private_key_pem: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let pkey = PKey::private_key_from_pem(private_key_pem)
        .map_err(|error| crypto_error("unable to read PEM", &error))?;

    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)
        .map_err(|error| crypto_error("unable to init", &error))?;
    signer
        .update(data)
        .map_err(|error| crypto_error("unable to update", &error))?;

    signer
        .sign_to_vec()
        .map_err(|error| crypto_error("unable to finalize", &error))
}

/// Build a `crypto` error with the upstream `cryptoError()` prefix.
fn crypto_error(message: &str, error: &openssl::error::ErrorStack) -> Error {
    Error::throw(error_type(CRYPTO), format!("{message}: {error}"))
}

/// Current epoch seconds as `time_t`.
fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Create a GCS storage, upstream `storageGcsNew()`.
///
/// # Errors
/// A `format` error when a credential file is malformed, an `option-invalid` error when a required
/// credential field is absent, or a transport error building an HTTP client.
pub fn storage_gcs_new(param: GcsNewParam) -> Result<StorageGcs, Error> {
    assert!(
        !param.bucket.is_empty(),
        "assertion 'bucket != NULL' failed"
    );
    assert!(
        param.key_type == GcsKeyType::Auto || param.key.is_some(),
        "assertion 'keyType == storageGcsKeyTypeAuto || key != NULL' failed"
    );
    assert!(param.chunk_size != 0, "assertion 'chunkSize != 0' failed");

    let header_redact_list = header_redact_list();
    let query_redact_list = query_redact_list();

    // Create the tag JSON buffer.
    let tag = if param.write && !param.tag.is_empty() {
        Some(tag_json(&param.tag).into_bytes())
    } else {
        None
    };

    let mut key = None;
    let mut web_id_token_file = None;
    let mut web_id_audience = None;
    let mut token = None;
    let mut auth_url = None;
    let mut auth_client = None;

    // Handle auth key types.
    match param.key_type {
        GcsKeyType::Auto => {
            let url = http_url_new_parse(
                &crate::ts(
                    "metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
                ),
                HttpProtocolType::Http,
                HttpProtocolType::Http,
            )?;
            auth_client = Some(http_client_new(
                Box::new(sck_client_new(
                    &http_url_host(&url).log_text(),
                    http_url_port(&url),
                    param.timeout_ms,
                    param.timeout_ms,
                )),
                param.timeout_ms,
            ));
            auth_url = Some(url);
        }
        GcsKeyType::Service => {
            let key_path = param.key.clone().expect("key present for service type");
            let key_data = std::fs::read_to_string(&key_path).map_err(|error| {
                Error::throw(
                    error_type(crate_error::name::FILE_READ),
                    format!("unable to open file '{key_path}' for read: {error}"),
                )
            })?;
            let variant = json_to_variant_checked(&key_data)?
                .ok_or_else(|| Error::throw(error_type(FORMAT), "credentials missing"))?;
            let kv = var_kv(&variant);
            let uri = kv
                .get(&crate::ts(JSON_TOKEN_URI))
                .map(CString::log_text)
                .ok_or_else(|| Error::throw(error_type(FORMAT), "uri missing"))?;

            let url = http_url_new_parse(
                &crate::ts(&uri),
                HttpProtocolType::Https,
                HttpProtocolType::Https,
            )?;
            key = Some(key_path);
            auth_client = Some(tls_http_client(
                &url,
                param.timeout_ms,
                param.verify_peer,
                param.ca_file.as_deref(),
                param.ca_path.as_deref(),
            )?);
            auth_url = Some(url);
        }
        GcsKeyType::Token => {
            token = param.key.clone();
        }
        GcsKeyType::WebId => {
            let key_path = param.key.clone().expect("key present for web-id type");
            let key_data = std::fs::read_to_string(&key_path).map_err(|error| {
                Error::throw(
                    error_type(crate_error::name::FILE_READ),
                    format!("unable to open file '{key_path}' for read: {error}"),
                )
            })?;
            let key_variant = json_to_variant_checked(&key_data)?.ok_or_else(|| {
                Error::throw(
                    error_type(FORMAT),
                    "not an external account credential file",
                )
            })?;
            if var_type(&key_variant) != VariantType::KeyValue {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "not an external account credential file",
                ));
            }
            let kv = var_kv(&key_variant);

            let type_ = kv.get(&crate::ts(JSON_TYPE)).map(CString::log_text);
            if type_.as_deref() != Some("external_account") {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "not an external account credential file",
                ));
            }

            if kv.get_var(&crate::ts(JSON_SA_IMPERSONATION_URL)).is_some() {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "service account impersonation is not supported",
                ));
            }

            let audience_variant = kv
                .get_var(&crate::ts(JSON_AUDIENCE))
                .flatten()
                .ok_or_else(|| Error::throw(error_type(FORMAT), "audience missing"))?;
            if var_type(audience_variant) != VariantType::String {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "audience must be a string",
                ));
            }
            let audience = var_str(audience_variant).log_text();

            let token_url_variant = kv
                .get_var(&crate::ts(JSON_TOKEN_URL))
                .flatten()
                .ok_or_else(|| Error::throw(error_type(FORMAT), "token url missing"))?;
            if var_type(token_url_variant) != VariantType::String {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "token url must be a string",
                ));
            }
            let token_url = var_str(token_url_variant).log_text();

            let credential_source_variant = kv
                .get_var(&crate::ts(JSON_CREDENTIAL_SOURCE))
                .flatten()
                .ok_or_else(|| Error::throw(error_type(FORMAT), "credential source missing"))?;
            if var_type(credential_source_variant) != VariantType::KeyValue {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "credential source must be an object",
                ));
            }
            let credential_source = var_kv(credential_source_variant);

            let token_file_variant = credential_source
                .get_var(&crate::ts(JSON_FILE))
                .flatten()
                .ok_or_else(|| {
                    Error::throw(
                        error_type(FORMAT),
                        "only the file credential source is supported",
                    )
                })?;
            if var_type(token_file_variant) != VariantType::String {
                return Err(Error::throw(
                    error_type(FORMAT),
                    "token file must be a string",
                ));
            }
            let token_file = var_str(token_file_variant).log_text();

            // Only the default text format is supported.
            if let Some(Some(format)) = credential_source.get_var(&crate::ts(JSON_FORMAT)) {
                if var_type(format) != VariantType::KeyValue {
                    return Err(Error::throw(
                        error_type(FORMAT),
                        "credential source format is not supported",
                    ));
                }
                let format_type = var_kv(format)
                    .get(&crate::ts(JSON_TYPE))
                    .map(CString::log_text);
                if format_type.as_deref() != Some("text") {
                    return Err(Error::throw(
                        error_type(FORMAT),
                        "credential source format is not supported",
                    ));
                }
            }

            let url = http_url_new_parse(
                &crate::ts(&token_url),
                HttpProtocolType::Https,
                HttpProtocolType::Https,
            )?;
            web_id_token_file = Some(token_file);
            web_id_audience = Some(audience);
            auth_client = Some(tls_http_client(
                &url,
                param.timeout_ms,
                param.verify_peer,
                param.ca_file.as_deref(),
                param.ca_path.as_deref(),
            )?);
            auth_url = Some(url);
        }
    }

    // Parse the endpoint to extract host, port and protocol.
    let url = http_url_new_parse(
        &crate::ts(&param.endpoint),
        HttpProtocolType::Any,
        HttpProtocolType::Https,
    )?;
    let protocol_type = http_url_protocol_type(&url);
    let endpoint = http_url_host(&url).log_text();

    let io_client: Box<dyn crate_io::socket::client::IoClient> =
        if protocol_type == HttpProtocolType::Http {
            Box::new(sck_client_new(
                &endpoint,
                http_url_port(&url),
                param.timeout_ms,
                param.timeout_ms,
            ))
        } else {
            Box::new(tls_client_new(
                Box::new(sck_client_new(
                    &endpoint,
                    http_url_port(&url),
                    param.timeout_ms,
                    param.timeout_ms,
                )),
                &endpoint,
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

    Ok(StorageGcs {
        http_client,
        header_redact_list,
        query_redact_list,
        write: param.write,
        bucket: param.bucket,
        endpoint,
        chunk_size: param.chunk_size,
        delete_max: STORAGE_GCS_DELETE_MAX,
        tag,
        user_project: param.user_project,
        kms_key_name: param.kms_key_name,
        key_type: param.key_type,
        key,
        web_id_token_file,
        web_id_audience,
        auth: RefCell::new(AuthState {
            token,
            token_time_expire: 0,
        }),
        auth_url,
        auth_client,
        base_path: param.path,
        prefetch: param.prefetch,
        read_over: param.read_over,
    })
}

/// Build a TLS-backed HTTP client for an authentication endpoint.
fn tls_http_client(
    url: &HttpUrl,
    timeout_ms: u64,
    verify_peer: bool,
    ca_file: Option<&str>,
    ca_path: Option<&str>,
) -> Result<HttpClientRef, Error> {
    let host = http_url_host(url).log_text();
    Ok(http_client_new(
        Box::new(tls_client_new(
            Box::new(sck_client_new(
                &host,
                http_url_port(url),
                timeout_ms,
                timeout_ms,
            )),
            &host,
            timeout_ms,
            timeout_ms,
            verify_peer,
            TlsClientNewParam {
                ca_file: ca_file.map(str::to_string),
                ca_path: ca_path.map(str::to_string),
                cert_file: None,
                key_file: None,
            },
        )?),
        timeout_ms,
    ))
}
