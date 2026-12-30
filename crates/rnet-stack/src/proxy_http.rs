//! Hardened RFC 9112 dynamic HTTP/1.1 reverse-proxy ingress, binary wire
//! framing, and SSRF-guarded loopback forwarder for `rnet-proxy-gateway` /
//! `rnet-proxy-origin`.
//!
//! Security guarantees:
//! - Wall-clock `DeadlineReader` spans BOTH header reading and request body
//!   reading, defeating header and POST-body Slowloris dribbles.
//! - Rejects HTTP/1.1 smuggling fail-closed (`400 Bad Request`):
//!   `Transfer-Encoding`, `TE`, `Trailer`, `Expect`, `Upgrade`, duplicate or
//!   non-canonical `Content-Length`, non-zero `Content-Length` on `GET`/`HEAD`/
//!   `OPTIONS`, bare `\r`/`\n`, obs-fold, whitespace before `:`, duplicate or
//!   missing `Host` on BOTH `HTTP/1.1` & `HTTP/1.0`, bad IPv6/DNS labels, and
//!   C0/C1/non-ASCII bytes.
//! - Preserves request bodies byte-for-byte untouched for webhook HMAC-SHA256
//!   verification (e.g., `Stripe-Signature`).
//! - Strict allowlists for request methods, `Host` headers (`421`), request
//!   headers, and response headers (always strips `Server:` and `X-Powered-By:`,
//!   and emits `X-RedeemedNet-Verified: blake3-merkle` on verified responses).
//! - Scrubs sensitive header values (`x-admin-token`, `stripe-signature`,
//!   `authorization`, `cookie`, etc.) and request/response body bytes via
//!   `rnet_asm::secure_zero` on `Drop`, with redacted `Debug` (`SEC-CORE-05/06`).
//! - Loopback forwarder enforces `upstream_addr.ip().is_loopback()` (SSRF guard)
//!   with bounded headers (`<= 8 KiB`), bounded bodies (`<= 4 MiB`), and bounded
//!   chunked response decoding.

use core::fmt;
use std::collections::BTreeSet;
use std::io::{self, BufReader, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use rnet_core::wire::{WireReader, WireWriter};

/// Maximum aggregate bytes read for an HTTP/1.1 request or upstream response head.
pub const MAX_PROXY_HEADER_BYTES: usize = 8192;
/// Maximum byte length of the HTTP request line or status line.
pub const MAX_PROXY_LINE_BYTES: usize = 2048;
/// Maximum number of HTTP headers accepted on ingress or upstream response.
pub const MAX_PROXY_HEADERS: usize = 32;
/// Maximum byte length of a single HTTP header name.
pub const MAX_PROXY_HEADER_NAME_BYTES: usize = 64;
/// Maximum byte length of a single HTTP header value.
pub const MAX_PROXY_HEADER_VALUE_BYTES: usize = 4096;
/// Maximum byte length of the request target (`path` + optional `?query`).
pub const MAX_PROXY_TARGET_LEN: usize = 1024;
/// Default maximum dynamic request body size (1 MiB).
pub const DEFAULT_MAX_PROXY_REQ_BODY_BYTES: usize = 1_048_576;
/// Hard ceiling on configurable request body size (4 MiB).
pub const HARD_MAX_PROXY_REQ_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum dynamic response body size (4 MiB).
pub const DEFAULT_MAX_PROXY_RESP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceiling on configurable response body size (16 MiB).
pub const HARD_MAX_PROXY_RESP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Default aggregate wall-clock I/O deadline for proxy ingress & forwarding.
pub const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum chunked-encoding chunks accepted from a loopback upstream backend.
pub const MAX_CHUNKED_CHUNKS: usize = 4096;
/// Maximum trailer block bytes accepted after a chunked upstream response.
pub const MAX_CHUNKED_TRAILER_BYTES: usize = 2048;

const MAGIC_PROXY_REQ: [u8; 4] = *b"RPRQ";
const MAGIC_PROXY_RESP: [u8; 4] = *b"RPRS";
const PROXY_WIRE_VERSION: u8 = 1;

const FORBIDDEN_INGRESS_HEADERS: &[&str] =
    &["transfer-encoding", "te", "trailer", "expect", "upgrade"];

const SENSITIVE_HEADERS: &[&str] = &[
    "x-admin-token",
    "stripe-signature",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
];

const SINGLETON_REQ_HEADERS: &[&str] = &[
    "content-type",
    "origin",
    "stripe-signature",
    "x-admin-token",
    "authorization",
    "x-aegis-client-ip",
    "x-real-ip",
];

const STRIPPED_UPSTREAM_RESP_HEADERS: &[&str] = &[
    "server",
    "x-powered-by",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "proxy-authenticate",
    "proxy-connection",
    "content-length",
    "allow",
    "x-redeemednet-verified",
];

/// Default allowlisted lowercase request headers forwarded to dynamic backends.
///
/// SECURITY (F15): Administrative bearer headers such as `x-admin-token` are
/// intentionally EXCLUDED by default so public reverse proxies never expose
/// admin authentication over the Internet unless explicitly opted in.
pub const DEFAULT_ALLOWED_REQ_HEADERS: &[&str] = &[
    "content-type",
    "origin",
    "stripe-signature",
    "x-aegis-client-ip",
    "x-real-ip",
    "x-forwarded-for",
    "accept",
    "user-agent",
    "access-control-request-method",
    "access-control-request-headers",
];

/// Default allowlisted lowercase response headers propagated from dynamic backends.
pub const DEFAULT_ALLOWED_RESP_HEADERS: &[&str] = &[
    "content-type",
    "cache-control",
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "vary",
    "retry-after",
    "location",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "content-security-policy",
    "permissions-policy",
    "etag",
];

/// Supported HTTP methods for dynamic reverse proxying.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProxyMethod {
    Get,
    Head,
    Post,
    Options,
    Put,
    Patch,
    Delete,
}

impl ProxyMethod {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            ProxyMethod::Get => "GET",
            ProxyMethod::Head => "HEAD",
            ProxyMethod::Post => "POST",
            ProxyMethod::Options => "OPTIONS",
            ProxyMethod::Put => "PUT",
            ProxyMethod::Patch => "PATCH",
            ProxyMethod::Delete => "DELETE",
        }
    }

    #[inline]
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "GET" => Some(Self::Get),
            "HEAD" => Some(Self::Head),
            "POST" => Some(Self::Post),
            "OPTIONS" => Some(Self::Options),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            _ => None,
        }
    }

    /// Returns `true` if this method is permitted to carry a non-zero request body.
    #[inline]
    pub const fn allows_request_body(self) -> bool {
        matches!(
            self,
            ProxyMethod::Post | ProxyMethod::Put | ProxyMethod::Patch | ProxyMethod::Delete
        )
    }

    #[inline]
    const fn to_wire_u8(self) -> u8 {
        match self {
            ProxyMethod::Get => 1,
            ProxyMethod::Head => 2,
            ProxyMethod::Post => 3,
            ProxyMethod::Options => 4,
            ProxyMethod::Put => 5,
            ProxyMethod::Patch => 6,
            ProxyMethod::Delete => 7,
        }
    }

    #[inline]
    const fn from_wire_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Get),
            2 => Some(Self::Head),
            3 => Some(Self::Post),
            4 => Some(Self::Options),
            5 => Some(Self::Put),
            6 => Some(Self::Patch),
            7 => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Hardened policy configuration for dynamic HTTP/1.1 reverse-proxy ingress
/// and loopback forwarding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyIngressConfig {
    allowed_hosts: BTreeSet<String>,
    allowed_methods: Vec<ProxyMethod>,
    max_req_body_bytes: usize,
    max_resp_body_bytes: usize,
    allowed_req_headers: BTreeSet<String>,
    allowed_resp_headers: BTreeSet<String>,
    /// Canonical lowercase denied path prefixes (e.g. `"/admin"`) rejected
    /// fail-closed with uniform `404 Not Found` on a segment boundary (`F15`).
    pub denied_path_prefixes: Vec<String>,
    io_timeout: Duration,
}

impl ProxyIngressConfig {
    /// Construct a fail-closed configuration with default methods
    /// (`GET`, `HEAD`, `POST`, `OPTIONS`), `1 MiB` max request body,
    /// `4 MiB` max response body, and strict request/response header allowlists.
    pub fn new<I, S>(allowed_hosts: I) -> Result<Self, ProxyHttpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut hosts = BTreeSet::new();
        for h in allowed_hosts {
            let parsed = parse_host_header(h.as_ref())?;
            hosts.insert(parsed);
        }
        if hosts.is_empty() {
            return Err(ProxyHttpError::InvalidConfig("allowed_hosts cannot be empty"));
        }
        Ok(Self {
            allowed_hosts: hosts,
            allowed_methods: vec![
                ProxyMethod::Get,
                ProxyMethod::Head,
                ProxyMethod::Post,
                ProxyMethod::Options,
            ],
            max_req_body_bytes: DEFAULT_MAX_PROXY_REQ_BODY_BYTES,
            max_resp_body_bytes: DEFAULT_MAX_PROXY_RESP_BODY_BYTES,
            allowed_req_headers: DEFAULT_ALLOWED_REQ_HEADERS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allowed_resp_headers: DEFAULT_ALLOWED_RESP_HEADERS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            denied_path_prefixes: Vec::new(),
            io_timeout: DEFAULT_PROXY_TIMEOUT,
        })
    }

    pub fn with_allowed_methods(
        mut self,
        methods: impl IntoIterator<Item = ProxyMethod>,
    ) -> Result<Self, ProxyHttpError> {
        let mut uniq = Vec::new();
        for m in methods {
            if !uniq.contains(&m) {
                uniq.push(m);
            }
        }
        if uniq.is_empty() {
            return Err(ProxyHttpError::InvalidConfig(
                "allowed_methods cannot be empty",
            ));
        }
        self.allowed_methods = uniq;
        Ok(self)
    }

    pub fn with_max_req_body_bytes(mut self, max_bytes: usize) -> Result<Self, ProxyHttpError> {
        if max_bytes > HARD_MAX_PROXY_REQ_BODY_BYTES {
            return Err(ProxyHttpError::InvalidConfig(
                "max_req_body_bytes exceeds hard ceiling",
            ));
        }
        self.max_req_body_bytes = max_bytes;
        Ok(self)
    }

    pub fn with_max_resp_body_bytes(mut self, max_bytes: usize) -> Result<Self, ProxyHttpError> {
        if max_bytes == 0 || max_bytes > HARD_MAX_PROXY_RESP_BODY_BYTES {
            return Err(ProxyHttpError::InvalidConfig(
                "max_resp_body_bytes out of bounds",
            ));
        }
        self.max_resp_body_bytes = max_bytes;
        Ok(self)
    }

    pub fn with_allowed_req_headers<I, S>(mut self, headers: I) -> Result<Self, ProxyHttpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = BTreeSet::new();
        for h in headers {
            let s = h.as_ref();
            if s.is_empty()
                || s.len() > MAX_PROXY_HEADER_NAME_BYTES
                || !s.bytes().all(is_http_tchar)
            {
                return Err(ProxyHttpError::InvalidConfig("invalid request header name"));
            }
            let lower = s.to_ascii_lowercase();
            if FORBIDDEN_INGRESS_HEADERS.contains(&lower.as_str())
                || matches!(lower.as_str(), "host" | "content-length")
            {
                return Err(ProxyHttpError::InvalidConfig(
                    "forbidden header in request allowlist",
                ));
            }
            set.insert(lower);
        }
        self.allowed_req_headers = set;
        Ok(self)
    }

    /// Extend the request header allowlist with additional operator-opted headers
    /// while preserving all smuggling-header bans.
    pub fn with_extra_allowed_req_headers<I, S>(
        mut self,
        extra: I,
    ) -> Result<Self, ProxyHttpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for h in extra {
            let s = h.as_ref();
            if s.is_empty()
                || s.len() > MAX_PROXY_HEADER_NAME_BYTES
                || !s.bytes().all(is_http_tchar)
            {
                return Err(ProxyHttpError::InvalidConfig("invalid request header name"));
            }
            let lower = s.to_ascii_lowercase();
            if FORBIDDEN_INGRESS_HEADERS.contains(&lower.as_str())
                || matches!(lower.as_str(), "host" | "content-length")
            {
                return Err(ProxyHttpError::InvalidConfig(
                    "forbidden header in request allowlist",
                ));
            }
            self.allowed_req_headers.insert(lower);
        }
        Ok(self)
    }

    /// Configure denied path prefixes (e.g. `["/admin"]`), normalizing each to
    /// canonical lowercase leading-`/` without trailing `/` and rejecting
    /// empty/invalid prefixes fail-closed (`F15`).
    pub fn with_denied_path_prefixes<I, S>(
        mut self,
        prefixes: I,
    ) -> Result<Self, ProxyHttpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut normalized = Vec::new();
        for raw in prefixes {
            let p = normalize_denied_prefix(raw.as_ref())?;
            if !normalized.contains(&p) {
                normalized.push(p);
            }
        }
        self.denied_path_prefixes = normalized;
        Ok(self)
    }

    pub fn with_allowed_resp_headers<I, S>(mut self, headers: I) -> Result<Self, ProxyHttpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = BTreeSet::new();
        for h in headers {
            let s = h.as_ref();
            if s.is_empty()
                || s.len() > MAX_PROXY_HEADER_NAME_BYTES
                || !s.bytes().all(is_http_tchar)
            {
                return Err(ProxyHttpError::InvalidConfig(
                    "invalid response header name",
                ));
            }
            let lower = s.to_ascii_lowercase();
            if STRIPPED_UPSTREAM_RESP_HEADERS.contains(&lower.as_str()) {
                return Err(ProxyHttpError::InvalidConfig(
                    "forbidden header in response allowlist",
                ));
            }
            set.insert(lower);
        }
        self.allowed_resp_headers = set;
        Ok(self)
    }

    pub fn with_io_timeout(mut self, timeout: Duration) -> Result<Self, ProxyHttpError> {
        if timeout.is_zero() || timeout > Duration::from_secs(120) {
            return Err(ProxyHttpError::InvalidConfig("io_timeout out of bounds"));
        }
        self.io_timeout = timeout;
        Ok(self)
    }

    #[inline]
    pub fn allows_host(&self, normalized_host: &str) -> bool {
        self.allowed_hosts.contains(normalized_host)
    }

    #[inline]
    pub fn allows_method(&self, m: ProxyMethod) -> bool {
        self.allowed_methods.contains(&m)
    }

    #[inline]
    pub fn max_req_body_bytes(&self) -> usize {
        self.max_req_body_bytes
    }

    #[inline]
    pub fn max_resp_body_bytes(&self) -> usize {
        self.max_resp_body_bytes
    }

    #[inline]
    pub fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    #[inline]
    pub fn denied_path_prefixes(&self) -> &[String] {
        &self.denied_path_prefixes
    }

    /// Returns `true` if `normalized_path` matches any configured denied prefix
    /// case-insensitively on a strict path-segment boundary (`F15`).
    ///
    /// Example: denied prefix `"/admin"` matches `"/admin"`, `"/admin/"`,
    /// `"/admin/issue"`, and `"/ADMIN/issue"`, while NOT matching
    /// `"/administrator-info"`.
    pub fn is_path_denied(&self, normalized_path: &str) -> bool {
        if self.denied_path_prefixes.is_empty() {
            return false;
        }
        let path_lower = normalized_path.to_ascii_lowercase();
        for raw_prefix in &self.denied_path_prefixes {
            let mut p = raw_prefix.to_ascii_lowercase();
            while p.len() > 1 && p.ends_with('/') {
                p.pop();
            }
            if p.is_empty() {
                continue;
            }
            if p == "/" {
                return true;
            }
            if path_lower == p
                || (path_lower.starts_with(&p)
                    && path_lower.as_bytes().get(p.len()) == Some(&b'/'))
            {
                return true;
            }
        }
        false
    }

    /// Canonical `Allow` header string (e.g. `"GET, HEAD, POST, OPTIONS"`).
    pub fn allow_header_value(&self) -> String {
        self.allowed_methods
            .iter()
            .map(|m| m.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Fail-closed proxy ingress and upstream errors mapped to non-oracle HTTP codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHttpError {
    InvalidConfig(&'static str),
    ConnectionClosed,
    RequestTimeout,
    BadRequest,
    /// Denied path prefix or missing resource (`404 Not Found`, non-oracle `F15`).
    NotFound,
    MethodNotAllowed { allow: String },
    PayloadTooLarge,
    MisdirectedRequest,
    VersionNotSupported,
    UpstreamRejected,
    BadGateway,
    GatewayTimeout,
    IoError(String),
}

impl ProxyHttpError {
    #[inline]
    pub const fn status_code(&self) -> u16 {
        match self {
            ProxyHttpError::BadRequest
            | ProxyHttpError::InvalidConfig(_)
            | ProxyHttpError::ConnectionClosed
            | ProxyHttpError::IoError(_) => 400,
            ProxyHttpError::NotFound => 404,
            ProxyHttpError::MethodNotAllowed { .. } => 405,
            ProxyHttpError::RequestTimeout => 408,
            ProxyHttpError::PayloadTooLarge => 413,
            ProxyHttpError::MisdirectedRequest => 421,
            ProxyHttpError::UpstreamRejected | ProxyHttpError::BadGateway => 502,
            ProxyHttpError::GatewayTimeout => 504,
            ProxyHttpError::VersionNotSupported => 505,
        }
    }

    /// Build a uniform, non-oracle HTTP error response for this error.
    pub fn to_http_response(&self, is_head: bool) -> ProxyResponse {
        let allow = match self {
            ProxyHttpError::MethodNotAllowed { allow } => Some(allow.as_str()),
            _ => None,
        };
        proxy_error_response(self.status_code(), allow, is_head)
    }
}

impl fmt::Display for ProxyHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyHttpError::InvalidConfig(msg) => write!(f, "invalid proxy config: {msg}"),
            ProxyHttpError::ConnectionClosed => write!(f, "connection closed"),
            ProxyHttpError::RequestTimeout => write!(f, "request timeout"),
            ProxyHttpError::BadRequest => write!(f, "bad request"),
            ProxyHttpError::NotFound => write!(f, "not found"),
            ProxyHttpError::MethodNotAllowed { .. } => write!(f, "method not allowed"),
            ProxyHttpError::PayloadTooLarge => write!(f, "payload too large"),
            ProxyHttpError::MisdirectedRequest => write!(f, "misdirected request"),
            ProxyHttpError::VersionNotSupported => write!(f, "http version not supported"),
            ProxyHttpError::UpstreamRejected => write!(f, "upstream address rejected"),
            ProxyHttpError::BadGateway => write!(f, "bad gateway"),
            ProxyHttpError::GatewayTimeout => write!(f, "gateway timeout"),
            ProxyHttpError::IoError(msg) => write!(f, "proxy I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ProxyHttpError {}

/// Private RAII byte buffer that scrubs its heap storage on `Drop` (all error paths).
struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    #[inline]
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    #[inline]
    fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.0);
    }
}

/// Wall-clock deadline wrapper around a blocking `&TcpStream` that tightens
/// `SO_RCVTIMEO` before EVERY read call, defeating Slowloris dribbles without
/// ever allowing 2x timeout extension (`FINDING-W5-1`).
pub struct TcpDeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl<'a> TcpDeadlineReader<'a> {
    #[inline]
    pub fn new(stream: &'a TcpStream, deadline: Instant) -> Self {
        Self { stream, deadline }
    }

    #[inline]
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline.checked_duration_since(Instant::now())
    }
}

impl<'a> Read for TcpDeadlineReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tcp wall-clock read deadline exceeded",
                )
            })?;
        self.stream
            .set_read_timeout(Some(rem.max(Duration::from_millis(1))))?;
        let n = (&*self.stream).read(buf)?;
        if Instant::now() > self.deadline && n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tcp wall-clock read deadline exceeded",
            ));
        }
        Ok(n)
    }
}

/// Wall-clock deadline wrapper around a blocking `&TcpStream` that tightens
/// `SO_SNDTIMEO` before EVERY write/flush call, defeating slow-reader / 1-byte
/// TCP receive-window slot-pinning attacks (`FINDING-W5P-1`).
pub struct TcpDeadlineWriter<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl<'a> TcpDeadlineWriter<'a> {
    #[inline]
    pub fn new(stream: &'a TcpStream, deadline: Instant) -> Self {
        Self { stream, deadline }
    }

    #[inline]
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline.checked_duration_since(Instant::now())
    }
}

impl<'a> Write for TcpDeadlineWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tcp wall-clock write deadline exceeded",
                )
            })?;
        self.stream
            .set_write_timeout(Some(rem.max(Duration::from_millis(1))))?;
        (&*self.stream).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tcp wall-clock write deadline exceeded",
                )
            })?;
        self.stream
            .set_write_timeout(Some(rem.max(Duration::from_millis(1))))?;
        (&*self.stream).flush()
    }
}

/// Wall-clock deadline wrapper around any `Read` implementation, defeating
/// Slowloris dribble attacks across BOTH header and body reads.
pub struct DeadlineReader<R> {
    inner: R,
    deadline: Instant,
}

impl<R: Read> DeadlineReader<R> {
    #[inline]
    pub fn new(inner: R, deadline: Instant) -> Self {
        Self { inner, deadline }
    }

    #[inline]
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline.checked_duration_since(Instant::now())
    }

    #[inline]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for DeadlineReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "wall-clock read deadline exceeded",
            ));
        }
        let n = self.inner.read(buf)?;
        if Instant::now() > self.deadline && n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "wall-clock read deadline exceeded",
            ));
        }
        Ok(n)
    }
}

/// Validated dynamic HTTP/1.1 request with exact raw body preservation,
/// redacted `Debug`, and `Drop` zeroization of secrets and body bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyRequest {
    pub method: ProxyMethod,
    pub host: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ProxyRequest {
    /// Return canonical origin-form target (`"/path"` or `"/path?query"`).
    pub fn target_path_and_query(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.path, q),
            None => self.path.clone(),
        }
    }

    /// Scrub sensitive header values and raw request body bytes in place.
    pub fn zeroize_secrets(&mut self) {
        rnet_asm::secure_zero(&mut self.body);
        for (k, v) in &mut self.headers {
            if is_sensitive_header(k) {
                let mut raw = core::mem::take(v).into_bytes();
                rnet_asm::secure_zero(&mut raw);
            }
        }
    }

    /// Encode this request into bounded canonical big-endian wire bytes (`RPRQ`)
    /// for transport over `rnet-app` capability frames.
    pub fn encode_wire(&self, max_body_bytes: usize) -> Result<Vec<u8>, ProxyHttpError> {
        if self.body.len() > max_body_bytes || self.headers.len() > MAX_PROXY_HEADERS {
            return Err(ProxyHttpError::PayloadTooLarge);
        }
        let cap = 64
            + self.host.len()
            + self.path.len()
            + self.query.as_ref().map(|q| q.len()).unwrap_or(0)
            + self
                .headers
                .iter()
                .map(|(k, v)| 4 + k.len() + v.len())
                .sum::<usize>()
            + self.body.len();
        let mut w = WireWriter::with_max_len(cap);
        w.write_magic(MAGIC_PROXY_REQ)
            .map_err(|_| ProxyHttpError::BadRequest)?;
        w.write_u8(PROXY_WIRE_VERSION)
            .map_err(|_| ProxyHttpError::BadRequest)?;
        w.write_u8(self.method.to_wire_u8())
            .map_err(|_| ProxyHttpError::BadRequest)?;
        w.write_str_u16(&self.host)
            .map_err(|_| ProxyHttpError::BadRequest)?;
        w.write_str_u16(&self.path)
            .map_err(|_| ProxyHttpError::BadRequest)?;
        match &self.query {
            Some(q) => {
                w.write_u8(1).map_err(|_| ProxyHttpError::BadRequest)?;
                w.write_str_u16(q).map_err(|_| ProxyHttpError::BadRequest)?;
            }
            None => {
                w.write_u8(0).map_err(|_| ProxyHttpError::BadRequest)?;
            }
        }
        w.write_u16(self.headers.len() as u16)
            .map_err(|_| ProxyHttpError::BadRequest)?;
        for (k, v) in &self.headers {
            w.write_str_u16(k).map_err(|_| ProxyHttpError::BadRequest)?;
            w.write_str_u16(v).map_err(|_| ProxyHttpError::BadRequest)?;
        }
        w.write_len_prefixed_u32(&self.body)
            .map_err(|_| ProxyHttpError::PayloadTooLarge)?;
        Ok(w.into_vec())
    }

    /// Decode a canonical wire-encoded `ProxyRequest` (`RPRQ`) enforcing `config`
    /// pre-allocation bounds and header/host/method/path invariants.
    pub fn decode_wire(bytes: &[u8], config: &ProxyIngressConfig) -> Result<Self, ProxyHttpError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_PROXY_REQ)
            .map_err(|_| ProxyHttpError::BadRequest)?;
        let ver = r.read_u8().map_err(|_| ProxyHttpError::BadRequest)?;
        if ver != PROXY_WIRE_VERSION {
            return Err(ProxyHttpError::BadRequest);
        }
        let m_byte = r.read_u8().map_err(|_| ProxyHttpError::BadRequest)?;
        let method = ProxyMethod::from_wire_u8(m_byte).ok_or(ProxyHttpError::BadRequest)?;
        if !config.allows_method(method) {
            return Err(ProxyHttpError::MethodNotAllowed {
                allow: config.allow_header_value(),
            });
        }
        let raw_host = r.read_str_u16(255).map_err(|_| ProxyHttpError::BadRequest)?;
        let host = parse_host_header(raw_host)?;
        if !config.allows_host(&host) {
            return Err(ProxyHttpError::MisdirectedRequest);
        }
        let raw_path = r
            .read_str_u16(MAX_PROXY_TARGET_LEN)
            .map_err(|_| ProxyHttpError::BadRequest)?;
        if raw_path.contains('?') {
            return Err(ProxyHttpError::BadRequest);
        }
        let has_query = r.read_u8().map_err(|_| ProxyHttpError::BadRequest)?;
        let raw_target = match has_query {
            0 => raw_path.to_string(),
            1 => {
                let q = r
                    .read_str_u16(MAX_PROXY_TARGET_LEN)
                    .map_err(|_| ProxyHttpError::BadRequest)?;
                format!("{raw_path}?{q}")
            }
            _ => return Err(ProxyHttpError::BadRequest),
        };
        let (path, query) = normalize_proxy_target(&raw_target)?;
        if config.is_path_denied(&path) {
            return Err(ProxyHttpError::NotFound);
        }

        let hdr_count = r.read_u16().map_err(|_| ProxyHttpError::BadRequest)? as usize;
        if hdr_count > MAX_PROXY_HEADERS {
            return Err(ProxyHttpError::BadRequest);
        }
        let min_bytes = hdr_count.checked_mul(4).ok_or(ProxyHttpError::BadRequest)?;
        if min_bytes > r.remaining() {
            return Err(ProxyHttpError::BadRequest);
        }
        let mut headers = Vec::with_capacity(hdr_count);
        let mut seen_singletons = BTreeSet::new();
        for _ in 0..hdr_count {
            let k = r
                .read_str_u16(MAX_PROXY_HEADER_NAME_BYTES)
                .map_err(|_| ProxyHttpError::BadRequest)?;
            let v = r
                .read_str_u16(MAX_PROXY_HEADER_VALUE_BYTES)
                .map_err(|_| ProxyHttpError::PayloadTooLarge)?;
            if !k.bytes().all(is_http_tchar)
                || !v.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
            {
                return Err(ProxyHttpError::BadRequest);
            }
            let lower = k.to_ascii_lowercase();
            if !config.allowed_req_headers.contains(&lower) {
                return Err(ProxyHttpError::BadRequest);
            }
            if SINGLETON_REQ_HEADERS.contains(&lower.as_str())
                && !seen_singletons.insert(lower.clone())
            {
                return Err(ProxyHttpError::BadRequest);
            }
            headers.push((lower, v.to_string()));
        }
        let body = r
            .read_len_prefixed_u32(config.max_req_body_bytes)
            .map_err(|e| match e {
                rnet_core::WireError::LengthLimitExceeded { .. } => ProxyHttpError::PayloadTooLarge,
                _ => ProxyHttpError::BadRequest,
            })?
            .to_vec();
        if !body.is_empty() && !method.allows_request_body() {
            let mut tmp = body;
            rnet_asm::secure_zero(&mut tmp);
            return Err(ProxyHttpError::BadRequest);
        }
        let req = Self {
            method,
            host,
            path,
            query,
            headers,
            body,
        };
        r.finish().map_err(|_| ProxyHttpError::BadRequest)?;
        Ok(req)
    }
}

impl fmt::Debug for ProxyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if is_sensitive_header(k) {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("ProxyRequest")
            .field("method", &self.method)
            .field("host", &self.host)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("headers", &redacted)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for ProxyRequest {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Validated dynamic HTTP/1.1 response with allowlisted headers, redacted
/// `Debug`, and `Drop` zeroization of response body bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Upstream `Content-Length` preserved for `HEAD` responses (RFC 9110 §9.3.2).
    pub head_content_length: Option<u64>,
    pub verified_merkle: bool,
    pub is_head: bool,
    pub allow: Option<String>,
}

impl ProxyResponse {
    /// Encode this response into canonical big-endian wire bytes (`RPRS`).
    pub fn encode_wire(&self, max_body_bytes: usize) -> Result<Vec<u8>, ProxyHttpError> {
        if !(200..=599).contains(&self.status)
            || self.headers.len() > MAX_PROXY_HEADERS
            || self.body.len() > max_body_bytes
        {
            return Err(ProxyHttpError::BadGateway);
        }
        let cap = 80
            + self
                .headers
                .iter()
                .map(|(k, v)| 4 + k.len() + v.len())
                .sum::<usize>()
            + self.body.len();
        let mut w = WireWriter::with_max_len(cap);
        w.write_magic(MAGIC_PROXY_RESP)
            .map_err(|_| ProxyHttpError::BadGateway)?;
        w.write_u8(PROXY_WIRE_VERSION)
            .map_err(|_| ProxyHttpError::BadGateway)?;
        w.write_u16(self.status)
            .map_err(|_| ProxyHttpError::BadGateway)?;
        w.write_u16(self.headers.len() as u16)
            .map_err(|_| ProxyHttpError::BadGateway)?;
        for (k, v) in &self.headers {
            w.write_str_u16(k).map_err(|_| ProxyHttpError::BadGateway)?;
            w.write_str_u16(v).map_err(|_| ProxyHttpError::BadGateway)?;
        }
        w.write_len_prefixed_u32(&self.body)
            .map_err(|_| ProxyHttpError::BadGateway)?;
        match self.head_content_length {
            Some(cl) => {
                w.write_u8(1).map_err(|_| ProxyHttpError::BadGateway)?;
                w.write_u64(cl).map_err(|_| ProxyHttpError::BadGateway)?;
            }
            None => {
                w.write_u8(0).map_err(|_| ProxyHttpError::BadGateway)?;
            }
        }
        Ok(w.into_vec())
    }

    /// Decode a wire-encoded `ProxyResponse` (`RPRS`) enforcing `config`
    /// response header allowlist and max body bounds.
    pub fn decode_wire(
        bytes: &[u8],
        config: &ProxyIngressConfig,
        is_head: bool,
        verified_merkle: bool,
    ) -> Result<Self, ProxyHttpError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_PROXY_RESP)
            .map_err(|_| ProxyHttpError::BadGateway)?;
        let ver = r.read_u8().map_err(|_| ProxyHttpError::BadGateway)?;
        if ver != PROXY_WIRE_VERSION {
            return Err(ProxyHttpError::BadGateway);
        }
        let status = r.read_u16().map_err(|_| ProxyHttpError::BadGateway)?;
        if !(200..=599).contains(&status) {
            return Err(ProxyHttpError::BadGateway);
        }
        let hdr_count = r.read_u16().map_err(|_| ProxyHttpError::BadGateway)? as usize;
        if hdr_count > MAX_PROXY_HEADERS {
            return Err(ProxyHttpError::BadGateway);
        }
        let min_bytes = hdr_count.checked_mul(4).ok_or(ProxyHttpError::BadGateway)?;
        if min_bytes > r.remaining() {
            return Err(ProxyHttpError::BadGateway);
        }
        let mut headers = Vec::with_capacity(hdr_count);
        for _ in 0..hdr_count {
            let k = r
                .read_str_u16(MAX_PROXY_HEADER_NAME_BYTES)
                .map_err(|_| ProxyHttpError::BadGateway)?;
            let v = r
                .read_str_u16(MAX_PROXY_HEADER_VALUE_BYTES)
                .map_err(|_| ProxyHttpError::BadGateway)?;
            let lower = k.to_ascii_lowercase();
            if !k.bytes().all(is_http_tchar)
                || !is_safe_response_header_value(v)
                || STRIPPED_UPSTREAM_RESP_HEADERS.contains(&lower.as_str())
                || !config.allowed_resp_headers.contains(&lower)
            {
                return Err(ProxyHttpError::BadGateway);
            }
            headers.push((lower, v.to_string()));
        }
        let body = r
            .read_len_prefixed_u32(config.max_resp_body_bytes)
            .map_err(|_| ProxyHttpError::BadGateway)?
            .to_vec();
        if (status == 204 || status == 304) && !body.is_empty() {
            let mut tmp = body;
            rnet_asm::secure_zero(&mut tmp);
            return Err(ProxyHttpError::BadGateway);
        }
        let has_head_cl = r.read_u8().map_err(|_| ProxyHttpError::BadGateway)?;
        let head_content_length = match has_head_cl {
            0 => None,
            1 => Some(r.read_u64().map_err(|_| ProxyHttpError::BadGateway)?),
            _ => return Err(ProxyHttpError::BadGateway),
        };
        let resp = Self {
            status,
            headers,
            body,
            head_content_length,
            verified_merkle,
            is_head,
            allow: None,
        };
        r.finish().map_err(|_| ProxyHttpError::BadGateway)?;
        Ok(resp)
    }
}

impl fmt::Debug for ProxyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .field("head_content_length", &self.head_content_length)
            .field("verified_merkle", &self.verified_merkle)
            .field("is_head", &self.is_head)
            .finish()
    }
}

impl Drop for ProxyResponse {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.body);
    }
}

/// Build a uniform, non-oracle generic error response (`Server:` never emitted).
pub fn proxy_error_response(status: u16, allow: Option<&str>, is_head: bool) -> ProxyResponse {
    let (code, body_str) = match status {
        400 => (400, "400 Bad Request\n"),
        403 => (403, "403 Forbidden\n"),
        404 => (404, "404 Not Found\n"),
        405 => (405, "405 Method Not Allowed\n"),
        408 => (408, "408 Request Timeout\n"),
        413 => (413, "413 Payload Too Large\n"),
        421 => (421, "421 Misdirected Request\n"),
        502 => (502, "502 Bad Gateway\n"),
        503 => (503, "503 Service Unavailable\n"),
        504 => (504, "504 Gateway Timeout\n"),
        505 => (505, "505 HTTP Version Not Supported\n"),
        _ => (500, "500 Internal Server Error\n"),
    };
    ProxyResponse {
        status: code,
        headers: vec![(
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        )],
        body: body_str.as_bytes().to_vec(),
        head_content_length: None,
        verified_merkle: false,
        is_head,
        allow: allow.map(str::to_string),
    }
}

/// Normalize and strictly validate a dynamic proxy HTTP target (`path` + optional `?query`).
///
/// Enforces:
/// - Non-empty, `<= MAX_PROXY_TARGET_LEN`, begins with `'/'`.
/// - ALL raw bytes (path and query) in strict printable ASCII `0x21..=0x7E`,
///   rejecting `\\`, `#`, NUL, CR, LF, SP, DEL, C0/C1, and non-ASCII.
/// - Path rejects `"//"`, `"."`, `".."`, dot-prefixed segments, `_headers`/`_redirects`,
///   trailing-dot segments, and forbidden percent-escapes (`%2e`, `%2f`, `%5c`,
///   `%25`, `%3f`, `%23`, `< 0x21`, `>= 0x7F`, truncated `%`).
/// - Preserves `"/"` as `"/"` (does NOT append `index.html`) and preserves valid query strings.
pub fn normalize_proxy_target(raw: &str) -> Result<(String, Option<String>), ProxyHttpError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PROXY_TARGET_LEN || bytes[0] != b'/' {
        return Err(ProxyHttpError::BadRequest);
    }
    for &b in bytes {
        if !(0x21..=0x7E).contains(&b) || matches!(b, b'\\' | b'#') {
            return Err(ProxyHttpError::BadRequest);
        }
    }
    let (path_part, query) = match raw.find('?') {
        Some(idx) => (&raw[..idx], Some(raw[idx + 1..].to_string())),
        None => (raw, None),
    };
    if path_part.is_empty() || !path_part.starts_with('/') {
        return Err(ProxyHttpError::BadRequest);
    }
    // Reject any percent-encoding before '?' (defeats /%5fheaders, /%2e%2e, double-encoding;
    // query strings after '?' remain unaffected).
    if path_part.as_bytes().contains(&b'%') {
        return Err(ProxyHttpError::BadRequest);
    }
    if path_part != "/" {
        let trimmed = path_part.strip_suffix('/').unwrap_or(path_part);
        if trimmed.len() <= 1 {
            return Err(ProxyHttpError::BadRequest);
        }
        for seg in trimmed[1..].split('/') {
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.starts_with('.')
                || seg.ends_with('.')
                || seg.eq_ignore_ascii_case("_headers")
                || seg.eq_ignore_ascii_case("_redirects")
            {
                return Err(ProxyHttpError::BadRequest);
            }
        }
    }
    Ok((path_part.to_string(), query))
}

/// Read, parse, and strictly validate a dynamic HTTP/1.x request (headers +
/// exact raw body bytes) under an aggregate wall-clock `DeadlineReader`.
pub fn read_proxy_http_request(
    reader: &mut impl Read,
    config: &ProxyIngressConfig,
) -> Result<ProxyRequest, ProxyHttpError> {
    let deadline = Instant::now() + config.io_timeout;
    read_proxy_http_request_with_deadline(reader, config, deadline)
}

/// Same as `read_proxy_http_request`, using an explicit wall-clock `deadline`.
pub fn read_proxy_http_request_with_deadline(
    reader: &mut impl Read,
    config: &ProxyIngressConfig,
    deadline: Instant,
) -> Result<ProxyRequest, ProxyHttpError> {
    let mut dr = DeadlineReader::new(reader, deadline);
    let mut raw_head = read_header_block_bounded(&mut dr, false)?;
    let parsed_head = parse_request_head_bytes(&raw_head, config);
    // Scrub raw header block immediately (may contain X-Admin-Token / Stripe-Signature).
    rnet_asm::secure_zero(&mut raw_head);
    let (method, host, path, query, headers, content_length) = parsed_head?;

    let mut body = if content_length == 0 {
        Vec::new()
    } else {
        let mut buf = Vec::with_capacity(content_length.min(65_536));
        let mut chunk = [0u8; 8192];
        let mut remaining = content_length;
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            match dr.read(&mut chunk[..want]) {
                Ok(0) => {
                    rnet_asm::secure_zero(&mut buf);
                    rnet_asm::secure_zero(&mut chunk);
                    return Err(ProxyHttpError::BadRequest);
                }
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    remaining -= n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                    rnet_asm::secure_zero(&mut buf);
                    rnet_asm::secure_zero(&mut chunk);
                    return Err(ProxyHttpError::RequestTimeout);
                }
                Err(e) => {
                    rnet_asm::secure_zero(&mut buf);
                    rnet_asm::secure_zero(&mut chunk);
                    return Err(ProxyHttpError::IoError(e.to_string()));
                }
            }
        }
        rnet_asm::secure_zero(&mut chunk);
        buf
    };

    if body.len() != content_length {
        rnet_asm::secure_zero(&mut body);
        return Err(ProxyHttpError::BadRequest);
    }

    Ok(ProxyRequest {
        method,
        host,
        path,
        query,
        headers,
        body,
    })
}

/// Read a dynamic HTTP/1.x request directly from a blocking `TcpStream`,
/// tightening `SO_RCVTIMEO` on EVERY kernel read against `deadline` via
/// `TcpDeadlineReader` (defeating header & POST-body Slowloris dribbles).
pub fn read_proxy_http_request_from_tcp(
    stream: &TcpStream,
    config: &ProxyIngressConfig,
    deadline: Instant,
) -> Result<ProxyRequest, ProxyHttpError> {
    let tcp_dr = TcpDeadlineReader::new(stream, deadline);
    let mut buffered = BufReader::with_capacity(MAX_PROXY_HEADER_BYTES, tcp_dr);
    read_proxy_http_request_with_deadline(&mut buffered, config, deadline)
}

/// Forward a validated `ProxyRequest` to a strictly loopback HTTP/1.1 upstream
/// backend (`upstream_addr.ip().is_loopback()` SSRF guard), re-validating
/// host/path/query/method/body bounds (blocking CRLF request splitting even on
/// programmatically-constructed requests) and enforcing `TcpDeadlineReader`.
pub fn forward_loopback_http(
    upstream_addr: SocketAddr,
    req: &ProxyRequest,
    config: &ProxyIngressConfig,
    timeout: Duration,
) -> Result<ProxyResponse, ProxyHttpError> {
    if !upstream_addr.ip().is_loopback() || upstream_addr.port() == 0 {
        return Err(ProxyHttpError::UpstreamRejected);
    }
    if timeout.is_zero() {
        return Err(ProxyHttpError::InvalidConfig("timeout must be > 0"));
    }

    // Re-validate every field of `req` fail-closed (FINDING-W5-2: defeats
    // programmatic CRLF injection via req.host / req.path / req.query).
    if !config.allows_method(req.method) {
        return Err(ProxyHttpError::MethodNotAllowed {
            allow: config.allow_header_value(),
        });
    }
    let validated_host = parse_host_header(&req.host)?;
    if !config.allows_host(&validated_host) {
        return Err(ProxyHttpError::MisdirectedRequest);
    }
    if req.path.contains('?') {
        return Err(ProxyHttpError::BadRequest);
    }
    let target = req.target_path_and_query();
    let (v_path, v_query) = normalize_proxy_target(&target)?;
    if v_path != req.path || v_query != req.query {
        return Err(ProxyHttpError::BadRequest);
    }
    if config.is_path_denied(&v_path) {
        return Err(ProxyHttpError::NotFound);
    }
    if req.body.len() > config.max_req_body_bytes {
        return Err(ProxyHttpError::PayloadTooLarge);
    }
    if !req.body.is_empty() && !req.method.allows_request_body() {
        return Err(ProxyHttpError::BadRequest);
    }

    let deadline = Instant::now() + timeout;
    let stream = TcpStream::connect_timeout(&upstream_addr, timeout).map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut {
            ProxyHttpError::GatewayTimeout
        } else {
            ProxyHttpError::BadGateway
        }
    })?;

    // Serialize canonical HTTP/1.1 request to loopback upstream.
    let mut wire = Vec::with_capacity(256 + req.body.len());
    wire.extend_from_slice(req.method.as_str().as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(target.as_bytes());
    wire.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    wire.extend_from_slice(validated_host.as_bytes());
    wire.extend_from_slice(b"\r\nConnection: close\r\n");
    for (k, v) in &req.headers {
        if !config.allowed_req_headers.contains(k)
            || !k.bytes().all(is_http_tchar)
            || !v.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            rnet_asm::secure_zero(&mut wire);
            return Err(ProxyHttpError::BadRequest);
        }
        wire.extend_from_slice(k.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(v.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    if !req.body.is_empty() || req.method.allows_request_body() {
        wire.extend_from_slice(b"content-length: ");
        wire.extend_from_slice(req.body.len().to_string().as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&req.body);

    let mut tcp_dw = TcpDeadlineWriter::new(&stream, deadline);
    let write_res = tcp_dw.write_all(&wire).and_then(|_| tcp_dw.flush());
    rnet_asm::secure_zero(&mut wire);
    write_res.map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
            ProxyHttpError::GatewayTimeout
        } else {
            ProxyHttpError::BadGateway
        }
    })?;

    // Tighten SO_RCVTIMEO against `deadline` on EVERY read via TcpDeadlineReader!
    let tcp_dr = TcpDeadlineReader::new(&stream, deadline);
    let mut buffered = BufReader::with_capacity(MAX_PROXY_HEADER_BYTES, tcp_dr);
    let mut dr = DeadlineReader::new(&mut buffered, deadline);
    let mut raw_resp_head = read_header_block_bounded(&mut dr, true)?;
    let parsed_resp = parse_upstream_response_head(&raw_resp_head, config);
    rnet_asm::secure_zero(&mut raw_resp_head);
    let (status, resp_headers, framing) = parsed_resp?;

    let mut head_content_length = None;
    let body = if req.method == ProxyMethod::Head || status == 204 || status == 304 {
        if req.method == ProxyMethod::Head {
            if let UpstreamBodyFraming::ContentLength(len) = framing {
                head_content_length = Some(len as u64);
            }
        }
        Vec::new()
    } else {
        match framing {
            UpstreamBodyFraming::ContentLength(len) => {
                if len > config.max_resp_body_bytes {
                    return Err(ProxyHttpError::BadGateway);
                }
                read_exact_bounded(&mut dr, len, true)?
            }
            UpstreamBodyFraming::Chunked => {
                read_chunked_body_bounded(&mut dr, config.max_resp_body_bytes)?
            }
            UpstreamBodyFraming::CloseDelimited => {
                read_until_eof_bounded(&mut dr, config.max_resp_body_bytes)?
            }
        }
    };

    Ok(ProxyResponse {
        status,
        headers: resp_headers,
        body,
        head_content_length,
        verified_merkle: false,
        is_head: req.method == ProxyMethod::Head,
        allow: None,
    })
}

/// Serialize a hardened dynamic HTTP/1.1 response directly to `writer`.
/// Always emits `Connection: close`, strips `Server:`/`X-Powered-By:`, emits
/// `X-RedeemedNet-Verified: blake3-merkle` when verified, and omits body on
/// `HEAD`, `204`, and `304`.
pub fn write_proxy_http_response(writer: &mut impl Write, resp: &ProxyResponse) -> io::Result<()> {
    let reason = reason_phrase(resp.status);
    let mut has_nosniff = false;
    let mut seen = BTreeSet::new();

    for (k, v) in &resp.headers {
        let lower = k.to_ascii_lowercase();
        if k.is_empty()
            || k.len() > MAX_PROXY_HEADER_NAME_BYTES
            || !k.bytes().all(is_http_tchar)
            || !is_safe_response_header_value(v)
            || STRIPPED_UPSTREAM_RESP_HEADERS.contains(&lower.as_str())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe or forbidden proxy response header",
            ));
        }
        if lower == "x-content-type-options" {
            has_nosniff = true;
        }
        // Allow multiple Vary/Set-like safe headers? No: unique lowercase headers prevent ambiguity.
        if !seen.insert(lower) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate proxy response header",
            ));
        }
    }

    let mut head = String::with_capacity(384);
    head.push_str("HTTP/1.1 ");
    head.push_str(&resp.status.to_string());
    head.push(' ');
    head.push_str(reason);
    head.push_str("\r\nConnection: close\r\n");

    let bodyless_status = resp.status == 204 || resp.status == 304;
    if !bodyless_status {
        let cl: u64 = if resp.is_head && resp.body.is_empty() {
            resp.head_content_length.unwrap_or(0)
        } else {
            resp.body.len() as u64
        };
        head.push_str("Content-Length: ");
        head.push_str(&cl.to_string());
        head.push_str("\r\n");
    }
    if !has_nosniff {
        head.push_str("X-Content-Type-Options: nosniff\r\n");
    }
    if resp.verified_merkle {
        head.push_str("X-RedeemedNet-Verified: blake3-merkle\r\n");
    }
    if let Some(ref allow) = resp.allow {
        if !is_safe_response_header_value(allow) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe allow header",
            ));
        }
        head.push_str("Allow: ");
        head.push_str(allow);
        head.push_str("\r\n");
    }
    for (k, v) in &resp.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes())?;
    if !resp.is_head && !bodyless_status && !resp.body.is_empty() {
        writer.write_all(&resp.body)?;
    }
    writer.flush()
}

type ParsedReqHead = (
    ProxyMethod,
    String,
    String,
    Option<String>,
    Vec<(String, String)>,
    usize,
);

fn parse_request_head_bytes(
    raw: &[u8],
    config: &ProxyIngressConfig,
) -> Result<ParsedReqHead, ProxyHttpError> {
    if raw.is_empty() {
        return Err(ProxyHttpError::ConnectionClosed);
    }
    if raw.len() > MAX_PROXY_HEADER_BYTES {
        return Err(ProxyHttpError::PayloadTooLarge);
    }
    if !raw.ends_with(b"\r\n\r\n") {
        return Err(ProxyHttpError::BadRequest);
    }
    validate_strict_crlf(raw, false)?;

    let head =
        core::str::from_utf8(&raw[..raw.len() - 4]).map_err(|_| ProxyHttpError::BadRequest)?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or(ProxyHttpError::BadRequest)?;
    if req_line.is_empty() {
        return Err(ProxyHttpError::BadRequest);
    }
    if req_line.len() > MAX_PROXY_LINE_BYTES {
        return Err(ProxyHttpError::PayloadTooLarge);
    }
    if !req_line.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(ProxyHttpError::BadRequest);
    }

    let mut parts = req_line.split(' ');
    let method_raw = parts.next().ok_or(ProxyHttpError::BadRequest)?;
    let target_raw = parts.next().ok_or(ProxyHttpError::BadRequest)?;
    let version_raw = parts.next().ok_or(ProxyHttpError::BadRequest)?;
    if parts.next().is_some()
        || method_raw.is_empty()
        || target_raw.is_empty()
        || version_raw.is_empty()
    {
        return Err(ProxyHttpError::BadRequest);
    }

    parse_http_version(version_raw)?;

    let mut header_count: usize = 0;
    let mut host_value: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut seen_singletons: BTreeSet<String> = BTreeSet::new();

    for line in lines {
        if line.is_empty() {
            return Err(ProxyHttpError::BadRequest);
        }
        header_count += 1;
        if header_count > MAX_PROXY_HEADERS {
            return Err(ProxyHttpError::BadRequest);
        }
        let first = line.as_bytes()[0];
        if first == b' ' || first == b'\t' {
            return Err(ProxyHttpError::BadRequest);
        }
        let (raw_name, raw_val) = line.split_once(':').ok_or(ProxyHttpError::BadRequest)?;
        if raw_name.is_empty()
            || raw_name.len() > MAX_PROXY_HEADER_NAME_BYTES
            || !raw_name.bytes().all(is_http_tchar)
        {
            return Err(ProxyHttpError::BadRequest);
        }
        if !raw_val
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            return Err(ProxyHttpError::BadRequest);
        }
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        if val.len() > MAX_PROXY_HEADER_VALUE_BYTES {
            return Err(ProxyHttpError::PayloadTooLarge);
        }

        let lower = raw_name.to_ascii_lowercase();
        if FORBIDDEN_INGRESS_HEADERS.contains(&lower.as_str()) {
            return Err(ProxyHttpError::BadRequest);
        }

        if lower == "content-length" {
            if content_length.is_some() {
                return Err(ProxyHttpError::BadRequest);
            }
            if !is_canonical_decimal_usize(val) {
                return Err(ProxyHttpError::BadRequest);
            }
            let parsed: usize = val.parse().map_err(|_| ProxyHttpError::PayloadTooLarge)?;
            if parsed > config.max_req_body_bytes {
                return Err(ProxyHttpError::PayloadTooLarge);
            }
            content_length = Some(parsed);
            continue;
        }

        if lower == "host" {
            if host_value.is_some() {
                return Err(ProxyHttpError::BadRequest);
            }
            host_value = Some(parse_host_header(val)?);
            continue;
        }

        if config.allowed_req_headers.contains(&lower) {
            if SINGLETON_REQ_HEADERS.contains(&lower.as_str())
                && !seen_singletons.insert(lower.clone())
            {
                return Err(ProxyHttpError::BadRequest);
            }
            headers.push((lower, val.to_string()));
        }
    }

    let host = host_value.ok_or(ProxyHttpError::BadRequest)?;
    if !config.allows_host(&host) {
        return Err(ProxyHttpError::MisdirectedRequest);
    }

    if method_raw.len() > 16 || !method_raw.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ProxyHttpError::BadRequest);
    }
    let method = match ProxyMethod::from_token(method_raw) {
        Some(m) if config.allows_method(m) => m,
        _ => {
            return Err(ProxyHttpError::MethodNotAllowed {
                allow: config.allow_header_value(),
            });
        }
    };

    let body_len = content_length.unwrap_or(0);
    if body_len > 0 && !method.allows_request_body() {
        return Err(ProxyHttpError::BadRequest);
    }

    let (path, query) = normalize_proxy_target(target_raw)?;
    if config.is_path_denied(&path) {
        return Err(ProxyHttpError::NotFound);
    }
    Ok((method, host, path, query, headers, body_len))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpstreamBodyFraming {
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

fn parse_upstream_response_head(
    raw: &[u8],
    config: &ProxyIngressConfig,
) -> Result<(u16, Vec<(String, String)>, UpstreamBodyFraming), ProxyHttpError> {
    if raw.len() > MAX_PROXY_HEADER_BYTES || !raw.ends_with(b"\r\n\r\n") {
        return Err(ProxyHttpError::BadGateway);
    }
    validate_strict_crlf(raw, true)?;

    let head =
        core::str::from_utf8(&raw[..raw.len() - 4]).map_err(|_| ProxyHttpError::BadGateway)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(ProxyHttpError::BadGateway)?;
    if status_line.len() > MAX_PROXY_LINE_BYTES
        || !status_line.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return Err(ProxyHttpError::BadGateway);
    }
    let (ver, rest) = status_line
        .split_once(' ')
        .ok_or(ProxyHttpError::BadGateway)?;
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err(ProxyHttpError::BadGateway);
    }
    let code_str = rest.split(' ').next().ok_or(ProxyHttpError::BadGateway)?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyHttpError::BadGateway);
    }
    let status: u16 = code_str.parse().map_err(|_| ProxyHttpError::BadGateway)?;
    if !(200..=599).contains(&status) {
        return Err(ProxyHttpError::BadGateway);
    }

    let mut header_count: usize = 0;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut allowed: Vec<(String, String)> = Vec::new();
    let mut seen_allowed = BTreeSet::new();

    for line in lines {
        if line.is_empty() {
            return Err(ProxyHttpError::BadGateway);
        }
        header_count += 1;
        if header_count > MAX_PROXY_HEADERS {
            return Err(ProxyHttpError::BadGateway);
        }
        let first = line.as_bytes()[0];
        if first == b' ' || first == b'\t' {
            return Err(ProxyHttpError::BadGateway);
        }
        let (raw_name, raw_val) = line.split_once(':').ok_or(ProxyHttpError::BadGateway)?;
        if raw_name.is_empty()
            || raw_name.len() > MAX_PROXY_HEADER_NAME_BYTES
            || !raw_name.bytes().all(is_http_tchar)
            || !raw_val
                .bytes()
                .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            return Err(ProxyHttpError::BadGateway);
        }
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        if val.len() > MAX_PROXY_HEADER_VALUE_BYTES {
            return Err(ProxyHttpError::BadGateway);
        }

        let lower = raw_name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err(ProxyHttpError::BadGateway);
            }
            is_chunked = true;
            continue;
        }
        if lower == "content-length" {
            if content_length.is_some() || !is_canonical_decimal_usize(val) {
                return Err(ProxyHttpError::BadGateway);
            }
            let parsed: usize = val.parse().map_err(|_| ProxyHttpError::BadGateway)?;
            content_length = Some(parsed);
            continue;
        }
        if STRIPPED_UPSTREAM_RESP_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if config.allowed_resp_headers.contains(&lower)
            && is_safe_response_header_value(val)
            && seen_allowed.insert(lower.clone())
        {
            allowed.push((lower, val.to_string()));
        }
    }

    // Reject conflicting Transfer-Encoding + Content-Length from upstream (RFC 9112 §6.3).
    if is_chunked && content_length.is_some() {
        return Err(ProxyHttpError::BadGateway);
    }

    let framing = if is_chunked {
        UpstreamBodyFraming::Chunked
    } else if let Some(len) = content_length {
        UpstreamBodyFraming::ContentLength(len)
    } else {
        UpstreamBodyFraming::CloseDelimited
    };

    Ok((status, allowed, framing))
}

fn read_header_block_bounded(
    reader: &mut impl Read,
    is_upstream: bool,
) -> Result<Vec<u8>, ProxyHttpError> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let mut saw_first_line = false;

    let bad_err = if is_upstream {
        ProxyHttpError::BadGateway
    } else {
        ProxyHttpError::BadRequest
    };
    let too_large_err = if is_upstream {
        ProxyHttpError::BadGateway
    } else {
        ProxyHttpError::PayloadTooLarge
    };
    let timeout_err = if is_upstream {
        ProxyHttpError::GatewayTimeout
    } else {
        ProxyHttpError::RequestTimeout
    };

    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() && !is_upstream {
                    return Err(ProxyHttpError::ConnectionClosed);
                }
                return Err(bad_err);
            }
            Ok(_) => {
                let b = byte[0];
                if !matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E) {
                    rnet_asm::secure_zero(&mut buf);
                    return Err(bad_err);
                }
                if buf.last() == Some(&b'\r') && b != b'\n' {
                    rnet_asm::secure_zero(&mut buf);
                    return Err(bad_err);
                }
                if b == b'\n' && buf.last() != Some(&b'\r') {
                    rnet_asm::secure_zero(&mut buf);
                    return Err(bad_err);
                }
                if buf.len() >= MAX_PROXY_HEADER_BYTES {
                    rnet_asm::secure_zero(&mut buf);
                    return Err(too_large_err);
                }
                buf.push(b);

                if !saw_first_line {
                    if buf.len() >= 2 && &buf[buf.len() - 2..] == b"\r\n" {
                        if buf.len() - 2 > MAX_PROXY_LINE_BYTES {
                            rnet_asm::secure_zero(&mut buf);
                            return Err(too_large_err);
                        }
                        saw_first_line = true;
                    } else if buf.len() > MAX_PROXY_LINE_BYTES + 1
                        || (buf.len() == MAX_PROXY_LINE_BYTES + 1 && b != b'\r')
                    {
                        rnet_asm::secure_zero(&mut buf);
                        return Err(too_large_err);
                    }
                }

                if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
                    return Ok(buf);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                rnet_asm::secure_zero(&mut buf);
                return Err(timeout_err);
            }
            Err(e) => {
                rnet_asm::secure_zero(&mut buf);
                return Err(if is_upstream {
                    ProxyHttpError::BadGateway
                } else {
                    ProxyHttpError::IoError(e.to_string())
                });
            }
        }
    }
}

fn read_exact_bounded(
    reader: &mut impl Read,
    len: usize,
    is_upstream: bool,
) -> Result<Vec<u8>, ProxyHttpError> {
    let mut out = ZeroizingBuf::with_capacity(len.min(65_536));
    let mut chunk = [0u8; 8192];
    let mut rem = len;
    while rem > 0 {
        let want = rem.min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => {
                rnet_asm::secure_zero(&mut chunk);
                return Err(if is_upstream {
                    ProxyHttpError::BadGateway
                } else {
                    ProxyHttpError::BadRequest
                });
            }
            Ok(n) => {
                out.0.extend_from_slice(&chunk[..n]);
                rem -= n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                rnet_asm::secure_zero(&mut chunk);
                return Err(if is_upstream {
                    ProxyHttpError::GatewayTimeout
                } else {
                    ProxyHttpError::RequestTimeout
                });
            }
            Err(_) => {
                rnet_asm::secure_zero(&mut chunk);
                return Err(ProxyHttpError::BadGateway);
            }
        }
    }
    rnet_asm::secure_zero(&mut chunk);
    Ok(out.into_vec())
}

fn read_until_eof_bounded(
    reader: &mut impl Read,
    max_bytes: usize,
) -> Result<Vec<u8>, ProxyHttpError> {
    let mut out = ZeroizingBuf::with_capacity(0);
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                rnet_asm::secure_zero(&mut chunk);
                return Ok(out.into_vec());
            }
            Ok(n) => {
                let next = out
                    .0
                    .len()
                    .checked_add(n)
                    .ok_or(ProxyHttpError::BadGateway)?;
                if next > max_bytes {
                    rnet_asm::secure_zero(&mut chunk);
                    return Err(ProxyHttpError::BadGateway);
                }
                out.0.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                rnet_asm::secure_zero(&mut chunk);
                return Err(ProxyHttpError::GatewayTimeout);
            }
            Err(_) => {
                rnet_asm::secure_zero(&mut chunk);
                return Err(ProxyHttpError::BadGateway);
            }
        }
    }
}

fn read_crlf_line_bounded(
    reader: &mut impl Read,
    max_len: usize,
) -> Result<Vec<u8>, ProxyHttpError> {
    let mut line = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        match reader.read(&mut b) {
            Ok(0) => return Err(ProxyHttpError::BadGateway),
            Ok(_) => {
                let ch = b[0];
                if line.last() == Some(&b'\r') && ch != b'\n' {
                    return Err(ProxyHttpError::BadGateway);
                }
                if ch == b'\n' && line.last() != Some(&b'\r') {
                    return Err(ProxyHttpError::BadGateway);
                }
                if line.len() >= max_len + 2 {
                    return Err(ProxyHttpError::BadGateway);
                }
                line.push(ch);
                if line.len() >= 2 && &line[line.len() - 2..] == b"\r\n" {
                    line.truncate(line.len() - 2);
                    return Ok(line);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                return Err(ProxyHttpError::GatewayTimeout);
            }
            Err(_) => return Err(ProxyHttpError::BadGateway),
        }
    }
}

fn read_chunked_body_bounded(
    reader: &mut impl Read,
    max_bytes: usize,
) -> Result<Vec<u8>, ProxyHttpError> {
    // Drop-zeroizing guard ensures ALL `?` error paths scrub accumulated response bytes!
    let mut out = ZeroizingBuf::with_capacity(0);
    let mut chunk_count = 0usize;

    loop {
        chunk_count += 1;
        if chunk_count > MAX_CHUNKED_CHUNKS {
            return Err(ProxyHttpError::BadGateway);
        }
        let size_line = read_crlf_line_bounded(reader, 128)?;
        if !size_line
            .iter()
            .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            return Err(ProxyHttpError::BadGateway);
        }
        let size_str = core::str::from_utf8(&size_line).map_err(|_| ProxyHttpError::BadGateway)?;
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty()
            || hex_part.len() > 16
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ProxyHttpError::BadGateway);
        }
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| ProxyHttpError::BadGateway)?;

        if chunk_len == 0 {
            // Drain optional trailer headers bounded by MAX_CHUNKED_TRAILER_BYTES.
            let mut trailer_bytes = 0usize;
            loop {
                let tline = read_crlf_line_bounded(reader, 512)?;
                if tline.is_empty() {
                    return Ok(out.into_vec());
                }
                if !tline
                    .iter()
                    .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b))
                {
                    return Err(ProxyHttpError::BadGateway);
                }
                trailer_bytes = trailer_bytes.saturating_add(tline.len() + 2);
                if trailer_bytes > MAX_CHUNKED_TRAILER_BYTES {
                    return Err(ProxyHttpError::BadGateway);
                }
            }
        }

        let next_total = out
            .0
            .len()
            .checked_add(chunk_len)
            .ok_or(ProxyHttpError::BadGateway)?;
        if next_total > max_bytes {
            return Err(ProxyHttpError::BadGateway);
        }
        let mut chunk_data = read_exact_bounded(reader, chunk_len, true)?;
        out.0.extend_from_slice(&chunk_data);
        rnet_asm::secure_zero(&mut chunk_data);

        let term = read_exact_bounded(reader, 2, true)?;
        if term != b"\r\n" {
            return Err(ProxyHttpError::BadGateway);
        }
    }
}

fn validate_strict_crlf(raw: &[u8], is_upstream: bool) -> Result<(), ProxyHttpError> {
    let err = if is_upstream {
        ProxyHttpError::BadGateway
    } else {
        ProxyHttpError::BadRequest
    };
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'\r' => {
                if i + 1 >= raw.len() || raw[i + 1] != b'\n' {
                    return Err(err);
                }
                i += 2;
            }
            b'\n' => return Err(err),
            _ => i += 1,
        }
    }
    Ok(())
}

fn parse_http_version(version: &str) -> Result<(), ProxyHttpError> {
    match version {
        "HTTP/1.1" | "HTTP/1.0" => Ok(()),
        other => {
            if let Some(rest) = other.strip_prefix("HTTP/") {
                let b = rest.as_bytes();
                if b.len() == 3 && b[0].is_ascii_digit() && b[1] == b'.' && b[2].is_ascii_digit() {
                    return Err(ProxyHttpError::VersionNotSupported);
                }
            }
            Err(ProxyHttpError::BadRequest)
        }
    }
}

fn parse_host_header(val: &str) -> Result<String, ProxyHttpError> {
    if val.is_empty() || val.len() > 255 || !val.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ProxyHttpError::BadRequest);
    }

    let (normalized_host, port_opt) = if val.starts_with('[') {
        let close = val.find(']').ok_or(ProxyHttpError::BadRequest)?;
        let inner = &val[1..close];
        let ipv6: Ipv6Addr = inner.parse().map_err(|_| ProxyHttpError::BadRequest)?;
        let rest = &val[close + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ProxyHttpError::BadRequest);
        };
        (format!("[{ipv6}]"), port)
    } else {
        let (h, port) = match val.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return Err(ProxyHttpError::BadRequest);
                }
                (h, Some(p))
            }
            None => (val, None),
        };
        if h.is_empty() || h.starts_with('.') || h.ends_with('.') {
            return Err(ProxyHttpError::BadRequest);
        }
        for label in h.split('.') {
            let lb = label.as_bytes();
            if lb.is_empty()
                || lb.len() > 63
                || lb[0] == b'-'
                || lb[lb.len() - 1] == b'-'
                || !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            {
                return Err(ProxyHttpError::BadRequest);
            }
        }
        (h.to_ascii_lowercase(), port)
    };

    if let Some(p) = port_opt {
        if p.is_empty()
            || p.len() > 5
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.starts_with('0')
        {
            return Err(ProxyHttpError::BadRequest);
        }
        let parsed: u16 = p.parse().map_err(|_| ProxyHttpError::BadRequest)?;
        if parsed == 0 {
            return Err(ProxyHttpError::BadRequest);
        }
    }

    Ok(normalized_host)
}

fn normalize_denied_prefix(raw: &str) -> Result<String, ProxyHttpError> {
    if raw.is_empty() {
        return Err(ProxyHttpError::InvalidConfig(
            "denied path prefix cannot be empty",
        ));
    }
    let (path, query) = normalize_proxy_target(raw)
        .map_err(|_| ProxyHttpError::InvalidConfig("invalid denied path prefix"))?;
    if query.is_some() {
        return Err(ProxyHttpError::InvalidConfig(
            "denied path prefix cannot contain query string",
        ));
    }
    let mut lower = path.to_ascii_lowercase();
    while lower.len() > 1 && lower.ends_with('/') {
        lower.pop();
    }
    Ok(lower)
}

#[inline]
fn is_sensitive_header(lower_name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|s| s.eq_ignore_ascii_case(lower_name))
}

#[inline]
fn is_canonical_decimal_usize(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
}

#[inline]
fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[inline]
fn is_safe_response_header_value(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

#[inline]
const fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Internal Server Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::thread;

    fn test_config() -> ProxyIngressConfig {
        ProxyIngressConfig::new(["api.example", "127.0.0.1", "[::1]"]).unwrap()
    }

    #[test]
    fn preserves_exact_raw_post_body_and_redacts_secrets_in_debug() {
        let cfg = test_config();
        // Exact raw JSON with irregular spacing & unicode bytes that Stripe HMAC signs.
        let raw_body = b"{\"id\":\"evt_123\",  \"amount\": 4900, \"raw\":\"a\\nb\"}\n";
        let raw_req = format!(
            "POST /webhooks/stripe?mode=live HTTP/1.1\r\n\
             Host: API.EXAMPLE:19082\r\n\
             Content-Type: application/json\r\n\
             Stripe-Signature: t=1700000000,v1=deadbeefcafebabe\r\n\
             X-Admin-Token: super-secret-admin-tok-99\r\n\
             X-Unlisted-Noise: should-be-dropped\r\n\
             Content-Length: {}\r\n\
             \r\n",
            raw_body.len()
        );
        let mut wire = raw_req.into_bytes();
        wire.extend_from_slice(raw_body);

        let mut req = read_proxy_http_request(&mut Cursor::new(&wire), &cfg).unwrap();
        assert_eq!(req.method, ProxyMethod::Post);
        assert_eq!(req.host, "api.example");
        assert_eq!(req.path, "/webhooks/stripe");
        assert_eq!(req.query.as_deref(), Some("mode=live"));
        assert_eq!(req.body, raw_body);
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "stripe-signature" && v == "t=1700000000,v1=deadbeefcafebabe"));
        // F15: x-admin-token MUST be stripped by default alongside unlisted headers!
        assert!(!req.headers.iter().any(|(k, _)| k == "x-admin-token"));
        assert!(!req.headers.iter().any(|(k, _)| k == "x-unlisted-noise"));

        // Debug MUST redact sensitive tokens and body!
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-admin-tok-99"));
        assert!(!dbg.contains("deadbeefcafebabe"));
        assert!(!dbg.contains("evt_123"));

        // Wire round-trip preserves exact bytes.
        let encoded = req.encode_wire(cfg.max_req_body_bytes()).unwrap();
        let decoded = ProxyRequest::decode_wire(&encoded, &cfg).unwrap();
        assert_eq!(decoded, req);

        // Zeroization scrubs body and sensitive headers in place.
        req.zeroize_secrets();
        assert!(req.body.iter().all(|&b| b == 0));

        // Explicit opt-in for x-admin-token still redacts Debug and zeroes on Drop/zeroize_secrets.
        let opt_in_cfg = test_config()
            .with_extra_allowed_req_headers(["x-admin-token"])
            .unwrap();
        let mut opt_req = read_proxy_http_request(&mut Cursor::new(&wire), &opt_in_cfg).unwrap();
        assert!(opt_req
            .headers
            .iter()
            .any(|(k, v)| k == "x-admin-token" && v == "super-secret-admin-tok-99"));
        let opt_dbg = format!("{opt_req:?}");
        assert!(!opt_dbg.contains("super-secret-admin-tok-99"));
        opt_req.zeroize_secrets();
    }

    #[test]
    fn f15_strips_admin_token_by_default_and_blocks_denied_path_prefixes() {
        let cfg = test_config()
            .with_denied_path_prefixes(["/ADMIN/", "/internal"])
            .unwrap();
        assert_eq!(cfg.denied_path_prefixes(), &["/admin", "/internal"]);

        // Invalid denied prefixes rejected fail-closed at config validation.
        for bad_prefix in ["", "admin", "/admin?x=1", "/../admin", "/%61dmin"] {
            assert!(
                test_config()
                    .with_denied_path_prefixes([bad_prefix])
                    .is_err(),
                "bad denied prefix unexpectedly accepted: {bad_prefix:?}"
            );
        }

        // (a) X-Admin-Token stripped by default even on GET /health, and rejected on RPRQ wire decode.
        let health_with_admin = b"GET /health HTTP/1.1\r\nHost: api.example\r\nX-Admin-Token: secret-tok\r\n\r\n";
        let health_req = read_proxy_http_request(&mut Cursor::new(&health_with_admin[..]), &cfg).unwrap();
        assert_eq!(health_req.path, "/health");
        assert!(!health_req.headers.iter().any(|(k, _)| k == "x-admin-token"));

        let wire_with_admin = ProxyRequest {
            method: ProxyMethod::Get,
            host: "api.example".to_string(),
            path: "/health".to_string(),
            query: None,
            headers: vec![("x-admin-token".to_string(), "secret-tok".to_string())],
            body: Vec::new(),
        }
        .encode_wire(cfg.max_req_body_bytes())
        .unwrap();
        assert_eq!(
            ProxyRequest::decode_wire(&wire_with_admin, &cfg),
            Err(ProxyHttpError::BadRequest)
        );

        // (b) Denied prefixes rejected as uniform 404 Not Found across ingress, wire decode,
        //     AND forward_loopback_http (with zero connections to loopback backend!).
        let loopback_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19999);
        for (method, path) in [
            ("GET", "/admin"),
            ("GET", "/admin/"),
            ("GET", "/admin/issue"),
            ("POST", "/admin/issue"),
            ("GET", "/ADMIN/issue"),
            ("POST", "/Admin/Foo?x=1"),
            ("GET", "/internal/metrics"),
        ] {
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: api.example\r\nContent-Length: 0\r\n\r\n"
            );
            let err = read_proxy_http_request(&mut Cursor::new(raw.as_bytes()), &cfg).unwrap_err();
            assert_eq!(err, ProxyHttpError::NotFound, "ingress failed to 404 {method} {path}");
            let http_err = err.to_http_response(false);
            assert_eq!(http_err.status, 404);
            assert_eq!(http_err.body, b"404 Not Found\n");

            let (norm_p, norm_q) = normalize_proxy_target(path).unwrap();
            let direct_req = ProxyRequest {
                method: ProxyMethod::from_token(method).unwrap(),
                host: "api.example".to_string(),
                path: norm_p,
                query: norm_q,
                headers: Vec::new(),
                body: Vec::new(),
            };
            let wire = direct_req.encode_wire(cfg.max_req_body_bytes()).unwrap();
            assert_eq!(
                ProxyRequest::decode_wire(&wire, &cfg),
                Err(ProxyHttpError::NotFound)
            );
            assert_eq!(
                forward_loopback_http(loopback_addr, &direct_req, &cfg, Duration::from_secs(1)),
                Err(ProxyHttpError::NotFound)
            );
        }

        // Encoding/traversal bypasses fail closed as 400 Bad Request.
        for bypass in [
            "GET /%61dmin/issue HTTP/1.1\r\nHost: api.example\r\n\r\n",
            "GET /public/../admin/issue HTTP/1.1\r\nHost: api.example\r\n\r\n",
            "GET /admin. HTTP/1.1\r\nHost: api.example\r\n\r\n",
            "GET /admin//issue HTTP/1.1\r\nHost: api.example\r\n\r\n",
        ] {
            assert_eq!(
                read_proxy_http_request(&mut Cursor::new(bypass.as_bytes()), &cfg),
                Err(ProxyHttpError::BadRequest)
            );
        }

        // Segment-boundary precision: /administrator-info is NOT false-positived!
        let non_admin = b"GET /administrator-info HTTP/1.1\r\nHost: api.example\r\n\r\n";
        let ok_non_admin = read_proxy_http_request(&mut Cursor::new(&non_admin[..]), &cfg).unwrap();
        assert_eq!(ok_non_admin.path, "/administrator-info");

        // (c) /health, OPTIONS /contact, and POST /webhooks/stripe with Stripe-Signature pass byte-exact!
        let opt_contact = b"OPTIONS /contact HTTP/1.1\r\nHost: api.example\r\nOrigin: https://site.example\r\n\r\n";
        let opt_req = read_proxy_http_request(&mut Cursor::new(&opt_contact[..]), &cfg).unwrap();
        assert_eq!(opt_req.method, ProxyMethod::Options);
        assert_eq!(opt_req.path, "/contact");
        assert!(opt_req
            .headers
            .iter()
            .any(|(k, v)| k == "origin" && v == "https://site.example"));

        let stripe_body = b"{\"type\":\"checkout.session.completed\",\"id\":\"cs_test_1\"}";
        let mut stripe_raw = format!(
            "POST /webhooks/stripe HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/json\r\nStripe-Signature: t=1700000001,v1=0123abcd\r\nContent-Length: {}\r\n\r\n",
            stripe_body.len()
        )
        .into_bytes();
        stripe_raw.extend_from_slice(stripe_body);
        let stripe_req = read_proxy_http_request(&mut Cursor::new(&stripe_raw), &cfg).unwrap();
        assert_eq!(stripe_req.method, ProxyMethod::Post);
        assert_eq!(stripe_req.path, "/webhooks/stripe");
        assert_eq!(stripe_req.body, stripe_body);
        assert!(stripe_req
            .headers
            .iter()
            .any(|(k, v)| k == "stripe-signature" && v == "t=1700000001,v1=0123abcd"));
    }

    #[test]
    fn rejects_smuggling_oversized_body_disallowed_method_host_and_slowloris() {
        let cfg = test_config().with_max_req_body_bytes(64).unwrap();

        // Smuggling cases -> 400 Bad Request
        let bad_400: &[&[u8]] = &[
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nTE: trailers\r\n\r\n",
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nTrailer: X-End\r\n\r\n",
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nExpect: 100-continue\r\n\r\n",
            b"GET /health HTTP/1.1\r\nHost: api.example\r\nUpgrade: h2c\r\n\r\n",
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: +5\r\n\r\nhello",
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: 05\r\n\r\nhello",
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
            b"GET /health HTTP/1.1\r\nHost: api.example\r\nContent-Length: 4\r\n\r\nbody",
            b"OPTIONS /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: 2\r\n\r\nhi",
            b"GET /health HTTP/1.1\r\nHost: api.example.\r\n\r\n",
            b"GET /health HTTP/1.1\r\nHost: [::::]\r\n\r\n",
            b"GET /health HTTP/1.0\r\n\r\n",
            b"GET /../secret HTTP/1.1\r\nHost: api.example\r\n\r\n",
            b"GET /.env HTTP/1.1\r\nHost: api.example\r\n\r\n",
            b"GET /%5fheaders HTTP/1.1\r\nHost: api.example\r\n\r\n",
            b"POST /webhooks/stripe HTTP/1.1\r\nHost: api.example\r\nStripe-Signature: a\r\nStripe-Signature: b\r\nContent-Length: 0\r\n\r\n",
            // Truncated POST body (EOF before Content-Length)
            b"POST /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: 10\r\n\r\nshort",
        ];
        for case in bad_400 {
            assert_eq!(
                read_proxy_http_request(&mut Cursor::new(*case), &cfg),
                Err(ProxyHttpError::BadRequest),
                "expected 400 for {:?}",
                String::from_utf8_lossy(case)
            );
        }

        // Content-Length > max_req_body_bytes -> 413
        let too_big = b"POST /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: 65\r\n\r\n";
        assert_eq!(
            read_proxy_http_request(&mut Cursor::new(&too_big[..]), &cfg),
            Err(ProxyHttpError::PayloadTooLarge)
        );

        // Wrong Host -> 421
        let wrong_host = b"GET /health HTTP/1.1\r\nHost: rogue.example\r\n\r\n";
        assert_eq!(
            read_proxy_http_request(&mut Cursor::new(&wrong_host[..]), &cfg),
            Err(ProxyHttpError::MisdirectedRequest)
        );

        // Disallowed method (PUT/DELETE/TRACE) -> 405 with exact Allow
        let put_req = b"PUT /admin/issue HTTP/1.1\r\nHost: api.example\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            read_proxy_http_request(&mut Cursor::new(&put_req[..]), &cfg),
            Err(ProxyHttpError::MethodNotAllowed {
                allow: "GET, HEAD, POST, OPTIONS".to_string()
            })
        );

        // Wall-clock DeadlineReader aborts Slowloris header/body dribble immediately!
        let past_deadline = Instant::now() - Duration::from_millis(1);
        let valid_post = b"POST /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: 4\r\n\r\ntest";
        assert_eq!(
            read_proxy_http_request_with_deadline(
                &mut Cursor::new(&valid_post[..]),
                &cfg,
                past_deadline
            ),
            Err(ProxyHttpError::RequestTimeout)
        );
    }

    #[test]
    fn loopback_forwarder_enforces_ssrf_guard_chunked_decoding_and_strips_server() {
        let cfg = test_config();
        let sample_req = ProxyRequest {
            method: ProxyMethod::Post,
            host: "api.example".to_string(),
            path: "/contact".to_string(),
            query: None,
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("origin".to_string(), "https://site.example".to_string()),
            ],
            body: b"{\"msg\":\"hello\"}".to_vec(),
        };

        // SSRF guard rejects non-loopback RFC 5737 & link-local metadata IPs!
        for bad_ip in [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        ] {
            assert_eq!(
                forward_loopback_http(
                    SocketAddr::new(bad_ip, 8080),
                    &sample_req,
                    &cfg,
                    Duration::from_secs(2)
                ),
                Err(ProxyHttpError::UpstreamRejected)
            );
        }

        // Real loopback mock backend returning chunked body + Server/X-Powered-By to strip!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let n = sock.read(&mut req_buf).unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.starts_with("POST /contact HTTP/1.1\r\n"));
            assert!(req_text.ends_with("{\"msg\":\"hello\"}"));

            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Server: uvicorn\r\n",
                "X-Powered-By: secret-framework\r\n",
                "Content-Type: application/json\r\n",
                "Access-Control-Allow-Origin: https://site.example\r\n",
                "Transfer-Encoding: chunked\r\n",
                "\r\n",
                "5\r\n{\"ok\"\r\n",
                "6\r\n:true}\r\n",
                "0\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).unwrap();
        });

        let mut resp =
            forward_loopback_http(addr, &sample_req, &cfg, Duration::from_secs(5)).unwrap();
        handle.join().unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"ok\":true}");
        assert!(!resp.headers.iter().any(|(k, _)| k == "server" || k == "x-powered-by"));
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k == "access-control-allow-origin" && v == "https://site.example"));

        resp.verified_merkle = true;
        let mut wire_out = Vec::new();
        write_proxy_http_response(&mut wire_out, &resp).unwrap();
        let wire_str = String::from_utf8(wire_out).unwrap();
        assert!(wire_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(wire_str.contains("Connection: close\r\n"));
        assert!(wire_str.contains("Content-Length: 11\r\n"));
        assert!(wire_str.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(wire_str.contains("X-RedeemedNet-Verified: blake3-merkle\r\n"));
        assert!(!wire_str.to_ascii_lowercase().contains("server:"));
        assert!(wire_str.ends_with("\r\n\r\n{\"ok\":true}"));

        // FINDING-W5-2: Programmatic CRLF host/path/query rejected BEFORE connecting!
        let mut crlf_host = sample_req.clone();
        crlf_host.host = "api.example\r\nX-Injected: 1".to_string();
        assert_eq!(
            forward_loopback_http(addr, &crlf_host, &cfg, Duration::from_secs(2)),
            Err(ProxyHttpError::BadRequest)
        );
        let mut crlf_path = sample_req.clone();
        crlf_path.path = "/contact\r\nEvil: 1".to_string();
        assert_eq!(
            forward_loopback_http(addr, &crlf_path, &cfg, Duration::from_secs(2)),
            Err(ProxyHttpError::BadRequest)
        );

        // FINDING-W5-2: HEAD preserves upstream Content-Length across wire codec & serializer!
        let head_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let head_addr = head_listener.local_addr().unwrap();
        let head_handle = thread::spawn(move || {
            let (mut sock, _) = head_listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).unwrap();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4219\r\n\r\n";
            sock.write_all(resp.as_bytes()).unwrap();
        });
        let head_req = ProxyRequest {
            method: ProxyMethod::Head,
            host: "api.example".to_string(),
            path: "/health".to_string(),
            query: None,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let head_resp =
            forward_loopback_http(head_addr, &head_req, &cfg, Duration::from_secs(5)).unwrap();
        head_handle.join().unwrap();
        assert_eq!(head_resp.head_content_length, Some(4219));
        assert!(head_resp.body.is_empty());
        let encoded_head = head_resp.encode_wire(cfg.max_resp_body_bytes()).unwrap();
        let decoded_head =
            ProxyResponse::decode_wire(&encoded_head, &cfg, true, true).unwrap();
        assert_eq!(decoded_head.head_content_length, Some(4219));
        let mut head_wire = Vec::new();
        write_proxy_http_response(&mut head_wire, &decoded_head).unwrap();
        let head_wire_str = String::from_utf8(head_wire).unwrap();
        assert!(head_wire_str.contains("Content-Length: 4219\r\n"));
        assert!(head_wire_str.ends_with("\r\n\r\n"));
    }

    #[test]
    fn tcp_deadline_reader_defeats_live_loopback_dribble_slowloris() {
        let cfg = test_config();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Attacker trickles 1 byte every 70ms across headers & POST body.
        let client_handle = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let partial = b"POST /contact HTTP/1.1\r\nHost: api.example\r\nContent-Length: 10\r\n\r\n";
            let _ = s.write_all(partial);
            let _ = s.flush();
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(70));
                if s.write_all(b"a").is_err() {
                    break;
                }
                let _ = s.flush();
            }
        });

        let (server_sock, _) = listener.accept().unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(220);
        let res = read_proxy_http_request_from_tcp(&server_sock, &cfg, deadline);
        let elapsed = started.elapsed();
        drop(server_sock);
        let _ = client_handle.join();

        assert_eq!(res, Err(ProxyHttpError::RequestTimeout));
        assert!(
            elapsed < Duration::from_millis(450),
            "Slowloris dribble must abort near 220ms deadline (took {elapsed:?})"
        );
    }

    #[test]
    fn tcp_deadline_writer_enforces_wall_clock_and_proxy_error_403() {
        // FINDING-W5P-4: 403 maps to canonical 403 Forbidden (not 500).
        let r403 = proxy_error_response(403, None, false);
        assert_eq!(r403.status, 403);
        assert_eq!(r403.body, b"403 Forbidden\n");
        let mut wire403 = Vec::new();
        write_proxy_http_response(&mut wire403, &r403).unwrap();
        let s403 = String::from_utf8(wire403).unwrap();
        assert!(s403.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(s403.ends_with("\r\n\r\n403 Forbidden\n"));

        // FINDING-W5P-1: TcpDeadlineWriter fails immediately when deadline is elapsed,
        // and aborts a slow-reader loopback peer within the wall-clock deadline!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let slow_peer = thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            // Intentionally do NOT read so the sender's TCP send buffer fills and blocks.
            thread::sleep(Duration::from_millis(600));
        });

        let client = TcpStream::connect(addr).unwrap();
        let mut expired_w =
            TcpDeadlineWriter::new(&client, Instant::now() - Duration::from_millis(1));
        assert_eq!(
            expired_w.write(b"abc").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );

        let started = Instant::now();
        let deadline = started + Duration::from_millis(180);
        let mut w = TcpDeadlineWriter::new(&client, deadline);
        let big = vec![0x42u8; 64 * 1024];
        let mut saw_timeout = false;
        for _ in 0..256 {
            match w.write_all(&big) {
                Ok(()) => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::WouldBlock =>
                {
                    saw_timeout = true;
                    break;
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
        let elapsed = started.elapsed();
        drop(client);
        let _ = slow_peer.join();
        assert!(saw_timeout, "slow-reader write must hit wall-clock timeout");
        assert!(
            elapsed < Duration::from_millis(450),
            "TcpDeadlineWriter must cut off near 180ms deadline (took {elapsed:?})"
        );
    }
}
