//! Hardened RFC 9112 HTTP/1.1 loopback/browser ingress parser & response
//! serializer for `rnet-site-gateway`.
//!
//! Security guarantees:
//! - Strictly bounded header read (`MAX_REQ_HEADER_BYTES = 8192`,
//!   `MAX_REQ_LINE_BYTES = 2048`, `MAX_REQ_HEADERS = 32`) — zero unbounded
//!   allocations and zero panics on adversarial input.
//! - Accepts ONLY `GET` and `HEAD` (`405 Method Not Allowed` with `Allow: GET, HEAD`
//!   for all other valid methods).
//! - Accepts `HTTP/1.1` and `HTTP/1.0` cleanly with `Connection: close` (still
//!   requiring a valid allowlisted `Host` header on BOTH versions so HTTP/1.0
//!   downgrades cannot bypass host pinning!).
//! - Defeats HTTP/1.1 request smuggling fail-closed (`400 Bad Request`): rejects
//!   `Transfer-Encoding`, `Trailer`, `Expect`, `Upgrade`, ANY `Content-Length`
//!   other than exact canonical `"0"`, duplicate `Content-Length`/`Host`, bare
//!   `\r` or `\n`, obs-fold, whitespace before `:`, and C0/C1/non-ASCII bytes.
//! - Enforces case-insensitive `Host` allowlist (`421 Misdirected Request`).
//! - Emits uniform generic error bodies with ZERO internal topology, IP, file
//!   path, `NodeId`, or `Server:` disclosure, plus hardened browser security
//!   headers and `X-RedeemedNet-Verified: blake3-merkle`.

use core::fmt;
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::Ipv6Addr;

use crate::site_fs::normalize_http_path;

/// Maximum aggregate bytes read for an HTTP/1.1 request head (request line + headers + `\r\n\r\n`).
pub const MAX_REQ_HEADER_BYTES: usize = 8192;
/// Maximum byte length of the HTTP request line (`METHOD SP TARGET SP VERSION`).
pub const MAX_REQ_LINE_BYTES: usize = 2048;
/// Maximum number of request headers accepted.
pub const MAX_REQ_HEADERS: usize = 32;
/// Maximum length of a single request header name.
pub const MAX_REQ_HEADER_NAME_BYTES: usize = 64;
/// Maximum length of a single request header value (accommodates long browser `Referer` URLs
/// while strictly bounded by `MAX_REQ_HEADER_BYTES`).
pub const MAX_REQ_HEADER_VALUE_BYTES: usize = 4096;
/// Maximum comma-separated entity-tags evaluated in `if_none_match_matches`.
pub const MAX_IF_NONE_MATCH_TAGS: usize = 16;

const FORBIDDEN_SMUGGLING_HEADERS: &[&str] =
    &["transfer-encoding", "te", "trailer", "expect", "upgrade"];

/// Permitted read-only HTTP methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
}

impl HttpMethod {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
        }
    }
}

/// Supported HTTP/1.x wire versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
}

/// Configuration controlling `read_http_request` host allowlisting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpIngressConfig {
    /// Lowercase allowlisted hostnames (without `:port`, e.g. `"example.rnet"`, `"127.0.0.1"`).
    allowed_hosts: BTreeSet<String>,
}

impl HttpIngressConfig {
    /// Construct a fail-closed host allowlist from an iterator of allowed hostnames.
    /// Rejects empty lists or malformed host entries.
    pub fn new<I, S>(hosts: I) -> Result<Self, HttpIngressError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed_hosts = BTreeSet::new();
        for h in hosts {
            let parsed = parse_host_header(h.as_ref())?;
            allowed_hosts.insert(parsed);
        }
        if allowed_hosts.is_empty() {
            return Err(HttpIngressError::BadRequest);
        }
        Ok(Self { allowed_hosts })
    }

    /// Returns `true` if `normalized_host` (lowercase, no port) is allowlisted.
    #[inline]
    pub fn allows_host(&self, normalized_host: &str) -> bool {
        self.allowed_hosts.contains(normalized_host)
    }

    /// Iterate configured lowercase allowed hostnames.
    pub fn allowed_hosts(&self) -> impl Iterator<Item = &str> {
        self.allowed_hosts.iter().map(String::as_str)
    }
}

/// Validated, smuggling-free HTTP/1.x read request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpRequest {
    pub method: HttpMethod,
    pub version: HttpVersion,
    pub host: String,
    pub raw_target: String,
    pub normalized_path: String,
    pub if_none_match: Option<String>,
}

/// Fail-closed ingress parsing and validation errors mapped directly to
/// uniform non-oracle HTTP status codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpIngressError {
    /// Connection closed cleanly before sending any request bytes.
    ConnectionClosed,
    /// Underlying socket/reader I/O error or timeout.
    IoError(String),
    /// Malformed syntax, smuggling header, bare CR/LF, invalid path, or missing `Host` (`400`).
    BadRequest,
    /// Valid method token other than `GET`/`HEAD` (`405`, with `Allow: GET, HEAD`).
    MethodNotAllowed,
    /// Request line or header block exceeded hard size caps (`413`).
    PayloadTooLarge,
    /// `Host` header was syntactically valid but not in the configured allowlist (`421`).
    MisdirectedRequest,
    /// Syntactically valid `HTTP/x.y` version other than `1.0`/`1.1` (`505`).
    VersionNotSupported,
}

impl HttpIngressError {
    /// Canonical HTTP status code for this ingress error.
    #[inline]
    pub const fn status_code(&self) -> u16 {
        match self {
            HttpIngressError::BadRequest => 400,
            HttpIngressError::MethodNotAllowed => 405,
            HttpIngressError::PayloadTooLarge => 413,
            HttpIngressError::MisdirectedRequest => 421,
            HttpIngressError::VersionNotSupported => 505,
            HttpIngressError::ConnectionClosed | HttpIngressError::IoError(_) => 400,
        }
    }

    /// Build a uniform, non-oracle HTTP error response for this error.
    pub fn to_http_response(&self, is_head: bool) -> HttpResponse {
        error_response(self.status_code(), is_head)
    }
}

impl fmt::Display for HttpIngressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpIngressError::ConnectionClosed => write!(f, "connection closed"),
            HttpIngressError::IoError(msg) => write!(f, "http ingress I/O error: {msg}"),
            HttpIngressError::BadRequest => write!(f, "bad request"),
            HttpIngressError::MethodNotAllowed => write!(f, "method not allowed"),
            HttpIngressError::PayloadTooLarge => write!(f, "payload too large"),
            HttpIngressError::MisdirectedRequest => write!(f, "misdirected request"),
            HttpIngressError::VersionNotSupported => write!(f, "http version not supported"),
        }
    }
}

impl std::error::Error for HttpIngressError {}

/// Default `Referrer-Policy` emitted on all responses.
pub const DEFAULT_REFERRER_POLICY: &str = "strict-origin-when-cross-origin";

/// Hardened HTTP/1.1 response ready for serialization via `write_http_response`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub etag: Option<String>,
    pub allow: Option<&'static str>,
    pub referrer_policy: String,
    /// Optional extra validated security headers (e.g., `Content-Security-Policy`,
    /// `Permissions-Policy`). Forbidden/duplicate response headers are rejected
    /// fail-closed by `write_http_response`.
    pub extra_headers: Vec<(String, String)>,
    pub verified_merkle: bool,
    pub is_head: bool,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Build a `200 OK` response for a BLAKE3 Merkle-verified static asset.
    pub fn verified_asset(
        content_type: &str,
        etag: String,
        body: Vec<u8>,
        is_head: bool,
    ) -> Self {
        Self::verified_with_status(200, content_type, etag, body, is_head)
    }

    /// Build a BLAKE3 Merkle-verified response with an explicit HTTP status code
    /// (e.g., `404` for a Merkle-verified custom `/404.html` page).
    pub fn verified_with_status(
        status: u16,
        content_type: &str,
        etag: String,
        body: Vec<u8>,
        is_head: bool,
    ) -> Self {
        Self {
            status,
            content_type: content_type.to_string(),
            etag: Some(etag),
            allow: None,
            referrer_policy: DEFAULT_REFERRER_POLICY.to_string(),
            extra_headers: Vec::new(),
            verified_merkle: true,
            is_head,
            body,
        }
    }

    /// Build a `304 Not Modified` response for an `If-None-Match` hit on a
    /// BLAKE3 Merkle-verified static asset.
    pub fn not_modified(etag: String) -> Self {
        Self {
            status: 304,
            content_type: "text/plain; charset=utf-8".to_string(),
            etag: Some(etag),
            allow: None,
            referrer_policy: DEFAULT_REFERRER_POLICY.to_string(),
            extra_headers: Vec::new(),
            verified_merkle: true,
            is_head: true,
            body: Vec::new(),
        }
    }

    /// Attach an additional validated security header (e.g., `Content-Security-Policy`
    /// or `Permissions-Policy`).
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    /// Override `Referrer-Policy` (e.g. `"no-referrer"`).
    pub fn with_referrer_policy(mut self, policy: impl Into<String>) -> Self {
        self.referrer_policy = policy.into();
        self
    }
}

/// Bounded RFC 9110 §13.1.2 weak entity-tag matcher for `If-None-Match` on
/// `GET`/`HEAD`, supporting `"<hex>"`, weak `W/"<hex>"`, comma-separated lists
/// (capped at `MAX_IF_NONE_MATCH_TAGS = 16`), and `*`, using constant-time
/// `rnet_asm::ct_eq_slice` tag comparisons.
pub fn if_none_match_matches(inm: &str, etag: &str) -> bool {
    let Some(target) = strip_weak_and_validate_quoted_etag(etag.trim()) else {
        return false;
    };
    let trimmed = inm.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "*" {
        return true;
    }
    let mut count = 0usize;
    let mut matched = false;
    for raw_item in trimmed.split(',') {
        count += 1;
        if count > MAX_IF_NONE_MATCH_TAGS {
            return false;
        }
        let item = raw_item.trim();
        if let Some(cand) = strip_weak_and_validate_quoted_etag(item) {
            if rnet_asm::ct_eq_slice(cand.as_bytes(), target.as_bytes()) {
                matched = true;
            }
        }
    }
    matched
}

fn strip_weak_and_validate_quoted_etag(raw: &str) -> Option<&str> {
    let unweak = raw.strip_prefix("W/").unwrap_or(raw);
    let b = unweak.as_bytes();
    if b.len() < 2 || b[0] != b'"' || b[b.len() - 1] != b'"' {
        return None;
    }
    // Reject embedded quotes or non-printable ASCII inside the entity-tag.
    if !b[1..b.len() - 1]
        .iter()
        .all(|&c| (0x21..=0x7E).contains(&c) && c != b'"')
    {
        return None;
    }
    Some(unweak)
}

/// Build a uniform, non-oracle generic error response with ZERO internal
/// metadata, paths, IPs, NodeIds, or `Server:` header.
pub fn error_response(status: u16, is_head: bool) -> HttpResponse {
    let (canonical_status, body_str, allow) = match status {
        400 => (400, "400 Bad Request\n", None),
        404 => (404, "404 Not Found\n", None),
        405 => (405, "405 Method Not Allowed\n", Some("GET, HEAD")),
        413 => (413, "413 Payload Too Large\n", None),
        421 => (421, "421 Misdirected Request\n", None),
        502 => (502, "502 Bad Gateway\n", None),
        503 => (503, "503 Service Unavailable\n", None),
        505 => (505, "505 HTTP Version Not Supported\n", None),
        _ => (500, "500 Internal Server Error\n", None),
    };
    HttpResponse {
        status: canonical_status,
        content_type: "text/plain; charset=utf-8".to_string(),
        etag: None,
        allow,
        referrer_policy: DEFAULT_REFERRER_POLICY.to_string(),
        extra_headers: Vec::new(),
        verified_merkle: false,
        is_head,
        body: body_str.as_bytes().to_vec(),
    }
}

/// Read, parse, and strictly validate a single HTTP/1.x request head from
/// `reader` under `config`.
///
/// Reads at most `MAX_REQ_HEADER_BYTES` (stopping immediately at `\r\n\r\n`
/// without blocking for EOF). Callers using a raw `TcpStream` should wrap it
/// in `BufReader::with_capacity(MAX_REQ_HEADER_BYTES, stream)` and set a
/// bounded read timeout to defeat Slowloris attacks.
pub fn read_http_request(
    reader: &mut impl Read,
    config: &HttpIngressConfig,
) -> Result<ParsedHttpRequest, HttpIngressError> {
    let raw = read_header_block_bounded(reader)?;
    parse_http_request_bytes(&raw, config)
}

/// Parse and strictly validate a complete raw HTTP/1.x header block ending in
/// `\r\n\r\n`.
pub fn parse_http_request_bytes(
    raw: &[u8],
    config: &HttpIngressConfig,
) -> Result<ParsedHttpRequest, HttpIngressError> {
    if raw.is_empty() {
        return Err(HttpIngressError::ConnectionClosed);
    }
    if raw.len() > MAX_REQ_HEADER_BYTES {
        return Err(HttpIngressError::PayloadTooLarge);
    }
    if !raw.ends_with(b"\r\n\r\n") {
        return Err(HttpIngressError::BadRequest);
    }

    // Reject bare CR or bare LF anywhere in the entire request head (RFC 9112 §2.2).
    validate_strict_crlf(raw)?;

    // Ensure valid ASCII/UTF-8 text; we check per-line byte ranges strictly below.
    let head = core::str::from_utf8(&raw[..raw.len() - 4]).map_err(|_| HttpIngressError::BadRequest)?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or(HttpIngressError::BadRequest)?;
    if req_line.is_empty() {
        return Err(HttpIngressError::BadRequest);
    }
    if req_line.len() > MAX_REQ_LINE_BYTES {
        return Err(HttpIngressError::PayloadTooLarge);
    }
    // Request line must contain strictly printable ASCII (0x20..=0x7E).
    if !req_line.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(HttpIngressError::BadRequest);
    }

    // Split on single SP: MUST yield exact 3 non-empty fields (zero extra/leading/trailing SP).
    let mut parts = req_line.split(' ');
    let method_raw = parts.next().ok_or(HttpIngressError::BadRequest)?;
    let target_raw = parts.next().ok_or(HttpIngressError::BadRequest)?;
    let version_raw = parts.next().ok_or(HttpIngressError::BadRequest)?;
    if parts.next().is_some()
        || method_raw.is_empty()
        || target_raw.is_empty()
        || version_raw.is_empty()
    {
        return Err(HttpIngressError::BadRequest);
    }

    // 1. Validate HTTP version syntax first.
    let version = parse_http_version(version_raw)?;

    // 2. Parse & validate ALL headers fail-closed before checking method/path
    //    so smuggling probes on disallowed methods are always rejected as 400.
    let mut header_count: usize = 0;
    let mut host_value: Option<String> = None;
    let mut saw_content_length = false;
    let mut saw_if_none_match = false;
    let mut if_none_match: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            return Err(HttpIngressError::BadRequest);
        }
        header_count += 1;
        if header_count > MAX_REQ_HEADERS {
            return Err(HttpIngressError::BadRequest);
        }
        // Reject obs-fold (line starting with SP or HTAB).
        let first_byte = line.as_bytes()[0];
        if first_byte == b' ' || first_byte == b'\t' {
            return Err(HttpIngressError::BadRequest);
        }

        let (raw_name, raw_val) = line.split_once(':').ok_or(HttpIngressError::BadRequest)?;
        // Reject empty name, oversized name, whitespace before ':', or non-tchar bytes.
        if raw_name.is_empty()
            || raw_name.len() > MAX_REQ_HEADER_NAME_BYTES
            || !raw_name.bytes().all(is_http_tchar)
        {
            return Err(HttpIngressError::BadRequest);
        }

        // Validate EVERY byte of raw header value: strictly HTAB (0x09) or printable ASCII (0x20..=0x7E).
        if !raw_val
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            return Err(HttpIngressError::BadRequest);
        }
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        if val.len() > MAX_REQ_HEADER_VALUE_BYTES {
            return Err(HttpIngressError::PayloadTooLarge);
        }

        let lower_name = raw_name.to_ascii_lowercase();
        if FORBIDDEN_SMUGGLING_HEADERS.contains(&lower_name.as_str()) {
            return Err(HttpIngressError::BadRequest);
        }

        if lower_name == "content-length" {
            // Reject duplicate Content-Length and ANY value other than canonical "0".
            if saw_content_length || val != "0" {
                return Err(HttpIngressError::BadRequest);
            }
            saw_content_length = true;
            continue;
        }

        if lower_name == "host" {
            if host_value.is_some() {
                return Err(HttpIngressError::BadRequest);
            }
            let parsed_host = parse_host_header(val)?;
            host_value = Some(parsed_host);
            continue;
        }

        if lower_name == "if-none-match" {
            if saw_if_none_match {
                return Err(HttpIngressError::BadRequest);
            }
            saw_if_none_match = true;
            if !val.is_empty() {
                if_none_match = Some(val.to_string());
            }
        }
    }

    // 3. Require valid Host on BOTH HTTP/1.1 and HTTP/1.0 (blocks HTTP/1.0 host-bypass)
    //    and enforce strict case-insensitive host allowlist (421 Misdirected Request).
    let host = host_value.ok_or(HttpIngressError::BadRequest)?;
    if !config.allows_host(&host) {
        return Err(HttpIngressError::MisdirectedRequest);
    }

    // 4. Validate method token syntax (uppercase ASCII) and restrict strictly to GET/HEAD.
    if method_raw.len() > 16 || !method_raw.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(HttpIngressError::BadRequest);
    }
    let method = match method_raw {
        "GET" => HttpMethod::Get,
        "HEAD" => HttpMethod::Head,
        _ => return Err(HttpIngressError::MethodNotAllowed),
    };

    // 5. Require origin-form target ('/...') and strictly normalize via `site_fs`.
    let normalized_path =
        normalize_http_path(target_raw).map_err(|_| HttpIngressError::BadRequest)?;

    Ok(ParsedHttpRequest {
        method,
        version,
        host,
        raw_target: target_raw.to_string(),
        normalized_path,
        if_none_match,
    })
}

/// Serialize a hardened HTTP/1.1 response directly to `writer`, omitting the
/// body on `HEAD` or `304`, and rejecting any control/CRLF bytes in header
/// values before writing.
pub fn write_http_response(writer: &mut impl Write, resp: &HttpResponse) -> io::Result<()> {
    let reason = reason_phrase(resp.status);
    if !is_safe_response_header_value(&resp.content_type) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe response content-type",
        ));
    }
    if !is_safe_response_header_value(&resp.referrer_policy) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe response referrer-policy",
        ));
    }
    if let Some(ref etag) = resp.etag {
        if !is_safe_response_header_value(etag) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe response etag",
            ));
        }
    }
    if resp.extra_headers.len() > MAX_REQ_HEADERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many extra response headers",
        ));
    }
    let mut seen_extra = BTreeSet::new();
    for (k, v) in &resp.extra_headers {
        if k.is_empty()
            || k.len() > MAX_REQ_HEADER_NAME_BYTES
            || !k.bytes().all(is_http_tchar)
            || !is_safe_response_header_value(v)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe extra response header",
            ));
        }
        let lower = k.to_ascii_lowercase();
        if !seen_extra.insert(lower.clone())
            || matches!(
                lower.as_str(),
                "server"
                    | "connection"
                    | "content-length"
                    | "content-type"
                    | "transfer-encoding"
                    | "trailer"
                    | "set-cookie"
                    | "etag"
                    | "allow"
                    | "x-content-type-options"
                    | "referrer-policy"
                    | "x-frame-options"
                    | "x-redeemednet-verified"
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "forbidden or duplicate extra response header",
            ));
        }
    }

    let mut head = String::with_capacity(384);
    head.push_str("HTTP/1.1 ");
    head.push_str(&resp.status.to_string());
    head.push(' ');
    head.push_str(reason);
    head.push_str("\r\nConnection: close\r\n");
    if resp.status != 304 {
        head.push_str("Content-Type: ");
        head.push_str(&resp.content_type);
        head.push_str("\r\nContent-Length: ");
        head.push_str(&resp.body.len().to_string());
        head.push_str("\r\n");
    }
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("X-Frame-Options: DENY\r\n");
    head.push_str("Referrer-Policy: ");
    head.push_str(&resp.referrer_policy);
    head.push_str("\r\n");
    if resp.verified_merkle {
        head.push_str("X-RedeemedNet-Verified: blake3-merkle\r\n");
    }
    if let Some(ref etag) = resp.etag {
        head.push_str("ETag: ");
        head.push_str(etag);
        head.push_str("\r\n");
    }
    if let Some(allow) = resp.allow {
        head.push_str("Allow: ");
        head.push_str(allow);
        head.push_str("\r\n");
    }
    for (k, v) in &resp.extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes())?;
    if !resp.is_head && resp.status != 304 && !resp.body.is_empty() {
        writer.write_all(&resp.body)?;
    }
    writer.flush()
}

/// Convenience helper writing a uniform non-oracle HTTP error response.
pub fn write_error_response(
    writer: &mut impl Write,
    status: u16,
    is_head: bool,
) -> io::Result<()> {
    let resp = error_response(status, is_head);
    write_http_response(writer, &resp)
}

fn read_header_block_bounded(reader: &mut impl Read) -> Result<Vec<u8>, HttpIngressError> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let mut saw_first_line = false;

    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(HttpIngressError::ConnectionClosed);
                }
                return Err(HttpIngressError::BadRequest);
            }
            Ok(_) => {
                let b = byte[0];
                // Fail-fast on byte 1 for binary/TLS-on-plaintext/NUL/C0/C1/non-ASCII floods.
                if !matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E) {
                    return Err(HttpIngressError::BadRequest);
                }
                // Fail-fast on bare CR (previous byte was '\r' and current byte is not '\n').
                if buf.last() == Some(&b'\r') && b != b'\n' {
                    return Err(HttpIngressError::BadRequest);
                }
                // Fail-fast on bare LF (current byte is '\n' without preceding '\r').
                if b == b'\n' && buf.last() != Some(&b'\r') {
                    return Err(HttpIngressError::BadRequest);
                }
                if buf.len() >= MAX_REQ_HEADER_BYTES {
                    return Err(HttpIngressError::PayloadTooLarge);
                }
                buf.push(b);

                // Fail-fast on oversized request line before reading full 8 KiB header cap.
                if !saw_first_line {
                    if buf.len() >= 2 && &buf[buf.len() - 2..] == b"\r\n" {
                        if buf.len() - 2 > MAX_REQ_LINE_BYTES {
                            return Err(HttpIngressError::PayloadTooLarge);
                        }
                        saw_first_line = true;
                    } else if buf.len() > MAX_REQ_LINE_BYTES + 1
                        || (buf.len() == MAX_REQ_LINE_BYTES + 1 && b != b'\r')
                    {
                        return Err(HttpIngressError::PayloadTooLarge);
                    }
                }

                if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
                    return Ok(buf);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HttpIngressError::IoError(e.to_string())),
        }
    }
}

fn validate_strict_crlf(raw: &[u8]) -> Result<(), HttpIngressError> {
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'\r' => {
                if i + 1 >= raw.len() || raw[i + 1] != b'\n' {
                    return Err(HttpIngressError::BadRequest);
                }
                i += 2;
            }
            b'\n' => return Err(HttpIngressError::BadRequest),
            _ => i += 1,
        }
    }
    Ok(())
}

fn parse_http_version(version: &str) -> Result<HttpVersion, HttpIngressError> {
    match version {
        "HTTP/1.1" => Ok(HttpVersion::Http11),
        "HTTP/1.0" => Ok(HttpVersion::Http10),
        other => {
            if let Some(rest) = other.strip_prefix("HTTP/") {
                let b = rest.as_bytes();
                if b.len() == 3 && b[0].is_ascii_digit() && b[1] == b'.' && b[2].is_ascii_digit() {
                    return Err(HttpIngressError::VersionNotSupported);
                }
            }
            Err(HttpIngressError::BadRequest)
        }
    }
}

/// Parse and validate a `Host` header value (`hostname` or `hostname:port`, or
/// bracketed IPv6 `[addr]` / `[addr]:port`), returning the normalized lowercase
/// host without `:port`.
fn parse_host_header(val: &str) -> Result<String, HttpIngressError> {
    if val.is_empty() || val.len() > 255 {
        return Err(HttpIngressError::BadRequest);
    }
    if !val.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(HttpIngressError::BadRequest);
    }

    let (normalized_host, port_opt) = if val.starts_with('[') {
        let close = val.find(']').ok_or(HttpIngressError::BadRequest)?;
        let inner = &val[1..close];
        let ipv6: Ipv6Addr = inner.parse().map_err(|_| HttpIngressError::BadRequest)?;
        let rest = &val[close + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(':') {
            Some(p)
        } else {
            return Err(HttpIngressError::BadRequest);
        };
        (format!("[{ipv6}]"), port)
    } else {
        // Reject multiple colons (unbracketed IPv6 or smuggling).
        let (h, port) = match val.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return Err(HttpIngressError::BadRequest);
                }
                (h, Some(p))
            }
            None => (val, None),
        };
        // Reject empty host, trailing FQDN dot, leading dot, or malformed DNS labels.
        if h.is_empty() || h.starts_with('.') || h.ends_with('.') {
            return Err(HttpIngressError::BadRequest);
        }
        for label in h.split('.') {
            let lb = label.as_bytes();
            if lb.is_empty()
                || lb.len() > 63
                || lb[0] == b'-'
                || lb[lb.len() - 1] == b'-'
                || !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            {
                return Err(HttpIngressError::BadRequest);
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
            return Err(HttpIngressError::BadRequest);
        }
        let parsed: u16 = p.parse().map_err(|_| HttpIngressError::BadRequest)?;
        if parsed == 0 {
            return Err(HttpIngressError::BadRequest);
        }
    }

    Ok(normalized_host)
}

/// RFC 9110 `tchar` token predicate for strict HTTP header names.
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
        304 => "Not Modified",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Internal Server Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_config() -> HttpIngressConfig {
        HttpIngressConfig::new(["site.example", "www.site.example", "127.0.0.1", "[::1]"]).unwrap()
    }

    struct CountingReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> CountingReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, pos: 0 }
        }
    }

    impl<'a> Read for CountingReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn accepts_valid_get_and_head_http11_and_http10() {
        let cfg = test_config();

        // Long browser Referer (> 1024B, <= 4096B) succeeds cleanly (FINDING-W4-4).
        let long_ref = format!("https://search.example/?q={}", "a".repeat(2000));
        let raw_get = format!(
            "GET /about/?ref=nav HTTP/1.1\r\nHost: SITE.EXAMPLE:19080\r\nReferer: {long_ref}\r\nContent-Length: 0\r\nIf-None-Match: \"abcd\"\r\n\r\n"
        );
        let req = read_http_request(&mut Cursor::new(raw_get.as_bytes()), &cfg).unwrap();
        assert_eq!(req.method, HttpMethod::Get);
        assert_eq!(req.version, HttpVersion::Http11);
        assert_eq!(req.host, "site.example");
        assert_eq!(req.normalized_path, "/about/index.html");
        assert_eq!(req.if_none_match.as_deref(), Some("\"abcd\""));

        // Canonical IPv6 bracketed host normalization ([0:0:0:0:0:0:0:1]:19080 -> [::1]).
        let raw_v6 = b"HEAD / HTTP/1.0\r\nHost: [0:0:0:0:0:0:0:1]:19080\r\n\r\n";
        let req2 = read_http_request(&mut Cursor::new(&raw_v6[..]), &cfg).unwrap();
        assert_eq!(req2.method, HttpMethod::Head);
        assert_eq!(req2.version, HttpVersion::Http10);
        assert_eq!(req2.host, "[::1]");
        assert_eq!(req2.normalized_path, "/index.html");
    }

    #[test]
    fn rejects_disallowed_methods_wrong_host_and_bad_versions() {
        let cfg = test_config();

        for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT"] {
            let raw = format!("{method} / HTTP/1.1\r\nHost: site.example\r\n\r\n");
            assert_eq!(
                read_http_request(&mut Cursor::new(raw.as_bytes()), &cfg),
                Err(HttpIngressError::MethodNotAllowed),
                "method {method} should return 405"
            );
        }

        // Wrong host -> 421 Misdirected Request
        let bad_host = b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n";
        assert_eq!(
            read_http_request(&mut Cursor::new(&bad_host[..]), &cfg),
            Err(HttpIngressError::MisdirectedRequest)
        );

        // Missing Host on BOTH HTTP/1.1 and HTTP/1.0 -> 400 Bad Request (no HTTP/1.0 bypass!)
        assert_eq!(
            read_http_request(&mut Cursor::new(&b"GET / HTTP/1.1\r\n\r\n"[..]), &cfg),
            Err(HttpIngressError::BadRequest)
        );
        assert_eq!(
            read_http_request(&mut Cursor::new(&b"GET / HTTP/1.0\r\n\r\n"[..]), &cfg),
            Err(HttpIngressError::BadRequest)
        );

        // Unsupported HTTP version -> 505; bogus version -> 400
        assert_eq!(
            read_http_request(
                &mut Cursor::new(&b"GET / HTTP/2.0\r\nHost: site.example\r\n\r\n"[..]),
                &cfg
            ),
            Err(HttpIngressError::VersionNotSupported)
        );
        assert_eq!(
            read_http_request(
                &mut Cursor::new(&b"GET / BOGUS\r\nHost: site.example\r\n\r\n"[..]),
                &cfg
            ),
            Err(HttpIngressError::BadRequest)
        );
    }

    #[test]
    fn rejects_all_http11_smuggling_and_dos_vectors() {
        let cfg = test_config();

        let smuggling_cases: &[&[u8]] = &[
            // Transfer-Encoding / TE / Trailer / Expect / Upgrade
            b"GET / HTTP/1.1\r\nHost: site.example\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nTE: trailers\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nTE: chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nTrailer: Expires\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nExpect: 100-continue\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nUpgrade: websocket\r\n\r\n",
            // Content-Length smuggling (+0, 00, -0, non-zero, duplicate)
            b"GET / HTTP/1.1\r\nHost: site.example\r\nContent-Length: +0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nContent-Length: 00\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nContent-Length: -0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nContent-Length: 5\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            // Duplicate Host & Host spoofing / bad IPv6 / trailing dot / bad DNS labels
            b"GET / HTTP/1.1\r\nHost: site.example\r\nHost: site.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: evil.example@site.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example:0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example:+80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::::]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [deadbeef]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example.\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.-b.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a-.b.example\r\n\r\n",
            // Duplicate If-None-Match (FINDING-W4-4)
            b"GET / HTTP/1.1\r\nHost: site.example\r\nIf-None-Match: \"aa\"\r\nIf-None-Match: \"bb\"\r\n\r\n",
            // Bare LF / bare CR / obs-fold / whitespace before ':'
            b"GET / HTTP/1.1\nHost: site.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\rX-Evil: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\n folded-val\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : site.example\r\n\r\n",
            // Control bytes & C1/non-ASCII in header value
            b"GET / HTTP/1.1\r\nHost: site.example\r\nX-A: bad\x00val\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: site.example\r\nX-A: bad\x7fval\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: site.example\r\nX-A: bad\u{0085}nel\r\n\r\n".as_bytes(),
            // Extra space / absolute-form / traversal
            b"GET  / HTTP/1.1\r\nHost: site.example\r\n\r\n",
            b"GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n",
            b"GET /../etc/passwd HTTP/1.1\r\nHost: site.example\r\n\r\n",
            b"GET /.git/config HTTP/1.1\r\nHost: site.example\r\n\r\n",
            // Smuggling on POST still returns 400 (not 405!)
            b"POST / HTTP/1.1\r\nHost: site.example\r\nTransfer-Encoding: chunked\r\n\r\n",
        ];

        for case in smuggling_cases {
            assert_eq!(
                read_http_request(&mut Cursor::new(*case), &cfg),
                Err(HttpIngressError::BadRequest),
                "smuggling case was not rejected as 400: {:?}",
                String::from_utf8_lossy(case)
            );
        }

        // 64-byte DNS label in Host rejected as 400.
        let long_label = format!(
            "GET / HTTP/1.1\r\nHost: {}.example\r\n\r\n",
            "a".repeat(64)
        );
        assert_eq!(
            read_http_request(&mut Cursor::new(long_label.as_bytes()), &cfg),
            Err(HttpIngressError::BadRequest)
        );

        // Header count > MAX_REQ_HEADERS -> 400
        let mut many_hdrs = String::from("GET / HTTP/1.1\r\nHost: site.example\r\n");
        for i in 0..MAX_REQ_HEADERS {
            many_hdrs.push_str(&format!("X-H-{i}: v\r\n"));
        }
        many_hdrs.push_str("\r\n");
        assert_eq!(
            read_http_request(&mut Cursor::new(many_hdrs.as_bytes()), &cfg),
            Err(HttpIngressError::BadRequest)
        );

        // FINDING-W4-5: Streaming fail-fast checks (TLS binary byte 1, bare CR, oversized req line)
        let tls_client_hello = [0x16u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00];
        let mut r_tls = CountingReader::new(&tls_client_hello);
        assert_eq!(
            read_http_request(&mut r_tls, &cfg),
            Err(HttpIngressError::BadRequest)
        );
        assert_eq!(r_tls.pos, 1, "TLS/binary flood must fail on byte 1");

        let bare_cr_stream = b"GET / HTTP/1.1\rX-Smuggle: 1\r\nHost: site.example\r\n\r\n";
        let mut r_cr = CountingReader::new(bare_cr_stream);
        assert_eq!(
            read_http_request(&mut r_cr, &cfg),
            Err(HttpIngressError::BadRequest)
        );
        assert_eq!(r_cr.pos, 16, "bare CR must fail immediately on following byte");

        let huge_req_line = vec![b'A'; MAX_REQ_HEADER_BYTES + 16];
        let mut r_line = CountingReader::new(&huge_req_line);
        assert_eq!(
            read_http_request(&mut r_line, &cfg),
            Err(HttpIngressError::PayloadTooLarge)
        );
        assert!(
            r_line.pos <= MAX_REQ_LINE_BYTES + 2,
            "oversized request line must fail before reading full 8 KiB (read {})",
            r_line.pos
        );
    }

    #[test]
    fn if_none_match_and_verified_404_response() {
        let tag = "\"0123456789abcdef\"";
        assert!(if_none_match_matches("\"0123456789abcdef\"", tag));
        assert!(if_none_match_matches("W/\"0123456789abcdef\"", tag));
        assert!(if_none_match_matches("\"aaaa\", W/\"0123456789abcdef\", \"bbbb\"", tag));
        assert!(if_none_match_matches("*", tag));
        assert!(!if_none_match_matches("\"0123456789abcdee\"", tag));
        assert!(!if_none_match_matches("", tag));
        assert!(!if_none_match_matches("\"0123456789abcdef\"", "unquoted"));
        // Exceeding MAX_IF_NONE_MATCH_TAGS (16) fails closed!
        let mut too_many = String::new();
        for i in 0..17 {
            if i > 0 {
                too_many.push_str(", ");
            }
            too_many.push_str(&format!("\"t{i}\""));
        }
        assert!(!if_none_match_matches(&too_many, "\"t0\""));

        // Verified custom 404.html helper sets status 404 + X-RedeemedNet-Verified + ETag.
        let mut wire = Vec::new();
        let resp404 = HttpResponse::verified_with_status(
            404,
            "text/html; charset=utf-8",
            tag.to_string(),
            b"<h1>Not Found</h1>".to_vec(),
            false,
        );
        write_http_response(&mut wire, &resp404).unwrap();
        let s = String::from_utf8(wire).unwrap();
        assert!(s.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(s.contains("X-RedeemedNet-Verified: blake3-merkle\r\n"));
        assert!(s.contains("ETag: \"0123456789abcdef\"\r\n"));
        assert!(s.ends_with("\r\n\r\n<h1>Not Found</h1>"));
    }

    #[test]
    fn response_serializer_hardened_headers_head_omission_and_non_oracle_errors() {
        let mut wire = Vec::new();
        let ok_resp = HttpResponse::verified_asset(
            "text/html; charset=utf-8",
            "\"deadbeef\"".to_string(),
            b"<p>ok</p>".to_vec(),
            false,
        )
        .with_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        )
        .with_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), interest-cohort=()",
        );
        write_http_response(&mut wire, &ok_resp).unwrap();
        let s = String::from_utf8(wire).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.contains("Connection: close\r\n"));
        assert!(s.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(s.contains("Content-Length: 9\r\n"));
        assert!(s.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(s.contains("X-Frame-Options: DENY\r\n"));
        assert!(s.contains("Referrer-Policy: strict-origin-when-cross-origin\r\n"));
        assert!(s.contains("X-RedeemedNet-Verified: blake3-merkle\r\n"));
        assert!(s.contains("ETag: \"deadbeef\"\r\n"));
        assert!(s.contains("Content-Security-Policy: default-src 'none'"));
        assert!(s.contains("Permissions-Policy: camera=()"));
        assert!(!s.to_ascii_lowercase().contains("server:"));
        assert!(s.ends_with("\r\n\r\n<p>ok</p>"));

        // Reject Server header injection & CRLF response splitting in extra_headers!
        let mut sink = Vec::new();
        let bad_server = HttpResponse::verified_asset(
            "text/plain",
            "\"aa\"".to_string(),
            Vec::new(),
            true,
        )
        .with_header("Server", "leak");
        assert!(write_http_response(&mut sink, &bad_server).is_err());
        let bad_crlf = HttpResponse::verified_asset(
            "text/plain",
            "\"aa\"".to_string(),
            Vec::new(),
            true,
        )
        .with_header("X-Test", "ok\r\nSet-Cookie: evil=1");
        assert!(write_http_response(&mut sink, &bad_crlf).is_err());

        // HEAD response keeps Content-Length: 9 but omits body bytes!
        let mut head_wire = Vec::new();
        let head_resp = HttpResponse::verified_asset(
            "text/html; charset=utf-8",
            "\"deadbeef\"".to_string(),
            b"<p>ok</p>".to_vec(),
            true,
        );
        write_http_response(&mut head_wire, &head_resp).unwrap();
        let hs = String::from_utf8(head_wire).unwrap();
        assert!(hs.contains("Content-Length: 9\r\n"));
        assert!(hs.ends_with("\r\n\r\n"));

        // 405 response includes Allow: GET, HEAD and generic body without Server header.
        let mut err405 = Vec::new();
        write_error_response(&mut err405, 405, false).unwrap();
        let e405 = String::from_utf8(err405).unwrap();
        assert!(e405.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(e405.contains("Allow: GET, HEAD\r\n"));
        assert!(!e405.to_ascii_lowercase().contains("server:"));
        assert!(e405.ends_with("\r\n\r\n405 Method Not Allowed\n"));
    }
}
