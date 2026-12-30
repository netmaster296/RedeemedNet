//! Strict validation for methods, canonical resource paths, path prefixes,
//! and binary headers — eliminating control-byte smuggling, path traversal,
//! and prefix-boundary authorization bypasses (`SEC-APP-01`, `SEC-APP-04`).

use std::collections::BTreeSet;

use crate::error::AppError;

/// Maximum length of a method string on the wire.
pub const MAX_METHOD_LEN: usize = 16;
/// Maximum length of a canonical resource path or path prefix.
pub const MAX_RESOURCE_LEN: usize = 1024;
/// Maximum number of headers permitted in a single request or response.
pub const MAX_HEADERS: usize = 32;
/// Maximum length of a single header name.
pub const MAX_HEADER_NAME_LEN: usize = 64;
/// Maximum length of a single header value.
pub const MAX_HEADER_VALUE_LEN: usize = 1024;
/// Maximum aggregate bytes across all header names and values combined.
pub const MAX_HEADER_BYTES: usize = 8 * 1024;

/// Returns `true` if `s` contains any ASCII control byte (`0x00..=0x1F` or
/// `0x7F`), including `\r`, `\n`, and `\0`.
#[inline]
pub fn contains_control_bytes(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Validate a method name: non-empty, `<= MAX_METHOD_LEN`, strictly ASCII
/// uppercase letters `[A-Z]` (zero control bytes, zero whitespace).
pub fn validate_method(method: &str) -> Result<(), AppError> {
    let b = method.as_bytes();
    if b.is_empty() || b.len() > MAX_METHOD_LEN {
        return Err(AppError::MalformedFrame);
    }
    if !b.iter().all(|c| c.is_ascii_uppercase()) {
        return Err(AppError::MalformedFrame);
    }
    Ok(())
}

/// Validate a canonical resource path or capability path prefix.
///
/// Enforces:
/// - Non-empty, `<= MAX_RESOURCE_LEN`, begins with `'/'`.
/// - Zero ASCII control bytes (`\r`, `\n`, `\0`, `< 0x20`, `0x7F`), zero
///   whitespace, zero backslashes `'\\'`, zero `'?'` or `'#'`.
/// - Zero double slashes `"//"`, zero `"."` or `".."` dot-segments.
/// - Zero percent-encoded path separators or dot-segments (`%2e`, `%2f`,
///   `%5c`, `%00`, `%0d`, `%0a`).
pub fn validate_resource_path(path: &str) -> Result<(), AppError> {
    let b = path.as_bytes();
    if b.is_empty() || b.len() > MAX_RESOURCE_LEN || b[0] != b'/' {
        return Err(AppError::MalformedFrame);
    }
    for &c in b {
        if c <= 0x20 || c == 0x7F || matches!(c, b'\\' | b'?' | b'#') {
            return Err(AppError::MalformedFrame);
        }
    }
    // Reject percent-encoded traversal or control smuggling (case-insensitive).
    if has_forbidden_percent_escape(b) {
        return Err(AppError::MalformedFrame);
    }
    if path == "/" {
        return Ok(());
    }
    // Allow at most a single trailing '/' (useful for directory prefixes),
    // never empty internal segments ("//"), and never "." or ".." segments.
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    if trimmed.is_empty() {
        return Err(AppError::MalformedFrame);
    }
    // Skip leading '/'
    for seg in trimmed[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(AppError::MalformedFrame);
        }
    }
    Ok(())
}

/// Returns `true` if `candidate` is strictly contained within `prefix` on a
/// canonical path-segment boundary.
///
/// Examples:
/// - `is_path_within_prefix("/a/b", "/a")` -> `true`
/// - `is_path_within_prefix("/a", "/a")` -> `true`
/// - `is_path_within_prefix("/a_evil", "/a")` -> `false` (segment boundary!)
/// - `is_path_within_prefix("/a/b", "/a/")` -> `true`
/// - `is_path_within_prefix("/a", "/a/")` -> `false` (cannot widen trailing slash!)
/// - `is_path_within_prefix("/anything", "/")` -> `true`
pub fn is_path_within_prefix(candidate: &str, prefix: &str) -> bool {
    if validate_resource_path(candidate).is_err() || validate_resource_path(prefix).is_err() {
        return false;
    }
    if prefix == "/" {
        return true;
    }
    if prefix.ends_with('/') {
        candidate.starts_with(prefix)
    } else if candidate == prefix {
        true
    } else {
        candidate.starts_with(prefix)
            && candidate.as_bytes().get(prefix.len()).copied() == Some(b'/')
    }
}

/// Validate a header name: non-empty, `<= MAX_HEADER_NAME_LEN`, strictly
/// lowercase ASCII `[a-z0-9_-]`.
pub fn validate_header_name(name: &str) -> Result<(), AppError> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > MAX_HEADER_NAME_LEN {
        return Err(AppError::MalformedFrame);
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
    {
        return Err(AppError::MalformedFrame);
    }
    Ok(())
}

/// Validate a header value: `<= MAX_HEADER_VALUE_LEN`, zero ASCII control bytes
/// (`\r`, `\n`, `\0`, `< 0x20`, `0x7F`).
pub fn validate_header_value(value: &str) -> Result<(), AppError> {
    if value.len() > MAX_HEADER_VALUE_LEN {
        return Err(AppError::LimitExceeded);
    }
    if contains_control_bytes(value) {
        return Err(AppError::MalformedFrame);
    }
    Ok(())
}

/// Validate a full header list against `MAX_HEADERS`, `MAX_HEADER_BYTES`,
/// control-byte bans, and duplicate header key rejection.
pub fn validate_headers(headers: &[(String, String)]) -> Result<(), AppError> {
    if headers.len() > MAX_HEADERS {
        return Err(AppError::LimitExceeded);
    }
    let mut total_bytes: usize = 0;
    let mut seen = BTreeSet::new();
    for (k, v) in headers {
        validate_header_name(k)?;
        validate_header_value(v)?;
        total_bytes = total_bytes
            .checked_add(k.len())
            .and_then(|n| n.checked_add(v.len()))
            .ok_or(AppError::LimitExceeded)?;
        if total_bytes > MAX_HEADER_BYTES {
            return Err(AppError::LimitExceeded);
        }
        if !seen.insert(k.as_str()) {
            return Err(AppError::MalformedFrame);
        }
    }
    Ok(())
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Detects percent-encoded control bytes (`< 0x20`, `0x7F`), `.` (`0x2E`),
/// `/` (`0x2F`), or `\` (`0x5C`), as well as truncated/invalid `%` escapes.
fn has_forbidden_percent_escape(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return true;
            }
            let (Some(hi), Some(lo)) = (
                decode_hex_nibble(bytes[i + 1]),
                decode_hex_nibble(bytes[i + 2]),
            ) else {
                return true;
            };
            let decoded = (hi << 4) | lo;
            if decoded < 0x20
                || decoded >= 0x7F
                || matches!(decoded, b'.' | b'/' | b'\\' | b'%' | b'?' | b'#')
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}
