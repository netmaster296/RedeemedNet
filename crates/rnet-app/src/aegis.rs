//! Strict bidirectional bridge adapter between `RedeemedAegis` tunnel/HTTP
//! representations and RedeemedNet `AppRequest` / `AppResponse` (`SEC-APP-04`,
//! `SEC-ALL-03`).
//!
//! Enforces:
//! - Zero control-byte smuggling (`\r`, `\n`, `\0`, `< 0x20`, `0x7F`) across
//!   methods, paths, header names, and header values.
//! - Zero HTTP request-smuggling hop-by-hop headers (`transfer-encoding`,
//!   `te`, `upgrade`, `proxy-connection`, `keep-alive`), zero duplicate headers,
//!   and strict `content-length` consistency if present.
//! - Rejects legacy ambient credentials (`cookie`, `set-cookie`, `authorization`)
//!   by default so ambient cookies/bearer tokens cannot bypass capabilities.
//! - Never trusts caller identity from HTTP headers: `tunnel_caller` MUST come
//!   from the cryptographically authenticated `newnet`/Aegis tunnel peer.

use core::fmt;

use rnet_core::{AppRequest, AppResponse, NodeId};

use crate::capability::MAX_CAPABILITY_LEN;
use crate::error::AppError;
use crate::frame::MAX_FRAME_LEN;
use crate::validate::{
    validate_headers, validate_method, validate_resource_path, MAX_HEADERS, MAX_HEADER_BYTES,
};

/// Canonical bridge header carrying hex-encoded `CapabilityToken` bytes.
pub const HEADER_CAPABILITY: &str = "x-rnet-capability";
/// Canonical bridge header carrying the 64-hex-char BLAKE3 Merkle root commitment.
pub const HEADER_MERKLE_ROOT: &str = "x-rnet-merkle-root";
/// Optional diagnostic caller header (MUST match authenticated `tunnel_caller` if present).
pub const HEADER_CALLER: &str = "x-rnet-caller";

const FORBIDDEN_SMUGGLING_HEADERS: &[&str] = &[
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
];

const LEGACY_AMBIENT_AUTH_HEADERS: &[&str] = &["cookie", "set-cookie", "authorization"];

/// Private RAII string wrapper scrubbing heap bytes on `Drop` (all error paths).
struct ZeroizingString(String);

impl ZeroizingString {
    #[inline]
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        let mut bytes = core::mem::take(&mut self.0).into_bytes();
        rnet_asm::secure_zero(&mut bytes);
    }
}

#[inline]
fn is_strict_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

#[inline]
fn is_canonical_decimal_usize(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
}

/// Representation of a `RedeemedAegis` tunnel HTTP request.
///
/// Redacts `x-rnet-capability` values in `Debug` and scrubs them via
/// `rnet_asm::secure_zero` on `Drop` (`SEC-CORE-05`, `SEC-CORE-06`, `SEC-APP-04`).
#[derive(Clone, PartialEq, Eq)]
pub struct AegisHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl fmt::Debug for AegisHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case(HEADER_CAPABILITY) {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("AegisHttpRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &redacted)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for AegisHttpRequest {
    fn drop(&mut self) {
        for (k, v) in &mut self.headers {
            if k.eq_ignore_ascii_case(HEADER_CAPABILITY) {
                let mut bytes = core::mem::take(v).into_bytes();
                rnet_asm::secure_zero(&mut bytes);
            }
        }
    }
}

/// Representation of a `RedeemedAegis` tunnel HTTP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AegisHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Hardened adapter converting between `RedeemedAegis` HTTP tunnel messages and
/// RedeemedNet L7 `AppRequest` / `AppResponse`.
#[derive(Clone, Copy, Debug)]
pub struct AegisBridgeAdapter {
    pub max_body_len: usize,
    pub reject_legacy_auth_headers: bool,
}

impl Default for AegisBridgeAdapter {
    fn default() -> Self {
        Self {
            max_body_len: MAX_FRAME_LEN,
            reject_legacy_auth_headers: true,
        }
    }
}

impl AegisBridgeAdapter {
    /// Construct an adapter with hardened fail-closed defaults.
    pub const fn new() -> Self {
        Self {
            max_body_len: MAX_FRAME_LEN,
            reject_legacy_auth_headers: true,
        }
    }

    /// Map a `RedeemedAegis` HTTP tunnel request into a validated `AppRequest`,
    /// binding `caller` strictly to the authenticated `tunnel_caller`.
    pub fn to_app_request(
        &self,
        tunnel_caller: NodeId,
        http_req: &AegisHttpRequest,
    ) -> Result<AppRequest, AppError> {
        if tunnel_caller == NodeId::ZERO {
            return Err(AppError::CapabilityDenied);
        }
        validate_method(&http_req.method)?;
        if !is_strict_printable_ascii(&http_req.path) {
            return Err(AppError::MalformedFrame);
        }
        validate_resource_path(&http_req.path)?;
        if http_req.body.len() > self.max_body_len {
            return Err(AppError::LimitExceeded);
        }

        let (normalized_headers, cap_hex) = self.normalize_and_validate_headers(
            &http_req.headers,
            http_req.body.len(),
            true,
        )?;

        for (k, v) in &normalized_headers {
            if k == HEADER_CALLER {
                let parsed = NodeId::from_hex(v).ok_or(AppError::MalformedFrame)?;
                if !parsed.ct_eq(&tunnel_caller) {
                    // Reject header spoofing of authenticated tunnel identity.
                    // `cap_hex` is wrapped in `ZeroizingString` and scrubbed on drop!
                    return Err(AppError::CapabilityDenied);
                }
            }
        }

        let cap_hex = cap_hex.ok_or(AppError::CapabilityDenied)?;
        let cap_s = cap_hex.as_str();
        if cap_s.len() > MAX_CAPABILITY_LEN * 2 {
            return Err(AppError::LimitExceeded);
        }
        if cap_s.is_empty()
            || cap_s.len() % 2 != 0
            || !cap_s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(AppError::MalformedFrame);
        }
        let capability_bytes = hex::decode(cap_s).map_err(|_| AppError::MalformedFrame)?;
        drop(cap_hex);

        Ok(AppRequest {
            caller: tunnel_caller,
            resource: http_req.path.clone(),
            method: http_req.method.clone(),
            capability_bytes,
            body: http_req.body.clone(),
        })
    }

    /// Map a RedeemedNet `AppRequest` into an outbound `RedeemedAegis` HTTP
    /// tunnel request (validating method, path, and body bounds).
    pub fn from_app_request(&self, req: &AppRequest) -> Result<AegisHttpRequest, AppError> {
        if req.caller == NodeId::ZERO {
            return Err(AppError::CapabilityDenied);
        }
        validate_method(&req.method)?;
        validate_resource_path(&req.resource)?;
        if req.capability_bytes.is_empty() || req.capability_bytes.len() > MAX_CAPABILITY_LEN {
            return Err(AppError::LimitExceeded);
        }
        if req.body.len() > self.max_body_len {
            return Err(AppError::LimitExceeded);
        }

        let headers = vec![
            (HEADER_CALLER.to_string(), req.caller.to_string()),
            (
                HEADER_CAPABILITY.to_string(),
                hex::encode(&req.capability_bytes),
            ),
            ("content-length".to_string(), req.body.len().to_string()),
        ];

        Ok(AegisHttpRequest {
            method: req.method.clone(),
            path: req.resource.clone(),
            headers,
            body: req.body.clone(),
        })
    }

    /// Map a RedeemedNet `AppResponse` into an outbound `RedeemedAegis` HTTP
    /// response, propagating `x-rnet-merkle-root` when present.
    pub fn from_app_response(&self, resp: &AppResponse) -> Result<AegisHttpResponse, AppError> {
        if !(100..=599).contains(&resp.status) {
            return Err(AppError::MalformedFrame);
        }
        if resp.body.len() > self.max_body_len {
            return Err(AppError::LimitExceeded);
        }

        let mut headers = Vec::with_capacity(2);
        headers.push(("content-length".to_string(), resp.body.len().to_string()));
        if let Some(root) = resp.content_root_hash {
            headers.push((HEADER_MERKLE_ROOT.to_string(), hex::encode(root)));
        }

        Ok(AegisHttpResponse {
            status: resp.status,
            headers,
            body: resp.body.clone(),
        })
    }

    /// Map an inbound `RedeemedAegis` HTTP response into a validated `AppResponse`.
    pub fn to_app_response(&self, http_resp: &AegisHttpResponse) -> Result<AppResponse, AppError> {
        if !(100..=599).contains(&http_resp.status) {
            return Err(AppError::MalformedFrame);
        }
        if http_resp.body.len() > self.max_body_len {
            return Err(AppError::LimitExceeded);
        }

        let (normalized, _) = self.normalize_and_validate_headers(
            &http_resp.headers,
            http_resp.body.len(),
            false,
        )?;

        let mut content_root_hash = None;
        for (k, v) in &normalized {
            if k == HEADER_MERKLE_ROOT {
                if v.len() != 64
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(AppError::MalformedFrame);
                }
                let raw = hex::decode(v).map_err(|_| AppError::MalformedFrame)?;
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| AppError::MalformedFrame)?;
                content_root_hash = Some(arr);
            }
        }

        Ok(AppResponse {
            status: http_resp.status,
            content_root_hash,
            body: http_resp.body.clone(),
        })
    }

    fn normalize_and_validate_headers(
        &self,
        headers: &[(String, String)],
        body_len: usize,
        allow_capability_header: bool,
    ) -> Result<(Vec<(String, String)>, Option<ZeroizingString>), AppError> {
        if headers.len() > MAX_HEADERS {
            return Err(AppError::LimitExceeded);
        }
        let mut normalized = Vec::with_capacity(headers.len());
        let mut capability_hex: Option<ZeroizingString> = None;
        let mut total_bytes = 0usize;
        for (k, v) in headers {
            // Strict printable ASCII (0x20..=0x7E) in HTTP names/values —
            // blocks \r, \n, \0, DEL, and non-ASCII/C1 controls (e.g. U+0085 NEL).
            if !is_strict_printable_ascii(k) || !is_strict_printable_ascii(v) {
                return Err(AppError::MalformedFrame);
            }
            let lower_k = k.to_ascii_lowercase();
            if FORBIDDEN_SMUGGLING_HEADERS.contains(&lower_k.as_str()) {
                return Err(AppError::MalformedFrame);
            }
            if self.reject_legacy_auth_headers
                && LEGACY_AMBIENT_AUTH_HEADERS.contains(&lower_k.as_str())
            {
                return Err(AppError::MalformedFrame);
            }
            if lower_k == HEADER_CAPABILITY {
                if !allow_capability_header || capability_hex.is_some() {
                    return Err(AppError::MalformedFrame);
                }
                if v.len() > MAX_CAPABILITY_LEN * 2 {
                    return Err(AppError::LimitExceeded);
                }
                capability_hex = Some(ZeroizingString(v.clone()));
                continue;
            }
            if lower_k == "content-length" {
                if !is_canonical_decimal_usize(v) {
                    return Err(AppError::MalformedFrame);
                }
                let declared: usize = v.parse().map_err(|_| AppError::MalformedFrame)?;
                if declared != body_len {
                    return Err(AppError::MalformedFrame);
                }
            }
            total_bytes = total_bytes
                .checked_add(lower_k.len())
                .and_then(|n| n.checked_add(v.len()))
                .ok_or(AppError::LimitExceeded)?;
            if total_bytes > MAX_HEADER_BYTES {
                return Err(AppError::LimitExceeded);
            }
            normalized.push((lower_k, v.clone()));
        }
        // Enforces valid header names, zero control bytes in values, and no duplicates.
        validate_headers(&normalized)?;
        Ok((normalized, capability_hex))
    }
}
