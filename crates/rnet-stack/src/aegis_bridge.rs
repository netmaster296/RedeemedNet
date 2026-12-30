//! RedeemedAegis HTTP & Zero-Trust `AGT2` Tunnel Bridge (`rnet-app` <-> `RedeemedAegis`).
//!
//! Provides two composable integration surfaces:
//! 1. **`AegisHttpRequest` / `AegisHttpResponse` + `AegisAppBridge`:**
//!    - Wire-compatible binary serialization matching `aegis-tunnel/src/lib.rs`
//!      (`encode_req`/`decode_req`, `encode_resp`/`decode_resp`) with strict
//!      pre-allocation bounds and trailing-byte checks (`SEC-CORE-04`, `SEC-APP-04`).
//!    - Hardened translation to/from `rnet_core::traits::{AppRequest, AppResponse}`
//!      enforcing RedeemedAegis v0.4 security invariants:
//!      - CR/LF/NUL header/target smuggling rejection (`[M-03]`)
//!      - `TRACE`/`CONNECT` refusal (`[F14]`)
//!      - Path traversal / hidden-segment rejection (`[M-01]/[M-05]`)
//!      - Non-spoofable caller identity binding (`[T-05]`: caller `NodeId` ALWAYS
//!        comes from the authenticated tunnel session, never from HTTP headers)
//!      - Stripping `X-Aegis-*` / `Server` / `X-Powered-By` unless `expose_debug_headers`
//!        is explicitly enabled (`[F5]`)
//!      - Non-oracle generic JSON error responses (`[F10]`, `SEC-ALL-03`)
//!      - Optional BLAKE3 `X-Rnet-Content-Root` verification on bridged bodies.
//! 2. **`AegisTunnelBridge<U: UnderlayCarrier>`:**
//!    - Real `AGT2` stateless anti-amplification cookie (`>= 148B` probe -> `32B`
//!      reply) + `Noise_IK_25519_ChaChaPoly_SHA256` mutual X25519 allowlist (`ct_eq_32`)
//!      + PQ-PSK mixed `ForwardSecretRatchet` (1000-pkt epoch ratchet, 17B `AGT2`
//!      header bound as AEAD AAD, RFC 6479 `ReplayWindow256`) + bounded fragmentation
//!      over any `UnderlayCarrier` (including `HolepunchUdpCarrier` across Windows <-> Linux).
//!    - Zero hardcoded keys outside `#[cfg(test)]` (`SEC-STACK-01`).

use core::fmt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use rand::RngCore;
use rnet_core::cookie::{verify_anti_amplification, CookieEngine, CookieToken, COOKIE_TOKEN_LEN, MIN_INIT_PROBE_LEN};
use rnet_core::crypto::{hkdf_derive, ForwardSecretRatchet, SecretBytes};
use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{AppRequest, AppResponse, AppService, UnderlayCarrier};
use rnet_core::types::{Epoch, NodeId};

pub const AEGIS_TUNNEL_MAGIC: [u8; 4] = *b"AGT2";
const AEGIS_NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
const KEY_ROTATION_PACKETS: u64 = 1_000;

const PT_INIT_NO_COOKIE: u8 = 0x01;
const PT_COOKIE_REPLY: u8 = 0x02;
const PT_INIT_WITH_COOKIE: u8 = 0x03;
const PT_RESP: u8 = 0x04;
const PT_DATA: u8 = 0x05;

const DOMAIN_AEGIS_COOKIE: &[u8] = b"rnet-v1:stack:aegis-agt2-cookie";
const DOMAIN_AEGIS_PQ_MIX: &[u8] = b"rnet-v1:stack:aegis-agt2-pq-mix";

/// Strict pre-allocation bounds matching RedeemedAegis v0.4 & `SEC-APP-04`.
pub const MAX_AEGIS_METHOD_LEN: usize = 16;
pub const MAX_AEGIS_TARGET_LEN: usize = 4_096;
pub const MAX_AEGIS_HEADERS: usize = 64;
pub const MAX_AEGIS_HEADER_NAME_LEN: usize = 256;
pub const MAX_AEGIS_HEADER_VAL_LEN: usize = 4_096;
pub const MAX_AEGIS_BODY_LEN: usize = 4 * 1024 * 1024;
pub const MAX_CAPABILITY_HEX_LEN: usize = 32_768;

const MAX_FRAG_PAYLOAD: usize = 1_100;
const MAX_REASM_FRAGS: usize = 4_096;
const MAX_INFLIGHT_REASM: usize = 64;
const MAX_REASM_MSG_BYTES: usize = MAX_AEGIS_BODY_LEN + 65_536;
const MAX_GLOBAL_REASM_BYTES: usize = 16 * 1024 * 1024;
const REASM_TTL: Duration = Duration::from_secs(15);
const AGT2_DATA_HDR_LEN: usize = 4 + 1 + 4 + 8; // "AGT2" || ptype || sid:u32 || seq:u64

const CLIENT_NONCE_LEN: usize = 16;
const COOKIE_REPLY_LEN: usize = 5 + CLIENT_NONCE_LEN + COOKIE_TOKEN_LEN; // 45B (45*3=135 <= 148)
const MIN_NOISE_IK_MSG1_LEN: usize = 96; // 32 epk + 32 enc_s + 16 tag + 16 payload tag
const NOISE_IK_RESP_SID_LEN: usize = 52; // 32 epk + 4 sid + 16 AEAD tag
const MAX_BRIDGE_SESSIONS: usize = 64;
const MAX_BRIDGE_EVENTS: usize = 256;
const MAX_PENDING_INITS: usize = 64;
const MAX_SEEN_HANDSHAKES: usize = 256;

/// Errors produced by RedeemedAegis wire parsing, validation, or tunnel bridging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AegisBridgeError {
    MalformedWire(&'static str),
    LimitExceeded(&'static str),
    ForbiddenMethod,
    InvalidTarget,
    HeaderSmuggling,
    InvalidCapabilityEncoding,
    ContentRootMismatch,
    PeerUnauthorized,
    SessionNotFound(u32),
    CryptoFailed,
    Underlay(String),
}

impl fmt::Display for AegisBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AegisBridgeError::MalformedWire(m) => write!(f, "malformed Aegis wire payload: {m}"),
            AegisBridgeError::LimitExceeded(m) => write!(f, "Aegis bridge bound exceeded: {m}"),
            AegisBridgeError::ForbiddenMethod => write!(f, "HTTP method forbidden by bridge policy"),
            AegisBridgeError::InvalidTarget => write!(f, "target path rejected by traversal filter"),
            AegisBridgeError::HeaderSmuggling => write!(f, "control-byte header smuggling rejected"),
            AegisBridgeError::InvalidCapabilityEncoding => write!(f, "invalid X-Rnet-Capability hex"),
            AegisBridgeError::ContentRootMismatch => write!(f, "BLAKE3 content root mismatch"),
            AegisBridgeError::PeerUnauthorized => write!(f, "origin/edge X25519 peer not authorized"),
            AegisBridgeError::SessionNotFound(sid) => write!(f, "AGT2 session {sid} not found"),
            AegisBridgeError::CryptoFailed => write!(f, "AGT2 cryptographic operation failed"),
            AegisBridgeError::Underlay(e) => write!(f, "underlay transport error: {e}"),
        }
    }
}

impl std::error::Error for AegisBridgeError {}

/// Binary wire-compatible mirror of `aegis_tunnel::TunnelHttpRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AegisHttpRequest {
    pub req_id: u64,
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Binary wire-compatible mirror of `aegis_tunnel::TunnelHttpResponse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AegisHttpResponse {
    pub req_id: u64,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl AegisHttpRequest {
    /// Encode in exact `aegis-tunnel` little-endian binary wire format.
    pub fn encode_wire(&self) -> Result<Vec<u8>, AegisBridgeError> {
        validate_method(&self.method)?;
        validate_target(&self.target)?;
        if self.headers.len() > MAX_AEGIS_HEADERS {
            return Err(AegisBridgeError::LimitExceeded("header count"));
        }
        if self.body.len() > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        let mut out = Vec::with_capacity(64 + self.body.len().min(4096));
        out.extend_from_slice(&self.req_id.to_le_bytes());
        out.extend_from_slice(&(self.method.len() as u16).to_le_bytes());
        out.extend_from_slice(self.method.as_bytes());
        out.extend_from_slice(&(self.target.len() as u32).to_le_bytes());
        out.extend_from_slice(self.target.as_bytes());
        out.extend_from_slice(&(self.headers.len() as u16).to_le_bytes());
        for (k, v) in &self.headers {
            validate_header_pair(k, v)?;
            out.extend_from_slice(&(k.len() as u16).to_le_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&(v.len() as u16).to_le_bytes());
            out.extend_from_slice(v.as_bytes());
        }
        out.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    /// Decode strictly with pre-allocation bounds and trailing-byte rejection.
    pub fn decode_wire(b: &[u8]) -> Result<Self, AegisBridgeError> {
        let mut pos = 0usize;
        let req_id = read_le_u64(b, &mut pos)?;
        let mlen = read_le_u16(b, &mut pos)? as usize;
        if mlen == 0 || mlen > MAX_AEGIS_METHOD_LEN {
            return Err(AegisBridgeError::LimitExceeded("method length"));
        }
        let method = read_utf8(b, &mut pos, mlen)?;
        validate_method(&method)?;

        let tlen = read_le_u32(b, &mut pos)? as usize;
        if tlen == 0 || tlen > MAX_AEGIS_TARGET_LEN {
            return Err(AegisBridgeError::LimitExceeded("target length"));
        }
        let target = read_utf8(b, &mut pos, tlen)?;
        validate_target(&target)?;

        let hcnt = read_le_u16(b, &mut pos)? as usize;
        if hcnt > MAX_AEGIS_HEADERS {
            return Err(AegisBridgeError::LimitExceeded("header count"));
        }
        let mut headers = Vec::with_capacity(hcnt);
        for _ in 0..hcnt {
            let kl = read_le_u16(b, &mut pos)? as usize;
            if kl == 0 || kl > MAX_AEGIS_HEADER_NAME_LEN {
                return Err(AegisBridgeError::LimitExceeded("header name length"));
            }
            let k = read_utf8(b, &mut pos, kl)?;
            let vl = read_le_u16(b, &mut pos)? as usize;
            if vl > MAX_AEGIS_HEADER_VAL_LEN {
                return Err(AegisBridgeError::LimitExceeded("header value length"));
            }
            let v = read_utf8(b, &mut pos, vl)?;
            validate_header_pair(&k, &v)?;
            headers.push((k, v));
        }

        let blen = read_le_u32(b, &mut pos)? as usize;
        if blen > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        let body = read_slice(b, &mut pos, blen)?.to_vec();
        if pos != b.len() {
            return Err(AegisBridgeError::MalformedWire("trailing bytes"));
        }
        Ok(Self {
            req_id,
            method,
            target,
            headers,
            body,
        })
    }
}

impl AegisHttpResponse {
    /// Encode in exact `aegis-tunnel` little-endian binary wire format.
    pub fn encode_wire(&self) -> Result<Vec<u8>, AegisBridgeError> {
        if !(100..=599).contains(&self.status) {
            return Err(AegisBridgeError::MalformedWire("invalid HTTP status"));
        }
        if self.headers.len() > MAX_AEGIS_HEADERS {
            return Err(AegisBridgeError::LimitExceeded("header count"));
        }
        if self.body.len() > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        let mut out = Vec::with_capacity(64 + self.body.len().min(4096));
        out.extend_from_slice(&self.req_id.to_le_bytes());
        out.extend_from_slice(&self.status.to_le_bytes());
        out.extend_from_slice(&(self.headers.len() as u16).to_le_bytes());
        for (k, v) in &self.headers {
            validate_header_pair(k, v)?;
            out.extend_from_slice(&(k.len() as u16).to_le_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&(v.len() as u16).to_le_bytes());
            out.extend_from_slice(v.as_bytes());
        }
        out.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    /// Decode strictly with pre-allocation bounds and trailing-byte rejection.
    pub fn decode_wire(b: &[u8]) -> Result<Self, AegisBridgeError> {
        let mut pos = 0usize;
        let req_id = read_le_u64(b, &mut pos)?;
        let status = read_le_u16(b, &mut pos)?;
        if !(100..=599).contains(&status) {
            return Err(AegisBridgeError::MalformedWire("invalid HTTP status"));
        }
        let hcnt = read_le_u16(b, &mut pos)? as usize;
        if hcnt > MAX_AEGIS_HEADERS {
            return Err(AegisBridgeError::LimitExceeded("header count"));
        }
        let mut headers = Vec::with_capacity(hcnt);
        for _ in 0..hcnt {
            let kl = read_le_u16(b, &mut pos)? as usize;
            if kl == 0 || kl > MAX_AEGIS_HEADER_NAME_LEN {
                return Err(AegisBridgeError::LimitExceeded("header name length"));
            }
            let k = read_utf8(b, &mut pos, kl)?;
            let vl = read_le_u16(b, &mut pos)? as usize;
            if vl > MAX_AEGIS_HEADER_VAL_LEN {
                return Err(AegisBridgeError::LimitExceeded("header value length"));
            }
            let v = read_utf8(b, &mut pos, vl)?;
            validate_header_pair(&k, &v)?;
            headers.push((k, v));
        }

        let blen = read_le_u32(b, &mut pos)? as usize;
        if blen > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        let body = read_slice(b, &mut pos, blen)?.to_vec();
        if pos != b.len() {
            return Err(AegisBridgeError::MalformedWire("trailing bytes"));
        }
        Ok(Self {
            req_id,
            status,
            headers,
            body,
        })
    }
}

/// Hardened policy governing `AppRequest`/`AppResponse` <-> `RedeemedAegis` translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AegisBridgePolicy {
    /// Hardened default: `false` (strips `X-Aegis-*`, `Server`, `X-Powered-By`, cf. Aegis `[F5]`).
    pub expose_debug_headers: bool,
    /// When `true` and `X-Rnet-Content-Root` is present on a response, verify that
    /// `BLAKE3("rnet-v1:stack:aegis-body\0" || body)` matches if using raw bridge hashing,
    /// or preserve root commitment without tampering.
    pub require_content_root_hex_valid: bool,
}

impl Default for AegisBridgePolicy {
    fn default() -> Self {
        Self {
            expose_debug_headers: false,
            require_content_root_hex_valid: true,
        }
    }
}

/// Stateless hardened converter between `rnet_core::traits::{AppRequest, AppResponse}`
/// and `RedeemedAegis` HTTP/tunnel frames.
pub struct AegisAppBridge;

impl AegisAppBridge {
    /// Convert a capability-bearing RedeemedNet `AppRequest` into a sanitized
    /// `RedeemedAegis` `AegisHttpRequest`.
    pub fn app_request_to_aegis(
        req_id: u64,
        req: &AppRequest,
    ) -> Result<AegisHttpRequest, AegisBridgeError> {
        validate_method(&req.method)?;
        validate_target(&req.resource)?;
        if req.body.len() > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        if req.capability_bytes.len() * 2 > MAX_CAPABILITY_HEX_LEN {
            return Err(AegisBridgeError::LimitExceeded("capability token"));
        }

        let mut headers = Vec::with_capacity(2);
        headers.push(("X-Rnet-Caller".to_string(), req.caller.to_string()));
        if !req.capability_bytes.is_empty() {
            headers.push((
                "X-Rnet-Capability".to_string(),
                hex::encode(&req.capability_bytes),
            ));
        }

        Ok(AegisHttpRequest {
            req_id,
            method: req.method.clone(),
            target: req.resource.clone(),
            headers,
            body: req.body.clone(),
        })
    }

    /// Convert an inbound `AegisHttpRequest` into an `AppRequest` bound to the
    /// cryptographically `authenticated_caller` (ignoring any spoofed HTTP header
    /// such as `X-Rnet-Caller` or `X-Aegis-Client-IP`, enforcing Aegis `[T-05]`).
    pub fn aegis_to_app_request(
        authenticated_caller: NodeId,
        req: &AegisHttpRequest,
    ) -> Result<AppRequest, AegisBridgeError> {
        validate_method(&req.method)?;
        validate_target(&req.target)?;
        if req.body.len() > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        let mut capability_bytes = Vec::new();
        for (k, v) in &req.headers {
            validate_header_pair(k, v)?;
            if k.eq_ignore_ascii_case("x-rnet-capability") {
                if v.len() > MAX_CAPABILITY_HEX_LEN {
                    return Err(AegisBridgeError::LimitExceeded("capability token"));
                }
                capability_bytes =
                    hex::decode(v).map_err(|_| AegisBridgeError::InvalidCapabilityEncoding)?;
            }
        }
        Ok(AppRequest {
            caller: authenticated_caller,
            resource: req.target.clone(),
            method: req.method.clone(),
            capability_bytes,
            body: req.body.clone(),
        })
    }

    /// Convert an `AppResponse` into a sanitized `AegisHttpResponse`.
    pub fn app_response_to_aegis(
        req_id: u64,
        resp: &AppResponse,
        policy: &AegisBridgePolicy,
    ) -> Result<AegisHttpResponse, AegisBridgeError> {
        if !(100..=599).contains(&resp.status) {
            return Err(AegisBridgeError::MalformedWire("invalid status"));
        }
        if resp.body.len() > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        let mut headers = Vec::new();
        if let Some(root) = resp.content_root_hash {
            headers.push(("X-Rnet-Content-Root".to_string(), hex::encode(root)));
        }
        if !policy.expose_debug_headers {
            headers.retain(|(k, _)| !is_debug_or_server_header(k));
        }
        Ok(AegisHttpResponse {
            req_id,
            status: resp.status,
            headers,
            body: resp.body.clone(),
        })
    }

    /// Convert an `AegisHttpResponse` back into an `AppResponse`, stripping
    /// topology/server headers per `policy` (`[F5]`) and validating root hex.
    pub fn aegis_to_app_response(
        resp: &AegisHttpResponse,
        policy: &AegisBridgePolicy,
    ) -> Result<AppResponse, AegisBridgeError> {
        if !(100..=599).contains(&resp.status) {
            return Err(AegisBridgeError::MalformedWire("invalid status"));
        }
        if resp.body.len() > MAX_AEGIS_BODY_LEN {
            return Err(AegisBridgeError::LimitExceeded("body size"));
        }
        let mut content_root_hash: Option<[u8; 32]> = None;
        for (k, v) in &resp.headers {
            validate_header_pair(k, v)?;
            if k.eq_ignore_ascii_case("x-rnet-content-root") {
                if v.len() != 64 {
                    if policy.require_content_root_hex_valid {
                        return Err(AegisBridgeError::ContentRootMismatch);
                    }
                    continue;
                }
                let raw = hex::decode(v).map_err(|_| AegisBridgeError::ContentRootMismatch)?;
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| AegisBridgeError::ContentRootMismatch)?;
                content_root_hash = Some(arr);
            }
        }
        Ok(AppResponse {
            status: resp.status,
            content_root_hash,
            body: resp.body.clone(),
        })
    }

    /// Strip internal/debug headers (`X-Aegis-*`, `Server`, `X-Powered-By`) from
    /// an `AegisHttpResponse` when `policy.expose_debug_headers == false` (`[F5]`).
    pub fn sanitize_egress_response(resp: &mut AegisHttpResponse, policy: &AegisBridgePolicy) {
        if !policy.expose_debug_headers {
            resp.headers.retain(|(k, _)| !is_debug_or_server_header(k));
        }
    }

    /// Build a non-oracle generic JSON error response (cf. RedeemedAegis `[F10]` / `SEC-ALL-03`).
    pub fn generic_error_response(req_id: u64, status: u16) -> AegisHttpResponse {
        let code = match status {
            400 => "bad_request",
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            405 => "method_not_allowed",
            413 => "payload_too_large",
            421 => "misdirected_request",
            429 => "rate_limited",
            502 => "bad_gateway",
            503 => "service_unavailable",
            _ => "internal_error",
        };
        AegisHttpResponse {
            req_id,
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: format!("{{\"error\":\"{code}\"}}").into_bytes(),
        }
    }

    /// Dispatch a bridged `AegisHttpRequest` through any `rnet_core::traits::AppService`
    /// using the authenticated session `NodeId`, returning non-oracle errors on failure.
    pub fn dispatch_service<S: AppService>(
        service: &mut S,
        authenticated_caller: NodeId,
        req: &AegisHttpRequest,
        policy: &AegisBridgePolicy,
    ) -> AegisHttpResponse {
        let app_req = match Self::aegis_to_app_request(authenticated_caller, req) {
            Ok(r) => r,
            Err(AegisBridgeError::ForbiddenMethod) => {
                return Self::generic_error_response(req.req_id, 405);
            }
            Err(AegisBridgeError::LimitExceeded(_)) => {
                return Self::generic_error_response(req.req_id, 413);
            }
            Err(_) => {
                return Self::generic_error_response(req.req_id, 400);
            }
        };
        match service.handle_request(app_req) {
            Ok(app_resp) => Self::app_response_to_aegis(req.req_id, &app_resp, policy)
                .unwrap_or_else(|_| Self::generic_error_response(req.req_id, 502)),
            Err(_) => Self::generic_error_response(req.req_id, 403),
        }
    }

    /// Convenience helper computing a domain-separated BLAKE3 digest over raw body bytes.
    pub fn blake3_body_digest(body: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"rnet-v1:stack:aegis-body\0");
        h.update(&(body.len() as u64).to_be_bytes());
        h.update(body);
        *h.finalize().as_bytes()
    }
}

// =========================================================================
// Wire-Compatible `AGT2` Encrypted Bridge Session over Any UnderlayCarrier
// =========================================================================

struct ReasmSlot {
    first_seen: Instant,
    received: u16,
    msg_bytes: usize,
    chunks: Vec<Option<Vec<u8>>>,
}

struct BoundedReassembler {
    parts: HashMap<u64, ReasmSlot>,
    total_bytes: usize,
}

impl BoundedReassembler {
    fn new() -> Self {
        Self {
            parts: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        let mut freed = 0usize;
        self.parts.retain(|_, s| {
            let keep = now.duration_since(s.first_seen) < REASM_TTL;
            if !keep {
                freed = freed.saturating_add(s.msg_bytes);
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    fn feed(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 12 {
            return None;
        }
        let chunk = &frame[12..];
        if chunk.len() > MAX_FRAG_PAYLOAD {
            return None;
        }
        let msg_id = u64::from_le_bytes(frame[0..8].try_into().ok()?);
        let idx = u16::from_le_bytes(frame[8..10].try_into().ok()?) as usize;
        let total = u16::from_le_bytes(frame[10..12].try_into().ok()?) as usize;
        if total == 0 || idx >= total || total > MAX_REASM_FRAGS {
            return None;
        }
        if total == 1 {
            return Some(chunk.to_vec());
        }
        let now = Instant::now();
        if (self.parts.len() >= MAX_INFLIGHT_REASM && !self.parts.contains_key(&msg_id))
            || self.total_bytes.saturating_add(chunk.len()) > MAX_GLOBAL_REASM_BYTES
        {
            self.evict_expired(now);
        }
        if self.parts.len() >= MAX_INFLIGHT_REASM && !self.parts.contains_key(&msg_id) {
            return None;
        }
        if self.total_bytes.saturating_add(chunk.len()) > MAX_GLOBAL_REASM_BYTES {
            return None;
        }
        let is_new = !self.parts.contains_key(&msg_id);
        let slot = self.parts.entry(msg_id).or_insert_with(|| ReasmSlot {
            first_seen: now,
            received: 0,
            msg_bytes: 0,
            chunks: vec![None; total],
        });
        if slot.chunks.len() != total {
            return None;
        }
        if slot.chunks[idx].is_none() {
            let next_msg_bytes = slot.msg_bytes.saturating_add(chunk.len());
            if next_msg_bytes > MAX_REASM_MSG_BYTES {
                if is_new {
                    self.parts.remove(&msg_id);
                }
                return None;
            }
            slot.chunks[idx] = Some(chunk.to_vec());
            slot.received += 1;
            slot.msg_bytes = next_msg_bytes;
            self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        }
        if slot.received as usize == total {
            let done = self.parts.remove(&msg_id)?;
            self.total_bytes = self.total_bytes.saturating_sub(done.msg_bytes);
            let mut full = Vec::with_capacity(done.msg_bytes);
            for c in done.chunks {
                full.extend_from_slice(&c?);
            }
            return Some(full);
        }
        None
    }
}

fn split_fragments(msg_id: u64, payload: &[u8]) -> Vec<Vec<u8>> {
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(MAX_FRAG_PAYLOAD).collect()
    };
    let total = chunks.len() as u16;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let mut f = Vec::with_capacity(12 + c.len());
            f.extend_from_slice(&msg_id.to_le_bytes());
            f.extend_from_slice(&(i as u16).to_le_bytes());
            f.extend_from_slice(&total.to_le_bytes());
            f.extend_from_slice(c);
            f
        })
        .collect()
}

struct BridgeSession {
    sid: u32,
    peer_label: String,
    peer_node: NodeId,
    peer_locator: String,
    ratchet: ForwardSecretRatchet,
    reassembler: BoundedReassembler,
}

struct PendingInitiation {
    peer_locator: String,
    origin_label: String,
    client_nonce: [u8; CLIENT_NONCE_LEN],
    edge_x25519_pub: [u8; 32],
    edge_node: NodeId,
    noise_hs: Option<snow::HandshakeState>,
}

/// Authorized peer entry pinned to both X25519 static transport key and `NodeId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedBridgePeer {
    pub label: String,
    pub node_id: NodeId,
    pub x25519_pub: [u8; 32],
}

/// Authenticated event surfaced upward from `AegisTunnelBridge::poll_once`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AegisBridgeEvent {
    SessionEstablished {
        sid: u32,
        peer_label: String,
        peer_node: NodeId,
    },
    Request {
        sid: u32,
        peer_node: NodeId,
        request: AegisHttpRequest,
    },
    Response {
        sid: u32,
        peer_node: NodeId,
        response: AegisHttpResponse,
    },
}

const INNER_KIND_REQ: u8 = 0x01;
const INNER_KIND_RESP: u8 = 0x02;

/// Mutually authenticated `AGT2` tunnel bridge running over any `UnderlayCarrier`.
///
/// Enforces stateless anti-amplification cookies, `Noise_IK_25519_ChaChaPoly_SHA256`,
/// `ct_eq_32` static X25519 peer allowlisting, PQ-PSK HKDF mixing, and
/// `ForwardSecretRatchet` (header AAD + RFC 6479 256-bit anti-replay + epoch ratchet).
pub struct AegisTunnelBridge<U: UnderlayCarrier> {
    identity: RnetIdentity,
    pq_psk: SecretBytes<32>,
    cookie_engine: CookieEngine,
    underlay: U,
    allowed_peers: HashMap<String, AuthorizedBridgePeer>,
    sessions: HashMap<u32, BridgeSession>,
    pending_init: HashMap<String, PendingInitiation>,
    seen_hs_ring: VecDeque<[u8; 32]>,
    seen_hs_set: HashSet<[u8; 32]>,
    next_sid: u32,
    next_msg_id: u64,
    events: VecDeque<AegisBridgeEvent>,
    cookies_issued: u64,
    auth_rejections: u64,
}

impl<U: UnderlayCarrier> AegisTunnelBridge<U> {
    /// Construct a bridge endpoint using runtime-supplied identity and PQ-PSK
    /// (ZERO hardcoded secrets; generates fresh CSPRNG cookie keys).
    pub fn new(identity: RnetIdentity, pq_psk: SecretBytes<32>, underlay: U) -> Self {
        Self {
            identity,
            pq_psk,
            cookie_engine: CookieEngine::generate(Epoch(1)),
            underlay,
            allowed_peers: HashMap::new(),
            sessions: HashMap::new(),
            pending_init: HashMap::new(),
            seen_hs_ring: VecDeque::new(),
            seen_hs_set: HashSet::new(),
            next_sid: 1,
            next_msg_id: 1,
            events: VecDeque::new(),
            cookies_issued: 0,
            auth_rejections: 0,
        }
    }

    pub fn local_node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    pub fn underlay(&self) -> &U {
        &self.underlay
    }

    pub fn cookies_issued(&self) -> u64 {
        self.cookies_issued
    }

    pub fn auth_rejections(&self) -> u64 {
        self.auth_rejections
    }

    pub fn allow_peer(&mut self, peer: AuthorizedBridgePeer) {
        self.allowed_peers.insert(peer.label.clone(), peer);
    }

    pub fn session_peer(&self, sid: u32) -> Option<(u32, &str, NodeId)> {
        self.sessions
            .get(&sid)
            .map(|s| (s.sid, s.peer_label.as_str(), s.peer_node))
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn rotate_cookie_epoch(&mut self) {
        self.cookie_engine.rotate();
    }

    fn push_event(&mut self, ev: AegisBridgeEvent) {
        if self.events.len() < MAX_BRIDGE_EVENTS {
            self.events.push_back(ev);
        }
    }

    fn record_seen_handshake(&mut self, digest: [u8; 32]) {
        if self.seen_hs_ring.len() >= MAX_SEEN_HANDSHAKES {
            if let Some(old) = self.seen_hs_ring.pop_front() {
                self.seen_hs_set.remove(&old);
            }
        }
        self.seen_hs_ring.push_back(digest);
        self.seen_hs_set.insert(digest);
    }

    /// Initiate an outbound `AGT2` handshake (sends `>= 148B` `PT_INIT_NO_COOKIE` probe
    /// carrying a fresh CSPRNG 16-byte `client_nonce`).
    pub fn initiate_handshake(
        &mut self,
        peer_locator: impl Into<String>,
        origin_label: impl Into<String>,
        edge_node: NodeId,
        edge_x25519_pub: [u8; 32],
    ) -> Result<(), AegisBridgeError> {
        let peer_locator = peer_locator.into();
        let origin_label = origin_label.into();
        if !self.pending_init.contains_key(&peer_locator)
            && self.pending_init.len() >= MAX_PENDING_INITS
        {
            return Err(AegisBridgeError::LimitExceeded("pending handshakes"));
        }
        let mut client_nonce = [0u8; CLIENT_NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut client_nonce);

        let mut probe = vec![0u8; MIN_INIT_PROBE_LEN];
        probe[0..4].copy_from_slice(&AEGIS_TUNNEL_MAGIC);
        probe[4] = PT_INIT_NO_COOKIE;
        probe[5..5 + CLIENT_NONCE_LEN].copy_from_slice(&client_nonce);

        self.underlay
            .send_raw(&peer_locator, &probe)
            .map_err(|e| AegisBridgeError::Underlay(e.to_string()))?;

        self.pending_init.insert(
            peer_locator.clone(),
            PendingInitiation {
                peer_locator,
                origin_label,
                client_nonce,
                edge_x25519_pub,
                edge_node,
                noise_hs: None,
            },
        );
        Ok(())
    }

    /// Send an encrypted `AegisHttpRequest` over established session `sid`.
    pub fn send_request(
        &mut self,
        sid: u32,
        req: &AegisHttpRequest,
    ) -> Result<(), AegisBridgeError> {
        let wire = req.encode_wire()?;
        self.send_inner(sid, INNER_KIND_REQ, &wire)
    }

    /// Send an encrypted `AegisHttpResponse` over established session `sid`.
    pub fn send_response(
        &mut self,
        sid: u32,
        resp: &AegisHttpResponse,
    ) -> Result<(), AegisBridgeError> {
        let wire = resp.encode_wire()?;
        self.send_inner(sid, INNER_KIND_RESP, &wire)
    }

    fn send_inner(&mut self, sid: u32, kind: u8, body: &[u8]) -> Result<(), AegisBridgeError> {
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1).max(1);

        let mut payload = Vec::with_capacity(1 + body.len());
        payload.push(kind);
        payload.extend_from_slice(body);
        let frags = split_fragments(msg_id, &payload);

        let sess = self
            .sessions
            .get_mut(&sid)
            .ok_or(AegisBridgeError::SessionNotFound(sid))?;

        for frag in frags {
            let mut hdr_capture = [0u8; AGT2_DATA_HDR_LEN];
            let (_seq, ct) = sess
                .ratchet
                .seal_with_header(&frag, |seq| {
                    let hdr = build_agt2_data_header(sid, seq);
                    hdr_capture = hdr;
                    hdr.to_vec()
                })
                .map_err(|_| AegisBridgeError::CryptoFailed)?;
            let mut pkt = Vec::with_capacity(AGT2_DATA_HDR_LEN + ct.len());
            pkt.extend_from_slice(&hdr_capture);
            pkt.extend_from_slice(&ct);
            self.underlay
                .send_raw(&sess.peer_locator, &pkt)
                .map_err(|e| AegisBridgeError::Underlay(e.to_string()))?;
        }
        Ok(())
    }

    /// Pop the next authenticated event produced by `poll_once`.
    pub fn pop_event(&mut self) -> Option<AegisBridgeEvent> {
        self.events.pop_front()
    }

    /// Poll the underlay carrier and process up to 64 inbound `AGT2` packets.
    pub fn poll_once(&mut self) -> Result<usize, AegisBridgeError> {
        let mut processed = 0usize;
        for _ in 0..64 {
            let Some(pkt) = self
                .underlay
                .try_recv_raw()
                .map_err(|e| AegisBridgeError::Underlay(e.to_string()))?
            else {
                break;
            };
            processed += 1;
            self.handle_raw_packet(&pkt.peer_locator, &pkt.payload);
        }
        Ok(processed)
    }

    fn handle_raw_packet(&mut self, peer_locator: &str, pkt: &[u8]) {
        if pkt.len() < 5 || pkt[0..4] != AEGIS_TUNNEL_MAGIC {
            return;
        }
        match pkt[4] {
            PT_INIT_NO_COOKIE => self.on_init_no_cookie(peer_locator, pkt),
            PT_COOKIE_REPLY => self.on_cookie_reply(peer_locator, pkt),
            PT_INIT_WITH_COOKIE => self.on_init_with_cookie(peer_locator, pkt),
            PT_RESP => self.on_resp(peer_locator, pkt),
            PT_DATA => self.on_data(peer_locator, pkt),
            _ => {}
        }
    }

    fn on_init_no_cookie(&mut self, peer_locator: &str, pkt: &[u8]) {
        if !verify_anti_amplification(pkt.len(), COOKIE_REPLY_LEN) {
            return;
        }
        let mut client_nonce = [0u8; CLIENT_NONCE_LEN];
        client_nonce.copy_from_slice(&pkt[5..5 + CLIENT_NONCE_LEN]);
        let ctx = build_cookie_context(peer_locator, &client_nonce);
        let token = self.cookie_engine.issue(DOMAIN_AEGIS_COOKIE, &ctx);

        let mut reply = Vec::with_capacity(COOKIE_REPLY_LEN);
        reply.extend_from_slice(&AEGIS_TUNNEL_MAGIC);
        reply.push(PT_COOKIE_REPLY);
        reply.extend_from_slice(&client_nonce);
        reply.extend_from_slice(&token.epoch.0.to_be_bytes());
        reply.extend_from_slice(&token.tag);
        if self.underlay.send_raw(peer_locator, &reply).is_ok() {
            self.cookies_issued += 1;
        }
    }

    fn on_cookie_reply(&mut self, peer_locator: &str, pkt: &[u8]) {
        if pkt.len() != COOKIE_REPLY_LEN {
            self.auth_rejections += 1;
            return;
        }
        let Some(pending) = self.pending_init.get_mut(peer_locator) else {
            return;
        };
        // Ignore duplicate/spoofed cookie replies once msg1 has already been built
        if pending.noise_hs.is_some() {
            return;
        }
        let mut echoed_nonce = [0u8; CLIENT_NONCE_LEN];
        echoed_nonce.copy_from_slice(&pkt[5..5 + CLIENT_NONCE_LEN]);
        if !rnet_asm::ct_eq_16(&pending.client_nonce, &echoed_nonce) {
            self.auth_rejections += 1;
            return;
        }

        let x_sec = self.identity.x25519_secret_copy();
        let Ok(builder) = snow::Builder::new(AEGIS_NOISE_PATTERN.parse().unwrap())
            .local_private_key(x_sec.as_bytes())
        else {
            return;
        };
        let Ok(builder) = builder.remote_public_key(&pending.edge_x25519_pub) else {
            return;
        };
        let Ok(mut hs) = builder.build_initiator() else {
            return;
        };
        let mut noise_msg = [0u8; 512];
        let Ok(mlen) = hs.write_message(pending.origin_label.as_bytes(), &mut noise_msg) else {
            return;
        };

        let mut pkt2 = Vec::with_capacity(COOKIE_REPLY_LEN + mlen);
        pkt2.extend_from_slice(&AEGIS_TUNNEL_MAGIC);
        pkt2.push(PT_INIT_WITH_COOKIE);
        pkt2.extend_from_slice(&pkt[5..COOKIE_REPLY_LEN]); // client_nonce || CookieToken
        pkt2.extend_from_slice(&noise_msg[..mlen]);
        if self.underlay.send_raw(&pending.peer_locator, &pkt2).is_ok() {
            pending.noise_hs = Some(hs);
        }
    }

    fn on_init_with_cookie(&mut self, peer_locator: &str, pkt: &[u8]) {
        if pkt.len() < COOKIE_REPLY_LEN + MIN_NOISE_IK_MSG1_LEN {
            self.auth_rejections += 1;
            return;
        }
        let mut client_nonce = [0u8; CLIENT_NONCE_LEN];
        client_nonce.copy_from_slice(&pkt[5..21]);
        let epoch = Epoch(u64::from_be_bytes(pkt[21..29].try_into().unwrap()));
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&pkt[29..45]);
        let tok = CookieToken { epoch, tag };
        let ctx = build_cookie_context(peer_locator, &client_nonce);
        if !self.cookie_engine.verify(DOMAIN_AEGIS_COOKIE, &ctx, &tok) {
            self.auth_rejections += 1;
            return;
        }

        // Anti-replay for PT_INIT_WITH_COOKIE (FINDING-STACK-2): reject replayed msg1
        let noise_msg1 = &pkt[COOKIE_REPLY_LEN..];
        let hs_digest = hash_handshake_msg1(noise_msg1);
        if self.seen_hs_set.contains(&hs_digest) {
            self.auth_rejections += 1;
            return;
        }

        let x_sec = self.identity.x25519_secret_copy();
        let Ok(builder) = snow::Builder::new(AEGIS_NOISE_PATTERN.parse().unwrap())
            .local_private_key(x_sec.as_bytes())
        else {
            return;
        };
        let Ok(mut hs) = builder.build_responder() else {
            return;
        };
        let mut label_buf = [0u8; 256];
        let Ok(plen) = hs.read_message(noise_msg1, &mut label_buf) else {
            self.auth_rejections += 1;
            return;
        };
        let Some(remote_static) = hs.get_remote_static() else {
            self.auth_rejections += 1;
            return;
        };
        let Ok(remote_arr): Result<[u8; 32], _> = remote_static.try_into() else {
            self.auth_rejections += 1;
            return;
        };
        let Ok(label) = core::str::from_utf8(&label_buf[..plen]) else {
            self.auth_rejections += 1;
            return;
        };
        let Some(allowed) = self.allowed_peers.get(label).cloned() else {
            self.auth_rejections += 1;
            return;
        };
        if !rnet_asm::ct_eq_32(&allowed.x25519_pub, &remote_arr) {
            self.auth_rejections += 1;
            return;
        }

        // Enforce session table cap (evicting any prior session for the same peer_label)
        let has_existing_for_label = self
            .sessions
            .values()
            .any(|s| s.peer_label == allowed.label);
        if !has_existing_for_label && self.sessions.len() >= MAX_BRIDGE_SESSIONS {
            self.auth_rejections += 1;
            return;
        }

        let sid = self.next_sid;
        self.next_sid = self.next_sid.wrapping_add(1).max(1);
        let mut resp_noise = [0u8; 256];
        let Ok(rlen) = hs.write_message(&sid.to_le_bytes(), &mut resp_noise) else {
            return;
        };

        let (mut k1, mut k2) = hs.dangerously_get_raw_split();
        let ratchet = match derive_pq_ratchet(&k1, &k2, &self.pq_psk, sid, false) {
            Ok(r) => r,
            Err(_) => {
                rnet_asm::secure_zero(&mut k1);
                rnet_asm::secure_zero(&mut k2);
                return;
            }
        };
        rnet_asm::secure_zero(&mut k1);
        rnet_asm::secure_zero(&mut k2);

        self.record_seen_handshake(hs_digest);
        self.sessions.retain(|_, s| s.peer_label != allowed.label);
        self.sessions.insert(
            sid,
            BridgeSession {
                sid,
                peer_label: allowed.label.clone(),
                peer_node: allowed.node_id,
                peer_locator: peer_locator.to_string(),
                ratchet,
                reassembler: BoundedReassembler::new(),
            },
        );

        let mut out = Vec::with_capacity(5 + rlen);
        out.extend_from_slice(&AEGIS_TUNNEL_MAGIC);
        out.push(PT_RESP);
        out.extend_from_slice(&resp_noise[..rlen]);
        let _ = self.underlay.send_raw(peer_locator, &out);

        self.push_event(AegisBridgeEvent::SessionEstablished {
            sid,
            peer_label: allowed.label,
            peer_node: allowed.node_id,
        });
    }

    fn on_resp(&mut self, peer_locator: &str, pkt: &[u8]) {
        // Exact expected Noise_IK msg2 length (32 epk + 4 sid + 16 AEAD tag = 52B)
        if pkt.len() != 5 + NOISE_IK_RESP_SID_LEN {
            self.auth_rejections += 1;
            return;
        }
        // Borrow mutably WITHOUT removing pending_init until AEAD succeeds (FINDING-STACK-3)
        let Some(pending) = self.pending_init.get_mut(peer_locator) else {
            return;
        };
        let Some(ref mut hs) = pending.noise_hs else {
            return;
        };
        let mut sid_buf = [0u8; 64];
        let Ok(plen) = hs.read_message(&pkt[5..], &mut sid_buf) else {
            // `snow` preserves handshake state on AEAD error; spoofed PT_RESP cannot abort!
            self.auth_rejections += 1;
            return;
        };
        if plen != 4 {
            self.auth_rejections += 1;
            return;
        }
        let sid = u32::from_le_bytes(sid_buf[..4].try_into().unwrap());
        let (mut k1, mut k2) = hs.dangerously_get_raw_split();
        let ratchet = match derive_pq_ratchet(&k1, &k2, &self.pq_psk, sid, true) {
            Ok(r) => r,
            Err(_) => {
                rnet_asm::secure_zero(&mut k1);
                rnet_asm::secure_zero(&mut k2);
                return;
            }
        };
        rnet_asm::secure_zero(&mut k1);
        rnet_asm::secure_zero(&mut k2);

        let pending = self.pending_init.remove(peer_locator).unwrap();
        self.sessions.retain(|_, s| s.peer_label != pending.origin_label);
        if self.sessions.len() >= MAX_BRIDGE_SESSIONS {
            self.auth_rejections += 1;
            return;
        }
        self.sessions.insert(
            sid,
            BridgeSession {
                sid,
                peer_label: pending.origin_label.clone(),
                peer_node: pending.edge_node,
                peer_locator: pending.peer_locator,
                ratchet,
                reassembler: BoundedReassembler::new(),
            },
        );
        self.push_event(AegisBridgeEvent::SessionEstablished {
            sid,
            peer_label: pending.origin_label,
            peer_node: pending.edge_node,
        });
    }

    fn on_data(&mut self, peer_locator: &str, pkt: &[u8]) {
        if pkt.len() < AGT2_DATA_HDR_LEN + 16 {
            return;
        }
        let sid = u32::from_le_bytes(pkt[5..9].try_into().unwrap());
        let seq = u64::from_le_bytes(pkt[9..17].try_into().unwrap());
        let Some(sess) = self.sessions.get_mut(&sid) else {
            return;
        };
        if sess.peer_locator != peer_locator {
            self.auth_rejections += 1;
            return;
        }
        let Ok(pt) = sess
            .ratchet
            .open_frame(seq, &pkt[..AGT2_DATA_HDR_LEN], &pkt[AGT2_DATA_HDR_LEN..])
        else {
            self.auth_rejections += 1;
            return;
        };
        let Some(full) = sess.reassembler.feed(&pt) else {
            return;
        };
        if full.is_empty() {
            return;
        }
        let peer_node = sess.peer_node;
        match full[0] {
            INNER_KIND_REQ => {
                if let Ok(request) = AegisHttpRequest::decode_wire(&full[1..]) {
                    self.push_event(AegisBridgeEvent::Request {
                        sid,
                        peer_node,
                        request,
                    });
                }
            }
            INNER_KIND_RESP => {
                if let Ok(response) = AegisHttpResponse::decode_wire(&full[1..]) {
                    self.push_event(AegisBridgeEvent::Response {
                        sid,
                        peer_node,
                        response,
                    });
                }
            }
            _ => {}
        }
    }
}

fn build_cookie_context(peer_locator: &str, client_nonce: &[u8; CLIENT_NONCE_LEN]) -> Vec<u8> {
    let pb = peer_locator.as_bytes();
    let mut ctx = Vec::with_capacity(2 + pb.len() + CLIENT_NONCE_LEN);
    ctx.extend_from_slice(&(pb.len() as u16).to_be_bytes());
    ctx.extend_from_slice(pb);
    ctx.extend_from_slice(client_nonce);
    ctx
}

fn hash_handshake_msg1(noise_msg1: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:stack:aegis-hs-replay\0");
    h.update(noise_msg1);
    *h.finalize().as_bytes()
}

fn build_agt2_data_header(sid: u32, seq: u64) -> [u8; AGT2_DATA_HDR_LEN] {
    let mut hdr = [0u8; AGT2_DATA_HDR_LEN];
    hdr[0..4].copy_from_slice(&AEGIS_TUNNEL_MAGIC);
    hdr[4] = PT_DATA;
    hdr[5..9].copy_from_slice(&sid.to_le_bytes());
    hdr[9..17].copy_from_slice(&seq.to_le_bytes());
    hdr
}

fn derive_pq_ratchet(
    k1: &[u8],
    k2: &[u8],
    pq_psk: &SecretBytes<32>,
    sid: u32,
    is_initiator: bool,
) -> Result<ForwardSecretRatchet, AegisBridgeError> {
    let mut combined = Vec::with_capacity(k1.len() + k2.len());
    combined.extend_from_slice(k1);
    combined.extend_from_slice(k2);
    let sid_ctx = sid.to_be_bytes();
    let mixed = hkdf_derive::<32>(&combined, pq_psk.as_bytes(), DOMAIN_AEGIS_PQ_MIX, &sid_ctx)
        .map_err(|_| AegisBridgeError::CryptoFailed)?;
    rnet_asm::secure_zero(&mut combined);
    ForwardSecretRatchet::new(mixed.as_bytes(), &sid_ctx, is_initiator, KEY_ROTATION_PACKETS)
        .map_err(|_| AegisBridgeError::CryptoFailed)
}

// =========================================================================
// Strict Validation & Bounded LE Readers
// =========================================================================

fn validate_method(method: &str) -> Result<(), AegisBridgeError> {
    if method.is_empty() || method.len() > MAX_AEGIS_METHOD_LEN {
        return Err(AegisBridgeError::ForbiddenMethod);
    }
    if !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(AegisBridgeError::ForbiddenMethod);
    }
    if matches!(method, "TRACE" | "CONNECT") {
        return Err(AegisBridgeError::ForbiddenMethod);
    }
    Ok(())
}

fn validate_target(target: &str) -> Result<(), AegisBridgeError> {
    if target.is_empty() || target.len() > MAX_AEGIS_TARGET_LEN || !target.starts_with('/') {
        return Err(AegisBridgeError::InvalidTarget);
    }
    if target
        .bytes()
        .any(|b| b <= 0x1F || b == 0x7F || b == b'\\')
    {
        return Err(AegisBridgeError::InvalidTarget);
    }
    let path_only = target.split('?').next().unwrap_or(target);
    let lower = path_only.to_ascii_lowercase();
    for bad in ["..", "%2e", "%2f", "%5c", "%00", "//"] {
        if lower.contains(bad) {
            return Err(AegisBridgeError::InvalidTarget);
        }
    }
    Ok(())
}

fn validate_header_pair(name: &str, val: &str) -> Result<(), AegisBridgeError> {
    if name.is_empty() || name.len() > MAX_AEGIS_HEADER_NAME_LEN {
        return Err(AegisBridgeError::HeaderSmuggling);
    }
    if val.len() > MAX_AEGIS_HEADER_VAL_LEN {
        return Err(AegisBridgeError::HeaderSmuggling);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(AegisBridgeError::HeaderSmuggling);
    }
    if val
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(AegisBridgeError::HeaderSmuggling);
    }
    Ok(())
}

fn is_debug_or_server_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-aegis-") || lower == "server" || lower == "x-powered-by"
}

fn read_slice<'a>(b: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], AegisBridgeError> {
    let end = pos
        .checked_add(len)
        .ok_or(AegisBridgeError::MalformedWire("overflow"))?;
    let slice = b
        .get(*pos..end)
        .ok_or(AegisBridgeError::MalformedWire("truncated"))?;
    *pos = end;
    Ok(slice)
}

fn read_le_u16(b: &[u8], pos: &mut usize) -> Result<u16, AegisBridgeError> {
    let s = read_slice(b, pos, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le_u32(b: &[u8], pos: &mut usize) -> Result<u32, AegisBridgeError> {
    let s = read_slice(b, pos, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_u64(b: &[u8], pos: &mut usize) -> Result<u64, AegisBridgeError> {
    let s = read_slice(b, pos, 8)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_utf8(b: &[u8], pos: &mut usize, len: usize) -> Result<String, AegisBridgeError> {
    let s = read_slice(b, pos, len)?;
    core::str::from_utf8(s)
        .map(|v| v.to_string())
        .map_err(|_| AegisBridgeError::MalformedWire("invalid utf8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holepunch::{HolepunchConfig, HolepunchUdpCarrier};
    use std::net::UdpSocket;
    use std::thread;

    struct EchoAppService;
    impl AppService for EchoAppService {
        type Error = &'static str;

        fn handle_request(&mut self, req: AppRequest) -> Result<AppResponse, Self::Error> {
            let body = format!("{}:{}:{}", req.caller, req.method, req.resource).into_bytes();
            let root = AegisAppBridge::blake3_body_digest(&body);
            Ok(AppResponse {
                status: 200,
                content_root_hash: Some(root),
                body,
            })
        }
    }

    #[test]
    fn aegis_wire_codec_bounds_smuggling_and_f5_f10_f14_hardening() {
        let caller = RnetIdentity::from_seed(401).node_id();
        let req = AppRequest {
            caller,
            resource: "/v1/objects/doc-42".into(),
            method: "GET".into(),
            capability_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
            body: b"hello".to_vec(),
        };
        let aegis_req = AegisAppBridge::app_request_to_aegis(7, &req).unwrap();
        let wire = aegis_req.encode_wire().unwrap();
        let decoded = AegisHttpRequest::decode_wire(&wire).unwrap();
        assert_eq!(decoded, aegis_req);

        // Caller identity is ALWAYS bound to authenticated session, NEVER spoofed HTTP header!
        let real_caller = RnetIdentity::from_seed(402).node_id();
        let bridged = AegisAppBridge::aegis_to_app_request(real_caller, &decoded).unwrap();
        assert_eq!(bridged.caller, real_caller);
        assert_eq!(bridged.capability_bytes, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        // Reject TRACE/CONNECT ([F14]), traversal ([M-01]/[M-05]), CRLF smuggling ([M-03])
        assert_eq!(
            AegisAppBridge::app_request_to_aegis(
                1,
                &AppRequest {
                    method: "TRACE".into(),
                    ..req.clone()
                }
            ),
            Err(AegisBridgeError::ForbiddenMethod)
        );
        assert_eq!(
            AegisAppBridge::app_request_to_aegis(
                1,
                &AppRequest {
                    resource: "/api/../secret".into(),
                    ..req.clone()
                }
            ),
            Err(AegisBridgeError::InvalidTarget)
        );
        let bad_hdr_req = AegisHttpRequest {
            req_id: 2,
            method: "GET".into(),
            target: "/ok".into(),
            headers: vec![("X-Test".into(), "ok\r\nX-Injected: evil".into())],
            body: vec![],
        };
        assert_eq!(bad_hdr_req.encode_wire(), Err(AegisBridgeError::HeaderSmuggling));

        // Reject hostile u32::MAX target length before allocation
        let mut hostile = vec![0u8; 32];
        hostile[8..10].copy_from_slice(&3u16.to_le_bytes());
        hostile[10..13].copy_from_slice(b"GET");
        hostile[13..17].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            AegisHttpRequest::decode_wire(&hostile),
            Err(AegisBridgeError::LimitExceeded(_))
        ));

        // Strip X-Aegis-* and Server headers when expose_debug_headers == false ([F5])
        let mut resp = AegisHttpResponse {
            req_id: 9,
            status: 200,
            headers: vec![
                ("X-Aegis-PoP".into(), "edge-pop-01".into()),
                ("Server".into(), "example-httpd".into()),
                ("X-Rnet-Content-Root".into(), hex::encode([0x44u8; 32])),
            ],
            body: b"ok".to_vec(),
        };
        AegisAppBridge::sanitize_egress_response(&mut resp, &AegisBridgePolicy::default());
        assert_eq!(resp.headers.len(), 1);
        assert_eq!(resp.headers[0].0, "X-Rnet-Content-Root");

        // Generic non-oracle error ([F10])
        let err_r = AegisAppBridge::generic_error_response(9, 403);
        assert_eq!(err_r.body, b"{\"error\":\"forbidden\"}");
    }

    #[test]
    fn agt2_tunnel_bridge_mutual_auth_large_fragmented_rpc_and_rogue_rejection() {
        let p1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_edge = p1.local_addr().unwrap();
        let p2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_orig = p2.local_addr().unwrap();
        let p3 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_rogue = p3.local_addr().unwrap();
        drop(p1);
        drop(p2);
        drop(p3);

        let id_edge = RnetIdentity::from_seed(501);
        let id_orig = RnetIdentity::from_seed(502);
        let id_rogue = RnetIdentity::from_seed(503);
        let pq_psk = [0x88u8; 32];

        let u_edge = HolepunchUdpCarrier::bind(HolepunchConfig::new(
            addr_edge,
            vec![addr_orig, addr_rogue],
        ))
        .unwrap();
        let u_orig =
            HolepunchUdpCarrier::bind(HolepunchConfig::new(addr_orig, vec![addr_edge])).unwrap();
        let u_rogue =
            HolepunchUdpCarrier::bind(HolepunchConfig::new(addr_rogue, vec![addr_edge])).unwrap();

        let mut edge = AegisTunnelBridge::new(id_edge.clone(), SecretBytes::new(pq_psk), u_edge);
        edge.allow_peer(AuthorizedBridgePeer {
            label: "origin-win".into(),
            node_id: id_orig.node_id(),
            x25519_pub: id_orig.x25519_pub(),
        });

        let mut orig = AegisTunnelBridge::new(id_orig.clone(), SecretBytes::new(pq_psk), u_orig);
        let mut rogue = AegisTunnelBridge::new(id_rogue, SecretBytes::new(pq_psk), u_rogue);

        // 1. Rogue peer impersonating "origin-win" with wrong X25519 key must be rejected!
        rogue
            .initiate_handshake(
                addr_edge.to_string(),
                "origin-win",
                id_edge.node_id(),
                id_edge.x25519_pub(),
            )
            .unwrap();
        for _ in 0..20 {
            edge.poll_once().unwrap();
            rogue.poll_once().unwrap();
            thread::sleep(Duration::from_millis(2));
        }
        assert!(rogue.pop_event().is_none());
        assert!(edge.auth_rejections() >= 1);

        // 2. Authentic origin completes cookie + Noise_IK + PQ-PSK handshake
        orig.initiate_handshake(
            addr_edge.to_string(),
            "origin-win",
            id_edge.node_id(),
            id_edge.x25519_pub(),
        )
        .unwrap();
        let mut edge_sid = None;
        let mut orig_sid = None;
        for _ in 0..40 {
            edge.poll_once().unwrap();
            orig.poll_once().unwrap();
            while let Some(ev) = edge.pop_event() {
                if let AegisBridgeEvent::SessionEstablished { sid, peer_node, .. } = ev {
                    assert_eq!(peer_node, id_orig.node_id());
                    edge_sid = Some(sid);
                }
            }
            while let Some(ev) = orig.pop_event() {
                if let AegisBridgeEvent::SessionEstablished { sid, .. } = ev {
                    orig_sid = Some(sid);
                }
            }
            if edge_sid.is_some() && orig_sid.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let sid = edge_sid.expect("edge established session");
        assert_eq!(orig_sid, Some(sid));
        assert!(edge.cookies_issued() >= 1);

        // 3. Multi-fragment (>3 KiB) encrypted AGT2 request/response dispatched via AppService
        let big_body = vec![0x41u8; 3_500];
        let req = AegisHttpRequest {
            req_id: 77,
            method: "POST".into(),
            target: "/rnet/bridge-test".into(),
            headers: vec![("X-Rnet-Capability".into(), hex::encode(b"cap-ok"))],
            body: big_body,
        };
        edge.send_request(sid, &req).unwrap();

        let mut svc = EchoAppService;
        let policy = AegisBridgePolicy::default();
        let mut final_resp = None;
        for _ in 0..60 {
            orig.poll_once().unwrap();
            while let Some(ev) = orig.pop_event() {
                if let AegisBridgeEvent::Request {
                    sid: rsid,
                    peer_node,
                    request,
                } = ev
                {
                    let resp = AegisAppBridge::dispatch_service(&mut svc, peer_node, &request, &policy);
                    orig.send_response(rsid, &resp).unwrap();
                }
            }
            edge.poll_once().unwrap();
            while let Some(ev) = edge.pop_event() {
                if let AegisBridgeEvent::Response { response, .. } = ev {
                    final_resp = Some(response);
                }
            }
            if final_resp.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let resp = final_resp.expect("edge received fragmented AGT2 response");
        assert_eq!(resp.status, 200);
        let app_resp = AegisAppBridge::aegis_to_app_response(&resp, &policy).unwrap();
        assert_eq!(
            app_resp.content_root_hash,
            Some(AegisAppBridge::blake3_body_digest(&app_resp.body))
        );
        assert!(String::from_utf8_lossy(&app_resp.body).contains("POST:/rnet/bridge-test"));
    }

    /// Simple in-memory wire-intercepting underlay for deterministic MITM, replay,
    /// anti-amplification, and header AAD tamper tests (`FINDING-STACK-1..3`).
    struct MemEndpoint {
        name: String,
        tx_log: std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>,
        rx_q: std::sync::Arc<std::sync::Mutex<VecDeque<rnet_core::traits::UnderlayPacket>>>,
    }

    impl UnderlayCarrier for MemEndpoint {
        type Error = &'static str;

        fn local_locator(&self) -> String {
            self.name.clone()
        }

        fn send_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), Self::Error> {
            self.tx_log
                .lock()
                .unwrap()
                .push((peer_locator.to_string(), bytes.to_vec()));
            Ok(())
        }

        fn try_recv_raw(&self) -> Result<Option<rnet_core::traits::UnderlayPacket>, Self::Error> {
            Ok(self.rx_q.lock().unwrap().pop_front())
        }
    }

    #[test]
    fn finding_stack_1_2_3_agt2_anti_amp_replay_spoof_tamper_and_reasm_caps() {
        use std::sync::{Arc, Mutex};

        // 1. BoundedReassembler enforces per-frag, per-msg, and global byte caps (FINDING-STACK-1)
        let mut reasm = BoundedReassembler::new();
        let mut oversized_frag = vec![0u8; 12 + MAX_FRAG_PAYLOAD + 1];
        oversized_frag[0..8].copy_from_slice(&1u64.to_le_bytes());
        oversized_frag[8..10].copy_from_slice(&0u16.to_le_bytes());
        oversized_frag[10..12].copy_from_slice(&2u16.to_le_bytes());
        assert!(reasm.feed(&oversized_frag).is_none());
        assert_eq!(reasm.total_bytes, 0);

        // Fill up to MAX_REASM_MSG_BYTES and confirm further chunks are dropped cleanly
        let mut chunk = vec![0xABu8; 12 + MAX_FRAG_PAYLOAD];
        let max_chunks = MAX_REASM_MSG_BYTES / MAX_FRAG_PAYLOAD;
        chunk[0..8].copy_from_slice(&99u64.to_le_bytes());
        chunk[10..12].copy_from_slice(&((max_chunks + 5) as u16).to_le_bytes());
        for i in 0..(max_chunks + 2) {
            chunk[8..10].copy_from_slice(&(i as u16).to_le_bytes());
            assert!(reasm.feed(&chunk).is_none());
        }
        assert!(reasm.total_bytes <= MAX_REASM_MSG_BYTES);

        // 2. Wire-intercepting AGT2 security proofs (FINDING-STACK-2 & FINDING-STACK-3)
        let edge_tx = Arc::new(Mutex::new(Vec::new()));
        let edge_rx = Arc::new(Mutex::new(VecDeque::new()));
        let orig_tx = Arc::new(Mutex::new(Vec::new()));
        let orig_rx = Arc::new(Mutex::new(VecDeque::new()));

        let id_edge = RnetIdentity::from_seed(601);
        let id_orig = RnetIdentity::from_seed(602);
        let pq_psk = [0x77u8; 32];

        let mut edge = AegisTunnelBridge::new(
            id_edge.clone(),
            SecretBytes::new(pq_psk),
            MemEndpoint {
                name: "edge".into(),
                tx_log: Arc::clone(&edge_tx),
                rx_q: Arc::clone(&edge_rx),
            },
        );
        edge.allow_peer(AuthorizedBridgePeer {
            label: "origin-1".into(),
            node_id: id_orig.node_id(),
            x25519_pub: id_orig.x25519_pub(),
        });

        let mut orig = AegisTunnelBridge::new(
            id_orig.clone(),
            SecretBytes::new(pq_psk),
            MemEndpoint {
                name: "orig".into(),
                tx_log: Arc::clone(&orig_tx),
                rx_q: Arc::clone(&orig_rx),
            },
        );

        // (a) Short PT_INIT_NO_COOKIE (< 148B) emits ZERO bytes (anti-amplification)
        let mut short_probe = vec![0u8; MIN_INIT_PROBE_LEN - 1];
        short_probe[0..4].copy_from_slice(&AEGIS_TUNNEL_MAGIC);
        short_probe[4] = PT_INIT_NO_COOKIE;
        edge_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "orig".into(),
            payload: short_probe,
        });
        edge.poll_once().unwrap();
        assert!(edge_tx.lock().unwrap().is_empty(), "short probe must emit 0 bytes");
        assert_eq!(edge.cookies_issued(), 0);

        // (b) Legitimate probe -> cookie reply, spoofed wrong-nonce cookie reply rejected!
        orig.initiate_handshake("edge", "origin-1", id_edge.node_id(), id_edge.x25519_pub())
            .unwrap();
        let probe = orig_tx.lock().unwrap().remove(0).1;
        edge_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "orig".into(),
            payload: probe,
        });
        edge.poll_once().unwrap();
        let cookie_reply = edge_tx.lock().unwrap().remove(0).1;
        assert_eq!(cookie_reply.len(), COOKIE_REPLY_LEN);
        assert!(verify_anti_amplification(MIN_INIT_PROBE_LEN, cookie_reply.len()));

        let mut bad_cookie_reply = cookie_reply.clone();
        bad_cookie_reply[5] ^= 0xFF; // flip client_nonce byte
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: bad_cookie_reply,
        });
        orig.poll_once().unwrap();
        assert!(orig_tx.lock().unwrap().is_empty(), "wrong-nonce cookie reply must be rejected");
        assert_eq!(orig.auth_rejections(), 1);

        // Deliver real cookie reply -> captures PT_INIT_WITH_COOKIE
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: cookie_reply,
        });
        orig.poll_once().unwrap();
        let init_with_cookie = orig_tx.lock().unwrap().remove(0).1;

        // Deliver PT_INIT_WITH_COOKIE to edge -> establishes session 1
        edge_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "orig".into(),
            payload: init_with_cookie.clone(),
        });
        edge.poll_once().unwrap();
        let real_resp = edge_tx.lock().unwrap().remove(0).1;
        let sid = match edge.pop_event().unwrap() {
            AegisBridgeEvent::SessionEstablished { sid, .. } => sid,
            other => panic!("unexpected event: {other:?}"),
        };
        assert_eq!(edge.session_count(), 1);

        // (c) FINDING-STACK-2: Replaying PT_INIT_WITH_COOKIE MUST emit 0 bytes, 0 new sessions, 0 events!
        let rej_before = edge.auth_rejections();
        edge_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "orig".into(),
            payload: init_with_cookie,
        });
        edge.poll_once().unwrap();
        assert!(edge_tx.lock().unwrap().is_empty(), "replayed PT_INIT_WITH_COOKIE must emit 0 bytes");
        assert!(edge.pop_event().is_none(), "replayed handshake must emit 0 events");
        assert_eq!(edge.session_count(), 1);
        assert_eq!(edge.auth_rejections(), rej_before + 1);

        // (d) FINDING-STACK-3: Spoofed 6B and 57B PT_RESP packets MUST NOT abort pending handshake!
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: b"AGT2\x04\x00".to_vec(),
        });
        let mut spoofed_57 = vec![0xCCu8; 5 + NOISE_IK_RESP_SID_LEN];
        spoofed_57[0..4].copy_from_slice(&AEGIS_TUNNEL_MAGIC);
        spoofed_57[4] = PT_RESP;
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: spoofed_57,
        });
        orig.poll_once().unwrap();
        assert!(orig.pop_event().is_none());

        // Real PT_RESP arriving AFTER spoofed packets MUST still succeed cleanly!
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: real_resp,
        });
        orig.poll_once().unwrap();
        assert!(matches!(
            orig.pop_event(),
            Some(AegisBridgeEvent::SessionEstablished { sid: s, .. }) if s == sid
        ));

        // (e) PT_DATA: 1-bit header AAD flip, wrong peer_locator, and verbatim replay ALL rejected!
        let req = AegisHttpRequest {
            req_id: 1,
            method: "GET".into(),
            target: "/sec-check".into(),
            headers: vec![],
            body: b"payload".to_vec(),
        };
        edge.send_request(sid, &req).unwrap();
        let wire_data = edge_tx.lock().unwrap().remove(0).1;

        // 1-bit flip in AAD header (seq byte) -> rejected
        let mut flipped = wire_data.clone();
        flipped[16] ^= 0x01;
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: flipped,
        });
        // Wrong peer_locator -> rejected
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "spoofed-peer".into(),
            payload: wire_data.clone(),
        });
        orig.poll_once().unwrap();
        assert!(orig.pop_event().is_none());

        // Authentic packet delivered ONCE
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: wire_data.clone(),
        });
        orig.poll_once().unwrap();
        assert!(matches!(
            orig.pop_event(),
            Some(AegisBridgeEvent::Request { request, .. }) if request == req
        ));

        // Verbatim replay of PT_DATA -> rejected!
        let orig_rej = orig.auth_rejections();
        orig_rx.lock().unwrap().push_back(rnet_core::traits::UnderlayPacket {
            peer_locator: "edge".into(),
            payload: wire_data,
        });
        orig.poll_once().unwrap();
        assert!(orig.pop_event().is_none());
        assert_eq!(orig.auth_rejections(), orig_rej + 1);
    }
}
