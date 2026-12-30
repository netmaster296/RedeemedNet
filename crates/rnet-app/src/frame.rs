//! Hardened binary multiplexed application framing (`RNAP`, `SEC-APP-04`).
//!
//! Wire header (`APP_FRAME_HEADER_LEN = 20` bytes, big-endian):
//! `"RNAP" (4B) || version:1 (1B) || msg_type (1B) || flags (2B) || stream_id (8B) || body_len (4B)`
//!
//! Security guarantees:
//! - Validates `body_len <= max_frame_len` AND `body_len <= remaining` BEFORE
//!   allocating or buffering — hostile `u32::MAX` length prefixes fail in O(1)
//!   time and O(1) RAM.
//! - Rejects ASCII control bytes (`\r`, `\n`, `\0`, `< 0x20`, `0x7F`),
//!   path traversal, duplicate headers, excessive headers, and unknown flags.
//! - `AppStreamMux` caps concurrent open streams, per-stream buffer bytes,
//!   aggregate buffer bytes, and reaps stalled slow partial streams.

use core::fmt;
use std::collections::BTreeMap;

use rnet_core::magic::{MAGIC_APP, PROTOCOL_VERSION};
use rnet_core::{WireReader, WireWriter};

use crate::capability::MAX_CAPABILITY_LEN;
use crate::error::AppError;
use crate::merkle::{MerkleChunkProof, MerkleManifest};
use crate::validate::{
    validate_headers, validate_method, validate_resource_path, MAX_HEADERS, MAX_HEADER_BYTES,
    MAX_HEADER_NAME_LEN, MAX_HEADER_VALUE_LEN, MAX_METHOD_LEN, MAX_RESOURCE_LEN,
};

/// Fixed 20-byte `RNAP` wire frame header length.
pub const APP_FRAME_HEADER_LEN: usize = 20;
/// Maximum payload bytes per single `RNAP` wire frame (256 KiB).
pub const MAX_FRAME_LEN: usize = 256 * 1024;
/// Default cap on simultaneously active streams per `AppStreamMux`.
pub const MAX_CONCURRENT_STREAMS: usize = 64;
/// Hard ceiling on configurable concurrent streams.
pub const HARD_MAX_CONCURRENT_STREAMS: usize = 256;
/// Default per-stream buffered byte cap (512 KiB; strictly >= `APP_FRAME_HEADER_LEN + MAX_FRAME_LEN`).
pub const MAX_STREAM_BUFFER_BYTES: usize = 512 * 1024;
/// Hard ceiling on configurable per-stream buffered bytes (1 MiB).
pub const HARD_MAX_STREAM_BUFFER_BYTES: usize = 1024 * 1024;
/// Default aggregate buffered byte cap across all streams (2 MiB).
pub const MAX_TOTAL_MUX_BUFFER_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling on configurable aggregate mux buffered bytes (4 MiB).
pub const HARD_MAX_TOTAL_MUX_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Default idle timeout for slow/stalled partial streams (seconds).
pub const DEFAULT_STREAM_IDLE_TIMEOUT_SECS: u64 = 15;

/// Frame flag indicating final frame on a stream.
pub const FLAG_END_STREAM: u16 = 0x0001;
/// Frame flag indicating a Merkle manifest accompanies a response.
pub const FLAG_HAS_MERKLE: u16 = 0x0002;
const KNOWN_FLAGS_MASK: u16 = FLAG_END_STREAM | FLAG_HAS_MERKLE;

/// Canonical Layer 7 `RNAP` frame message types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AppMsgType {
    Request = 1,
    Response = 2,
    MerkleChunk = 3,
    StreamReset = 4,
    Ping = 5,
    Pong = 6,
}

impl AppMsgType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Request),
            2 => Some(Self::Response),
            3 => Some(Self::MerkleChunk),
            4 => Some(Self::StreamReset),
            5 => Some(Self::Ping),
            6 => Some(Self::Pong),
            _ => None,
        }
    }
}

/// Wire request payload inside an `AppFrame`.
///
/// Redacts `capability_bytes` in `Debug` and scrubs it via `rnet_asm::secure_zero`
/// on `Drop` (`SEC-CORE-05`, `SEC-CORE-06`, `SEC-APP-04`).
#[derive(Clone, PartialEq, Eq)]
pub struct AppRequestFrame {
    pub method: String,
    pub resource: String,
    pub headers: Vec<(String, String)>,
    pub capability_bytes: Vec<u8>,
    pub body: Vec<u8>,
}

impl fmt::Debug for AppRequestFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppRequestFrame")
            .field("method", &self.method)
            .field("resource", &self.resource)
            .field("headers", &self.headers)
            .field("capability_bytes", &"[REDACTED]")
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for AppRequestFrame {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl AppRequestFrame {
    /// Scrub serialized capability bytes in place.
    pub fn zeroize_secrets(&mut self) {
        rnet_asm::secure_zero(&mut self.capability_bytes);
    }

    pub fn validate(&self) -> Result<(), AppError> {
        validate_method(&self.method)?;
        validate_resource_path(&self.resource)?;
        validate_headers(&self.headers)?;
        if self.capability_bytes.len() > MAX_CAPABILITY_LEN {
            return Err(AppError::LimitExceeded);
        }
        Ok(())
    }

    fn write_to(&self, w: &mut WireWriter) -> Result<(), AppError> {
        self.validate()?;
        w.write_str_u16(&self.method)?;
        w.write_str_u16(&self.resource)?;
        write_headers(w, &self.headers)?;
        w.write_len_prefixed_u32(&self.capability_bytes)?;
        w.write_len_prefixed_u32(&self.body)?;
        Ok(())
    }

    fn read_from(r: &mut WireReader<'_>, max_body: usize) -> Result<Self, AppError> {
        let method = r.read_str_u16(MAX_METHOD_LEN)?.to_string();
        validate_method(&method)?;
        let resource = r.read_str_u16(MAX_RESOURCE_LEN)?.to_string();
        validate_resource_path(&resource)?;
        let headers = read_headers(r)?;
        let capability_bytes = r.read_len_prefixed_u32(MAX_CAPABILITY_LEN)?.to_vec();
        let body = r.read_len_prefixed_u32(max_body)?.to_vec();
        Ok(Self {
            method,
            resource,
            headers,
            capability_bytes,
            body,
        })
    }
}

/// Wire response payload inside an `AppFrame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppResponseFrame {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub manifest: Option<MerkleManifest>,
    pub body: Vec<u8>,
}

impl AppResponseFrame {
    pub fn validate(&self) -> Result<(), AppError> {
        if !(100..=599).contains(&self.status) {
            return Err(AppError::MalformedFrame);
        }
        validate_headers(&self.headers)?;
        if let Some(ref m) = self.manifest {
            m.verify(None)?;
        }
        Ok(())
    }

    fn write_to(&self, w: &mut WireWriter) -> Result<(), AppError> {
        self.validate()?;
        w.write_u16(self.status)?;
        write_headers(w, &self.headers)?;
        match &self.manifest {
            Some(m) => {
                w.write_u8(1)?;
                m.write_to(w)?;
            }
            None => {
                w.write_u8(0)?;
            }
        }
        w.write_len_prefixed_u32(&self.body)?;
        Ok(())
    }

    fn read_from(r: &mut WireReader<'_>, max_body: usize) -> Result<Self, AppError> {
        let status = r.read_u16()?;
        if !(100..=599).contains(&status) {
            return Err(AppError::MalformedFrame);
        }
        let headers = read_headers(r)?;
        let has_manifest = r.read_u8()?;
        let manifest = match has_manifest {
            0 => None,
            1 => {
                let m = MerkleManifest::read_from(r)?;
                m.verify(None)?;
                Some(m)
            }
            _ => return Err(AppError::MalformedFrame),
        };
        let body = r.read_len_prefixed_u32(max_body)?.to_vec();
        Ok(Self {
            status,
            headers,
            manifest,
            body,
        })
    }
}

/// Typed payload carried inside an `AppFrame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppFramePayload {
    Request(AppRequestFrame),
    Response(AppResponseFrame),
    MerkleChunk(MerkleChunkProof),
    StreamReset { error_code: u16 },
    Ping([u8; 8]),
    Pong([u8; 8]),
}

/// Complete binary `RNAP` Layer 7 frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppFrame {
    pub flags: u16,
    pub stream_id: u64,
    pub payload: AppFramePayload,
}

impl AppFrame {
    #[inline]
    pub fn msg_type(&self) -> AppMsgType {
        match &self.payload {
            AppFramePayload::Request(_) => AppMsgType::Request,
            AppFramePayload::Response(_) => AppMsgType::Response,
            AppFramePayload::MerkleChunk(_) => AppMsgType::MerkleChunk,
            AppFramePayload::StreamReset { .. } => AppMsgType::StreamReset,
            AppFramePayload::Ping(_) => AppMsgType::Ping,
            AppFramePayload::Pong(_) => AppMsgType::Pong,
        }
    }

    /// Encode this frame with default `MAX_FRAME_LEN` bound.
    pub fn encode(&self) -> Result<Vec<u8>, AppError> {
        self.encode_with_limit(MAX_FRAME_LEN)
    }

    /// Encode this frame enforcing `max_frame_len`.
    pub fn encode_with_limit(&self, max_frame_len: usize) -> Result<Vec<u8>, AppError> {
        if (self.flags & !KNOWN_FLAGS_MASK) != 0 {
            return Err(AppError::MalformedFrame);
        }
        let mtype = self.msg_type();
        if (self.flags & FLAG_HAS_MERKLE) != 0 && mtype != AppMsgType::Response {
            return Err(AppError::MalformedFrame);
        }
        validate_stream_id_for_type(mtype, self.stream_id)?;

        let mut body_w = WireWriter::with_max_len(max_frame_len);
        match &self.payload {
            AppFramePayload::Request(req) => req.write_to(&mut body_w)?,
            AppFramePayload::Response(resp) => resp.write_to(&mut body_w)?,
            AppFramePayload::MerkleChunk(proof) => proof.write_to(&mut body_w)?,
            AppFramePayload::StreamReset { error_code } => body_w.write_u16(*error_code)?,
            AppFramePayload::Ping(nonce) | AppFramePayload::Pong(nonce) => {
                body_w.write_bytes(nonce)?
            }
        }
        let mut body = body_w.into_vec();
        let res = (|| {
            let body_len = u32::try_from(body.len()).map_err(|_| AppError::LimitExceeded)?;
            let total_cap = APP_FRAME_HEADER_LEN
                .checked_add(body.len())
                .ok_or(AppError::LimitExceeded)?;
            let mut w = WireWriter::with_max_len(total_cap);
            w.write_magic(MAGIC_APP)?;
            w.write_u8(PROTOCOL_VERSION)?;
            w.write_u8(mtype as u8)?;
            w.write_u16(self.flags)?;
            w.write_u64(self.stream_id)?;
            w.write_u32(body_len)?;
            w.write_bytes(&body)?;
            Ok(w.into_vec())
        })();
        // Always scrub temporary body buffer (may contain serialized capability tokens).
        rnet_asm::secure_zero(&mut body);
        res
    }

    /// Decode a standalone frame using default `MAX_FRAME_LEN`, rejecting
    /// trailing bytes and hostile length prefixes before allocation.
    pub fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        Self::decode_with_limit(bytes, MAX_FRAME_LEN)
    }

    /// Decode a standalone frame enforcing `max_frame_len`.
    pub fn decode_with_limit(bytes: &[u8], max_frame_len: usize) -> Result<Self, AppError> {
        let mut r = WireReader::new(bytes);
        let hdr = read_frame_header(&mut r, max_frame_len)?;
        let body_slice = r.read_bytes(hdr.body_len)?;
        r.finish()?;
        decode_frame_body(hdr, body_slice)
    }
}

#[derive(Clone, Copy, Debug)]
struct FrameHeader {
    msg_type: AppMsgType,
    flags: u16,
    stream_id: u64,
    body_len: usize,
}

fn validate_stream_id_for_type(msg_type: AppMsgType, stream_id: u64) -> Result<(), AppError> {
    match msg_type {
        AppMsgType::Ping | AppMsgType::Pong => {
            if stream_id != 0 {
                return Err(AppError::MalformedFrame);
            }
        }
        AppMsgType::Request
        | AppMsgType::Response
        | AppMsgType::MerkleChunk
        | AppMsgType::StreamReset => {
            if stream_id == 0 {
                return Err(AppError::MalformedFrame);
            }
        }
    }
    Ok(())
}

fn read_frame_header(r: &mut WireReader<'_>, max_frame_len: usize) -> Result<FrameHeader, AppError> {
    r.expect_magic(MAGIC_APP)?;
    let ver = r.read_u8()?;
    if ver != PROTOCOL_VERSION {
        return Err(AppError::MalformedFrame);
    }
    let raw_type = r.read_u8()?;
    let msg_type = AppMsgType::from_u8(raw_type).ok_or(AppError::MalformedFrame)?;
    let flags = r.read_u16()?;
    if (flags & !KNOWN_FLAGS_MASK) != 0 {
        return Err(AppError::MalformedFrame);
    }
    if (flags & FLAG_HAS_MERKLE) != 0 && msg_type != AppMsgType::Response {
        return Err(AppError::MalformedFrame);
    }
    let stream_id = r.read_u64()?;
    validate_stream_id_for_type(msg_type, stream_id)?;
    let raw_body_len = r.read_u32()?;
    let body_len = usize::try_from(raw_body_len).map_err(|_| AppError::LimitExceeded)?;
    if body_len > max_frame_len {
        return Err(AppError::LimitExceeded);
    }
    Ok(FrameHeader {
        msg_type,
        flags,
        stream_id,
        body_len,
    })
}

fn decode_frame_body(hdr: FrameHeader, body_slice: &[u8]) -> Result<AppFrame, AppError> {
    let mut sub = WireReader::new(body_slice);
    let payload = match hdr.msg_type {
        AppMsgType::Request => {
            AppFramePayload::Request(AppRequestFrame::read_from(&mut sub, hdr.body_len)?)
        }
        AppMsgType::Response => {
            let resp = AppResponseFrame::read_from(&mut sub, hdr.body_len)?;
            if (hdr.flags & FLAG_HAS_MERKLE) != 0 && resp.manifest.is_none() {
                return Err(AppError::MalformedFrame);
            }
            AppFramePayload::Response(resp)
        }
        AppMsgType::MerkleChunk => {
            AppFramePayload::MerkleChunk(MerkleChunkProof::read_from(&mut sub)?)
        }
        AppMsgType::StreamReset => AppFramePayload::StreamReset {
            error_code: sub.read_u16()?,
        },
        AppMsgType::Ping => AppFramePayload::Ping(sub.read_array::<8>()?),
        AppMsgType::Pong => AppFramePayload::Pong(sub.read_array::<8>()?),
    };
    sub.finish()?;
    Ok(AppFrame {
        flags: hdr.flags,
        stream_id: hdr.stream_id,
        payload,
    })
}

fn write_headers(w: &mut WireWriter, headers: &[(String, String)]) -> Result<(), AppError> {
    validate_headers(headers)?;
    w.write_u16(headers.len() as u16)?;
    for (k, v) in headers {
        w.write_str_u16(k)?;
        w.write_str_u16(v)?;
    }
    Ok(())
}

fn read_headers(r: &mut WireReader<'_>) -> Result<Vec<(String, String)>, AppError> {
    let count = r.read_u16()? as usize;
    if count > MAX_HEADERS {
        return Err(AppError::LimitExceeded);
    }
    // Each header requires at least 4 bytes for the two u16 length prefixes.
    let min_bytes = count.checked_mul(4).ok_or(AppError::LimitExceeded)?;
    if min_bytes > r.remaining() {
        return Err(AppError::MalformedFrame);
    }
    let mut headers = Vec::with_capacity(count);
    let mut total_bytes = 0usize;
    for _ in 0..count {
        let k = r.read_str_u16(MAX_HEADER_NAME_LEN)?.to_string();
        let v = r.read_str_u16(MAX_HEADER_VALUE_LEN)?.to_string();
        total_bytes = total_bytes
            .checked_add(k.len())
            .and_then(|n| n.checked_add(v.len()))
            .ok_or(AppError::LimitExceeded)?;
        if total_bytes > MAX_HEADER_BYTES {
            return Err(AppError::LimitExceeded);
        }
        headers.push((k, v));
    }
    validate_headers(&headers)?;
    Ok(headers)
}

/// Hardened configuration for `AppStreamMux` (`SEC-APP-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MuxConfig {
    pub max_frame_len: usize,
    pub max_concurrent_streams: usize,
    pub max_stream_buffer_bytes: usize,
    pub max_total_buffer_bytes: usize,
    pub stream_idle_timeout_secs: u64,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            max_frame_len: MAX_FRAME_LEN,
            max_concurrent_streams: MAX_CONCURRENT_STREAMS,
            max_stream_buffer_bytes: MAX_STREAM_BUFFER_BYTES,
            max_total_buffer_bytes: MAX_TOTAL_MUX_BUFFER_BYTES,
            stream_idle_timeout_secs: DEFAULT_STREAM_IDLE_TIMEOUT_SECS,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ActiveStream {
    last_activity_unix: u64,
    accumulated_bytes: usize,
}

/// Bounded binary stream multiplexer with incremental byte-stream decoding
/// and slow-partial-stream DoS reaping (`SEC-APP-04`).
#[derive(Debug)]
pub struct AppStreamMux {
    config: MuxConfig,
    ingress_buf: Vec<u8>,
    ingress_started_unix: Option<u64>,
    active_streams: BTreeMap<u64, ActiveStream>,
    total_stream_bytes: usize,
}

impl AppStreamMux {
    /// Construct a stream multiplexer with hardened default bounds.
    pub fn new() -> Self {
        Self::with_config(MuxConfig::default()).expect("default mux config is valid")
    }

    /// Construct a stream multiplexer with explicit bounded limits.
    pub fn with_config(config: MuxConfig) -> Result<Self, AppError> {
        if config.max_frame_len == 0 || config.max_frame_len > MAX_FRAME_LEN {
            return Err(AppError::InvalidParameter("max_frame_len out of bounds"));
        }
        if config.max_concurrent_streams == 0
            || config.max_concurrent_streams > HARD_MAX_CONCURRENT_STREAMS
        {
            return Err(AppError::InvalidParameter(
                "max_concurrent_streams out of bounds",
            ));
        }
        let min_stream_buf = APP_FRAME_HEADER_LEN
            .checked_add(config.max_frame_len)
            .ok_or(AppError::InvalidParameter("max_frame_len overflow"))?;
        if config.max_stream_buffer_bytes < min_stream_buf
            || config.max_stream_buffer_bytes > HARD_MAX_STREAM_BUFFER_BYTES
        {
            return Err(AppError::InvalidParameter(
                "max_stream_buffer_bytes out of bounds",
            ));
        }
        if config.max_total_buffer_bytes < config.max_stream_buffer_bytes
            || config.max_total_buffer_bytes > HARD_MAX_TOTAL_MUX_BUFFER_BYTES
        {
            return Err(AppError::InvalidParameter(
                "max_total_buffer_bytes out of bounds",
            ));
        }
        Ok(Self {
            config,
            ingress_buf: Vec::new(),
            ingress_started_unix: None,
            active_streams: BTreeMap::new(),
            total_stream_bytes: 0,
        })
    }

    #[inline]
    pub fn config(&self) -> MuxConfig {
        self.config
    }

    #[inline]
    pub fn active_stream_count(&self) -> usize {
        self.active_streams.len()
    }

    #[inline]
    pub fn ingress_buffered_bytes(&self) -> usize {
        self.ingress_buf.len()
    }

    #[inline]
    pub fn total_stream_bytes(&self) -> usize {
        self.total_stream_bytes
    }

    /// Feed untrusted wire bytes incrementally into the multiplexer and extract
    /// all complete, validated `AppFrame`s.
    ///
    /// Inspects the 20-byte header as soon as available so hostile `u32::MAX`
    /// length prefixes or invalid magics are rejected immediately without
    /// buffering unbounded data.
    pub fn feed_bytes(
        &mut self,
        incoming: &[u8],
        now_unix: u64,
    ) -> Result<Vec<AppFrame>, AppError> {
        if incoming.is_empty() {
            return Ok(Vec::new());
        }
        // Defeat Slowloris 1-byte-per-interval trickles: a partial frame that
        // began earlier than `stream_idle_timeout_secs` ago is aborted fail-closed.
        if let Some(started) = self.ingress_started_unix {
            if !self.ingress_buf.is_empty()
                && now_unix.saturating_sub(started) > self.config.stream_idle_timeout_secs
            {
                self.clear_ingress();
                return Err(AppError::LimitExceeded);
            }
        } else {
            self.ingress_started_unix = Some(now_unix);
        }

        let prev_streams = self.active_streams.clone();
        let prev_total = self.total_stream_bytes;
        let mut frames = Vec::new();
        let mut cursor = 0usize;

        while cursor < incoming.len() {
            if self.ingress_buf.is_empty() {
                self.ingress_started_unix = Some(now_unix);
            }
            // Fill header bytes first (never exceeds APP_FRAME_HEADER_LEN).
            if self.ingress_buf.len() < APP_FRAME_HEADER_LEN {
                let need = APP_FRAME_HEADER_LEN - self.ingress_buf.len();
                let take = need.min(incoming.len() - cursor);
                self.ingress_buf
                    .extend_from_slice(&incoming[cursor..cursor + take]);
                cursor += take;
                if self.ingress_buf.len() < APP_FRAME_HEADER_LEN {
                    break;
                }
            }

            // Validate header BEFORE accepting/allocating frame payload bytes!
            let mut hdr_reader = WireReader::new(&self.ingress_buf[..APP_FRAME_HEADER_LEN]);
            let hdr = match read_frame_header(&mut hdr_reader, self.config.max_frame_len) {
                Ok(h) => h,
                Err(e) => {
                    self.clear_ingress();
                    self.active_streams = prev_streams;
                    self.total_stream_bytes = prev_total;
                    return Err(e);
                }
            };

            let total_frame_len = APP_FRAME_HEADER_LEN
                .checked_add(hdr.body_len)
                .ok_or(AppError::LimitExceeded)?;

            if self.ingress_buf.len() < total_frame_len {
                let need = total_frame_len - self.ingress_buf.len();
                let take = need.min(incoming.len() - cursor);
                self.ingress_buf
                    .extend_from_slice(&incoming[cursor..cursor + take]);
                cursor += take;
            }

            if self.ingress_buf.len() < total_frame_len {
                // Valid partial frame within bounds; wait for remaining bytes.
                break;
            }

            let frame = match decode_frame_body(
                hdr,
                &self.ingress_buf[APP_FRAME_HEADER_LEN..total_frame_len],
            ) {
                Ok(f) => f,
                Err(e) => {
                    self.clear_ingress();
                    self.active_streams = prev_streams;
                    self.total_stream_bytes = prev_total;
                    return Err(e);
                }
            };
            self.clear_ingress();
            if let Err(e) = self.track_stream_frame(&frame, hdr.body_len, now_unix) {
                self.active_streams = prev_streams;
                self.total_stream_bytes = prev_total;
                return Err(e);
            }
            frames.push(frame);
        }

        if self.ingress_buf.is_empty() {
            self.ingress_started_unix = None;
        }
        Ok(frames)
    }

    /// Evict slow/stalled open streams and incomplete partial ingress headers
    /// whose idle/frame duration exceeds `stream_idle_timeout_secs` (`SEC-APP-04`).
    ///
    /// Returns the number of reaped streams (plus 1 if a stalled partial frame
    /// ingress buffer was dropped).
    pub fn reap_idle_streams(&mut self, now_unix: u64) -> usize {
        let timeout = self.config.stream_idle_timeout_secs;
        let mut reaped = 0usize;

        if let Some(started) = self.ingress_started_unix {
            if !self.ingress_buf.is_empty() && now_unix.saturating_sub(started) > timeout {
                self.clear_ingress();
                reaped += 1;
            }
        }

        let stale_ids: Vec<u64> = self
            .active_streams
            .iter()
            .filter_map(|(&sid, st)| {
                if now_unix.saturating_sub(st.last_activity_unix) > timeout {
                    Some(sid)
                } else {
                    None
                }
            })
            .collect();

        for sid in stale_ids {
            if let Some(removed) = self.active_streams.remove(&sid) {
                self.total_stream_bytes = self
                    .total_stream_bytes
                    .saturating_sub(removed.accumulated_bytes);
                reaped += 1;
            }
        }
        reaped
    }

    /// Explicitly close a stream and release its accounting slot.
    pub fn close_stream(&mut self, stream_id: u64) {
        if let Some(removed) = self.active_streams.remove(&stream_id) {
            self.total_stream_bytes = self
                .total_stream_bytes
                .saturating_sub(removed.accumulated_bytes);
        }
    }

    fn clear_ingress(&mut self) {
        rnet_asm::secure_zero(&mut self.ingress_buf);
        self.ingress_buf.clear();
        self.ingress_buf.shrink_to(APP_FRAME_HEADER_LEN);
        self.ingress_started_unix = None;
    }

    fn track_stream_frame(
        &mut self,
        frame: &AppFrame,
        body_len: usize,
        now_unix: u64,
    ) -> Result<(), AppError> {
        let mtype = frame.msg_type();
        if matches!(mtype, AppMsgType::Ping | AppMsgType::Pong) {
            return Ok(());
        }
        if matches!(mtype, AppMsgType::StreamReset) {
            self.close_stream(frame.stream_id);
            return Ok(());
        }

        let is_new = !self.active_streams.contains_key(&frame.stream_id);
        if is_new && self.active_streams.len() >= self.config.max_concurrent_streams {
            return Err(AppError::StreamLimitExceeded);
        }

        let frame_cost = APP_FRAME_HEADER_LEN
            .checked_add(body_len)
            .ok_or(AppError::LimitExceeded)?;

        let prev_stream_bytes = self
            .active_streams
            .get(&frame.stream_id)
            .map(|s| s.accumulated_bytes)
            .unwrap_or(0);
        let next_stream_bytes = prev_stream_bytes
            .checked_add(frame_cost)
            .ok_or(AppError::LimitExceeded)?;
        if next_stream_bytes > self.config.max_stream_buffer_bytes {
            return Err(AppError::LimitExceeded);
        }
        let next_total_bytes = self
            .total_stream_bytes
            .checked_add(frame_cost)
            .ok_or(AppError::LimitExceeded)?;
        if next_total_bytes > self.config.max_total_buffer_bytes {
            return Err(AppError::LimitExceeded);
        }

        if (frame.flags & FLAG_END_STREAM) != 0 {
            // Stream completes on this frame; release slot if it existed.
            self.close_stream(frame.stream_id);
        } else {
            self.active_streams.insert(
                frame.stream_id,
                ActiveStream {
                    last_activity_unix: now_unix,
                    accumulated_bytes: next_stream_bytes,
                },
            );
            self.total_stream_bytes = next_total_bytes;
        }
        Ok(())
    }
}

impl Default for AppStreamMux {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AppStreamMux {
    fn drop(&mut self) {
        self.clear_ingress();
    }
}
