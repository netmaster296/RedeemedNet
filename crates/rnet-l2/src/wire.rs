//! Canonical `RNL2` binary wire header and strict bounded codecs (`SEC-CORE-04`).
//!
//! Every frame on the wire begins with the exact 26-byte big-endian header:
//! `"RNL2" (4B) || version:1 (1B) || ftype (1B) || flags (1B) || hop_limit (1B) ||
//!  link_id (8B) || seq (8B) || payload_len (2B)`.
//!
//! For encrypted frames (`Data`, `LinkState`, `Keepalive`), all 26 bytes of the
//! header are bound verbatim as ChaCha20-Poly1305 AEAD Associated Data (AAD).

use rnet_core::cookie::MIN_INIT_PROBE_LEN;
use rnet_core::types::magic::{MAGIC_L2, PROTOCOL_VERSION};
use rnet_core::types::{LinkId, NodeId};
use rnet_core::wire::{WireError, WireReader, WireWriter};

/// Fixed byte length of the canonical `RNL2` frame header.
pub const L2_HEADER_LEN: usize = 26;

/// Poly1305 AEAD authentication tag length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Maximum user/L3 payload bytes carried inside a single L2 `Data` frame.
pub const MAX_L2_PAYLOAD_LEN: usize = 16_384;

/// Inner plaintext framing overhead for `Data` (`src_node:32 + dst_node:32 + len:2`).
pub const DATA_INNER_OVERHEAD: usize = 32 + 32 + 2;

/// Maximum encrypted wire payload bytes for any `RNL2` frame.
pub const MAX_L2_WIRE_PAYLOAD_LEN: usize = MAX_L2_PAYLOAD_LEN + DATA_INNER_OVERHEAD + AEAD_TAG_LEN;

/// Hard upper bound on any raw underlay packet accepted by `rnet-l2`.
pub const MAX_L2_WIRE_FRAME_LEN: usize = L2_HEADER_LEN + MAX_L2_WIRE_PAYLOAD_LEN;

/// Maximum total wire length of an unauthenticated `InitProbe`.
pub const MAX_PROBE_WIRE_LEN: usize = 512;

/// Minimum `InitProbe` payload length so the full frame is `>= MIN_INIT_PROBE_LEN` (148B).
pub const MIN_PROBE_PAYLOAD_LEN: usize = MIN_INIT_PROBE_LEN - L2_HEADER_LEN;

/// Exact wire length of a stateless `CookieReply` (`26B header + 16B tag = 42B`,
/// giving `42 / 148 = 0.28x <= 0.33x` anti-amplification).
pub const COOKIE_REPLY_WIRE_LEN: usize = L2_HEADER_LEN + 16;

/// Hard maximum hop limit accepted or transmitted on any L2 frame (`SEC-L2-05`).
pub const MAX_L2_HOPS: u8 = 16;

/// Default initial hop limit for locally originated L2 frames.
pub const DEFAULT_HOP_LIMIT: u8 = 8;

/// Maximum number of neighbor entries encoded inside a single signed `LinkState` LSA.
pub const MAX_LSA_NEIGHBORS: usize = 64;

/// Exact payload byte length of `HandshakeInit` (`0x03`).
pub const HANDSHAKE_INIT_PAYLOAD_LEN: usize = 16 + 32 + 2 + 32 + 32 + 32 + 32 + 32 + 64;

/// Byte offset inside `HandshakeInit` payload where the 64-byte Ed25519 signature starts.
pub const HANDSHAKE_INIT_SIGNED_LEN: usize = HANDSHAKE_INIT_PAYLOAD_LEN - 64;

/// Exact payload byte length of `HandshakeResp` (`0x04`).
pub const HANDSHAKE_RESP_PAYLOAD_LEN: usize = 32 + 32 + 32 + 32 + 32 + 64;

/// Exact payload byte length of `HandshakeFinish` (`0x05`).
pub const HANDSHAKE_FINISH_PAYLOAD_LEN: usize = 32 + 64;

/// Header flag bits.
pub const FLAG_NONE: u8 = 0x00;
/// Indicates a `Data` frame carrying end-to-end switched `(src_node, dst_node)`.
pub const FLAG_SWITCHED: u8 = 0x01;

/// L2 frame discriminator byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    /// Unauthenticated probe (`>= 148B`) requesting a stateless anti-amplification cookie.
    InitProbe = 0x01,
    /// Stateless cookie reply (`42B`, `< 0.29x` probe).
    CookieReply = 0x02,
    /// Initiator mutual-auth handshake message carrying cookie + Ed25519/X25519 keys + signature.
    HandshakeInit = 0x03,
    /// Responder mutual-auth handshake message carrying keys + Quad-DH MAC + signature.
    HandshakeResp = 0x04,
    /// Initiator key confirmation + signature committing the authenticated link.
    HandshakeFinish = 0x05,
    /// AEAD-encrypted L2 data frame (direct or switched).
    Data = 0x10,
    /// AEAD-encrypted signed link-state advertisement for loop-free shortest-path fabric.
    LinkState = 0x11,
    /// AEAD-encrypted link liveness keepalive.
    Keepalive = 0x12,
}

impl FrameType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(FrameType::InitProbe),
            0x02 => Some(FrameType::CookieReply),
            0x03 => Some(FrameType::HandshakeInit),
            0x04 => Some(FrameType::HandshakeResp),
            0x05 => Some(FrameType::HandshakeFinish),
            0x10 => Some(FrameType::Data),
            0x11 => Some(FrameType::LinkState),
            0x12 => Some(FrameType::Keepalive),
            _ => None,
        }
    }

    pub const fn valid_flags_mask(self) -> u8 {
        match self {
            FrameType::Data => FLAG_SWITCHED,
            _ => FLAG_NONE,
        }
    }
}

/// Canonical 26-byte `RNL2` frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2Header {
    pub ftype: FrameType,
    pub flags: u8,
    pub hop_limit: u8,
    pub link_id: LinkId,
    pub seq: u64,
    pub payload_len: u16,
}

impl L2Header {
    /// Encode into an exact 26-byte array in big-endian network byte order.
    pub fn to_bytes(&self) -> Result<[u8; L2_HEADER_LEN], WireError> {
        if (self.flags & !self.ftype.valid_flags_mask()) != 0 {
            return Err(WireError::InvalidValue("unknown L2 header flags"));
        }
        let mut w = WireWriter::with_max_len(L2_HEADER_LEN);
        w.write_magic(MAGIC_L2)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(self.ftype as u8)?;
        w.write_u8(self.flags)?;
        w.write_u8(self.hop_limit)?;
        w.write_link_id(self.link_id)?;
        w.write_u64(self.seq)?;
        w.write_u16(self.payload_len)?;
        let vec = w.into_vec();
        let mut out = [0u8; L2_HEADER_LEN];
        if vec.len() != L2_HEADER_LEN {
            return Err(WireError::InvalidValue("header length mismatch"));
        }
        out.copy_from_slice(&vec);
        Ok(out)
    }

    /// Encode header + payload into a complete wire frame bounded by `MAX_L2_WIRE_FRAME_LEN`.
    pub fn encode_frame(&self, payload: &[u8]) -> Result<Vec<u8>, WireError> {
        let plen = u16::try_from(payload.len()).map_err(|_| WireError::LengthLimitExceeded {
            requested: payload.len(),
            max: MAX_L2_WIRE_PAYLOAD_LEN,
        })?;
        if payload.len() > MAX_L2_WIRE_PAYLOAD_LEN {
            return Err(WireError::LengthLimitExceeded {
                requested: payload.len(),
                max: MAX_L2_WIRE_PAYLOAD_LEN,
            });
        }
        let mut hdr = *self;
        hdr.payload_len = plen;
        let hdr_bytes = hdr.to_bytes()?;
        let total = L2_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(WireError::BufferOverflow {
                needed: usize::MAX,
                capacity: MAX_L2_WIRE_FRAME_LEN,
            })?;
        let mut w = WireWriter::with_max_len(total);
        w.write_bytes(&hdr_bytes)?;
        w.write_bytes(payload)?;
        Ok(w.into_vec())
    }

    /// Parse a raw wire slice into `(L2Header, header_26b, payload_slice)` with
    /// zero allocations and strict trailing-byte rejection (`finish()`).
    pub fn decode_frame<'a>(raw: &'a [u8]) -> Result<(Self, [u8; L2_HEADER_LEN], &'a [u8]), WireError> {
        if raw.len() > MAX_L2_WIRE_FRAME_LEN {
            return Err(WireError::LengthLimitExceeded {
                requested: raw.len(),
                max: MAX_L2_WIRE_FRAME_LEN,
            });
        }
        let mut r = WireReader::new(raw);
        r.expect_magic(MAGIC_L2)?;
        let version = r.read_u8()?;
        if version != PROTOCOL_VERSION {
            return Err(WireError::InvalidValue("unsupported L2 version"));
        }
        let ftype_raw = r.read_u8()?;
        let ftype =
            FrameType::from_u8(ftype_raw).ok_or(WireError::InvalidValue("unknown L2 frame type"))?;
        let flags = r.read_u8()?;
        if (flags & !ftype.valid_flags_mask()) != 0 {
            return Err(WireError::InvalidValue("unsupported L2 flags"));
        }
        let hop_limit = r.read_u8()?;
        let link_id = r.read_link_id()?;
        let seq = r.read_u64()?;
        let payload_len = r.read_u16()?;
        if (payload_len as usize) > MAX_L2_WIRE_PAYLOAD_LEN {
            return Err(WireError::LengthLimitExceeded {
                requested: payload_len as usize,
                max: MAX_L2_WIRE_PAYLOAD_LEN,
            });
        }
        let payload = r.read_bytes(payload_len as usize)?;
        r.finish()?;

        let mut hdr_bytes = [0u8; L2_HEADER_LEN];
        hdr_bytes.copy_from_slice(raw.get(..L2_HEADER_LEN).ok_or(WireError::UnexpectedEof {
            needed: L2_HEADER_LEN,
            remaining: raw.len(),
        })?);

        Ok((
            Self {
                ftype,
                flags,
                hop_limit,
                link_id,
                seq,
                payload_len,
            },
            hdr_bytes,
            payload,
        ))
    }
}

/// Decoded `InitProbe` payload (`client_challenge` + `segment_id` + zero/pad).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitProbePayload {
    pub client_challenge: [u8; 32],
    pub segment_id: u16,
}

impl InitProbePayload {
    pub fn encode_padded(&self, total_payload_len: usize) -> Result<Vec<u8>, WireError> {
        let min_content = 32 + 2;
        if total_payload_len < min_content || total_payload_len > MAX_PROBE_WIRE_LEN - L2_HEADER_LEN
        {
            return Err(WireError::InvalidValue("invalid probe payload length"));
        }
        let mut w = WireWriter::with_max_len(total_payload_len);
        w.write_bytes(&self.client_challenge)?;
        w.write_u16(self.segment_id)?;
        let pad_len = total_payload_len - min_content;
        if pad_len > 0 {
            let zeros = [0u8; MAX_PROBE_WIRE_LEN];
            w.write_bytes(&zeros[..pad_len])?;
        }
        Ok(w.into_vec())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        if payload.len() < MIN_PROBE_PAYLOAD_LEN
            || payload.len() > MAX_PROBE_WIRE_LEN - L2_HEADER_LEN
        {
            return Err(WireError::InvalidValue("probe payload length out of bounds"));
        }
        let mut r = WireReader::new(payload);
        let client_challenge = r.read_array::<32>()?;
        let segment_id = r.read_u16()?;
        // Remainder is anti-amplification padding; consume explicitly.
        let _pad = r.read_bytes(r.remaining())?;
        r.finish()?;
        Ok(Self {
            client_challenge,
            segment_id,
        })
    }
}

/// Decoded `HandshakeInit` (`0x03`) payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeInitPayload {
    pub cookie_tag: [u8; 16],
    pub client_challenge: [u8; 32],
    pub segment_id: u16,
    pub init_node_id: NodeId,
    pub init_ed25519_pub: [u8; 32],
    pub init_x25519_pub: [u8; 32],
    pub init_ephemeral_pub: [u8; 32],
    pub expected_resp_node_id: NodeId,
    pub init_sig: [u8; 64],
}

impl HandshakeInitPayload {
    pub fn encode_unsigned(&self) -> Result<[u8; HANDSHAKE_INIT_SIGNED_LEN], WireError> {
        let mut w = WireWriter::with_max_len(HANDSHAKE_INIT_SIGNED_LEN);
        w.write_bytes(&self.cookie_tag)?;
        w.write_bytes(&self.client_challenge)?;
        w.write_u16(self.segment_id)?;
        w.write_node_id(&self.init_node_id)?;
        w.write_bytes(&self.init_ed25519_pub)?;
        w.write_bytes(&self.init_x25519_pub)?;
        w.write_bytes(&self.init_ephemeral_pub)?;
        w.write_node_id(&self.expected_resp_node_id)?;
        let v = w.into_vec();
        let mut out = [0u8; HANDSHAKE_INIT_SIGNED_LEN];
        if v.len() != HANDSHAKE_INIT_SIGNED_LEN {
            return Err(WireError::InvalidValue("handshake init unsigned len mismatch"));
        }
        out.copy_from_slice(&v);
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let unsigned = self.encode_unsigned()?;
        let mut w = WireWriter::with_max_len(HANDSHAKE_INIT_PAYLOAD_LEN);
        w.write_bytes(&unsigned)?;
        w.write_bytes(&self.init_sig)?;
        Ok(w.into_vec())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        if payload.len() != HANDSHAKE_INIT_PAYLOAD_LEN {
            return Err(WireError::InvalidValue("unexpected HandshakeInit length"));
        }
        let mut r = WireReader::new(payload);
        let cookie_tag = r.read_array::<16>()?;
        let client_challenge = r.read_array::<32>()?;
        let segment_id = r.read_u16()?;
        let init_node_id = r.read_node_id()?;
        let init_ed25519_pub = r.read_array::<32>()?;
        let init_x25519_pub = r.read_array::<32>()?;
        let init_ephemeral_pub = r.read_array::<32>()?;
        let expected_resp_node_id = r.read_node_id()?;
        let init_sig = r.read_array::<64>()?;
        r.finish()?;
        Ok(Self {
            cookie_tag,
            client_challenge,
            segment_id,
            init_node_id,
            init_ed25519_pub,
            init_x25519_pub,
            init_ephemeral_pub,
            expected_resp_node_id,
            init_sig,
        })
    }
}

/// Decoded `HandshakeResp` (`0x04`) payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeRespPayload {
    pub resp_node_id: NodeId,
    pub resp_ed25519_pub: [u8; 32],
    pub resp_x25519_pub: [u8; 32],
    pub resp_ephemeral_pub: [u8; 32],
    pub resp_confirm_mac: [u8; 32],
    pub resp_sig: [u8; 64],
}

impl HandshakeRespPayload {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut w = WireWriter::with_max_len(HANDSHAKE_RESP_PAYLOAD_LEN);
        w.write_node_id(&self.resp_node_id)?;
        w.write_bytes(&self.resp_ed25519_pub)?;
        w.write_bytes(&self.resp_x25519_pub)?;
        w.write_bytes(&self.resp_ephemeral_pub)?;
        w.write_bytes(&self.resp_confirm_mac)?;
        w.write_bytes(&self.resp_sig)?;
        Ok(w.into_vec())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        if payload.len() != HANDSHAKE_RESP_PAYLOAD_LEN {
            return Err(WireError::InvalidValue("unexpected HandshakeResp length"));
        }
        let mut r = WireReader::new(payload);
        let resp_node_id = r.read_node_id()?;
        let resp_ed25519_pub = r.read_array::<32>()?;
        let resp_x25519_pub = r.read_array::<32>()?;
        let resp_ephemeral_pub = r.read_array::<32>()?;
        let resp_confirm_mac = r.read_array::<32>()?;
        let resp_sig = r.read_array::<64>()?;
        r.finish()?;
        Ok(Self {
            resp_node_id,
            resp_ed25519_pub,
            resp_x25519_pub,
            resp_ephemeral_pub,
            resp_confirm_mac,
            resp_sig,
        })
    }
}

/// Decoded `HandshakeFinish` (`0x05`) payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeFinishPayload {
    pub init_confirm_mac: [u8; 32],
    pub fin_sig: [u8; 64],
}

impl HandshakeFinishPayload {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut w = WireWriter::with_max_len(HANDSHAKE_FINISH_PAYLOAD_LEN);
        w.write_bytes(&self.init_confirm_mac)?;
        w.write_bytes(&self.fin_sig)?;
        Ok(w.into_vec())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        if payload.len() != HANDSHAKE_FINISH_PAYLOAD_LEN {
            return Err(WireError::InvalidValue("unexpected HandshakeFinish length"));
        }
        let mut r = WireReader::new(payload);
        let init_confirm_mac = r.read_array::<32>()?;
        let fin_sig = r.read_array::<64>()?;
        r.finish()?;
        Ok(Self {
            init_confirm_mac,
            fin_sig,
        })
    }
}

/// Inner AEAD-encrypted plaintext for `FrameType::Data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPlaintext {
    pub src_node: NodeId,
    pub dst_node: NodeId,
    pub body: Vec<u8>,
}

impl DataPlaintext {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.body.len() > MAX_L2_PAYLOAD_LEN {
            return Err(WireError::LengthLimitExceeded {
                requested: self.body.len(),
                max: MAX_L2_PAYLOAD_LEN,
            });
        }
        let cap = DATA_INNER_OVERHEAD
            .checked_add(self.body.len())
            .ok_or(WireError::BufferOverflow {
                needed: usize::MAX,
                capacity: MAX_L2_PAYLOAD_LEN + DATA_INNER_OVERHEAD,
            })?;
        let mut w = WireWriter::with_max_len(cap);
        w.write_node_id(&self.src_node)?;
        w.write_node_id(&self.dst_node)?;
        w.write_len_prefixed_u16(&self.body)?;
        Ok(w.into_vec())
    }

    pub fn decode(plaintext: &[u8]) -> Result<Self, WireError> {
        let mut r = WireReader::new(plaintext);
        let src_node = r.read_node_id()?;
        let dst_node = r.read_node_id()?;
        let body = r.read_len_prefixed_u16(MAX_L2_PAYLOAD_LEN)?.to_vec();
        r.finish()?;
        Ok(Self {
            src_node,
            dst_node,
            body,
        })
    }
}

/// Single neighbor link entry inside a signed `LinkState` advertisement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LsaNeighbor {
    pub node_id: NodeId,
    /// Strictly positive symmetric link cost (`>= 1`).
    pub metric: u16,
}

/// Signed Link-State Advertisement (`FrameType::LinkState`) exchanged over
/// encrypted authenticated L2 links to build a loop-free shortest-path DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLsa {
    pub origin: NodeId,
    pub origin_ed25519_pub: [u8; 32],
    pub segment_id: u16,
    pub lsa_seq: u64,
    pub neighbors: Vec<LsaNeighbor>,
    pub signature: [u8; 64],
}

impl SignedLsa {
    /// Canonical unsigned body bytes signed under domain `"rnet-v1:l2:lsa"`.
    pub fn encode_unsigned_body(&self) -> Result<Vec<u8>, WireError> {
        if self.neighbors.len() > MAX_LSA_NEIGHBORS {
            return Err(WireError::LengthLimitExceeded {
                requested: self.neighbors.len(),
                max: MAX_LSA_NEIGHBORS,
            });
        }
        let max_len = 32 + 32 + 2 + 8 + 2 + self.neighbors.len() * (32 + 2);
        let mut w = WireWriter::with_max_len(max_len);
        w.write_node_id(&self.origin)?;
        w.write_bytes(&self.origin_ed25519_pub)?;
        w.write_u16(self.segment_id)?;
        w.write_u64(self.lsa_seq)?;
        w.write_u16(self.neighbors.len() as u16)?;
        for n in &self.neighbors {
            if n.metric == 0 {
                return Err(WireError::InvalidValue("LSA link metric must be >= 1"));
            }
            w.write_node_id(&n.node_id)?;
            w.write_u16(n.metric)?;
        }
        Ok(w.into_vec())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let body = self.encode_unsigned_body()?;
        let mut w = WireWriter::with_max_len(body.len() + 64);
        w.write_bytes(&body)?;
        w.write_bytes(&self.signature)?;
        Ok(w.into_vec())
    }

    pub fn decode(plaintext: &[u8]) -> Result<Self, WireError> {
        let mut r = WireReader::new(plaintext);
        let origin = r.read_node_id()?;
        let origin_ed25519_pub = r.read_array::<32>()?;
        let segment_id = r.read_u16()?;
        let lsa_seq = r.read_u64()?;
        if lsa_seq == 0 {
            return Err(WireError::InvalidValue("LSA sequence number must be >= 1"));
        }
        let count = r.read_u16()? as usize;
        if count > MAX_LSA_NEIGHBORS {
            return Err(WireError::LengthLimitExceeded {
                requested: count,
                max: MAX_LSA_NEIGHBORS,
            });
        }
        // Pre-check remaining bytes before allocating the neighbor Vec (SEC-CORE-04).
        let needed = count
            .checked_mul(34)
            .and_then(|v| v.checked_add(64))
            .ok_or(WireError::LengthLimitExceeded {
                requested: usize::MAX,
                max: MAX_LSA_NEIGHBORS * 34 + 64,
            })?;
        if needed > r.remaining() {
            return Err(WireError::UnexpectedEof {
                needed,
                remaining: r.remaining(),
            });
        }
        let mut neighbors = Vec::with_capacity(count);
        for _ in 0..count {
            let node_id = r.read_node_id()?;
            let metric = r.read_u16()?;
            if node_id == NodeId::ZERO || node_id == origin {
                return Err(WireError::InvalidValue("invalid LSA neighbor NodeId"));
            }
            if metric == 0 {
                return Err(WireError::InvalidValue("LSA link metric must be >= 1"));
            }
            if neighbors.iter().any(|existing: &LsaNeighbor| existing.node_id == node_id) {
                return Err(WireError::InvalidValue("duplicate LSA neighbor entry"));
            }
            neighbors.push(LsaNeighbor { node_id, metric });
        }
        let signature = r.read_array::<64>()?;
        r.finish()?;
        Ok(Self {
            origin,
            origin_ed25519_pub,
            segment_id,
            lsa_seq,
            neighbors,
            signature,
        })
    }
}
