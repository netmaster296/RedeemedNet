//! L3 wire packet (`L3Packet`), strict bounded framing (`SEC-L3-06`),
//! and cryptographic source authentication (`SEC-L3-03`).

use sha2::{Digest, Sha256};

use rnet_core::identity::{verify_sig, RnetIdentity};
use rnet_core::types::{magic, AsId, NodeId};
use rnet_core::wire::{WireReader, WireWriter};

use crate::error::L3Error;
use crate::hop::{HopField, HOP_FIELD_WIRE_LEN, MAX_HOPS};
use crate::trust::{AsHostCert, AsTrustStore, AS_HOST_CERT_WIRE_LEN};

/// Domain tag for per-packet Ed25519 source authentication (`SEC-L3-03`).
pub const DOMAIN_SRC_AUTH_SIG: &[u8] = b"rnet-v1:l3:src-auth-sig";

/// Fixed L3 common header size in bytes:
/// `magic(4) + ver(1) + ptype(1) + hop_count(1) + curr_hf(1) + src_as(4) + dst_as(4)
///  + src_node(32) + dst_node(32) + flags(2) + payload_len(4) = 86`.
pub const L3_FIXED_HEADER_LEN: usize = 4 + 1 + 1 + 1 + 1 + 4 + 4 + 32 + 32 + 2 + 4;

/// Path metadata length: `path_nonce(16) + path_timestamp(8) = 24`.
pub const L3_PATH_META_LEN: usize = 16 + 8;

/// Source authentication block length: `src_ed25519_pub(32) + pkt_nonce(8) + sig(64) = 104`.
pub const SOURCE_AUTH_WIRE_LEN: usize = 32 + 8 + 64;

/// Hard maximum L3 payload size in bytes (pre-allocation bound).
pub const MAX_PAYLOAD_LEN: usize = 65_535;

/// Hard maximum total encoded `L3Packet` wire size in bytes.
pub const MAX_PACKET_WIRE_LEN: usize = L3_FIXED_HEADER_LEN
    + L3_PATH_META_LEN
    + (MAX_HOPS * HOP_FIELD_WIRE_LEN)
    + SOURCE_AUTH_WIRE_LEN
    + AS_HOST_CERT_WIRE_LEN
    + MAX_PAYLOAD_LEN;

/// Packet flag indicating presence of mandatory Ed25519 `SourceAuth`.
pub const FLAG_SRC_AUTH: u16 = 0x0001;
/// Packet flag indicating presence of AS-issued `AsHostCert`.
pub const FLAG_AS_HOST_CERT: u16 = 0x0002;
/// Mask of all recognized L3 header flags (unknown bits rejected fail-closed).
pub const ALLOWED_FLAGS: u16 = FLAG_SRC_AUTH | FLAG_AS_HOST_CERT;

/// Wire packet type byte following `MAGIC_L3` and `PROTOCOL_VERSION`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// Path-routed L3 data packet carrying upper-layer (`newnet`) payload.
    Data = 1,
    /// Control-plane Path Construction Beacon (`PathBeacon` / PCB).
    Beacon = 2,
    /// Authenticated path liveness / latency probe.
    PathProbe = 3,
}

impl PacketType {
    pub fn from_u8(v: u8) -> Result<Self, L3Error> {
        match v {
            1 => Ok(PacketType::Data),
            2 => Ok(PacketType::Beacon),
            3 => Ok(PacketType::PathProbe),
            _ => Err(L3Error::MalformedPacket),
        }
    }
}

/// Cryptographic source authentication block binding `(src_as, src_node)` to
/// the immutable header, full Hop Field chain, `pkt_nonce`, and payload digest
/// (`SEC-L3-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceAuth {
    /// Sender's Ed25519 verifying key; MUST satisfy `NodeId::from_ed25519_pub(pk) == src_node`.
    pub src_ed25519_pub: [u8; 32],
    /// Monotonic per-sender packet nonce/sequence number.
    pub pkt_nonce: u64,
    /// Ed25519 signature over the canonical immutable packet transcript.
    pub signature: [u8; 64],
}

impl SourceAuth {
    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), L3Error> {
        w.write_bytes(&self.src_ed25519_pub)?;
        w.write_u64(self.pkt_nonce)?;
        w.write_bytes(&self.signature)?;
        Ok(())
    }

    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, L3Error> {
        let src_ed25519_pub = r.read_array::<32>()?;
        let pkt_nonce = r.read_u64()?;
        let signature = r.read_array::<64>()?;
        Ok(Self {
            src_ed25519_pub,
            pkt_nonce,
            signature,
        })
    }
}

/// Path-aware SCION-inspired RedeemedNet Layer 3 packet (`MAGIC_L3` = `b"RNL3"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L3Packet {
    pub ptype: PacketType,
    pub curr_hf: u8,
    pub src_as: AsId,
    pub dst_as: AsId,
    pub src_node: NodeId,
    pub dst_node: NodeId,
    pub flags: u16,
    pub path_nonce: [u8; 16],
    pub path_timestamp: u64,
    pub hops: Vec<HopField>,
    pub source_auth: SourceAuth,
    pub as_host_cert: Option<AsHostCert>,
    pub payload: Vec<u8>,
}

impl L3Packet {
    /// Construct and cryptographically sign a new L3 data or probe packet
    /// (`curr_hf = 0`), binding header, full Hop Field chain, and payload hash
    /// under `sender_identity` (`SEC-L3-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_signed(
        ptype: PacketType,
        sender_identity: &RnetIdentity,
        src_as: AsId,
        dst_as: AsId,
        dst_node: NodeId,
        path_nonce: [u8; 16],
        path_timestamp: u64,
        hops: Vec<HopField>,
        as_host_cert: Option<AsHostCert>,
        pkt_nonce: u64,
        payload: Vec<u8>,
    ) -> Result<Self, L3Error> {
        if ptype == PacketType::Beacon {
            return Err(L3Error::InvalidParameter(
                "use PathBeacon for PacketType::Beacon",
            ));
        }
        if hops.is_empty() || hops.len() > MAX_HOPS {
            return Err(L3Error::MalformedPacket);
        }
        if src_as == AsId::UNSPECIFIED || dst_as == AsId::UNSPECIFIED {
            return Err(L3Error::InvalidParameter("src_as and dst_as must be non-zero"));
        }
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(L3Error::InvalidParameter("payload exceeds MAX_PAYLOAD_LEN"));
        }

        let mut flags = FLAG_SRC_AUTH;
        if as_host_cert.is_some() {
            flags |= FLAG_AS_HOST_CERT;
        }
        let src_node = sender_identity.node_id();
        let mut pkt = Self {
            ptype,
            curr_hf: 0,
            src_as,
            dst_as,
            src_node,
            dst_node,
            flags,
            path_nonce,
            path_timestamp,
            hops,
            source_auth: SourceAuth {
                src_ed25519_pub: sender_identity.ed25519_pub(),
                pkt_nonce,
                signature: [0u8; 64],
            },
            as_host_cert,
            payload,
        };

        let transcript = pkt.source_auth_transcript()?;
        pkt.source_auth.signature = sender_identity
            .sign(DOMAIN_SRC_AUTH_SIG, &transcript)
            .map_err(|_| L3Error::AuthFailed)?;
        Ok(pkt)
    }

    /// Build the canonical immutable transcript signed by `SourceAuth`.
    ///
    /// Note: Deliberately excludes `curr_hf` (which advances at every transit hop)
    /// while binding EVERY immutable field: `ptype`, `hop_count`, `src_as`, `dst_as`,
    /// `src_node`, `dst_node`, `flags`, `path_nonce`, `path_timestamp`, the complete
    /// `HopField` chain, `pkt_nonce`, `payload.len()`, and `SHA-256(payload)`.
    pub fn source_auth_transcript(&self) -> Result<Vec<u8>, L3Error> {
        if self.hops.is_empty() || self.hops.len() > MAX_HOPS {
            return Err(L3Error::MalformedPacket);
        }
        let payload_hash = Sha256::digest(&self.payload);
        let max_len = 4 + 1 + 1 + 1 + 4 + 4 + 32 + 32 + 2 + 16 + 8 + MAX_HOPS * HOP_FIELD_WIRE_LEN + 8 + 4 + 32;
        let mut w = WireWriter::with_max_len(max_len);
        w.write_magic(magic::MAGIC_L3)?;
        w.write_u8(magic::PROTOCOL_VERSION)?;
        w.write_u8(self.ptype as u8)?;
        w.write_u8(self.hops.len() as u8)?;
        w.write_as_id(self.src_as)?;
        w.write_as_id(self.dst_as)?;
        w.write_node_id(&self.src_node)?;
        w.write_node_id(&self.dst_node)?;
        w.write_u16(self.flags)?;
        w.write_bytes(&self.path_nonce)?;
        w.write_u64(self.path_timestamp)?;
        for hf in &self.hops {
            hf.write_to(&mut w)?;
        }
        w.write_u64(self.source_auth.pkt_nonce)?;
        w.write_u32(self.payload.len() as u32)?;
        w.write_bytes(&payload_hash)?;
        Ok(w.into_vec())
    }

    /// Cryptographically verify `(src_as, src_node)` authenticity (`SEC-L3-03`):
    /// 1. `FLAG_SRC_AUTH` is set.
    /// 2. `NodeId::from_ed25519_pub(src_ed25519_pub) == src_node` (constant time).
    /// 3. `verify_strict` passes over the full header + Hop Field chain + payload digest.
    /// 4. If `require_as_host_cert` is `true` (hardened default), verifies the
    ///    AS-signed `AsHostCert` binding `(src_as, src_node)` against `trust` at `now_unix`.
    pub fn verify_source_auth(
        &self,
        trust: Option<&AsTrustStore>,
        require_as_host_cert: bool,
        now_unix: u64,
    ) -> Result<(), L3Error> {
        if (self.flags & FLAG_SRC_AUTH) == 0 {
            return Err(L3Error::AuthFailed);
        }
        if ((self.flags & FLAG_AS_HOST_CERT) != 0) != self.as_host_cert.is_some() {
            return Err(L3Error::AuthFailed);
        }
        let derived_node = NodeId::from_ed25519_pub(&self.source_auth.src_ed25519_pub);
        if !derived_node.ct_eq(&self.src_node) {
            return Err(L3Error::AuthFailed);
        }
        let transcript = self.source_auth_transcript()?;
        if !verify_sig(
            &self.source_auth.src_ed25519_pub,
            DOMAIN_SRC_AUTH_SIG,
            &transcript,
            &self.source_auth.signature,
        ) {
            return Err(L3Error::AuthFailed);
        }

        match (&self.as_host_cert, trust) {
            (Some(cert), Some(store)) => {
                cert.verify(self.src_as, self.src_node, store, now_unix)?;
            }
            (Some(_), None) if require_as_host_cert => {
                return Err(L3Error::UntrustedAs);
            }
            (None, _) if require_as_host_cert => {
                return Err(L3Error::AuthFailed);
            }
            _ => {}
        }

        Ok(())
    }

    /// Encode this `L3Packet` into strict big-endian wire format.
    pub fn encode(&self) -> Result<Vec<u8>, L3Error> {
        if self.ptype == PacketType::Beacon {
            return Err(L3Error::MalformedPacket);
        }
        if self.hops.is_empty() || self.hops.len() > MAX_HOPS {
            return Err(L3Error::MalformedPacket);
        }
        if (self.curr_hf as usize) >= self.hops.len() {
            return Err(L3Error::MalformedPacket);
        }
        if (self.flags & !ALLOWED_FLAGS) != 0 || (self.flags & FLAG_SRC_AUTH) == 0 {
            return Err(L3Error::MalformedPacket);
        }
        if ((self.flags & FLAG_AS_HOST_CERT) != 0) != self.as_host_cert.is_some() {
            return Err(L3Error::MalformedPacket);
        }
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(L3Error::MalformedPacket);
        }
        if self.src_as == AsId::UNSPECIFIED || self.dst_as == AsId::UNSPECIFIED {
            return Err(L3Error::MalformedPacket);
        }

        let mut w = WireWriter::with_max_len(MAX_PACKET_WIRE_LEN);
        w.write_magic(magic::MAGIC_L3)?;
        w.write_u8(magic::PROTOCOL_VERSION)?;
        w.write_u8(self.ptype as u8)?;
        w.write_u8(self.hops.len() as u8)?;
        w.write_u8(self.curr_hf)?;
        w.write_as_id(self.src_as)?;
        w.write_as_id(self.dst_as)?;
        w.write_node_id(&self.src_node)?;
        w.write_node_id(&self.dst_node)?;
        w.write_u16(self.flags)?;
        w.write_u32(self.payload.len() as u32)?;
        w.write_bytes(&self.path_nonce)?;
        w.write_u64(self.path_timestamp)?;
        for hf in &self.hops {
            hf.write_to(&mut w)?;
        }
        self.source_auth.write_to(&mut w)?;
        if let Some(cert) = &self.as_host_cert {
            cert.write_to(&mut w)?;
        }
        w.write_bytes(&self.payload)?;
        Ok(w.into_vec())
    }

    /// Strictly decode an untrusted wire buffer with pre-allocation bounds checking,
    /// zero panics, zero integer overflow, and trailing-byte rejection (`SEC-L3-06`).
    pub fn decode(bytes: &[u8]) -> Result<Self, L3Error> {
        if bytes.len() < L3_FIXED_HEADER_LEN || bytes.len() > MAX_PACKET_WIRE_LEN {
            return Err(L3Error::MalformedPacket);
        }
        let mut r = WireReader::new(bytes);
        r.expect_magic(magic::MAGIC_L3)?;
        if r.read_u8()? != magic::PROTOCOL_VERSION {
            return Err(L3Error::MalformedPacket);
        }
        let ptype = PacketType::from_u8(r.read_u8()?)?;
        if ptype == PacketType::Beacon {
            return Err(L3Error::MalformedPacket);
        }
        let hop_count = r.read_u8()? as usize;
        let curr_hf = r.read_u8()?;
        if hop_count == 0 || hop_count > MAX_HOPS || (curr_hf as usize) >= hop_count {
            return Err(L3Error::MalformedPacket);
        }
        let src_as = r.read_as_id()?;
        let dst_as = r.read_as_id()?;
        if src_as == AsId::UNSPECIFIED || dst_as == AsId::UNSPECIFIED {
            return Err(L3Error::MalformedPacket);
        }
        let src_node = r.read_node_id()?;
        let dst_node = r.read_node_id()?;
        let flags = r.read_u16()?;
        if (flags & !ALLOWED_FLAGS) != 0 || (flags & FLAG_SRC_AUTH) == 0 {
            return Err(L3Error::MalformedPacket);
        }
        let raw_payload_len = r.read_u32()?;
        let payload_len = usize::try_from(raw_payload_len).map_err(|_| L3Error::MalformedPacket)?;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(L3Error::MalformedPacket);
        }

        let has_cert = (flags & FLAG_AS_HOST_CERT) != 0;
        let cert_len = if has_cert { AS_HOST_CERT_WIRE_LEN } else { 0 };

        // Exact pre-allocation check: reject truncated, oversized, or trailing-garbage
        // frames BEFORE allocating `hops` or `payload`!
        let hops_len = hop_count
            .checked_mul(HOP_FIELD_WIRE_LEN)
            .ok_or(L3Error::MalformedPacket)?;
        let expected_rem = L3_PATH_META_LEN
            .checked_add(hops_len)
            .and_then(|v| v.checked_add(SOURCE_AUTH_WIRE_LEN))
            .and_then(|v| v.checked_add(cert_len))
            .and_then(|v| v.checked_add(payload_len))
            .ok_or(L3Error::MalformedPacket)?;
        if r.remaining() != expected_rem {
            return Err(L3Error::MalformedPacket);
        }

        let path_nonce = r.read_array::<16>()?;
        let path_timestamp = r.read_u64()?;

        let mut hops = Vec::with_capacity(hop_count);
        for _ in 0..hop_count {
            hops.push(HopField::read_from(&mut r)?);
        }
        let source_auth = SourceAuth::read_from(&mut r)?;
        let as_host_cert = if has_cert {
            Some(AsHostCert::read_from(&mut r)?)
        } else {
            None
        };
        let payload = r.read_bytes(payload_len)?.to_vec();
        r.finish()?;

        Ok(Self {
            ptype,
            curr_hf,
            src_as,
            dst_as,
            src_node,
            dst_node,
            flags,
            path_nonce,
            path_timestamp,
            hops,
            source_auth,
            as_host_cert,
            payload,
        })
    }
}
