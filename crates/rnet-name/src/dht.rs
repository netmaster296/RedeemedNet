//! Authenticated S/Kademlia DHT (`DhtNode`, `DhtCluster`, `RoutingTable`) with
//! verified `NodeId == H(ed25519_pub)`, signed RPC challenges, AS/subnet-diverse
//! bounded k-buckets, ping-before-evict, and disjoint lookup paths (`SEC-NAME-04`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ed25519_dalek::VerifyingKey;
use rand::RngCore;
use rnet_core::magic::{MAGIC_NAME, PROTOCOL_VERSION};
use rnet_core::{verify_sig, AsId, NodeId, RnetIdentity, WireReader, WireWriter};

use crate::error::{NameError, WireRpcErrorCode};
use crate::record::{derive_sth_storage_key, EncryptedRecordBox, ZoneKey, MAX_ENCRYPTED_BOX_LEN};
use crate::smt::{ConsistencyProof, SignedTreeHead, SthLog, MAX_STH_LOG_LEAVES, MAX_WITNESSES};

/// Default Kademlia k-bucket size.
pub const DEFAULT_K: usize = 20;
/// Maximum wire byte length accepted for any DHT RPC packet.
pub const MAX_RPC_WIRE_LEN: usize = 16_384;
/// Maximum number of peers returned in a single `FIND_NODE` / `FIND_VALUE` response.
pub const MAX_PEERS_PER_RPC: usize = 32;
/// Maximum number of encrypted boxes returned per key in a single `FIND_VALUE` response.
pub const MAX_BOXES_PER_RPC: usize = 8;
/// Maximum peer locator length in bytes.
pub const MAX_PEER_LOCATOR_LEN: usize = 128;
/// Maximum pending single-use RPC challenges tracked per `DhtNode`.
pub const MAX_PENDING_CHALLENGES: usize = 256;
/// Maximum simultaneous pending challenges permitted per single `target_peer`.
pub const MAX_PENDING_CHALLENGES_PER_PEER: usize = 4;
/// Maximum lifetime of an issued RPC challenge in seconds.
pub const CHALLENGE_TTL_SECS: u64 = 30;

const WIRE_TAG_RPC_PING: u8 = 0x30;
const WIRE_TAG_RPC_CHALLENGE: u8 = 0x31;
const WIRE_TAG_RPC_STORE: u8 = 0x32;
const WIRE_TAG_RPC_FIND_VALUE: u8 = 0x33;
const WIRE_TAG_RPC_VALUE_RESP: u8 = 0x34;
const WIRE_TAG_RPC_ERROR: u8 = 0x35;

/// Hardened S/Kademlia DHT configuration parameters (`SEC-NAME-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtConfig {
    /// Maximum peers per k-bucket (256 buckets total).
    pub k: usize,
    /// Maximum peers from the same `AsId` allowed inside a single k-bucket.
    pub max_peers_per_as_per_bucket: usize,
    /// Maximum peers from the same `subnet_prefix` allowed inside a single k-bucket.
    pub max_peers_per_subnet_per_bucket: usize,
    /// Global maximum peers from a single `AsId` across the entire routing table.
    pub max_peers_per_as_total: usize,
    /// Global maximum peers from a single `subnet_prefix` across the entire routing table.
    pub max_peers_per_subnet_total: usize,
    /// Number of node-disjoint lookup paths executed per `GET` (`>= 2`).
    pub disjoint_paths: usize,
    /// Number of closest AS-diverse replicas targeted on `PUT`.
    pub replication_factor: usize,
    /// Maximum distinct blinded storage keys held by a single `DhtNode`.
    pub max_stored_keys: usize,
    /// Maximum blinded keys a single publisher `AsId` may occupy on a single `DhtNode`.
    pub max_keys_per_as: usize,
    /// Maximum distinct zone STH heads cached by a single `DhtNode`.
    pub max_stored_sths: usize,
    /// Maximum distinct candidate boxes held per blinded storage key.
    pub max_values_per_key: usize,
    /// Maximum boxes per `(storage_key, publisher_as)` to resist single-AS slot flooding.
    pub max_values_per_as_per_key: usize,
}

impl Default for DhtConfig {
    fn default() -> Self {
        Self {
            k: DEFAULT_K,
            max_peers_per_as_per_bucket: 2,
            max_peers_per_subnet_per_bucket: 2,
            max_peers_per_as_total: 16,
            max_peers_per_subnet_total: 16,
            disjoint_paths: 3,
            replication_factor: 8,
            max_stored_keys: 4_096,
            max_keys_per_as: 512,
            max_stored_sths: 4_096,
            max_values_per_key: 8,
            max_values_per_as_per_key: 1,
        }
    }
}

impl DhtConfig {
    pub fn validate(&self) -> Result<(), NameError> {
        if self.k == 0 || self.k > 64 {
            return Err(NameError::InvalidPolicy("k must be in 1..=64"));
        }
        if self.max_peers_per_as_per_bucket == 0
            || self.max_peers_per_subnet_per_bucket == 0
            || self.max_peers_per_as_total == 0
            || self.max_peers_per_subnet_total == 0
        {
            return Err(NameError::InvalidPolicy("diversity caps must be >= 1"));
        }
        if self.disjoint_paths < 2 || self.disjoint_paths > 8 {
            return Err(NameError::InvalidPolicy(
                "disjoint_paths must be in 2..=8",
            ));
        }
        if self.replication_factor == 0 || self.replication_factor > 32 {
            return Err(NameError::InvalidPolicy(
                "replication_factor must be in 1..=32",
            ));
        }
        if self.max_stored_keys == 0
            || self.max_keys_per_as == 0
            || self.max_stored_sths == 0
            || self.max_values_per_key == 0
            || self.max_values_per_as_per_key == 0
        {
            return Err(NameError::InvalidPolicy("storage caps must be >= 1"));
        }
        Ok(())
    }
}

/// Cryptographically self-certifying DHT peer descriptor (`NodeId == H(ed25519_pub)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub node_id: NodeId,
    pub ed25519_pub: [u8; 32],
    pub as_id: AsId,
    /// Coarse network prefix bucket (e.g. IPv4 `/24` or IPv6 `/48` hash) for Sybil diversity caps.
    pub subnet_prefix: u32,
    pub locator: String,
}

impl PeerInfo {
    /// Create a verified `PeerInfo` directly from an `RnetIdentity`.
    pub fn from_identity(
        identity: &RnetIdentity,
        as_id: AsId,
        subnet_prefix: u32,
        locator: impl Into<String>,
    ) -> Result<Self, NameError> {
        let info = Self {
            node_id: identity.node_id(),
            ed25519_pub: identity.ed25519_pub(),
            as_id,
            subnet_prefix,
            locator: locator.into(),
        };
        info.verify_identity()?;
        Ok(info)
    }

    /// Strictly verify `ed25519_pub` is a valid curve point, `node_id == NodeId::from_ed25519_pub(ed25519_pub)`
    /// in constant time, and `locator` obeys size/character bounds.
    pub fn verify_identity(&self) -> Result<(), NameError> {
        VerifyingKey::from_bytes(&self.ed25519_pub).map_err(|_| NameError::PeerRejected)?;
        let derived = NodeId::from_ed25519_pub(&self.ed25519_pub);
        if !rnet_asm::ct_eq_32(self.node_id.as_bytes(), derived.as_bytes()) {
            return Err(NameError::PeerRejected);
        }
        if self.locator.len() > MAX_PEER_LOCATOR_LEN
            || self.locator.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(NameError::PeerRejected);
        }
        Ok(())
    }

    fn write_to(&self, w: &mut WireWriter) -> Result<(), NameError> {
        w.write_node_id(&self.node_id)?;
        w.write_bytes(&self.ed25519_pub)?;
        w.write_as_id(self.as_id)?;
        w.write_u32(self.subnet_prefix)?;
        w.write_str_u16(&self.locator)?;
        Ok(())
    }

    fn read_from(r: &mut WireReader<'_>) -> Result<Self, NameError> {
        let node_id = r.read_node_id()?;
        let ed25519_pub = r.read_array::<32>()?;
        let as_id = r.read_as_id()?;
        let subnet_prefix = r.read_u32()?;
        let locator = r.read_str_u16(MAX_PEER_LOCATOR_LEN)?.to_string();
        let peer = Self {
            node_id,
            ed25519_pub,
            as_id,
            subnet_prefix,
            locator,
        };
        peer.verify_identity()?;
        Ok(peer)
    }
}

/// RPC operation tag bound into signed challenge preimages to prevent cross-op replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RpcOpTag {
    Ping = 1,
    JoinBucket = 2,
    Store = 3,
    FindValue = 4,
}

impl RpcOpTag {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Ping),
            2 => Some(Self::JoinBucket),
            3 => Some(Self::Store),
            4 => Some(Self::FindValue),
            _ => None,
        }
    }
}

/// Single-use cryptographic RPC challenge issued by a `DhtNode` to prove a peer
/// owns the Ed25519 private key behind `NodeId == H(ed25519_pub)` (`SEC-NAME-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcChallenge {
    pub challenger: NodeId,
    pub target_peer: NodeId,
    pub op: RpcOpTag,
    pub nonce: [u8; 32],
    pub expires_unix: u64,
}

/// Domain-separated BLAKE3 digest binding a peer's mutable routing metadata
/// `(as_id, subnet_prefix, locator)` into signed RPC challenges (`[FINDING-NAME-3]`).
pub fn hash_peer_metadata(peer: &PeerInfo) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:name:dht-peer-meta\0");
    h.update(&peer.as_id.to_be_bytes());
    h.update(&peer.subnet_prefix.to_be_bytes());
    h.update(&(peer.locator.len() as u16).to_be_bytes());
    h.update(peer.locator.as_bytes());
    *h.finalize().as_bytes()
}

/// Empty payload digest used for `Ping` and `JoinBucket` signed challenges.
#[inline]
pub const fn rpc_payload_digest_empty() -> [u8; 32] {
    [0u8; 32]
}

/// Domain-separated BLAKE3 digest binding a `FindValue` RPC's `storage_key`.
pub fn rpc_payload_digest_find_value(storage_key: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:name:dht-find-payload\0");
    h.update(storage_key);
    *h.finalize().as_bytes()
}

/// Domain-separated BLAKE3 digest binding a `Store` RPC's `(storage_key, record_box)`.
pub fn rpc_payload_digest_store(
    storage_key: &[u8; 32],
    record_box: &EncryptedRecordBox,
) -> Result<[u8; 32], NameError> {
    let box_bytes = record_box.encode()?;
    let mut h = blake3::Hasher::new();
    h.update(b"rnet-v1:name:dht-store-payload\0");
    h.update(storage_key);
    h.update(&box_bytes);
    Ok(*h.finalize().as_bytes())
}

impl RpcChallenge {
    fn signing_preimage(&self, peer: &PeerInfo, payload_digest: &[u8; 32]) -> [u8; 169] {
        let peer_meta = hash_peer_metadata(peer);
        let mut out = [0u8; 169];
        out[0..32].copy_from_slice(self.challenger.as_bytes());
        out[32..64].copy_from_slice(self.target_peer.as_bytes());
        out[64] = self.op as u8;
        out[65..97].copy_from_slice(&self.nonce);
        out[97..105].copy_from_slice(&self.expires_unix.to_be_bytes());
        out[105..137].copy_from_slice(&peer_meta);
        out[137..169].copy_from_slice(payload_digest);
        out
    }

    /// Sign this challenge binding `responder_info` metadata and `payload_digest`.
    pub fn respond_with_payload(
        &self,
        responder_identity: &RnetIdentity,
        responder_info: PeerInfo,
        payload_digest: [u8; 32],
    ) -> Result<RpcChallengeResponse, NameError> {
        responder_info.verify_identity()?;
        if !responder_info.node_id.ct_eq(&self.target_peer)
            || !responder_identity.node_id().ct_eq(&self.target_peer)
        {
            return Err(NameError::PeerRejected);
        }
        let preimage = self.signing_preimage(&responder_info, &payload_digest);
        let signature = responder_identity.sign(b"rnet-v1:name:dht-challenge", &preimage)?;
        Ok(RpcChallengeResponse {
            peer: responder_info,
            nonce: self.nonce,
            op: self.op,
            expires_unix: self.expires_unix,
            signature,
        })
    }

    /// Sign this challenge for empty-payload RPCs (`Ping`, `JoinBucket`), binding `responder_info`.
    pub fn respond(
        &self,
        responder_identity: &RnetIdentity,
        responder_info: PeerInfo,
    ) -> Result<RpcChallengeResponse, NameError> {
        self.respond_with_payload(responder_identity, responder_info, rpc_payload_digest_empty())
    }
}

/// Signed challenge response proving live possession of `peer.ed25519_pub`'s secret key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcChallengeResponse {
    pub peer: PeerInfo,
    pub nonce: [u8; 32],
    pub op: RpcOpTag,
    pub expires_unix: u64,
    pub signature: [u8; 64],
}

/// Bounded `MAGIC_NAME` (`b"RNNM"`) wire messages for blinded DHT RPCs (`SEC-NAME-01`, `SEC-NAME-04`).
///
/// Notice that `Store` and `FindValue` carry ONLY the 32-byte blinded `storage_key`
/// and opaque `EncryptedRecordBox` — zero plaintext label or zone key ever touches the wire!
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtRpcMessage {
    Ping {
        sender: PeerInfo,
        nonce: [u8; 32],
    },
    Challenge {
        challenge: RpcChallenge,
    },
    Store {
        auth: RpcChallengeResponse,
        storage_key: [u8; 32],
        record_box: EncryptedRecordBox,
    },
    FindValue {
        auth: RpcChallengeResponse,
        storage_key: [u8; 32],
    },
    ValueResponse {
        responder: PeerInfo,
        storage_key: [u8; 32],
        boxes: Vec<EncryptedRecordBox>,
        closer_peers: Vec<PeerInfo>,
    },
    Error {
        code: WireRpcErrorCode,
    },
}

impl DhtRpcMessage {
    /// Encode into bounded big-endian `MAGIC_NAME` wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        let mut w = WireWriter::with_max_len(MAX_RPC_WIRE_LEN);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        match self {
            DhtRpcMessage::Ping { sender, nonce } => {
                w.write_u8(WIRE_TAG_RPC_PING)?;
                sender.write_to(&mut w)?;
                w.write_bytes(nonce)?;
            }
            DhtRpcMessage::Challenge { challenge } => {
                w.write_u8(WIRE_TAG_RPC_CHALLENGE)?;
                w.write_node_id(&challenge.challenger)?;
                w.write_node_id(&challenge.target_peer)?;
                w.write_u8(challenge.op as u8)?;
                w.write_bytes(&challenge.nonce)?;
                w.write_u64(challenge.expires_unix)?;
            }
            DhtRpcMessage::Store {
                auth,
                storage_key,
                record_box,
            } => {
                w.write_u8(WIRE_TAG_RPC_STORE)?;
                auth.peer.write_to(&mut w)?;
                w.write_bytes(&auth.nonce)?;
                w.write_u8(auth.op as u8)?;
                w.write_u64(auth.expires_unix)?;
                w.write_bytes(&auth.signature)?;
                w.write_bytes(storage_key)?;
                let box_bytes = record_box.encode()?;
                w.write_len_prefixed_u16(&box_bytes)?;
            }
            DhtRpcMessage::FindValue { auth, storage_key } => {
                w.write_u8(WIRE_TAG_RPC_FIND_VALUE)?;
                auth.peer.write_to(&mut w)?;
                w.write_bytes(&auth.nonce)?;
                w.write_u8(auth.op as u8)?;
                w.write_u64(auth.expires_unix)?;
                w.write_bytes(&auth.signature)?;
                w.write_bytes(storage_key)?;
            }
            DhtRpcMessage::ValueResponse {
                responder,
                storage_key,
                boxes,
                closer_peers,
            } => {
                if boxes.len() > MAX_BOXES_PER_RPC || closer_peers.len() > MAX_PEERS_PER_RPC {
                    return Err(NameError::CapacityExceeded);
                }
                w.write_u8(WIRE_TAG_RPC_VALUE_RESP)?;
                responder.write_to(&mut w)?;
                w.write_bytes(storage_key)?;
                w.write_u8(boxes.len() as u8)?;
                for b in boxes {
                    let bb = b.encode()?;
                    w.write_len_prefixed_u16(&bb)?;
                }
                w.write_u8(closer_peers.len() as u8)?;
                for p in closer_peers {
                    p.write_to(&mut w)?;
                }
            }
            DhtRpcMessage::Error { code } => {
                w.write_u8(WIRE_TAG_RPC_ERROR)?;
                w.write_u8(*code as u8)?;
            }
        }
        Ok(w.into_vec())
    }

    /// Decode strictly from untrusted `MAGIC_NAME` wire bytes with pre-allocation bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        if bytes.len() > MAX_RPC_WIRE_LEN {
            return Err(NameError::MalformedPacket("DHT RPC exceeds max size"));
        }
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        let tag = r.read_u8()?;
        let msg = match tag {
            WIRE_TAG_RPC_PING => {
                let sender = PeerInfo::read_from(&mut r)?;
                let nonce = r.read_array::<32>()?;
                DhtRpcMessage::Ping { sender, nonce }
            }
            WIRE_TAG_RPC_CHALLENGE => {
                let challenger = r.read_node_id()?;
                let target_peer = r.read_node_id()?;
                let op = RpcOpTag::from_u8(r.read_u8()?)
                    .ok_or(NameError::MalformedPacket("invalid RPC op tag"))?;
                let nonce = r.read_array::<32>()?;
                let expires_unix = r.read_u64()?;
                DhtRpcMessage::Challenge {
                    challenge: RpcChallenge {
                        challenger,
                        target_peer,
                        op,
                        nonce,
                        expires_unix,
                    },
                }
            }
            WIRE_TAG_RPC_STORE => {
                let peer = PeerInfo::read_from(&mut r)?;
                let nonce = r.read_array::<32>()?;
                let op = RpcOpTag::from_u8(r.read_u8()?)
                    .ok_or(NameError::MalformedPacket("invalid RPC op tag"))?;
                let expires_unix = r.read_u64()?;
                let signature = r.read_array::<64>()?;
                let storage_key = r.read_array::<32>()?;
                let box_raw = r.read_len_prefixed_u16(MAX_ENCRYPTED_BOX_LEN)?;
                let record_box = EncryptedRecordBox::decode(box_raw)?;
                DhtRpcMessage::Store {
                    auth: RpcChallengeResponse {
                        peer,
                        nonce,
                        op,
                        expires_unix,
                        signature,
                    },
                    storage_key,
                    record_box,
                }
            }
            WIRE_TAG_RPC_FIND_VALUE => {
                let peer = PeerInfo::read_from(&mut r)?;
                let nonce = r.read_array::<32>()?;
                let op = RpcOpTag::from_u8(r.read_u8()?)
                    .ok_or(NameError::MalformedPacket("invalid RPC op tag"))?;
                let expires_unix = r.read_u64()?;
                let signature = r.read_array::<64>()?;
                let storage_key = r.read_array::<32>()?;
                DhtRpcMessage::FindValue {
                    auth: RpcChallengeResponse {
                        peer,
                        nonce,
                        op,
                        expires_unix,
                        signature,
                    },
                    storage_key,
                }
            }
            WIRE_TAG_RPC_VALUE_RESP => {
                let responder = PeerInfo::read_from(&mut r)?;
                let storage_key = r.read_array::<32>()?;
                let box_count = r.read_u8()? as usize;
                if box_count > MAX_BOXES_PER_RPC || box_count.saturating_mul(2) > r.remaining() {
                    return Err(NameError::MalformedPacket("too many boxes in RPC response"));
                }
                let mut boxes = Vec::with_capacity(box_count);
                for _ in 0..box_count {
                    let raw = r.read_len_prefixed_u16(MAX_ENCRYPTED_BOX_LEN)?;
                    boxes.push(EncryptedRecordBox::decode(raw)?);
                }
                let peer_count = r.read_u8()? as usize;
                if peer_count > MAX_PEERS_PER_RPC || peer_count.saturating_mul(74) > r.remaining() {
                    return Err(NameError::MalformedPacket("too many peers in RPC response"));
                }
                let mut closer_peers = Vec::with_capacity(peer_count);
                for _ in 0..peer_count {
                    closer_peers.push(PeerInfo::read_from(&mut r)?);
                }
                DhtRpcMessage::ValueResponse {
                    responder,
                    storage_key,
                    boxes,
                    closer_peers,
                }
            }
            WIRE_TAG_RPC_ERROR => {
                let code = WireRpcErrorCode::from_u8(r.read_u8()?)
                    .ok_or(NameError::MalformedPacket("invalid wire RPC error code"))?;
                DhtRpcMessage::Error { code }
            }
            _ => return Err(NameError::MalformedPacket("unknown DHT RPC message tag")),
        };
        r.finish()?;
        Ok(msg)
    }
}

// =========================================================================
// 2. S/Kademlia Bounded Routing Table with AS/Subnet Caps & Ping-Before-Evict
// =========================================================================

/// Outcome of attempting to insert a verified peer into a bounded k-bucket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BucketInsertResult {
    /// Peer was inserted into the bucket.
    Inserted,
    /// Existing peer was refreshed and moved to MRU tail.
    Refreshed,
    /// Bucket was full; oldest peer passed liveness ping and was retained (newcomer dropped).
    RetainedLiveOldest(NodeId),
    /// Bucket was full; oldest peer failed liveness ping and was evicted for the newcomer.
    EvictedDeadOldest(NodeId),
    /// Rejected due to per-AS or per-subnet diversity caps.
    RejectedDiversity,
    /// Ignored because peer equals local node ID.
    IgnoredSelf,
}

/// 256-bucket S/Kademlia routing table powered by `rnet_asm::kademlia_bucket_index`
/// and `rnet_asm::xor_distance_cmp` (`SEC-NAME-04`).
#[derive(Clone, Debug)]
pub struct RoutingTable {
    local_id: NodeId,
    config: DhtConfig,
    buckets: Vec<VecDeque<PeerInfo>>,
}

impl RoutingTable {
    pub fn new(local_id: NodeId, config: DhtConfig) -> Result<Self, NameError> {
        config.validate()?;
        let mut buckets = Vec::with_capacity(256);
        for _ in 0..256 {
            buckets.push(VecDeque::new());
        }
        Ok(Self {
            local_id,
            config,
            buckets,
        })
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    pub fn total_peers(&self) -> usize {
        self.buckets.iter().map(|b| b.len()).sum()
    }

    pub fn bucket_len(&self, bucket_idx: u8) -> usize {
        self.buckets[bucket_idx as usize].len()
    }

    pub fn contains(&self, id: &NodeId) -> bool {
        let Some(b_idx) = rnet_asm::kademlia_bucket_index(self.local_id.as_bytes(), id.as_bytes())
        else {
            return false;
        };
        self.buckets[b_idx as usize]
            .iter()
            .any(|p| p.node_id.ct_eq(id))
    }

    pub fn count_by_as_total(&self, as_id: AsId) -> usize {
        self.buckets
            .iter()
            .flat_map(|b| b.iter())
            .filter(|p| p.as_id == as_id)
            .count()
    }

    pub fn count_by_subnet_total(&self, subnet_prefix: u32) -> usize {
        self.buckets
            .iter()
            .flat_map(|b| b.iter())
            .filter(|p| p.subnet_prefix == subnet_prefix)
            .count()
    }

    /// Insert an already-authenticated peer (`NodeId == H(ed25519_pub)` + challenge verified)
    /// enforcing per-AS/per-subnet diversity caps and ping-before-evict on full buckets.
    ///
    /// `ping_live(oldest_peer)` MUST perform an authenticated liveness ping challenge and
    /// return `true` iff `oldest_peer` is alive and responds with a valid signed pong.
    pub fn insert_verified<F>(
        &mut self,
        peer: PeerInfo,
        mut ping_live: F,
    ) -> Result<BucketInsertResult, NameError>
    where
        F: FnMut(&PeerInfo) -> bool,
    {
        peer.verify_identity()?;
        let Some(b_idx) =
            rnet_asm::kademlia_bucket_index(self.local_id.as_bytes(), peer.node_id.as_bytes())
        else {
            return Ok(BucketInsertResult::IgnoredSelf);
        };
        let b_usize = b_idx as usize;

        // If already present, move to MRU tail without altering counts.
        if let Some(pos) = self.buckets[b_usize]
            .iter()
            .position(|p| p.node_id.ct_eq(&peer.node_id))
        {
            if let Some(mut existing) = self.buckets[b_usize].remove(pos) {
                existing.locator = peer.locator;
                self.buckets[b_usize].push_back(existing);
            }
            return Ok(BucketInsertResult::Refreshed);
        }

        // Compute diversity counts BEFORE mutating bucket.
        let as_in_bucket = self.buckets[b_usize]
            .iter()
            .filter(|p| p.as_id == peer.as_id)
            .count();
        let subnet_in_bucket = self.buckets[b_usize]
            .iter()
            .filter(|p| p.subnet_prefix == peer.subnet_prefix)
            .count();
        let as_total = self.count_by_as_total(peer.as_id);
        let subnet_total = self.count_by_subnet_total(peer.subnet_prefix);

        if as_in_bucket >= self.config.max_peers_per_as_per_bucket
            || subnet_in_bucket >= self.config.max_peers_per_subnet_per_bucket
            || as_total >= self.config.max_peers_per_as_total
            || subnet_total >= self.config.max_peers_per_subnet_total
        {
            return Ok(BucketInsertResult::RejectedDiversity);
        }

        if self.buckets[b_usize].len() < self.config.k {
            self.buckets[b_usize].push_back(peer);
            return Ok(BucketInsertResult::Inserted);
        }

        // Bucket is FULL: ping-before-evict on LRU head!
        let oldest = match self.buckets[b_usize].front().cloned() {
            Some(o) => o,
            None => {
                self.buckets[b_usize].push_back(peer);
                return Ok(BucketInsertResult::Inserted);
            }
        };

        if ping_live(&oldest) {
            // Live peer is preserved and promoted to MRU tail; newcomer is dropped!
            if let Some(live) = self.buckets[b_usize].pop_front() {
                self.buckets[b_usize].push_back(live);
            }
            Ok(BucketInsertResult::RetainedLiveOldest(oldest.node_id))
        } else {
            // Dead peer is evicted and replaced by the verified newcomer.
            let _ = self.buckets[b_usize].pop_front();
            self.buckets[b_usize].push_back(peer);
            Ok(BucketInsertResult::EvictedDeadOldest(oldest.node_id))
        }
    }

    /// Return up to `limit` known peers closest to `target` ordered by
    /// `rnet_asm::xor_distance_cmp`.
    pub fn closest_peers(&self, target: &[u8; 32], limit: usize) -> Vec<PeerInfo> {
        let mut all: Vec<PeerInfo> = self
            .buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect();
        all.sort_by(|a, b| rnet_asm::xor_distance_cmp(target, a.node_id.as_bytes(), b.node_id.as_bytes()));
        all.truncate(limit);
        all
    }

    /// Return all peers in the routing table.
    pub fn all_peers(&self) -> Vec<PeerInfo> {
        self.buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect()
    }
}

// =========================================================================
// 3. Blinded DHT Storage Node (`DhtNode`)
// =========================================================================

/// Configurable runtime behavior for testing adversarial Sybil/eclipse resistance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhtNodeBehavior {
    /// Normal honest S/Kademlia node.
    Honest,
    /// Offline / unresponsive node (fails liveness pings).
    Offline,
    /// Eclipse/blackhole adversary: drops stored values and returns empty results.
    Blackhole,
    /// Poisoning adversary: returns forged garbage encrypted boxes for every query.
    PoisonBoxes,
}

#[derive(Clone, Debug)]
struct StoredBoxSlot {
    publisher_id: NodeId,
    publisher_as: AsId,
    record_box: EncryptedRecordBox,
    stored_at_unix: u64,
}

#[derive(Clone, Debug)]
struct StoredSthSlot {
    sth: SignedTreeHead,
    log_leaves: Vec<[u8; 32]>,
}

/// Authenticated S/Kademlia DHT storage & routing node (`SEC-NAME-01`, `SEC-NAME-04`).
///
/// Stores ONLY `(storage_key, EncryptedRecordBox)` and zone-public STH heads;
/// never sees plaintext labels, zone keys for blinded slots, or decrypted records.
pub struct DhtNode {
    identity: RnetIdentity,
    peer_info: PeerInfo,
    config: DhtConfig,
    routing: RoutingTable,
    pending_challenges: BTreeMap<[u8; 32], RpcChallenge>,
    blinded_store: BTreeMap<[u8; 32], Vec<StoredBoxSlot>>,
    sth_store: BTreeMap<[u8; 32], StoredSthSlot>,
    behavior: DhtNodeBehavior,
}

impl fmt::Debug for DhtNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DhtNode")
            .field("peer_info", &self.peer_info)
            .field("peers", &self.routing.total_peers())
            .field("stored_keys", &self.blinded_store.len())
            .field("behavior", &self.behavior)
            .finish()
    }
}

impl DhtNode {
    /// Construct a new honest `DhtNode` with explicit cryptographic identity, AS, and subnet.
    pub fn new(
        identity: RnetIdentity,
        as_id: AsId,
        subnet_prefix: u32,
        locator: impl Into<String>,
        config: DhtConfig,
    ) -> Result<Self, NameError> {
        let peer_info = PeerInfo::from_identity(&identity, as_id, subnet_prefix, locator)?;
        let routing = RoutingTable::new(identity.node_id(), config.clone())?;
        Ok(Self {
            identity,
            peer_info,
            config,
            routing,
            pending_challenges: BTreeMap::new(),
            blinded_store: BTreeMap::new(),
            sth_store: BTreeMap::new(),
            behavior: DhtNodeBehavior::Honest,
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.peer_info.node_id
    }

    pub fn peer_info(&self) -> &PeerInfo {
        &self.peer_info
    }

    pub fn routing_table(&self) -> &RoutingTable {
        &self.routing
    }

    pub fn behavior(&self) -> DhtNodeBehavior {
        self.behavior
    }

    pub fn set_behavior(&mut self, behavior: DhtNodeBehavior) {
        self.behavior = behavior;
    }

    /// Issue a fresh single-use 32-byte cryptographic challenge bound to `(self, target_peer, op)`.
    pub fn issue_challenge(
        &mut self,
        target_peer: NodeId,
        op: RpcOpTag,
        now_unix: u64,
    ) -> Result<RpcChallenge, NameError> {
        if self.behavior == DhtNodeBehavior::Offline {
            return Err(NameError::PeerRejected);
        }
        // Purge expired challenges before checking table caps.
        self.pending_challenges
            .retain(|_, ch| now_unix <= ch.expires_unix);
        if self.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
            return Err(NameError::CapacityExceeded);
        }
        let peer_pending = self
            .pending_challenges
            .values()
            .filter(|ch| ch.target_peer.ct_eq(&target_peer))
            .count();
        if peer_pending >= MAX_PENDING_CHALLENGES_PER_PEER {
            return Err(NameError::CapacityExceeded);
        }
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let challenge = RpcChallenge {
            challenger: self.peer_info.node_id,
            target_peer,
            op,
            nonce,
            expires_unix: now_unix.saturating_add(CHALLENGE_TTL_SECS),
        };
        self.pending_challenges.insert(nonce, challenge.clone());
        Ok(challenge)
    }

    /// Sign a challenge for an empty-payload op (`Ping`, `JoinBucket`), binding peer metadata.
    pub fn answer_challenge(
        &self,
        challenge: &RpcChallenge,
    ) -> Result<RpcChallengeResponse, NameError> {
        self.answer_challenge_with_payload(challenge, rpc_payload_digest_empty())
    }

    /// Sign a challenge binding BOTH this peer's metadata AND an operation payload digest
    /// (`Store` or `FindValue`, returns `Err` when `Offline`).
    pub fn answer_challenge_with_payload(
        &self,
        challenge: &RpcChallenge,
        payload_digest: [u8; 32],
    ) -> Result<RpcChallengeResponse, NameError> {
        if self.behavior == DhtNodeBehavior::Offline {
            return Err(NameError::PeerRejected);
        }
        challenge.respond_with_payload(&self.identity, self.peer_info.clone(), payload_digest)
    }

    /// Strictly verify and consume a single-use challenge response binding peer metadata
    /// AND `expected_payload_digest` (`SEC-NAME-04`, `[FINDING-NAME-3]`).
    pub fn verify_and_consume_challenge(
        &mut self,
        resp: &RpcChallengeResponse,
        expected_op: RpcOpTag,
        expected_payload_digest: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), NameError> {
        resp.peer.verify_identity()?;
        let Some(challenge) = self.pending_challenges.remove(&resp.nonce) else {
            return Err(NameError::PeerRejected);
        };
        if now_unix > challenge.expires_unix
            || challenge.op != expected_op
            || resp.op != expected_op
            || resp.expires_unix != challenge.expires_unix
            || !resp.peer.node_id.ct_eq(&challenge.target_peer)
        {
            return Err(NameError::PeerRejected);
        }
        let preimage = challenge.signing_preimage(&resp.peer, expected_payload_digest);
        if !verify_sig(
            &resp.peer.ed25519_pub,
            b"rnet-v1:name:dht-challenge",
            &preimage,
            &resp.signature,
        ) {
            return Err(NameError::PeerRejected);
        }
        Ok(())
    }

    /// Verify a peer via signed RPC challenge and admit it to the routing table
    /// with per-AS/subnet diversity caps and ping-before-evict.
    pub fn admit_peer_with_challenge<F>(
        &mut self,
        resp: &RpcChallengeResponse,
        now_unix: u64,
        ping_live: F,
    ) -> Result<BucketInsertResult, NameError>
    where
        F: FnMut(&PeerInfo) -> bool,
    {
        self.verify_and_consume_challenge(
            resp,
            RpcOpTag::JoinBucket,
            &rpc_payload_digest_empty(),
            now_unix,
        )?;
        self.routing.insert_verified(resp.peer.clone(), ping_live)
    }

    /// Handle an authenticated `STORE(storage_key, EncryptedRecordBox)` RPC.
    ///
    /// Enforces payload-bound challenge signature, `storage_key == record_box.storage_key`,
    /// bounded storage caps, per-AS slot limits, and monotonic per-publisher overwrite protection.
    pub fn handle_store(
        &mut self,
        auth: &RpcChallengeResponse,
        storage_key: [u8; 32],
        record_box: EncryptedRecordBox,
        now_unix: u64,
    ) -> Result<(), NameError> {
        let payload_digest = rpc_payload_digest_store(&storage_key, &record_box)?;
        self.verify_and_consume_challenge(auth, RpcOpTag::Store, &payload_digest, now_unix)?;
        if self.behavior == DhtNodeBehavior::Offline {
            return Err(NameError::PeerRejected);
        }
        if self.behavior == DhtNodeBehavior::Blackhole {
            // Silently drop stored boxes as an eclipse adversary.
            return Ok(());
        }
        if !rnet_asm::ct_eq_32(&storage_key, &record_box.storage_key) || record_box.version == 0 {
            return Err(NameError::MalformedPacket("mismatched storage key or version"));
        }
        let encoded_len = record_box.encode()?.len();
        if encoded_len > MAX_ENCRYPTED_BOX_LEN {
            return Err(NameError::CapacityExceeded);
        }

        let is_new_key = !self.blinded_store.contains_key(&storage_key);
        if is_new_key && self.blinded_store.len() >= self.config.max_stored_keys {
            return Err(NameError::CapacityExceeded);
        }

        // Check whether this publisher already owns a slot for `storage_key`.
        let already_owns_slot = self
            .blinded_store
            .get(&storage_key)
            .is_some_and(|slots| slots.iter().any(|s| s.publisher_id.ct_eq(&auth.peer.node_id)));

        if !already_owns_slot {
            // Enforce per-AS total stored key quota to block storage-exhaustion floods!
            let as_total_slots = self
                .blinded_store
                .values()
                .filter(|slots| slots.iter().any(|s| s.publisher_as == auth.peer.as_id))
                .count();
            if as_total_slots >= self.config.max_keys_per_as {
                return Err(NameError::CapacityExceeded);
            }
        }

        let slots = self.blinded_store.entry(storage_key).or_default();
        // Same authenticated publisher can only update its own slot monotonically.
        if let Some(existing) = slots
            .iter_mut()
            .find(|s| s.publisher_id.ct_eq(&auth.peer.node_id))
        {
            if record_box.version > existing.record_box.version {
                existing.record_box = record_box;
                existing.stored_at_unix = now_unix;
                return Ok(());
            } else if record_box.version == existing.record_box.version {
                return Ok(());
            } else {
                return Err(NameError::RollbackDetected);
            }
        }

        // Enforce per-AS slot diversity cap and total slots per key (never evict live slots!).
        let same_as_slots = slots
            .iter()
            .filter(|s| s.publisher_as == auth.peer.as_id)
            .count();
        if same_as_slots >= self.config.max_values_per_as_per_key
            || slots.len() >= self.config.max_values_per_key
        {
            return Err(NameError::CapacityExceeded);
        }

        slots.push(StoredBoxSlot {
            publisher_id: auth.peer.node_id,
            publisher_as: auth.peer.as_id,
            record_box,
            stored_at_unix: now_unix,
        });
        Ok(())
    }

    /// Handle an authenticated `FIND_VALUE(storage_key)` RPC.
    pub fn handle_find_value(
        &mut self,
        auth: &RpcChallengeResponse,
        storage_key: [u8; 32],
        now_unix: u64,
    ) -> Result<(Vec<EncryptedRecordBox>, Vec<PeerInfo>), NameError> {
        let payload_digest = rpc_payload_digest_find_value(&storage_key);
        self.verify_and_consume_challenge(auth, RpcOpTag::FindValue, &payload_digest, now_unix)?;
        match self.behavior {
            DhtNodeBehavior::Offline => Err(NameError::PeerRejected),
            DhtNodeBehavior::Blackhole => Ok((Vec::new(), Vec::new())),
            DhtNodeBehavior::PoisonBoxes => {
                // Adversarial node returns a bogus ciphertext bound to `storage_key`.
                let poisoned = EncryptedRecordBox {
                    storage_key,
                    version: u64::MAX,
                    box_salt: [0xEE; 16],
                    nonce: [0xDD; 12],
                    ciphertext: vec![0xAA; 64],
                };
                Ok((vec![poisoned], Vec::new()))
            }
            DhtNodeBehavior::Honest => {
                let boxes = self
                    .blinded_store
                    .get(&storage_key)
                    .map(|slots| {
                        slots
                            .iter()
                            .take(MAX_BOXES_PER_RPC)
                            .map(|s| s.record_box.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                let closer = self.routing.closest_peers(&storage_key, self.config.k);
                Ok((boxes, closer))
            }
        }
    }

    /// Store a zone's witness-verified `SignedTreeHead` and optional log leaf history
    /// under `sth_key = derive_sth_storage_key(zone_key)` (`[FINDING-NAME-1]`, `[FINDING-NAME-2]`).
    pub fn store_sth(
        &mut self,
        sth: SignedTreeHead,
        log_leaves: Vec<[u8; 32]>,
    ) -> Result<(), NameError> {
        if self.behavior != DhtNodeBehavior::Honest {
            return Ok(());
        }
        // Verifies zone signature AND RFC 6962 tip-leaf binding of `smt_root` into `log_root`.
        sth.verify_zone_signature(&sth.zone_key)?;
        // Reject corrupt or duplicate witness signatures so an attacker cannot poison an STH slot.
        sth.verify_all_witness_signatures_well_formed()?;

        if log_leaves.len() > MAX_STH_LOG_LEAVES {
            return Err(NameError::CapacityExceeded);
        }
        if !log_leaves.is_empty() {
            if log_leaves.len() as u64 != sth.tree_version {
                return Err(NameError::InvalidSmtProof);
            }
            let computed_root =
                SthLog::root_of_leaves(&log_leaves).ok_or(NameError::InvalidSmtProof)?;
            if !rnet_asm::ct_eq_32(&computed_root, &sth.log_root) {
                return Err(NameError::InvalidSmtProof);
            }
            let expected_tip = sth.log_leaf_hash();
            let actual_tip = log_leaves.last().ok_or(NameError::InvalidSmtProof)?;
            if !rnet_asm::ct_eq_32(actual_tip, &expected_tip) {
                return Err(NameError::InvalidSmtProof);
            }
        }
        let key = derive_sth_storage_key(&sth.zone_key);
        if let Some(existing) = self.sth_store.get(&key) {
            if sth.tree_version < existing.sth.tree_version {
                return Err(NameError::RollbackDetected);
            }
            if sth.tree_version == existing.sth.tree_version {
                let same = rnet_asm::ct_eq_32(&existing.sth.smt_root, &sth.smt_root)
                    && rnet_asm::ct_eq_32(&existing.sth.log_root, &sth.log_root)
                    && rnet_asm::ct_eq_32(&existing.sth.epoch_salt, &sth.epoch_salt)
                    && existing.sth.epoch == sth.epoch;
                if !same {
                    return Err(NameError::EquivocationDetected);
                }
                // Defeat witness-stripping, rogue witness replacement, and log_leaves-wiping DoS (`[FINDING-NAME-2b]`)!
                if !existing.sth.witness_sigs.is_empty() && sth.witness_sigs.is_empty() {
                    return Err(NameError::InsufficientWitnessQuorum);
                }
                let mut merged_sth = existing.sth.clone();
                for ws in sth.witness_sigs {
                    if merged_sth.witness_sigs.len() >= MAX_WITNESSES {
                        break;
                    }
                    let already_present = merged_sth
                        .witness_sigs
                        .iter()
                        .any(|e| rnet_asm::ct_eq_32(&e.witness_pub, &ws.witness_pub));
                    if !already_present {
                        merged_sth.witness_sigs.push(ws);
                    }
                }
                let final_leaves = if log_leaves.is_empty() && !existing.log_leaves.is_empty() {
                    existing.log_leaves.clone()
                } else {
                    log_leaves
                };
                self.sth_store.insert(
                    key,
                    StoredSthSlot {
                        sth: merged_sth,
                        log_leaves: final_leaves,
                    },
                );
                return Ok(());
            } else {
                // Strictly higher tree_version: block epoch rollback, witness stripping, and log forks!
                if sth.epoch < existing.sth.epoch {
                    return Err(NameError::RollbackDetected);
                }
                if !existing.sth.witness_sigs.is_empty() && sth.witness_sigs.is_empty() {
                    return Err(NameError::InsufficientWitnessQuorum);
                }
                if sth.tree_version == existing.sth.tree_version + 1
                    && !rnet_asm::ct_eq_32(&sth.prev_smt_root, &existing.sth.smt_root)
                {
                    return Err(NameError::EquivocationDetected);
                }
                if !existing.log_leaves.is_empty() {
                    if log_leaves.len() < existing.log_leaves.len() {
                        return Err(NameError::EquivocationDetected);
                    }
                    for (a, b) in existing.log_leaves.iter().zip(log_leaves.iter()) {
                        if !rnet_asm::ct_eq_32(a, b) {
                            return Err(NameError::EquivocationDetected);
                        }
                    }
                }
            }
        } else if self.sth_store.len() >= self.config.max_stored_sths {
            return Err(NameError::CapacityExceeded);
        }
        self.sth_store.insert(key, StoredSthSlot { sth, log_leaves });
        Ok(())
    }

    /// Fetch the stored `SignedTreeHead` and construct a `ConsistencyProof` if
    /// `since_version` is requested and available.
    pub fn fetch_sth(
        &self,
        zone_key: &ZoneKey,
        since_version: Option<u64>,
    ) -> Option<(SignedTreeHead, Option<ConsistencyProof>)> {
        if self.behavior != DhtNodeBehavior::Honest {
            return None;
        }
        let key = derive_sth_storage_key(zone_key);
        let slot = self.sth_store.get(&key)?;
        let proof = match since_version {
            Some(old_v) if old_v > 0 && old_v < slot.sth.tree_version => {
                let mut log = SthLog::new();
                for leaf in &slot.log_leaves {
                    log.append(*leaf);
                }
                log.prove_consistency(old_v, slot.sth.tree_version).ok()
            }
            _ => None,
        };
        Some((slot.sth.clone(), proof))
    }

    /// Dump all raw stored blinded keys and encrypted box bytes for privacy audit tests (`SEC-NAME-01`).
    pub fn dump_blinded_storage_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (k, slots) in &self.blinded_store {
            out.extend_from_slice(k);
            for slot in slots {
                if let Ok(encoded) = slot.record_box.encode() {
                    out.extend_from_slice(&encoded);
                }
            }
        }
        out
    }

    /// Number of blinded keys currently stored on this node.
    pub fn stored_key_count(&self) -> usize {
        self.blinded_store.len()
    }
}

// =========================================================================
// 4. S/Kademlia Authenticated Cluster & Disjoint Lookup Engine (`DhtCluster`)
// =========================================================================

/// Outcome of an S/Kademlia disjoint lookup over `DhtCluster`.
#[derive(Clone, Debug)]
pub struct DisjointLookupResult {
    pub boxes: Vec<EncryptedRecordBox>,
    pub paths_executed: usize,
    pub contacted_peers: Vec<NodeId>,
    /// Serialized wire RPC bytes observed during the lookup (for zero-plaintext wire proofs).
    pub wire_transcript: Vec<Vec<u8>>,
}

/// In-memory authenticated S/Kademlia DHT cluster supporting signed RPC challenges,
/// AS-diverse replication, ping-before-evict routing maintenance, and node-disjoint lookups.
#[derive(Debug)]
pub struct DhtCluster {
    config: DhtConfig,
    nodes: BTreeMap<NodeId, DhtNode>,
}

impl DhtCluster {
    pub fn new(config: DhtConfig) -> Result<Self, NameError> {
        config.validate()?;
        Ok(Self {
            config,
            nodes: BTreeMap::new(),
        })
    }

    pub fn config(&self) -> &DhtConfig {
        &self.config
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        self.nodes.keys().copied().collect()
    }

    pub fn get_node(&self, id: &NodeId) -> Option<&DhtNode> {
        self.nodes.get(id)
    }

    pub fn get_node_mut(&mut self, id: &NodeId) -> Option<&mut DhtNode> {
        self.nodes.get_mut(id)
    }

    /// Register a `DhtNode` inside the cluster.
    pub fn add_node(&mut self, node: DhtNode) -> NodeId {
        let id = node.node_id();
        self.nodes.insert(id, node);
        id
    }

    /// Perform an authenticated liveness ping challenge from `challenger_id` to `target_id`.
    pub fn authenticated_ping(
        &mut self,
        challenger_id: NodeId,
        target_id: NodeId,
        now_unix: u64,
    ) -> bool {
        let challenge = {
            let Some(challenger) = self.nodes.get_mut(&challenger_id) else {
                return false;
            };
            match challenger.issue_challenge(target_id, RpcOpTag::Ping, now_unix) {
                Ok(c) => c,
                Err(_) => return false,
            }
        };
        let resp = {
            let Some(target) = self.nodes.get(&target_id) else {
                return false;
            };
            match target.answer_challenge(&challenge) {
                Ok(r) => r,
                Err(_) => return false,
            }
        };
        let Some(challenger) = self.nodes.get_mut(&challenger_id) else {
            return false;
        };
        challenger
            .verify_and_consume_challenge(
                &resp,
                RpcOpTag::Ping,
                &rpc_payload_digest_empty(),
                now_unix,
            )
            .is_ok()
    }

    /// Attempt to introduce `newcomer_id` into `host_id`'s routing table using a
    /// signed RPC challenge + live ping-before-evict against the cluster.
    pub fn introduce_peer(
        &mut self,
        host_id: NodeId,
        newcomer_id: NodeId,
        now_unix: u64,
    ) -> Result<BucketInsertResult, NameError> {
        if host_id.ct_eq(&newcomer_id) {
            return Ok(BucketInsertResult::IgnoredSelf);
        }
        let challenge = {
            let host = self
                .nodes
                .get_mut(&host_id)
                .ok_or(NameError::NotFound)?;
            host.issue_challenge(newcomer_id, RpcOpTag::JoinBucket, now_unix)?
        };
        let resp = {
            let newcomer = self
                .nodes
                .get(&newcomer_id)
                .ok_or(NameError::NotFound)?;
            newcomer.answer_challenge(&challenge)?
        };

        // Pre-compute liveness status for LRU head if bucket is full (via real signed ping!).
        let lru_candidate: Option<NodeId> = {
            let host = self.nodes.get(&host_id).ok_or(NameError::NotFound)?;
            if let Some(b_idx) =
                rnet_asm::kademlia_bucket_index(host_id.as_bytes(), newcomer_id.as_bytes())
            {
                if host.routing.bucket_len(b_idx) >= host.config.k
                    && !host.routing.contains(&newcomer_id)
                {
                    host.routing.buckets[b_idx as usize]
                        .front()
                        .map(|p| p.node_id)
                } else {
                    None
                }
            } else {
                None
            }
        };

        let lru_alive = match lru_candidate {
            Some(old_id) => self.authenticated_ping(host_id, old_id, now_unix),
            None => true,
        };

        let host = self
            .nodes
            .get_mut(&host_id)
            .ok_or(NameError::NotFound)?;
        host.admit_peer_with_challenge(&resp, now_unix, |_| lru_alive)
    }

    /// Bootstrap all currently honest nodes in the cluster to introduce each other
    /// via authenticated signed challenges (respecting all k-bucket diversity caps).
    pub fn bootstrap_mesh(&mut self, now_unix: u64) {
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for &a in &ids {
            for &b in &ids {
                if !a.ct_eq(&b) {
                    let _ = self.introduce_peer(a, b, now_unix);
                }
            }
        }
    }

    /// Replicate an `EncryptedRecordBox` to the `replication_factor` closest **AS-diverse**
    /// nodes to `record_box.storage_key` using authenticated signed `STORE` RPC challenges.
    ///
    /// Returns the number of nodes that accepted the store plus serialized wire frames
    /// for privacy auditing (`SEC-NAME-01`).
    pub fn put_blinded(
        &mut self,
        publisher_id: NodeId,
        record_box: EncryptedRecordBox,
        now_unix: u64,
    ) -> Result<(usize, Vec<Vec<u8>>), NameError> {
        let target_key = record_box.storage_key;
        let mut candidates: Vec<PeerInfo> = self
            .nodes
            .values()
            .filter(|n| n.behavior != DhtNodeBehavior::Offline)
            .map(|n| n.peer_info.clone())
            .collect();
        candidates.sort_by(|a, b| {
            rnet_asm::xor_distance_cmp(&target_key, a.node_id.as_bytes(), b.node_id.as_bytes())
        });

        // S/Kademlia AS-diverse replica selection so a Sybil cluster in 1 AS cannot swallow all replicas!
        let mut selected: Vec<NodeId> = Vec::new();
        let mut per_as: BTreeMap<AsId, usize> = BTreeMap::new();
        let mut per_subnet: BTreeMap<u32, usize> = BTreeMap::new();
        let cap_as = self.config.max_peers_per_as_per_bucket;
        let cap_sub = self.config.max_peers_per_subnet_per_bucket;

        for p in &candidates {
            if selected.len() >= self.config.replication_factor {
                break;
            }
            let ac = *per_as.get(&p.as_id).unwrap_or(&0);
            let sc = *per_subnet.get(&p.subnet_prefix).unwrap_or(&0);
            if ac < cap_as && sc < cap_sub {
                selected.push(p.node_id);
                *per_as.entry(p.as_id).or_insert(0) += 1;
                *per_subnet.entry(p.subnet_prefix).or_insert(0) += 1;
            }
        }
        // Fallback fill if total distinct ASes < replication_factor
        if selected.len() < self.config.replication_factor {
            for p in &candidates {
                if selected.len() >= self.config.replication_factor {
                    break;
                }
                if !selected.iter().any(|id| id.ct_eq(&p.node_id)) {
                    selected.push(p.node_id);
                }
            }
        }

        let mut stored = 0usize;
        let mut wire_frames = Vec::new();
        let store_digest = rpc_payload_digest_store(&target_key, &record_box)?;

        for target_id in selected {
            let challenge = {
                let Some(target) = self.nodes.get_mut(&target_id) else {
                    continue;
                };
                match target.issue_challenge(publisher_id, RpcOpTag::Store, now_unix) {
                    Ok(c) => c,
                    Err(_) => continue,
                }
            };
            let auth = {
                let Some(pub_node) = self.nodes.get(&publisher_id) else {
                    return Err(NameError::NotFound);
                };
                pub_node.answer_challenge_with_payload(&challenge, store_digest)?
            };
            let rpc = DhtRpcMessage::Store {
                auth: auth.clone(),
                storage_key: target_key,
                record_box: record_box.clone(),
            };
            let wire = rpc.encode()?;
            // Verify wire round-trip decode on receiver side
            let decoded = DhtRpcMessage::decode(&wire)?;
            wire_frames.push(wire);

            if let DhtRpcMessage::Store {
                auth: dec_auth,
                storage_key: dec_key,
                record_box: dec_box,
            } = decoded
            {
                if let Some(target) = self.nodes.get_mut(&target_id) {
                    if target
                        .handle_store(&dec_auth, dec_key, dec_box, now_unix)
                        .is_ok()
                    {
                        stored += 1;
                    }
                }
            }
        }

        if stored == 0 {
            return Err(NameError::CapacityExceeded);
        }
        Ok((stored, wire_frames))
    }

    /// Execute an S/Kademlia node-disjoint iterative lookup (`d = config.disjoint_paths`)
    /// from `requester_id` for blinded `storage_key` (`SEC-NAME-01`, `SEC-NAME-04`).
    ///
    /// Guarantees:
    /// - Zero plaintext label or zone key on wire.
    /// - Every RPC hop authenticates peer identity via signed challenge.
    /// - Each disjoint path visits strictly disjoint nodes (shared `global_visited`)
    ///   seeded from AS-diverse peers so an eclipse Sybil cluster cannot trap all paths.
    pub fn get_blinded_disjoint(
        &mut self,
        requester_id: NodeId,
        storage_key: [u8; 32],
        now_unix: u64,
    ) -> Result<DisjointLookupResult, NameError> {
        let initial_peers = {
            let req = self.nodes.get(&requester_id).ok_or(NameError::NotFound)?;
            req.routing.closest_peers(&storage_key, self.config.k * 2)
        };
        if initial_peers.is_empty() {
            return Ok(DisjointLookupResult {
                boxes: Vec::new(),
                paths_executed: 0,
                contacted_peers: Vec::new(),
                wire_transcript: Vec::new(),
            });
        }

        let d = self.config.disjoint_paths;
        let mut path_queues: Vec<Vec<PeerInfo>> = vec![Vec::new(); d];

        // Distribute initial seeds round-robin across `d` disjoint paths, prioritizing distinct ASes first.
        let mut used_seed_ases: BTreeSet<AsId> = BTreeSet::new();
        let mut seed_idx = 0usize;
        let mut leftover = Vec::new();
        for p in initial_peers {
            if used_seed_ases.insert(p.as_id) {
                path_queues[seed_idx % d].push(p);
                seed_idx += 1;
            } else {
                leftover.push(p);
            }
        }
        for p in leftover {
            path_queues[seed_idx % d].push(p);
            seed_idx += 1;
        }

        let mut global_visited: BTreeSet<NodeId> = BTreeSet::new();
        global_visited.insert(requester_id);

        let mut collected_boxes: Vec<EncryptedRecordBox> = Vec::new();
        let mut contacted: Vec<NodeId> = Vec::new();
        let mut wire_transcript: Vec<Vec<u8>> = Vec::new();
        let mut paths_executed = 0usize;
        let max_hops_per_path = 8usize;

        for mut queue in path_queues {
            if queue.is_empty() {
                continue;
            }
            paths_executed += 1;
            let mut hops = 0usize;

            while hops < max_hops_per_path {
                // Sort queue by XOR distance to `storage_key` using `rnet_asm::xor_distance_cmp`.
                queue.sort_by(|a, b| {
                    rnet_asm::xor_distance_cmp(&storage_key, a.node_id.as_bytes(), b.node_id.as_bytes())
                });
                let next_opt = queue
                    .iter()
                    .position(|p| !global_visited.contains(&p.node_id))
                    .map(|idx| queue.remove(idx));

                let Some(peer) = next_opt else {
                    break;
                };
                if peer.verify_identity().is_err() {
                    continue;
                }
                global_visited.insert(peer.node_id);
                hops += 1;

                // Authenticate FIND_VALUE via signed challenge
                let challenge = {
                    let Some(target) = self.nodes.get_mut(&peer.node_id) else {
                        continue;
                    };
                    match target.issue_challenge(requester_id, RpcOpTag::FindValue, now_unix) {
                        Ok(c) => c,
                        Err(_) => continue,
                    }
                };
                let find_digest = rpc_payload_digest_find_value(&storage_key);
                let auth = {
                    let Some(req) = self.nodes.get(&requester_id) else {
                        break;
                    };
                    match req.answer_challenge_with_payload(&challenge, find_digest) {
                        Ok(a) => a,
                        Err(_) => break,
                    }
                };

                let req_rpc = DhtRpcMessage::FindValue {
                    auth: auth.clone(),
                    storage_key,
                };
                let req_wire = req_rpc.encode()?;
                let decoded_req = DhtRpcMessage::decode(&req_wire)?;
                wire_transcript.push(req_wire);

                let (boxes, closer) = match decoded_req {
                    DhtRpcMessage::FindValue {
                        auth: dec_auth,
                        storage_key: dec_key,
                    } => {
                        let Some(target) = self.nodes.get_mut(&peer.node_id) else {
                            continue;
                        };
                        match target.handle_find_value(&dec_auth, dec_key, now_unix) {
                            Ok(res) => res,
                            Err(_) => continue,
                        }
                    }
                    _ => continue,
                };

                contacted.push(peer.node_id);

                let resp_rpc = DhtRpcMessage::ValueResponse {
                    responder: peer.clone(),
                    storage_key,
                    boxes: boxes.clone(),
                    closer_peers: closer.iter().take(MAX_PEERS_PER_RPC).cloned().collect(),
                };
                if let Ok(resp_wire) = resp_rpc.encode() {
                    if let Ok(DhtRpcMessage::ValueResponse {
                        boxes: dec_boxes,
                        closer_peers: dec_closer,
                        ..
                    }) = DhtRpcMessage::decode(&resp_wire)
                    {
                        wire_transcript.push(resp_wire);
                        collected_boxes.extend(dec_boxes);
                        for cp in dec_closer {
                            if !global_visited.contains(&cp.node_id)
                                && !queue.iter().any(|q| q.node_id.ct_eq(&cp.node_id))
                                && cp.verify_identity().is_ok()
                            {
                                queue.push(cp);
                            }
                        }
                    }
                }
            }
        }

        // Also check requester's own local store if requester itself holds a replica.
        if let Some(req) = self.nodes.get(&requester_id) {
            if req.behavior == DhtNodeBehavior::Honest {
                if let Some(slots) = req.blinded_store.get(&storage_key) {
                    for s in slots {
                        collected_boxes.push(s.record_box.clone());
                    }
                }
            }
        }

        Ok(DisjointLookupResult {
            boxes: collected_boxes,
            paths_executed,
            contacted_peers: contacted,
            wire_transcript,
        })
    }

    /// Publish a zone's witness-verified `SignedTreeHead` (plus log leaves for consistency proofs)
    /// across AS/subnet-diverse reachable nodes closest to `derive_sth_storage_key(zone_key)`
    /// (zero honesty-oracle peeking — `[FINDING-NAME-2]`).
    pub fn put_sth(
        &mut self,
        sth: SignedTreeHead,
        log_leaves: Vec<[u8; 32]>,
    ) -> Result<usize, NameError> {
        sth.verify_zone_signature(&sth.zone_key)?;
        sth.verify_all_witness_signatures_well_formed()?;
        let key = derive_sth_storage_key(&sth.zone_key);
        let mut candidates: Vec<PeerInfo> = self
            .nodes
            .values()
            .filter(|n| n.behavior != DhtNodeBehavior::Offline)
            .map(|n| n.peer_info.clone())
            .collect();
        candidates.sort_by(|a, b| {
            rnet_asm::xor_distance_cmp(&key, a.node_id.as_bytes(), b.node_id.as_bytes())
        });

        // AS/subnet-diverse replica selection (identical discipline to `put_blinded`).
        let mut selected: Vec<NodeId> = Vec::new();
        let mut per_as: BTreeMap<AsId, usize> = BTreeMap::new();
        let mut per_subnet: BTreeMap<u32, usize> = BTreeMap::new();
        let cap_as = self.config.max_peers_per_as_per_bucket;
        let cap_sub = self.config.max_peers_per_subnet_per_bucket;

        for p in &candidates {
            if selected.len() >= self.config.replication_factor {
                break;
            }
            let ac = *per_as.get(&p.as_id).unwrap_or(&0);
            let sc = *per_subnet.get(&p.subnet_prefix).unwrap_or(&0);
            if ac < cap_as && sc < cap_sub {
                selected.push(p.node_id);
                *per_as.entry(p.as_id).or_insert(0) += 1;
                *per_subnet.entry(p.subnet_prefix).or_insert(0) += 1;
            }
        }
        if selected.len() < self.config.replication_factor {
            for p in &candidates {
                if selected.len() >= self.config.replication_factor {
                    break;
                }
                if !selected.iter().any(|id| id.ct_eq(&p.node_id)) {
                    selected.push(p.node_id);
                }
            }
        }

        let mut stored = 0usize;
        for target_id in selected {
            if let Some(node) = self.nodes.get_mut(&target_id) {
                if node.store_sth(sth.clone(), log_leaves.clone()).is_ok() {
                    stored += 1;
                }
            }
        }
        if stored == 0 {
            return Err(NameError::NotFound);
        }
        Ok(stored)
    }

    /// Fetch candidate `(SignedTreeHead, Option<ConsistencyProof>)` tuples for `zone_key`
    /// from diverse cluster peers.
    pub fn get_sth_candidates(
        &self,
        zone_key: &ZoneKey,
        since_version: Option<u64>,
    ) -> Vec<(SignedTreeHead, Option<ConsistencyProof>)> {
        let key = derive_sth_storage_key(zone_key);
        let mut peers: Vec<&DhtNode> = self.nodes.values().collect();
        peers.sort_by(|a, b| {
            rnet_asm::xor_distance_cmp(&key, a.node_id().as_bytes(), b.node_id().as_bytes())
        });
        let mut out = Vec::new();
        for node in peers {
            if let Some(pair) = node.fetch_sth(zone_key, since_version) {
                out.push(pair);
            }
        }
        out
    }

    /// Collect all raw blinded DHT storage bytes across every node in the cluster (`SEC-NAME-01`).
    pub fn dump_all_blinded_storage_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for node in self.nodes.values() {
            out.extend_from_slice(&node.dump_blinded_storage_bytes());
        }
        out
    }
}
