//! `rnet_core::traits::SessionTransport` backed by real `netmaster296/newnet`
//! (Wire v2 `NEW1`, mutual `NEWNET-CERT1` identity pinning, Noise_IK, stateless
//! anti-amplification cookies, `NEWNET-HAND1` rotation, and Cardwell BBRv1).
//!
//! Unlike `RedeemedAegis`'s loopback-only `NewnetLegacyBridge`, this adapter
//! binds explicitly to any operator-specified `SocketAddr` (e.g., `192.0.2.10:19020`
//! <-> `198.51.100.20:19020`) and enforces wall-clock certificate expiration and
//! bounded message framing fail-closed (`SEC-STACK-01`, `SEC-STACK-02`).

use core::fmt;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use newnet::crypto::PeerRecord;
use newnet::node::{Node, NodeStats};
use newnet::session::TransportProfile;
use newnet::udp::{UdpEndpoint, MAX_PEERS};
use rnet_core::identity::{
    newnet_compat_node_id, verify_newnet_cert, verify_newnet_handover, RnetIdentity,
};
use rnet_core::traits::{SessionDatagram, SessionTransport};
use rnet_core::types::magic::{MAGIC_STACK, PROTOCOL_VERSION};
use rnet_core::types::NodeId;
use rnet_core::wire::{WireReader, WireWriter};
use x25519_dalek::PublicKey as XPublic;

/// Default maximum payload length of a single framed `SessionDatagram` (256 KiB).
pub const DEFAULT_MAX_SESSION_FRAME_LEN: usize = 256 * 1024;
/// Hard ceiling for framed `SessionDatagram` payloads (4 MiB).
pub const HARD_MAX_SESSION_FRAME_LEN: usize = 4 * 1024 * 1024;
/// Number of `newnet` data streams multiplexed (streams `1..=16`; stream 0 reserved).
const NUM_DATA_STREAMS: u32 = 16;
/// Fixed framed message header: `MAGIC_STACK (4) + ver (1) + stream_id (8) + len (4) = 17B`.
const SESSION_FRAME_HDR_LEN: usize = 4 + 1 + 8 + 4;
/// Bounded queued RX datagrams waiting for caller consumption.
const MAX_RX_QUEUE_LEN: usize = 256;
/// Bounded pending TX bytes per `(conn, stream)` when BBRv1 flow control is saturated.
const MAX_TX_PENDING_BYTES: usize = 2 * 1024 * 1024;

/// Errors returned by `NewnetSessionAdapter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewnetAdapterError {
    Io(String),
    InvalidConfig(&'static str),
    CertVerificationFailed,
    HandoverVerificationFailed,
    PeerNotCertified(NodeId),
    PeerCertExpired(NodeId),
    PeerTableFull,
    SessionNotOpen(NodeId),
    FrameTooLarge { len: usize, max: usize },
    BackpressureQueueFull,
    ConnectFailed(String),
    MalformedFrame,
}

impl fmt::Display for NewnetAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NewnetAdapterError::Io(e) => write!(f, "newnet UDP I/O error: {e}"),
            NewnetAdapterError::InvalidConfig(m) => write!(f, "invalid newnet adapter config: {m}"),
            NewnetAdapterError::CertVerificationFailed => {
                write!(f, "NEWNET-CERT1 signature or expiry verification failed")
            }
            NewnetAdapterError::HandoverVerificationFailed => {
                write!(f, "NEWNET-HAND1 signature or expiry verification failed")
            }
            NewnetAdapterError::PeerNotCertified(n) => {
                write!(f, "peer {n} is not in certified peer allowlist")
            }
            NewnetAdapterError::PeerCertExpired(n) => {
                write!(f, "peer {n} NEWNET-CERT1 has expired")
            }
            NewnetAdapterError::PeerTableFull => {
                write!(f, "certified peer table reached configured max_peers cap")
            }
            NewnetAdapterError::SessionNotOpen(n) => {
                write!(f, "no open newnet session with peer {n}")
            }
            NewnetAdapterError::FrameTooLarge { len, max } => {
                write!(f, "session payload {len} exceeds frame bound {max}")
            }
            NewnetAdapterError::BackpressureQueueFull => {
                write!(f, "newnet TX backpressure queue is full")
            }
            NewnetAdapterError::ConnectFailed(m) => write!(f, "newnet connect failed: {m}"),
            NewnetAdapterError::MalformedFrame => write!(f, "malformed inner session frame"),
        }
    }
}

impl std::error::Error for NewnetAdapterError {}

/// Verified peer metadata pinned via `NEWNET-CERT1` (and rotatable via `NEWNET-HAND1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedPeer {
    pub node_id: NodeId,
    pub peer_name: String,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub cert_expiry_unix: u64,
    pub locator: SocketAddr,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[inline]
fn map_newnet_stream(stream_id: u64) -> u32 {
    1 + ((stream_id % (NUM_DATA_STREAMS as u64)) as u32)
}

/// Real `newnet` Wire v2 BBRv1 session transport implementing `SessionTransport`.
pub struct NewnetSessionAdapter {
    local_node: NodeId,
    local_addr: SocketAddr,
    endpoint: UdpEndpoint,
    max_peers: usize,
    max_frame_len: usize,
    peers_by_node: HashMap<NodeId, CertifiedPeer>,
    node_by_name: HashMap<String, NodeId>,
    conns_by_node: HashMap<NodeId, u64>,
    tx_pending: HashMap<(u64, u32), VecDeque<u8>>,
    rx_accum: HashMap<(u64, u32), Vec<u8>>,
    rx_ready: VecDeque<SessionDatagram>,
    malformed_frames_dropped: u64,
    expired_peers_evicted: u64,
}

impl Drop for NewnetSessionAdapter {
    fn drop(&mut self) {
        for buf in self.rx_accum.values_mut() {
            rnet_asm::secure_zero(buf);
        }
        for q in self.tx_pending.values_mut() {
            rnet_asm::secure_zero(q.make_contiguous());
        }
        for dg in self.rx_ready.iter_mut() {
            rnet_asm::secure_zero(&mut dg.payload);
        }
    }
}

impl NewnetSessionAdapter {
    /// Bind a high-speed BBRv1 (`TransportProfile::high_speed_a7()`) `newnet`
    /// endpoint on an explicit `SocketAddr` (e.g. `192.0.2.10:19020`).
    pub fn bind(identity: RnetIdentity, bind_addr: SocketAddr) -> Result<Self, NewnetAdapterError> {
        Self::bind_with_profile(
            identity,
            bind_addr,
            TransportProfile::high_speed_a7(),
            MAX_PEERS.min(256),
            DEFAULT_MAX_SESSION_FRAME_LEN,
        )
    }

    /// Bind with explicit transport profile, peer capacity, and max frame size.
    pub fn bind_with_profile(
        identity: RnetIdentity,
        bind_addr: SocketAddr,
        profile: TransportProfile,
        max_peers: usize,
        max_frame_len: usize,
    ) -> Result<Self, NewnetAdapterError> {
        if max_frame_len == 0 || max_frame_len > HARD_MAX_SESSION_FRAME_LEN {
            return Err(NewnetAdapterError::InvalidConfig(
                "max_frame_len must be within 1..=4MiB",
            ));
        }
        let local_node = identity.node_id();
        // `newnet::noise_ik::Hello` enforces `name_len <= 64` (`HS1_MAX_DATAGRAM = 210`);
        // use the 36-byte RedeemedAegis-compatible `nn1-<sha256[..16]>` wire label while
        // pinning the full 256-bit `NodeId`, `Ed25519`, and `X25519` keys locally!
        let node_name = identity.newnet_compat_id();
        let nn_node = Node::from_identity(&node_name, identity.to_newnet_identity());
        let bind_str = bind_addr.to_string();
        let max_peers = max_peers.max(1);
        let endpoint = UdpEndpoint::bind_with_profile(nn_node, &bind_str, max_peers, profile)
            .map_err(|e| NewnetAdapterError::Io(e.to_string()))?;
        let local_addr = endpoint.local_addr();
        Ok(Self {
            local_node,
            local_addr,
            endpoint,
            max_peers,
            max_frame_len,
            peers_by_node: HashMap::new(),
            node_by_name: HashMap::new(),
            conns_by_node: HashMap::new(),
            tx_pending: HashMap::new(),
            rx_accum: HashMap::new(),
            rx_ready: VecDeque::new(),
            malformed_frames_dropped: 0,
            expired_peers_evicted: 0,
        })
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[inline]
    pub fn stats(&self) -> &NodeStats {
        &self.endpoint.node.stats
    }

    #[inline]
    pub fn malformed_frames_dropped(&self) -> u64 {
        self.malformed_frames_dropped
    }

    #[inline]
    pub fn expired_peers_evicted(&self) -> u64 {
        self.expired_peers_evicted
    }

    pub fn certified_peer(&self, node_id: &NodeId) -> Option<&CertifiedPeer> {
        self.peers_by_node.get(node_id)
    }

    /// Pin a peer strictly after verifying its `NEWNET-CERT1` signature and
    /// wall-clock expiry at `now_unix` (`SEC-STACK-02`).
    pub fn register_certified_peer(
        &mut self,
        peer_ed25519_pub: [u8; 32],
        newnet_cert: &[u8],
        locator: SocketAddr,
        now_unix: u64,
    ) -> Result<NodeId, NewnetAdapterError> {
        let cert_info = verify_newnet_cert(&peer_ed25519_pub, newnet_cert, now_unix)
            .map_err(|_| NewnetAdapterError::CertVerificationFailed)?;
        let vk = VerifyingKey::from_bytes(&peer_ed25519_pub)
            .map_err(|_| NewnetAdapterError::CertVerificationFailed)?;
        let node_id = NodeId::from_ed25519_pub(&peer_ed25519_pub);
        if !self.peers_by_node.contains_key(&node_id) && self.peers_by_node.len() >= self.max_peers {
            self.evict_expired_peers(now_unix);
            if self.peers_by_node.len() >= self.max_peers {
                return Err(NewnetAdapterError::PeerTableFull);
            }
        }
        let peer_name = newnet_compat_node_id(&peer_ed25519_pub);

        // NOTE: `newnet::Node::resolve` compares `PeerRecord.expiry` against relative
        // endpoint ticks (`1 + elapsed_ms`), so we pin `u64::MAX` inside `Node` and
        // enforce exact Unix wall-clock expiration `cert_info.expiry` fail-closed here!
        self.endpoint.node.records.insert(
            peer_name.clone(),
            PeerRecord {
                name: peer_name.clone(),
                ed: Some(vk),
                x: XPublic::from(cert_info.x25519),
                expiry: u64::MAX,
            },
        );
        self.node_by_name.insert(peer_name.clone(), node_id);
        self.peers_by_node.insert(
            node_id,
            CertifiedPeer {
                node_id,
                peer_name,
                ed25519_pub: peer_ed25519_pub,
                x25519_pub: cert_info.x25519,
                cert_expiry_unix: cert_info.expiry,
                locator,
            },
        );
        Ok(node_id)
    }

    /// Update a certified peer's mutable network locator without altering its
    /// cryptographic identity (`NodeId`).
    pub fn update_peer_locator(
        &mut self,
        node_id: NodeId,
        new_locator: SocketAddr,
    ) -> Result<(), NewnetAdapterError> {
        let peer = self
            .peers_by_node
            .get_mut(&node_id)
            .ok_or(NewnetAdapterError::PeerNotCertified(node_id))?;
        peer.locator = new_locator;
        Ok(())
    }

    /// Rotate a certified peer's identity using a verified `NEWNET-HAND1`
    /// cryptographic handover signed by the previously pinned Ed25519 key.
    pub fn apply_peer_handover(
        &mut self,
        old_node_id: NodeId,
        handover: &[u8],
        new_locator: Option<SocketAddr>,
        now_unix: u64,
    ) -> Result<NodeId, NewnetAdapterError> {
        let old = self
            .peers_by_node
            .get(&old_node_id)
            .ok_or(NewnetAdapterError::PeerNotCertified(old_node_id))?
            .clone();
        let info = verify_newnet_handover(&old.ed25519_pub, handover, now_unix)
            .map_err(|_| NewnetAdapterError::HandoverVerificationFailed)?;
        let new_vk = VerifyingKey::from_bytes(&info.new_ed)
            .map_err(|_| NewnetAdapterError::HandoverVerificationFailed)?;
        let new_node_id = NodeId::from_ed25519_pub(&info.new_ed);
        let new_name = newnet_compat_node_id(&info.new_ed);
        let locator = new_locator.unwrap_or(old.locator);

        // Retire old peer record, close all sessions for old identity, and scrub buffers
        self.endpoint.node.records.remove(&old.peer_name);
        self.node_by_name.remove(&old.peer_name);
        self.peers_by_node.remove(&old_node_id);
        self.close_and_scrub_peer_sessions(old_node_id, &old.peer_name);

        self.endpoint.node.records.insert(
            new_name.clone(),
            PeerRecord {
                name: new_name.clone(),
                ed: Some(new_vk),
                x: XPublic::from(info.new_x25519),
                expiry: u64::MAX,
            },
        );
        self.node_by_name.insert(new_name.clone(), new_node_id);
        self.peers_by_node.insert(
            new_node_id,
            CertifiedPeer {
                node_id: new_node_id,
                peer_name: new_name,
                ed25519_pub: info.new_ed,
                x25519_pub: info.new_x25519,
                cert_expiry_unix: info.expiry,
                locator,
            },
        );
        Ok(new_node_id)
    }

    /// Initiate a real `newnet` Noise_IK + stateless cookie + BBRv1 handshake to
    /// a certified peer using wall-clock time.
    pub fn connect_peer(&mut self, peer_node: NodeId) -> Result<u64, NewnetAdapterError> {
        self.connect_peer_at(peer_node, now_unix_secs())
    }

    /// Deterministic-clock variant of `connect_peer` verifying certificate expiry at `now_unix`.
    pub fn connect_peer_at(
        &mut self,
        peer_node: NodeId,
        now_unix: u64,
    ) -> Result<u64, NewnetAdapterError> {
        let peer = self
            .peers_by_node
            .get(&peer_node)
            .ok_or(NewnetAdapterError::PeerNotCertified(peer_node))?
            .clone();
        if now_unix > peer.cert_expiry_unix {
            return Err(NewnetAdapterError::PeerCertExpired(peer_node));
        }
        let conn = self
            .endpoint
            .connect(&peer.peer_name, peer.locator)
            .map_err(|e| NewnetAdapterError::ConnectFailed(format!("{e:?}")))?;
        self.conns_by_node.insert(peer_node, conn);
        Ok(conn)
    }

    /// Resolve the active open `newnet` connection ID for `peer_node` (works for
    /// both initiator-created and responder-accepted sessions).
    pub fn open_conn_for(&self, peer_node: NodeId) -> Option<u64> {
        if let Some(&conn) = self.conns_by_node.get(&peer_node) {
            if self.endpoint.node.is_open(conn) {
                return Some(conn);
            }
        }
        let peer = self.peers_by_node.get(&peer_node)?;
        self.endpoint.node.session_with(&peer.peer_name)
    }

    #[inline]
    pub fn is_peer_connected(&self, peer_node: NodeId) -> bool {
        self.open_conn_for(peer_node).is_some()
    }

    /// Total queued TX bytes awaiting BBRv1 flow-control window credit.
    pub fn pending_tx_bytes(&self) -> usize {
        self.tx_pending.values().map(|q| q.len()).sum()
    }

    /// Evict all certified peers whose `NEWNET-CERT1` has expired at `now_unix`,
    /// removing them from `newnet::Node.records`, closing any active sessions,
    /// and scrubbing buffered payloads (`FINDING-STACK-5`).
    pub fn evict_expired_peers(&mut self, now_unix: u64) -> usize {
        let expired: Vec<(NodeId, String)> = self
            .peers_by_node
            .iter()
            .filter(|(_, p)| now_unix > p.cert_expiry_unix)
            .map(|(&nid, p)| (nid, p.peer_name.clone()))
            .collect();
        let count = expired.len();
        for (nid, peer_name) in expired {
            self.peers_by_node.remove(&nid);
            self.node_by_name.remove(&peer_name);
            self.endpoint.node.records.remove(&peer_name);
            self.close_and_scrub_peer_sessions(nid, &peer_name);
            self.expired_peers_evicted += 1;
        }
        count
    }

    fn scrub_conn_buffers(&mut self, conn: u64) {
        let rx_keys: Vec<(u64, u32)> = self
            .rx_accum
            .keys()
            .copied()
            .filter(|&(c, _)| c == conn)
            .collect();
        for k in rx_keys {
            if let Some(mut buf) = self.rx_accum.remove(&k) {
                rnet_asm::secure_zero(&mut buf);
            }
        }
        let tx_keys: Vec<(u64, u32)> = self
            .tx_pending
            .keys()
            .copied()
            .filter(|&(c, _)| c == conn)
            .collect();
        for k in tx_keys {
            if let Some(mut q) = self.tx_pending.remove(&k) {
                rnet_asm::secure_zero(q.make_contiguous());
            }
        }
    }

    fn close_and_scrub_peer_sessions(&mut self, peer_node: NodeId, peer_name: &str) {
        let mut conns: Vec<u64> = self
            .endpoint
            .node
            .sessions
            .iter()
            .filter_map(|(&c, s)| if s.peer_name == peer_name { Some(c) } else { None })
            .collect();
        if let Some(c) = self.conns_by_node.remove(&peer_node) {
            if !conns.contains(&c) {
                conns.push(c);
            }
        }
        for c in conns {
            self.endpoint.close(c);
            self.scrub_conn_buffers(c);
        }
        // Drop & scrub any unconsumed RX datagrams from the retired/expired peer
        let mut kept = VecDeque::with_capacity(self.rx_ready.len());
        while let Some(mut dg) = self.rx_ready.pop_front() {
            if dg.peer_node == peer_node {
                rnet_asm::secure_zero(&mut dg.payload);
            } else {
                kept.push_back(dg);
            }
        }
        self.rx_ready = kept;
    }

    /// Drive UDP RX/TX, wall-clock certificate expiration eviction, RFC 9002
    /// timers, BBRv1 pacing, pending TX drains, and bounded inner deframing.
    pub fn poll(&mut self) -> Result<usize, NewnetAdapterError> {
        self.poll_at(now_unix_secs())
    }

    /// Deterministic-clock variant of `poll()` enforcing `NEWNET-CERT1` expiry at `now_unix`.
    pub fn poll_at(&mut self, now_unix: u64) -> Result<usize, NewnetAdapterError> {
        self.evict_expired_peers(now_unix);
        self.flush_tx();
        let rx = self
            .endpoint
            .poll()
            .map_err(|e| NewnetAdapterError::Io(e.to_string()))?;
        self.evict_expired_peers(now_unix);
        self.flush_tx();
        self.drain_incoming_streams(now_unix);
        // Flush any ACK/control packets queued during drain
        let _ = self.endpoint.poll();
        Ok(rx)
    }

    /// Deterministic-clock variant of `recv_session_data`.
    pub fn recv_session_data_at(
        &mut self,
        now_unix: u64,
    ) -> Result<Option<SessionDatagram>, NewnetAdapterError> {
        let _ = self.poll_at(now_unix)?;
        Ok(self.rx_ready.pop_front())
    }

    fn flush_tx(&mut self) {
        let keys: Vec<(u64, u32)> = self.tx_pending.keys().copied().collect();
        for key @ (conn, nn_stream) in keys {
            if !self.endpoint.node.is_open(conn) {
                continue;
            }
            let Some(q) = self.tx_pending.get_mut(&key) else {
                continue;
            };
            while !q.is_empty() {
                let slice = q.make_contiguous();
                let accepted = self.endpoint.send_bytes(conn, nn_stream, slice);
                if accepted == 0 {
                    break;
                }
                q.drain(..accepted);
            }
            if q.is_empty() {
                self.tx_pending.remove(&key);
            }
        }
    }

    fn drain_incoming_streams(&mut self, now_unix: u64) {
        let open_conns: Vec<(u64, String)> = self
            .endpoint
            .node
            .sessions
            .iter()
            .filter_map(|(&conn, _)| {
                if self.endpoint.node.is_open(conn) {
                    self.endpoint
                        .node
                        .peer_of(conn)
                        .map(|name| (conn, name.to_string()))
                } else {
                    None
                }
            })
            .collect();

        let mut bad_conns: Vec<u64> = Vec::new();

        for (conn, peer_name) in open_conns {
            let Some(&peer_node) = self.node_by_name.get(&peer_name) else {
                // Fail-closed: unknown session peer name cannot pass messages upward.
                bad_conns.push(conn);
                continue;
            };
            let is_valid = self
                .peers_by_node
                .get(&peer_node)
                .is_some_and(|p| now_unix <= p.cert_expiry_unix);
            if !is_valid {
                bad_conns.push(conn);
                continue;
            }
            self.conns_by_node.entry(peer_node).or_insert(conn);

            for nn_stream in 1..=NUM_DATA_STREAMS {
                if self.rx_ready.len() >= MAX_RX_QUEUE_LEN {
                    break;
                }
                let mut chunk = self.endpoint.node.take_stream_bytes(conn, nn_stream);
                if chunk.is_empty() {
                    continue;
                }
                let max_accum = self.max_frame_len.saturating_add(SESSION_FRAME_HDR_LEN + 64);
                let acc = self.rx_accum.entry((conn, nn_stream)).or_default();
                let mut offset = 0usize;
                let mut protocol_error = false;

                while offset < chunk.len() {
                    let space = max_accum.saturating_sub(acc.len());
                    if space == 0 {
                        self.malformed_frames_dropped += 1;
                        protocol_error = true;
                        break;
                    }
                    let take = (chunk.len() - offset).min(space);
                    acc.extend_from_slice(&chunk[offset..offset + take]);
                    offset += take;

                    while acc.len() >= SESSION_FRAME_HDR_LEN {
                        match parse_frame_header(acc, self.max_frame_len) {
                            Ok((stream_id, payload_len)) => {
                                let total = SESSION_FRAME_HDR_LEN + payload_len;
                                if acc.len() < total {
                                    break;
                                }
                                let payload = acc[SESSION_FRAME_HDR_LEN..total].to_vec();
                                acc.drain(..total);
                                if self.rx_ready.len() < MAX_RX_QUEUE_LEN {
                                    self.rx_ready.push_back(SessionDatagram {
                                        peer_node,
                                        stream_id,
                                        payload,
                                    });
                                }
                            }
                            Err(_) => {
                                self.malformed_frames_dropped += 1;
                                protocol_error = true;
                                break;
                            }
                        }
                    }
                    if protocol_error {
                        break;
                    }
                }
                rnet_asm::secure_zero(&mut chunk);
                if protocol_error {
                    bad_conns.push(conn);
                    break;
                }
            }
        }

        for conn in bad_conns {
            self.endpoint.close(conn);
            self.scrub_conn_buffers(conn);
        }
    }

    /// Close an active session cleanly and scrub queued buffers for `peer_node`.
    pub fn close_peer(&mut self, peer_node: NodeId) {
        let peer_name = self
            .peers_by_node
            .get(&peer_node)
            .map(|p| p.peer_name.clone());
        if let Some(name) = peer_name {
            self.close_and_scrub_peer_sessions(peer_node, &name);
        } else if let Some(conn) = self.conns_by_node.remove(&peer_node) {
            self.endpoint.close(conn);
            self.scrub_conn_buffers(conn);
        }
    }
}

impl SessionTransport for NewnetSessionAdapter {
    type Error = NewnetAdapterError;

    fn local_node_id(&self) -> NodeId {
        self.local_node
    }

    fn send_session_data(
        &mut self,
        peer_node: NodeId,
        stream_id: u64,
        data: &[u8],
    ) -> Result<(), Self::Error> {
        if data.len() > self.max_frame_len {
            return Err(NewnetAdapterError::FrameTooLarge {
                len: data.len(),
                max: self.max_frame_len,
            });
        }
        let peer = self
            .peers_by_node
            .get(&peer_node)
            .ok_or(NewnetAdapterError::PeerNotCertified(peer_node))?;
        if now_unix_secs() > peer.cert_expiry_unix {
            return Err(NewnetAdapterError::PeerCertExpired(peer_node));
        }
        let conn = self
            .open_conn_for(peer_node)
            .ok_or(NewnetAdapterError::SessionNotOpen(peer_node))?;
        self.conns_by_node.insert(peer_node, conn);

        let frame = encode_session_frame(stream_id, data)?;
        let nn_stream = map_newnet_stream(stream_id);
        let q = self.tx_pending.entry((conn, nn_stream)).or_default();
        if q.len().saturating_add(frame.len()) > MAX_TX_PENDING_BYTES {
            return Err(NewnetAdapterError::BackpressureQueueFull);
        }
        q.extend(&frame);
        self.flush_tx();
        let _ = self.endpoint.poll();
        Ok(())
    }

    fn recv_session_data(&mut self) -> Result<Option<SessionDatagram>, Self::Error> {
        let _ = self.poll()?;
        Ok(self.rx_ready.pop_front())
    }
}

fn encode_session_frame(stream_id: u64, payload: &[u8]) -> Result<Vec<u8>, NewnetAdapterError> {
    let mut w = WireWriter::with_max_len(SESSION_FRAME_HDR_LEN + payload.len());
    w.write_magic(MAGIC_STACK)
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    w.write_u8(PROTOCOL_VERSION)
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    w.write_u64(stream_id)
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    w.write_len_prefixed_u32(payload)
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    Ok(w.into_vec())
}

fn parse_frame_header(buf: &[u8], max_frame_len: usize) -> Result<(u64, usize), NewnetAdapterError> {
    if buf.len() < SESSION_FRAME_HDR_LEN {
        return Err(NewnetAdapterError::MalformedFrame);
    }
    let mut r = WireReader::new(&buf[..SESSION_FRAME_HDR_LEN]);
    r.expect_magic(MAGIC_STACK)
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    let ver = r
        .read_u8()
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    if ver != PROTOCOL_VERSION {
        return Err(NewnetAdapterError::MalformedFrame);
    }
    let stream_id = r
        .read_u64()
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    let raw_len = r
        .read_u32()
        .map_err(|_| NewnetAdapterError::MalformedFrame)?;
    let payload_len = usize::try_from(raw_len).map_err(|_| NewnetAdapterError::MalformedFrame)?;
    if payload_len > max_frame_len {
        return Err(NewnetAdapterError::FrameTooLarge {
            len: payload_len,
            max: max_frame_len,
        });
    }
    Ok((stream_id, payload_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::{Duration, Instant};

    fn pump_pair(
        a: &mut NewnetSessionAdapter,
        b: &mut NewnetSessionAdapter,
        until: impl Fn(&NewnetSessionAdapter, &NewnetSessionAdapter) -> bool,
        timeout_secs: u64,
    ) {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        while Instant::now() < deadline {
            let ra = a.poll().unwrap();
            let rb = b.poll().unwrap();
            if until(a, b) {
                return;
            }
            if ra == 0 && rb == 0 && a.pending_tx_bytes() == 0 && b.pending_tx_bytes() == 0 {
                thread::sleep(Duration::from_millis(1));
            }
        }
        panic!("newnet adapter pump timed out after {timeout_secs}s");
    }

    #[test]
    fn mutual_newnet_cert_handshake_multistream_and_large_bbrv1_transfer() {
        let now = now_unix_secs();
        let id_a = RnetIdentity::from_seed(101);
        let id_b = RnetIdentity::from_seed(202);
        let cert_a = id_a.make_newnet_cert(now + 3600);
        let cert_b = id_b.make_newnet_cert(now + 3600);

        let mut a =
            NewnetSessionAdapter::bind(id_a.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut b =
            NewnetSessionAdapter::bind(id_b.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();

        let node_b = a
            .register_certified_peer(id_b.ed25519_pub(), &cert_b, b.local_addr(), now)
            .unwrap();
        let node_a = b
            .register_certified_peer(id_a.ed25519_pub(), &cert_a, a.local_addr(), now)
            .unwrap();
        assert_eq!(node_a, id_a.node_id());
        assert_eq!(node_b, id_b.node_id());

        a.connect_peer(node_b).unwrap();
        pump_pair(
            &mut a,
            &mut b,
            |a, b| a.is_peer_connected(node_b) && b.is_peer_connected(node_a),
            8,
        );

        // Bidirectional multi-stream messaging including a 72 KiB BBRv1 payload
        let big_payload: Vec<u8> = (0..73_728usize).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
        a.send_session_data(node_b, 42, &big_payload).unwrap();
        b.send_session_data(node_a, 99, b"ack-from-linux-peer").unwrap();

        let mut got_big = None;
        let mut got_small = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && (got_big.is_none() || got_small.is_none()) {
            if got_big.is_none() {
                got_big = b.recv_session_data().unwrap();
            } else {
                let _ = b.poll().unwrap();
            }
            if got_small.is_none() {
                got_small = a.recv_session_data().unwrap();
            } else {
                let _ = a.poll().unwrap();
            }
            thread::sleep(Duration::from_millis(1));
        }

        let d_big = got_big.expect("B received 72 KiB BBRv1 payload");
        assert_eq!(d_big.peer_node, node_a);
        assert_eq!(d_big.stream_id, 42);
        assert_eq!(d_big.payload, big_payload);

        let d_small = got_small.expect("A received responder reply");
        assert_eq!(d_small.peer_node, node_b);
        assert_eq!(d_small.stream_id, 99);
        assert_eq!(d_small.payload, b"ack-from-linux-peer");
        assert_eq!(a.stats().data_badtag, 0);
        assert_eq!(b.stats().data_badtag, 0);
    }

    #[test]
    fn sec_stack_02_rejects_forged_expired_cert_untrusted_peer_and_verifies_handover() {
        let now = now_unix_secs();
        let id_srv = RnetIdentity::from_seed(301);
        let id_good = RnetIdentity::from_seed(302);
        let id_next = RnetIdentity::from_seed(303);
        let id_rogue = RnetIdentity::from_seed(304);

        let mut srv =
            NewnetSessionAdapter::bind(id_srv.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut rogue =
            NewnetSessionAdapter::bind(id_rogue.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();

        // 1. Expired cert rejected fail-closed
        let expired_cert = id_good.make_newnet_cert(now.saturating_sub(10));
        assert_eq!(
            srv.register_certified_peer(
                id_good.ed25519_pub(),
                &expired_cert,
                "127.0.0.1:19021".parse().unwrap(),
                now
            ),
            Err(NewnetAdapterError::CertVerificationFailed)
        );

        // 2. Tampered cert rejected fail-closed
        let mut bad_cert = id_good.make_newnet_cert(now + 3600);
        let last = bad_cert.len() - 1;
        bad_cert[last] ^= 0x01;
        assert_eq!(
            srv.register_certified_peer(
                id_good.ed25519_pub(),
                &bad_cert,
                "127.0.0.1:19021".parse().unwrap(),
                now
            ),
            Err(NewnetAdapterError::CertVerificationFailed)
        );

        // 3. Untrusted peer attempting live handshake against srv fails closed!
        let srv_cert = id_srv.make_newnet_cert(now + 3600);
        let srv_node = rogue
            .register_certified_peer(id_srv.ed25519_pub(), &srv_cert, srv.local_addr(), now)
            .unwrap();
        rogue.connect_peer(srv_node).unwrap();
        for _ in 0..80 {
            let _ = rogue.poll().unwrap();
            let _ = srv.poll().unwrap();
            thread::sleep(Duration::from_millis(2));
        }
        assert!(!rogue.is_peer_connected(srv_node));
        assert!(!srv.is_peer_connected(id_rogue.node_id()));
        assert!(srv.stats().auth_fails >= 1, "expected auth_fails >= 1 for untrusted peer");

        // 4. Valid NEWNET-CERT1 + NEWNET-HAND1 key rotation (and forged handover rejected!)
        let good_cert = id_good.make_newnet_cert(now + 3600);
        let good_node = srv
            .register_certified_peer(
                id_good.ed25519_pub(),
                &good_cert,
                "127.0.0.1:19022".parse().unwrap(),
                now,
            )
            .unwrap();
        let forged_ho = id_rogue.make_newnet_handover(&id_next, now + 7200);
        assert_eq!(
            srv.apply_peer_handover(good_node, &forged_ho, None, now),
            Err(NewnetAdapterError::HandoverVerificationFailed)
        );
        let valid_ho = id_good.make_newnet_handover(&id_next, now + 7200);
        let rotated_node = srv
            .apply_peer_handover(good_node, &valid_ho, None, now)
            .unwrap();
        assert_eq!(rotated_node, id_next.node_id());
        assert!(srv.certified_peer(&good_node).is_none());
        assert!(srv.certified_peer(&rotated_node).is_some());

        // 5. Malformed / oversized inner session header parser rejects cleanly with 0 panics
        let mut bad_hdr = [0u8; SESSION_FRAME_HDR_LEN];
        bad_hdr[0..4].copy_from_slice(&MAGIC_STACK);
        bad_hdr[4] = PROTOCOL_VERSION;
        bad_hdr[13..17].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            parse_frame_header(&bad_hdr, DEFAULT_MAX_SESSION_FRAME_LEN),
            Err(NewnetAdapterError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn finding_stack_5_inbound_expired_cert_evicted_and_max_peers_enforced() {
        let now = now_unix_secs();
        let id_srv = RnetIdentity::from_seed(351);
        let id_cli = RnetIdentity::from_seed(352);
        let id_extra = RnetIdentity::from_seed(353);

        // Bind server with max_peers = 1
        let mut srv = NewnetSessionAdapter::bind_with_profile(
            id_srv.clone(),
            "127.0.0.1:0".parse().unwrap(),
            TransportProfile::high_speed_a7(),
            1,
            DEFAULT_MAX_SESSION_FRAME_LEN,
        )
        .unwrap();
        let mut cli =
            NewnetSessionAdapter::bind(id_cli.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();

        let srv_cert = id_srv.make_newnet_cert(now + 3600);
        let cli_cert = id_cli.make_newnet_cert(now + 60);
        let extra_cert = id_extra.make_newnet_cert(now + 3600);

        let cli_node = srv
            .register_certified_peer(id_cli.ed25519_pub(), &cli_cert, cli.local_addr(), now)
            .unwrap();
        // Second peer must fail with PeerTableFull while max_peers=1 is full
        assert_eq!(
            srv.register_certified_peer(
                id_extra.ed25519_pub(),
                &extra_cert,
                "127.0.0.1:19099".parse().unwrap(),
                now
            ),
            Err(NewnetAdapterError::PeerTableFull)
        );

        let srv_node = cli
            .register_certified_peer(id_srv.ed25519_pub(), &srv_cert, srv.local_addr(), now)
            .unwrap();
        cli.connect_peer_at(srv_node, now).unwrap();
        pump_pair(
            &mut cli,
            &mut srv,
            |c, s| c.is_peer_connected(srv_node) && s.is_peer_connected(cli_node),
            8,
        );

        // At t = now + 61 (past cli_cert expiry), inbound datagram from expired cli MUST fail closed!
        let expired_time = now + 61;
        cli.send_session_data(srv_node, 1, b"post-expiry-payload").unwrap();
        for _ in 0..40 {
            let _ = cli.poll().unwrap();
            assert_eq!(srv.recv_session_data_at(expired_time).unwrap(), None);
            thread::sleep(Duration::from_millis(2));
        }
        assert!(!srv.is_peer_connected(cli_node));
        assert!(srv.certified_peer(&cli_node).is_none());
        assert_eq!(srv.expired_peers_evicted(), 1);

        // Fresh inbound reconnect attempt from the expired client also fails closed!
        cli.close_peer(srv_node);
        cli.connect_peer_at(srv_node, now).unwrap();
        for _ in 0..50 {
            let _ = cli.poll().unwrap();
            assert_eq!(srv.recv_session_data_at(expired_time).unwrap(), None);
            thread::sleep(Duration::from_millis(2));
        }
        assert!(!srv.is_peer_connected(cli_node));
        assert!(srv.stats().auth_fails >= 1);
    }
}
