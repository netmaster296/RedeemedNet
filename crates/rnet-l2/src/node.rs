//! Core Layer 2 node & switch engine (`L2Node<U: UnderlayCarrier>`).
//!
//! Implements `rnet_core::traits::LinkLayer` with:
//! - Stateless anti-amplification cookie handshakes (`CookieEngine`)
//! - Mutual Quad-DH X25519 + Ed25519 authentication binding `NodeId == H(Ed25519_pk)`
//! - Per-link `ForwardSecretRatchet` (directional keys, full 26B header AAD, post-AEAD `ReplayWindow256`)
//! - Bounded neighbor & pending tables (`MAX_NEIGHBORS`, `MAX_PENDING`) where authenticated
//!   peers are strictly immune to unauthenticated eviction
//! - Authenticated bidirectional-edge Link-State DB (LSDB) + Dijkstra equal-cost shortest-path
//!   ECMP DAG forwarding + strict `hop_limit` decrement (hard drop at 0).

use core::cmp::Reverse;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use rand::RngCore;
use rnet_core::cookie::{
    verify_anti_amplification, CookieEngine, CookieToken, MIN_INIT_PROBE_LEN,
};
use rnet_core::crypto::{CoreError, ForwardSecretRatchet, DEFAULT_RATCHET_INTERVAL};
use rnet_core::identity::{verify_sig, RnetIdentity};
use rnet_core::traits::{LinkFrame, LinkLayer, UnderlayCarrier, UnderlayPacket};
use rnet_core::types::{Epoch, InterfaceId, LinkId, NodeId};

use crate::error::{DropReason, L2Error, LinkStats, PacketOutcome};
use crate::handshake::{
    build_cookie_context, build_handshake_init_frame, compute_transcript_2_pre,
    compute_transcript_3, derive_keys_initiator, derive_keys_responder, generate_ephemeral_x25519,
    random_nonzero_u64, verify_finish, verify_init_sig, verify_node_id_binding, verify_resp_sig,
    PendingInitiator, PendingResponder, L2_DOMAIN_COOKIE, L2_DOMAIN_HS_FIN_SIG,
    L2_DOMAIN_HS_RESP_SIG, L2_DOMAIN_LSA_SIG,
};
use crate::wire::{
    DataPlaintext, FrameType, HandshakeFinishPayload, HandshakeInitPayload, HandshakeRespPayload,
    InitProbePayload, L2Header, LsaNeighbor, SignedLsa, AEAD_TAG_LEN, COOKIE_REPLY_WIRE_LEN,
    DEFAULT_HOP_LIMIT, FLAG_NONE, FLAG_SWITCHED, HANDSHAKE_FINISH_PAYLOAD_LEN,
    HANDSHAKE_RESP_PAYLOAD_LEN, MAX_L2_HOPS, MAX_L2_PAYLOAD_LEN, MAX_LSA_NEIGHBORS,
    MAX_PROBE_WIRE_LEN, MIN_PROBE_PAYLOAD_LEN,
};

/// Default hard cap on authenticated neighbors per node (`SEC-L2-02`).
pub const MAX_NEIGHBORS: usize = 64;
/// Default hard cap on pending half-open handshakes per node (`SEC-L2-02`).
pub const MAX_PENDING: usize = 64;
/// Default hard cap on nodes stored in the verified Link-State DB.
pub const MAX_FABRIC_NODES: usize = 256;
/// Default maximum packets drained per `recv_frame()` poll (flood DoS bound).
pub const MAX_POLL_BATCH: usize = 64;
/// Bounded ring size of recently accepted `HandshakeInit` transcript digests
/// (`transcript_1`) to reject replayed handshakes even after disconnect/rekey.
pub const SEEN_HANDSHAKE_RING_CAP: usize = 256;

/// Hardened configuration for an `L2Node`.
#[derive(Clone, Debug)]
pub struct L2Config {
    /// Hard maximum number of authenticated neighbors (`1..=1024`).
    pub max_neighbors: usize,
    /// Hard maximum number of pending handshakes per side (`1..=1024`).
    pub max_pending: usize,
    /// Hard maximum number of verified nodes tracked in the LSDB (`1..=4096`).
    pub max_fabric_nodes: usize,
    /// Hard maximum queued locally-delivered `LinkFrame`s awaiting `recv_frame()`.
    pub max_rx_queue: usize,
    /// Packet cadence for one-way forward-secret epoch ratcheting (default 1000).
    pub ratchet_interval: u64,
    /// Default initial hop limit for locally originated frames (`1..=MAX_L2_HOPS`).
    pub default_hop_limit: u8,
    /// Cryptographically bound virtual fabric / segment ID (replaces 802.1Q VLAN tags).
    pub segment_id: u16,
    /// Whether this node forwards switched transit frames along shortest-path ECMP DAGs.
    pub forwarding_enabled: bool,
    /// Optional strict peer allowlist. When `Some`, ONLY listed `NodeId`s may establish links.
    pub allowed_peers: Option<BTreeSet<NodeId>>,
    /// Hard cap on unauthenticated `CookieReply` packets emitted per epoch window (`SEC-L2-03`).
    pub max_cookie_replies_per_epoch: u64,
    /// Logical ticks before an incomplete pending handshake expires on `tick()`.
    pub pending_ttl_ticks: u64,
}

impl Default for L2Config {
    fn default() -> Self {
        Self {
            max_neighbors: MAX_NEIGHBORS,
            max_pending: MAX_PENDING,
            max_fabric_nodes: MAX_FABRIC_NODES,
            max_rx_queue: 256,
            ratchet_interval: DEFAULT_RATCHET_INTERVAL,
            default_hop_limit: DEFAULT_HOP_LIMIT,
            segment_id: 0,
            forwarding_enabled: true,
            allowed_peers: None,
            max_cookie_replies_per_epoch: 1024,
            pending_ttl_ticks: 64,
        }
    }
}

impl L2Config {
    pub fn validate(&self) -> Result<(), L2Error> {
        if self.max_neighbors == 0 || self.max_neighbors > 1024 {
            return Err(L2Error::InvalidConfig("max_neighbors must be in 1..=1024"));
        }
        if self.max_pending == 0 || self.max_pending > 1024 {
            return Err(L2Error::InvalidConfig("max_pending must be in 1..=1024"));
        }
        if self.max_fabric_nodes == 0 || self.max_fabric_nodes > 4096 {
            return Err(L2Error::InvalidConfig(
                "max_fabric_nodes must be in 1..=4096",
            ));
        }
        if self.max_rx_queue == 0 || self.max_rx_queue > 4096 {
            return Err(L2Error::InvalidConfig("max_rx_queue must be in 1..=4096"));
        }
        if self.ratchet_interval == 0 {
            return Err(L2Error::InvalidConfig("ratchet_interval must be >= 1"));
        }
        if self.default_hop_limit == 0 || self.default_hop_limit > MAX_L2_HOPS {
            return Err(L2Error::InvalidConfig(
                "default_hop_limit must be in 1..=MAX_L2_HOPS",
            ));
        }
        Ok(())
    }
}

/// Authenticated peer session state for a single active L2 link.
struct NeighborSession {
    node_id: NodeId,
    #[allow(dead_code)]
    ed25519_pub: [u8; 32],
    #[allow(dead_code)]
    x25519_pub: [u8; 32],
    link_id: LinkId,
    last_client_nonce: u64,
    iface: InterfaceId,
    peer_locator: String,
    metric: u16,
    ratchet: ForwardSecretRatchet,
}

impl fmt::Debug for NeighborSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeighborSession")
            .field("node_id", &self.node_id)
            .field("link_id", &self.link_id)
            .field("iface", &self.iface)
            .field("peer_locator", &self.peer_locator)
            .field("metric", &self.metric)
            .field("ratchet", &self.ratchet)
            .finish()
    }
}

/// Shortest-path ECMP route entry computed from verified bidirectional LSAs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub cost: u32,
    pub next_hops: Vec<NodeId>,
}

/// Pre-bound port mapping `(InterfaceId, metric)` for a known physical peer locator.
#[derive(Clone, Debug)]
struct PortBinding {
    iface: InterfaceId,
    metric: u16,
}

/// Cryptographically authenticated, loop-free Layer 2 node and switch fabric participant.
pub struct L2Node<U: UnderlayCarrier> {
    identity: RnetIdentity,
    underlay: U,
    config: L2Config,
    cookie_engine: CookieEngine,
    cookie_replies_in_epoch: u64,
    tick: u64,

    /// Optional pre-configured physical interface mappings (`peer_locator -> (iface, metric)`).
    port_bindings: BTreeMap<String, PortBinding>,
    /// Active authenticated neighbors (`neighbors.len() <= config.max_neighbors`).
    neighbors: BTreeMap<NodeId, NeighborSession>,
    link_index: BTreeMap<LinkId, NodeId>,
    iface_index: BTreeMap<InterfaceId, NodeId>,

    /// Bounded pending handshake tables (`len <= config.max_pending`).
    pending_init: BTreeMap<u64, PendingInitiator>,
    pending_resp: BTreeMap<LinkId, PendingResponder>,
    /// Bounded FIFO cache of accepted `HandshakeInit` `transcript_1` digests (anti-replay).
    seen_handshake_digests: VecDeque<[u8; 32]>,

    /// Verified Link-State DB (`origin -> latest SignedLsa`, bounded by `config.max_fabric_nodes`).
    lsdb: BTreeMap<NodeId, SignedLsa>,
    local_lsa_seq: u64,
    /// Computed equal-cost shortest-path ECMP routing table (`dst -> RouteEntry`).
    routes: BTreeMap<NodeId, RouteEntry>,

    /// Bounded queue of decrypted, locally-destined frames awaiting `recv_frame()`.
    rx_queue: VecDeque<LinkFrame>,
    stats: LinkStats,
}

impl<U: UnderlayCarrier> fmt::Debug for L2Node<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("L2Node")
            .field("node_id", &self.identity.node_id())
            .field("locator", &self.underlay.local_locator())
            .field("neighbors", &self.neighbors.len())
            .field("pending_init", &self.pending_init.len())
            .field("pending_resp", &self.pending_resp.len())
            .field("routes", &self.routes.len())
            .finish()
    }
}

impl<U: UnderlayCarrier> L2Node<U> {
    /// Construct a new `L2Node` with fresh OS-CSPRNG stateless cookie keys.
    pub fn new(identity: RnetIdentity, underlay: U, config: L2Config) -> Result<Self, L2Error> {
        config.validate()?;
        let cookie_engine = CookieEngine::generate(Epoch(1));
        let mut node = Self {
            identity,
            underlay,
            config,
            cookie_engine,
            cookie_replies_in_epoch: 0,
            tick: 0,
            port_bindings: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            link_index: BTreeMap::new(),
            iface_index: BTreeMap::new(),
            pending_init: BTreeMap::new(),
            pending_resp: BTreeMap::new(),
            seen_handshake_digests: VecDeque::with_capacity(SEEN_HANDSHAKE_RING_CAP),
            lsdb: BTreeMap::new(),
            local_lsa_seq: 0,
            routes: BTreeMap::new(),
            rx_queue: VecDeque::new(),
            stats: LinkStats::default(),
        };
        let _ = node.refresh_local_lsa();
        Ok(node)
    }

    /// Access the node's public identity (`NodeId`, `ed25519_pub`, `x25519_pub`).
    pub fn identity(&self) -> &RnetIdentity {
        &self.identity
    }

    /// Access the underlying carrier.
    pub fn underlay(&self) -> &U {
        &self.underlay
    }

    /// Access the node configuration.
    pub fn config(&self) -> &L2Config {
        &self.config
    }

    /// Local underlay locator string.
    pub fn local_locator(&self) -> String {
        self.underlay.local_locator()
    }

    /// Inspect diagnostic packet counters.
    pub fn stats(&self) -> &LinkStats {
        &self.stats
    }

    /// Current authenticated neighbor count.
    pub fn neighbor_count(&self) -> usize {
        self.neighbors.len()
    }

    /// Current pending initiator handshake count.
    pub fn pending_initiator_count(&self) -> usize {
        self.pending_init.len()
    }

    /// Current pending responder handshake count.
    pub fn pending_responder_count(&self) -> usize {
        self.pending_resp.len()
    }

    /// Returns `true` if `peer` has a fully authenticated active link.
    pub fn has_neighbor(&self, peer: &NodeId) -> bool {
        self.neighbors.contains_key(peer)
    }

    /// Query the active `LinkId`, `InterfaceId`, and `peer_locator` of an authenticated neighbor.
    pub fn neighbor_info(&self, peer: &NodeId) -> Option<(LinkId, InterfaceId, &str)> {
        self.neighbors
            .get(peer)
            .map(|n| (n.link_id, n.iface, n.peer_locator.as_str()))
    }

    /// Query the RX epoch of an authenticated neighbor's `ForwardSecretRatchet`.
    pub fn neighbor_rx_epoch(&self, peer: &NodeId) -> Option<u64> {
        self.neighbors.get(peer).map(|n| n.ratchet.rx_epoch())
    }

    /// Query the TX epoch of an authenticated neighbor's `ForwardSecretRatchet`.
    pub fn neighbor_tx_epoch(&self, peer: &NodeId) -> Option<u64> {
        self.neighbors.get(peer).map(|n| n.ratchet.tx_epoch())
    }

    /// Pre-bind a physical `InterfaceId` and link `metric` (`>= 1`) to a remote `peer_locator`.
    pub fn bind_port(
        &mut self,
        iface: InterfaceId,
        peer_locator: impl Into<String>,
        metric: u16,
    ) -> Result<(), L2Error> {
        if iface == InterfaceId::LOCAL {
            return Err(L2Error::InvalidInterface);
        }
        if metric == 0 {
            return Err(L2Error::InvalidConfig("link metric must be >= 1"));
        }
        self.port_bindings.insert(
            peer_locator.into(),
            PortBinding { iface, metric },
        );
        Ok(())
    }

    /// Rotate the stateless cookie key epoch (retaining 1-epoch grace) and reset
    /// the per-epoch unauthenticated cookie reply rate counter.
    pub fn rotate_cookie_epoch(&mut self) {
        self.cookie_engine.rotate();
        self.cookie_replies_in_epoch = 0;
    }

    /// Advance the logical tick counter and purge expired incomplete pending handshakes.
    /// Authenticated neighbors are NEVER touched.
    pub fn tick(&mut self) {
        self.tick = self.tick.saturating_add(1);
        let ttl = self.config.pending_ttl_ticks;
        let now = self.tick;
        self.pending_init
            .retain(|_, p| now.saturating_sub(p.created_tick) < ttl);
        self.pending_resp
            .retain(|_, p| now.saturating_sub(p.created_tick) < ttl);
    }

    /// Begin a mutually authenticated link handshake to `peer_locator`.
    ///
    /// - `iface`: explicit port `InterfaceId` (`!= InterfaceId::LOCAL`), or `InterfaceId::LOCAL`
    ///   to auto-assign the lowest unused port ID.
    /// - `expected_peer`: optional pinned `NodeId` of the remote peer (strongly recommended
    ///   for fail-closed MITM immunity, `SEC-L2-06`).
    /// - `metric`: positive link cost (`>= 1`) used for shortest-path ECMP routing.
    ///
    /// Emits an `InitProbe` of exactly `MIN_INIT_PROBE_LEN` (148 bytes) and returns
    /// the assigned `client_nonce`.
    pub fn initiate_link(
        &mut self,
        iface: InterfaceId,
        peer_locator: impl Into<String>,
        expected_peer: Option<NodeId>,
        metric: u16,
    ) -> Result<u64, L2Error> {
        if metric == 0 {
            return Err(L2Error::InvalidConfig("link metric must be >= 1"));
        }
        if let Some(exp) = expected_peer {
            if exp == NodeId::ZERO || exp == self.identity.node_id() {
                return Err(L2Error::InvalidDestination);
            }
        }
        if self.pending_init.len() >= self.config.max_pending {
            self.stats.record_drop(DropReason::PendingFull);
            return Err(L2Error::TableFull);
        }
        let peer_locator = peer_locator.into();
        let resolved_iface = if iface == InterfaceId::LOCAL {
            self.allocate_free_iface(&peer_locator)?
        } else {
            if let Some(&existing_peer) = self.iface_index.get(&iface) {
                if expected_peer != Some(existing_peer) {
                    return Err(L2Error::InvalidInterface);
                }
            }
            if self.pending_init.values().any(|p| {
                p.iface == iface
                    && (p.peer_locator != peer_locator || p.expected_peer != expected_peer)
            }) {
                return Err(L2Error::InvalidInterface);
            }
            iface
        };

        let client_nonce = self.allocate_client_nonce();
        let mut client_challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut client_challenge);
        let (ephemeral_secret, ephemeral_pub) = generate_ephemeral_x25519();

        let probe_payload = InitProbePayload {
            client_challenge,
            segment_id: self.config.segment_id,
        }
        .encode_padded(MIN_PROBE_PAYLOAD_LEN)?;

        let hdr = L2Header {
            ftype: FrameType::InitProbe,
            flags: FLAG_NONE,
            hop_limit: 1,
            link_id: LinkId(client_nonce),
            seq: 0,
            payload_len: probe_payload.len() as u16,
        };
        let frame = hdr.encode_frame(&probe_payload)?;
        debug_assert_eq!(frame.len(), MIN_INIT_PROBE_LEN);

        self.underlay
            .send_raw(&peer_locator, &frame)
            .map_err(|e| L2Error::Underlay(e.to_string()))?;

        self.pending_init.insert(
            client_nonce,
            PendingInitiator {
                iface: resolved_iface,
                peer_locator,
                expected_peer,
                metric,
                client_nonce,
                client_challenge,
                ephemeral_secret,
                ephemeral_pub,
                cookie: None,
                transcript_1: None,
                created_tick: self.tick,
            },
        );
        Ok(client_nonce)
    }

    /// Re-send `InitProbe` (148B) for any pending initiator handshake that has
    /// not yet received a `CookieReply` (useful over lossy or asynchronously
    /// starting live UDP links).
    pub fn retransmit_pending_probes(&mut self) -> Result<usize, L2Error> {
        let mut sent = 0usize;
        for pending in self.pending_init.values() {
            if pending.cookie.is_some() {
                continue;
            }
            let probe_payload = InitProbePayload {
                client_challenge: pending.client_challenge,
                segment_id: self.config.segment_id,
            }
            .encode_padded(MIN_PROBE_PAYLOAD_LEN)?;
            let hdr = L2Header {
                ftype: FrameType::InitProbe,
                flags: FLAG_NONE,
                hop_limit: 1,
                link_id: LinkId(pending.client_nonce),
                seq: 0,
                payload_len: probe_payload.len() as u16,
            };
            let frame = hdr.encode_frame(&probe_payload)?;
            self.underlay
                .send_raw(&pending.peer_locator, &frame)
                .map_err(|e| L2Error::Underlay(e.to_string()))?;
            sent += 1;
        }
        Ok(sent)
    }

    /// Explicitly tear down an authenticated neighbor link (e.g., on physical link failure),
    /// update the local signed LSA, recompute shortest-path ECMP routes, and broadcast the
    /// topology change to surviving authenticated neighbors.
    pub fn disconnect_neighbor(&mut self, peer: &NodeId) -> bool {
        let Some(removed) = self.neighbors.remove(peer) else {
            return false;
        };
        self.link_index.remove(&removed.link_id);
        self.iface_index.remove(&removed.iface);
        // `removed.ratchet` is dropped and all session/epoch keys scrubbed via `secure_zero`.
        let _ = self.refresh_local_lsa();
        self.recompute_routes();
        let _ = self.broadcast_local_lsa();
        true
    }

    /// Poll up to `max_packets` raw packets from the underlay and process them.
    /// Returns the number of packets processed.
    pub fn poll_underlay(&mut self, max_packets: usize) -> Result<usize, L2Error> {
        let mut count = 0usize;
        while count < max_packets {
            match self
                .underlay
                .try_recv_raw()
                .map_err(|e| L2Error::Underlay(e.to_string()))?
            {
                Some(pkt) => {
                    let _ = self.handle_underlay_packet(&pkt);
                    count += 1;
                }
                None => break,
            }
        }
        Ok(count)
    }

    /// Process a single raw untrusted packet from the underlay.
    ///
    /// Guarantees:
    /// - Zero panics on arbitrary bytes (`SEC-CORE-04`)
    /// - Zero neighbor/pending state allocation before valid stateless cookie (`SEC-L2-02`)
    /// - Zero unauthenticated error replies / non-oracle silence (`SEC-ALL-03`, `SEC-L2-03`)
    pub fn handle_underlay_packet(&mut self, pkt: &UnderlayPacket) -> PacketOutcome {
        let Ok((hdr, hdr_bytes, payload)) = L2Header::decode_frame(&pkt.payload) else {
            // Check specifically whether this was a short probe (< MIN_INIT_PROBE_LEN)
            // with MAGIC_L2 + InitProbe discriminator for clear diagnostics.
            if pkt.payload.len() >= 6
                && pkt.payload[0..4] == rnet_core::types::magic::MAGIC_L2
                && pkt.payload[4] == rnet_core::types::magic::PROTOCOL_VERSION
                && pkt.payload[5] == FrameType::InitProbe as u8
                && pkt.payload.len() < MIN_INIT_PROBE_LEN
            {
                return self.drop_with(DropReason::ShortProbe);
            }
            return self.drop_with(DropReason::MalformedWire);
        };

        match hdr.ftype {
            FrameType::InitProbe => self.on_init_probe(&pkt.peer_locator, &pkt.payload, &hdr, payload),
            FrameType::CookieReply => self.on_cookie_reply(&pkt.peer_locator, &hdr, payload),
            FrameType::HandshakeInit => {
                self.on_handshake_init(&pkt.peer_locator, &hdr, &hdr_bytes, payload)
            }
            FrameType::HandshakeResp => {
                self.on_handshake_resp(&pkt.peer_locator, &hdr, &hdr_bytes, payload)
            }
            FrameType::HandshakeFinish => {
                self.on_handshake_finish(&pkt.peer_locator, &hdr, &hdr_bytes, payload)
            }
            FrameType::Data => self.on_data_frame(&pkt.peer_locator, &hdr, &hdr_bytes, payload),
            FrameType::LinkState => {
                self.on_link_state_frame(&pkt.peer_locator, &hdr, &hdr_bytes, payload)
            }
            FrameType::Keepalive => {
                self.on_keepalive_frame(&pkt.peer_locator, &hdr, &hdr_bytes, payload)
            }
        }
    }

    /// Send an encrypted `Data` frame with an explicit `flow_id` (for ECMP multipath
    /// distribution across equal-cost links) and explicit `hop_limit` (`1..=MAX_L2_HOPS`).
    pub fn send_frame_with_options(
        &mut self,
        iface: InterfaceId,
        dst: NodeId,
        flow_id: u64,
        hop_limit: u8,
        payload: &[u8],
    ) -> Result<(), L2Error> {
        if payload.len() > MAX_L2_PAYLOAD_LEN {
            return Err(L2Error::PayloadTooLarge {
                len: payload.len(),
                max: MAX_L2_PAYLOAD_LEN,
            });
        }
        if dst == NodeId::ZERO || dst == self.identity.node_id() {
            return Err(L2Error::InvalidDestination);
        }
        if hop_limit == 0 || hop_limit > MAX_L2_HOPS {
            return Err(L2Error::InvalidConfig("hop_limit must be in 1..=MAX_L2_HOPS"));
        }

        let (next_hop, flags) = if iface == InterfaceId::LOCAL {
            if self.neighbors.contains_key(&dst) {
                (dst, FLAG_NONE)
            } else {
                let nh = self
                    .select_ecmp_next_hop(&self.identity.node_id(), &dst, flow_id, None)
                    .ok_or(L2Error::NoRoute)?;
                (nh, FLAG_SWITCHED)
            }
        } else {
            let nh = *self.iface_index.get(&iface).ok_or(L2Error::NoRoute)?;
            let f = if nh == dst { FLAG_NONE } else { FLAG_SWITCHED };
            (nh, f)
        };

        let pt = DataPlaintext {
            src_node: self.identity.node_id(),
            dst_node: dst,
            body: payload.to_vec(),
        }
        .encode()?;

        self.seal_and_transmit(next_hop, FrameType::Data, flags, hop_limit, &pt)?;
        self.stats.frames_sent = self.stats.frames_sent.saturating_add(1);
        Ok(())
    }

    /// Send an encrypted `Keepalive` frame to an authenticated neighbor.
    pub fn send_keepalive(&mut self, peer: NodeId, nonce: u64) -> Result<(), L2Error> {
        if !self.neighbors.contains_key(&peer) {
            return Err(L2Error::NoRoute);
        }
        let pt = nonce.to_be_bytes();
        self.seal_and_transmit(peer, FrameType::Keepalive, FLAG_NONE, 1, &pt)
    }

    /// Broadcast this node's latest signed `LinkState` advertisement over all
    /// currently authenticated neighbor links (loop-free, encrypted, no unauth broadcast).
    pub fn broadcast_local_lsa(&mut self) -> Result<usize, L2Error> {
        let lsa = self.refresh_local_lsa()?;
        let pt = lsa.encode()?;
        let targets: Vec<NodeId> = self.neighbors.keys().copied().collect();
        let mut sent = 0usize;
        for nh in targets {
            if self
                .seal_and_transmit(
                    nh,
                    FrameType::LinkState,
                    FLAG_NONE,
                    self.config.default_hop_limit,
                    &pt,
                )
                .is_ok()
            {
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Return the current equal-cost shortest-path ECMP next-hops toward `dst`.
    pub fn ecmp_next_hops(&self, dst: &NodeId) -> Vec<NodeId> {
        self.routes
            .get(dst)
            .map(|r| r.next_hops.clone())
            .unwrap_or_default()
    }

    /// Return the computed shortest-path metric cost toward `dst`, if reachable.
    pub fn route_cost(&self, dst: &NodeId) -> Option<u32> {
        self.routes.get(dst).map(|r| r.cost)
    }

    /// Return the number of verified nodes currently in the Link-State DB.
    pub fn lsdb_len(&self) -> usize {
        self.lsdb.len()
    }

    /// Inspect whether a `NodeId` has a verified signed LSA in the LSDB.
    pub fn lsdb_contains(&self, node: &NodeId) -> bool {
        self.lsdb.contains_key(node)
    }

    // =========================================================================
    // Handshake handlers (stateless cookie -> mutual Quad-DH + Ed25519)
    // =========================================================================

    fn on_init_probe(
        &mut self,
        peer_locator: &str,
        raw: &[u8],
        hdr: &L2Header,
        payload: &[u8],
    ) -> PacketOutcome {
        // SEC-L2-03: Probes < MIN_INIT_PROBE_LEN MUST be silently dropped (0B emitted, 0 state).
        if raw.len() < MIN_INIT_PROBE_LEN {
            return self.drop_with(DropReason::ShortProbe);
        }
        if raw.len() > MAX_PROBE_WIRE_LEN {
            return self.drop_with(DropReason::OversizedProbe);
        }
        if hdr.hop_limit != 1 || hdr.seq != 0 || hdr.link_id == LinkId::ZERO {
            return self.drop_with(DropReason::MalformedWire);
        }
        let Ok(probe) = InitProbePayload::decode(payload) else {
            return self.drop_with(DropReason::MalformedWire);
        };
        if probe.segment_id != self.config.segment_id {
            return self.drop_with(DropReason::SegmentMismatch);
        }
        if self.cookie_replies_in_epoch >= self.config.max_cookie_replies_per_epoch {
            return self.drop_with(DropReason::RateLimited);
        }

        // Stateless cookie issuance: ZERO table allocation!
        let ctx = build_cookie_context(
            &self.identity.node_id(),
            peer_locator,
            hdr.link_id.0,
            &probe.client_challenge,
            probe.segment_id,
        );
        let token = self.cookie_engine.issue(L2_DOMAIN_COOKIE, &ctx);
        let reply_hdr = L2Header {
            ftype: FrameType::CookieReply,
            flags: FLAG_NONE,
            hop_limit: 1,
            link_id: hdr.link_id, // echo client_nonce
            seq: token.epoch.0,
            payload_len: 16,
        };
        let Ok(reply_frame) = reply_hdr.encode_frame(&token.tag) else {
            return self.drop_with(DropReason::MalformedWire);
        };
        debug_assert_eq!(reply_frame.len(), COOKIE_REPLY_WIRE_LEN);
        // Fail-closed runtime verification of the <= 0.33x anti-amplification invariant.
        if !verify_anti_amplification(raw.len(), reply_frame.len()) {
            return self.drop_with(DropReason::ShortProbe);
        }
        if self.underlay.send_raw(peer_locator, &reply_frame).is_err() {
            return self.drop_with(DropReason::MalformedWire);
        }
        self.cookie_replies_in_epoch = self.cookie_replies_in_epoch.saturating_add(1);
        self.stats.cookie_replies_sent = self.stats.cookie_replies_sent.saturating_add(1);
        PacketOutcome::CookieReplySent
    }

    fn on_cookie_reply(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        payload: &[u8],
    ) -> PacketOutcome {
        if hdr.hop_limit != 1 || payload.len() != 16 {
            return self.drop_with(DropReason::MalformedWire);
        }
        let client_nonce = hdr.link_id.0;
        let Some(pending) = self.pending_init.get_mut(&client_nonce) else {
            // Unsolicited CookieReply -> silent drop, zero allocation!
            return self.drop_with(DropReason::UnknownLink);
        };
        if pending.peer_locator != peer_locator || pending.cookie.is_some() {
            return self.drop_with(DropReason::BadCookie);
        }
        let mut tag = [0u8; 16];
        tag.copy_from_slice(payload);
        let token = CookieToken {
            epoch: Epoch(hdr.seq),
            tag,
        };

        let expected_resp = pending.expected_peer.unwrap_or(NodeId::ZERO);
        let Ok((init_frame, t1)) = build_handshake_init_frame(
            &self.identity,
            pending.client_nonce,
            pending.client_challenge,
            token,
            self.config.segment_id,
            pending.ephemeral_pub,
            expected_resp,
        ) else {
            return self.drop_with(DropReason::MalformedWire);
        };

        if self.underlay.send_raw(peer_locator, &init_frame).is_err() {
            return self.drop_with(DropReason::MalformedWire);
        }
        pending.cookie = Some(token);
        pending.transcript_1 = Some(t1);
        PacketOutcome::HandshakeInitSent
    }

    fn on_handshake_init(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        hdr_bytes: &[u8; 26],
        payload: &[u8],
    ) -> PacketOutcome {
        if hdr.hop_limit != 1 || hdr.link_id == LinkId::ZERO {
            return self.drop_with(DropReason::MalformedWire);
        }
        let Ok(init) = HandshakeInitPayload::decode(payload) else {
            return self.drop_with(DropReason::MalformedWire);
        };

        // 1. FIRST: Verify stateless cookie BEFORE any signature verification or allocation (SEC-L2-02).
        let token = CookieToken {
            epoch: Epoch(hdr.seq),
            tag: init.cookie_tag,
        };
        let ctx = build_cookie_context(
            &self.identity.node_id(),
            peer_locator,
            hdr.link_id.0,
            &init.client_challenge,
            init.segment_id,
        );
        if !self.cookie_engine.verify(L2_DOMAIN_COOKIE, &ctx, &token) {
            return self.drop_with(DropReason::BadCookie);
        }

        // 2. Segment isolation (cryptographic 802.1Q replacement).
        if init.segment_id != self.config.segment_id {
            return self.drop_with(DropReason::SegmentMismatch);
        }

        // 3. Target binding check.
        if init.expected_resp_node_id != NodeId::ZERO
            && !init.expected_resp_node_id.ct_eq(&self.identity.node_id())
        {
            return self.drop_with(DropReason::IdentitySpoof);
        }
        if init.init_node_id == NodeId::ZERO || init.init_node_id.ct_eq(&self.identity.node_id()) {
            return self.drop_with(DropReason::IdentitySpoof);
        }

        // 4. SEC-L2-01: Mandatory cryptographic NodeId == H(Ed25519_pk) check.
        if !verify_node_id_binding(&init.init_node_id, &init.init_ed25519_pub) {
            return self.drop_with(DropReason::IdentitySpoof);
        }

        // 5. Optional strict allowlist enforcement.
        if let Some(ref allowed) = self.config.allowed_peers {
            if !allowed.contains(&init.init_node_id) {
                return self.drop_with(DropReason::UntrustedPeer);
            }
        }

        // 6. Verify initiator Ed25519 signature over full transcript_1 (header + keys + cookie).
        let Some(transcript_1) = verify_init_sig(hdr_bytes, &init) else {
            return self.drop_with(DropReason::IdentitySpoof);
        };

        // 7. SEC-L2-02: Reject replayed HandshakeInit & enforce hard table caps;
        // NEVER evict authenticated peers!
        if self
            .seen_handshake_digests
            .iter()
            .any(|seen| rnet_asm::ct_eq_32(seen, &transcript_1))
        {
            return self.drop_with(DropReason::ReplayRejected);
        }
        let client_nonce = hdr.link_id.0;
        if let Some(existing) = self.neighbors.get(&init.init_node_id) {
            if existing.last_client_nonce == client_nonce {
                return self.drop_with(DropReason::ReplayRejected);
            }
        } else if self.neighbors.len() >= self.config.max_neighbors {
            return self.drop_with(DropReason::TableFull);
        }
        if self
            .pending_resp
            .values()
            .any(|p| p.client_nonce == client_nonce && p.peer_locator == peer_locator)
        {
            return self.drop_with(DropReason::ReplayRejected);
        }
        let per_peer_pending = self
            .pending_resp
            .values()
            .filter(|p| p.init_node_id == init.init_node_id || p.peer_locator == peer_locator)
            .count();
        if per_peer_pending >= 2 {
            return self.drop_with(DropReason::PendingFull);
        }
        if self.pending_resp.len() >= self.config.max_pending {
            // Try reclaiming only expired pending entries first; never evict active neighbors.
            let ttl = self.config.pending_ttl_ticks;
            let now = self.tick;
            self.pending_resp
                .retain(|_, p| now.saturating_sub(p.created_tick) < ttl);
            if self.pending_resp.len() >= self.config.max_pending {
                return self.drop_with(DropReason::PendingFull);
            }
        }

        // 8. Generate fresh responder ephemeral key + unique LinkId and compute Quad-DH.
        let (resp_ephem_sec, resp_ephem_pub) = generate_ephemeral_x25519();
        let assigned_link_id = self.allocate_link_id();

        let resp_hdr = L2Header {
            ftype: FrameType::HandshakeResp,
            flags: FLAG_NONE,
            hop_limit: 1,
            link_id: assigned_link_id,
            seq: hdr.link_id.0, // echo client_nonce
            payload_len: HANDSHAKE_RESP_PAYLOAD_LEN as u16,
        };
        let Ok(resp_hdr_bytes) = resp_hdr.to_bytes() else {
            return self.drop_with(DropReason::MalformedWire);
        };

        let t2_pre = compute_transcript_2_pre(
            &transcript_1,
            &resp_hdr_bytes,
            &self.identity.node_id(),
            &self.identity.ed25519_pub(),
            &self.identity.x25519_pub(),
            &resp_ephem_pub,
        );

        let Ok(derived) = derive_keys_responder(
            &self.identity,
            &resp_ephem_sec,
            &init.init_x25519_pub,
            &init.init_ephemeral_pub,
            &t2_pre,
            assigned_link_id,
        ) else {
            return self.drop_with(DropReason::AeadAuthFailed);
        };
        // `resp_ephem_sec` drops here and is immediately `secure_zero`ed.
        drop(resp_ephem_sec);

        let Ok(resp_sig) = self
            .identity
            .sign(L2_DOMAIN_HS_RESP_SIG, &derived.transcript_2_full)
        else {
            return self.drop_with(DropReason::AeadAuthFailed);
        };

        let resp_payload = HandshakeRespPayload {
            resp_node_id: self.identity.node_id(),
            resp_ed25519_pub: self.identity.ed25519_pub(),
            resp_x25519_pub: self.identity.x25519_pub(),
            resp_ephemeral_pub: resp_ephem_pub,
            resp_confirm_mac: derived.resp_confirm_mac,
            resp_sig,
        };
        let Ok(encoded_resp) = resp_payload.encode() else {
            return self.drop_with(DropReason::MalformedWire);
        };
        let Ok(resp_frame) = resp_hdr.encode_frame(&encoded_resp) else {
            return self.drop_with(DropReason::MalformedWire);
        };

        if self.underlay.send_raw(peer_locator, &resp_frame).is_err() {
            return self.drop_with(DropReason::MalformedWire);
        }

        if self.seen_handshake_digests.len() >= SEEN_HANDSHAKE_RING_CAP {
            self.seen_handshake_digests.pop_front();
        }
        self.seen_handshake_digests.push_back(transcript_1);

        self.pending_resp.insert(
            assigned_link_id,
            PendingResponder {
                link_id: assigned_link_id,
                client_nonce,
                peer_locator: peer_locator.to_string(),
                init_node_id: init.init_node_id,
                init_ed25519_pub: init.init_ed25519_pub,
                init_x25519_pub: init.init_x25519_pub,
                transcript_2_full: derived.transcript_2_full,
                session_master: derived.session_master,
                expected_init_confirm_mac: derived.init_confirm_mac,
                created_tick: self.tick,
            },
        );
        PacketOutcome::HandshakeRespSent
    }

    fn on_handshake_resp(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        hdr_bytes: &[u8; 26],
        payload: &[u8],
    ) -> PacketOutcome {
        if hdr.hop_limit != 1 || hdr.link_id == LinkId::ZERO {
            return self.drop_with(DropReason::MalformedWire);
        }
        let Ok(resp) = HandshakeRespPayload::decode(payload) else {
            return self.drop_with(DropReason::MalformedWire);
        };

        let client_nonce = hdr.seq;
        // Peek before removing so a forged/MITM HandshakeResp cannot abort a valid pending handshake!
        let (t1, expected_peer) = match self.pending_init.get(&client_nonce) {
            Some(p) if p.peer_locator == peer_locator => match p.transcript_1 {
                Some(t1) => (t1, p.expected_peer),
                None => return self.drop_with(DropReason::BadCookie),
            },
            _ => return self.drop_with(DropReason::UnknownLink),
        };

        // 1. SEC-L2-01: Mandatory cryptographic NodeId == H(Ed25519_pk) verification.
        if resp.resp_node_id == NodeId::ZERO
            || resp.resp_node_id.ct_eq(&self.identity.node_id())
            || !verify_node_id_binding(&resp.resp_node_id, &resp.resp_ed25519_pub)
        {
            return self.drop_with(DropReason::IdentitySpoof);
        }

        // 2. SEC-L2-06: Pinned expected peer & optional allowlist enforcement.
        if let Some(exp) = expected_peer {
            if !resp.resp_node_id.ct_eq(&exp) {
                return self.drop_with(DropReason::UntrustedPeer);
            }
        }
        if let Some(ref allowed) = self.config.allowed_peers {
            if !allowed.contains(&resp.resp_node_id) {
                return self.drop_with(DropReason::UntrustedPeer);
            }
        }

        // 3. Verify responder Ed25519 signature over transcript_2_full BEFORE DH/state mutation.
        let Some((t2_pre, t2_full)) = verify_resp_sig(&t1, hdr_bytes, &resp) else {
            return self.drop_with(DropReason::IdentitySpoof);
        };

        // 4. Perform Quad-DH and verify responder's key-confirmation MAC in constant time.
        let derived = {
            let Some(p) = self.pending_init.get(&client_nonce) else {
                return self.drop_with(DropReason::UnknownLink);
            };
            match derive_keys_initiator(
                &self.identity,
                &p.ephemeral_secret,
                &resp.resp_x25519_pub,
                &resp.resp_ephemeral_pub,
                &t2_pre,
                hdr.link_id,
            ) {
                Ok(d) => d,
                Err(_) => return self.drop_with(DropReason::AeadAuthFailed),
            }
        };
        if !rnet_asm::ct_eq_32(&derived.resp_confirm_mac, &resp.resp_confirm_mac)
            || !rnet_asm::ct_eq_32(&derived.transcript_2_full, &t2_full)
        {
            return self.drop_with(DropReason::AeadAuthFailed);
        }

        // 5. Enforce neighbor table capacity (never evict existing authenticated peers).
        if !self.neighbors.contains_key(&resp.resp_node_id)
            && self.neighbors.len() >= self.config.max_neighbors
        {
            return self.drop_with(DropReason::TableFull);
        }

        // 6. Build HandshakeFinish (Msg 5).
        let fin_hdr = L2Header {
            ftype: FrameType::HandshakeFinish,
            flags: FLAG_NONE,
            hop_limit: 1,
            link_id: hdr.link_id,
            seq: 0,
            payload_len: HANDSHAKE_FINISH_PAYLOAD_LEN as u16,
        };
        let Ok(fin_hdr_bytes) = fin_hdr.to_bytes() else {
            return self.drop_with(DropReason::MalformedWire);
        };
        let t3 = compute_transcript_3(
            &derived.transcript_2_full,
            &fin_hdr_bytes,
            derived.init_confirm_mac.as_bytes(),
        );
        let Ok(fin_sig) = self.identity.sign(L2_DOMAIN_HS_FIN_SIG, &t3) else {
            return self.drop_with(DropReason::AeadAuthFailed);
        };
        let fin_payload = HandshakeFinishPayload {
            init_confirm_mac: *derived.init_confirm_mac.as_bytes(),
            fin_sig,
        };
        let Ok(encoded_fin) = fin_payload.encode() else {
            return self.drop_with(DropReason::MalformedWire);
        };
        let Ok(fin_frame) = fin_hdr.encode_frame(&encoded_fin) else {
            return self.drop_with(DropReason::MalformedWire);
        };

        // 7. Install directional ForwardSecretRatchet (initiator = true).
        let Ok(ratchet) = ForwardSecretRatchet::new(
            derived.session_master.as_bytes(),
            &derived.transcript_2_full,
            true,
            self.config.ratchet_interval,
        ) else {
            return self.drop_with(DropReason::AeadAuthFailed);
        };

        if self.underlay.send_raw(peer_locator, &fin_frame).is_err() {
            return self.drop_with(DropReason::MalformedWire);
        }

        // Commit authenticated neighbor and drop/zeroize pending handshake state.
        let Some(pending) = self.pending_init.remove(&client_nonce) else {
            return self.drop_with(DropReason::UnknownLink);
        };
        self.install_neighbor(
            resp.resp_node_id,
            resp.resp_ed25519_pub,
            resp.resp_x25519_pub,
            hdr.link_id,
            pending.client_nonce,
            pending.iface,
            pending.peer_locator,
            pending.metric,
            ratchet,
        );
        self.stats.handshakes_completed = self.stats.handshakes_completed.saturating_add(1);
        PacketOutcome::LinkEstablishedInitiator
    }

    fn on_handshake_finish(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        hdr_bytes: &[u8; 26],
        payload: &[u8],
    ) -> PacketOutcome {
        if hdr.hop_limit != 1 || hdr.seq != 0 || hdr.link_id == LinkId::ZERO {
            return self.drop_with(DropReason::MalformedWire);
        }
        let Ok(fin) = HandshakeFinishPayload::decode(payload) else {
            return self.drop_with(DropReason::MalformedWire);
        };

        // Peek first so forged Finish packets cannot prematurely evict pending state!
        let verified = match self.pending_resp.get(&hdr.link_id) {
            Some(p) if p.peer_locator == peer_locator => verify_finish(
                &p.init_ed25519_pub,
                &p.transcript_2_full,
                &p.expected_init_confirm_mac,
                hdr_bytes,
                &fin,
            ),
            _ => return self.drop_with(DropReason::UnknownLink),
        };
        if !verified {
            return self.drop_with(DropReason::AeadAuthFailed);
        }

        let Some(pending) = self.pending_resp.remove(&hdr.link_id) else {
            return self.drop_with(DropReason::UnknownLink);
        };

        // Final capacity check (never evict existing authenticated peers).
        if !self.neighbors.contains_key(&pending.init_node_id)
            && self.neighbors.len() >= self.config.max_neighbors
        {
            return self.drop_with(DropReason::TableFull);
        }

        let Ok(ratchet) = ForwardSecretRatchet::new(
            pending.session_master.as_bytes(),
            &pending.transcript_2_full,
            false,
            self.config.ratchet_interval,
        ) else {
            return self.drop_with(DropReason::AeadAuthFailed);
        };

        let Some((iface, metric)) =
            self.resolve_responder_iface(&pending.init_node_id, &pending.peer_locator)
        else {
            return self.drop_with(DropReason::TableFull);
        };
        self.install_neighbor(
            pending.init_node_id,
            pending.init_ed25519_pub,
            pending.init_x25519_pub,
            pending.link_id,
            pending.client_nonce,
            iface,
            pending.peer_locator,
            metric,
            ratchet,
        );
        self.stats.handshakes_completed = self.stats.handshakes_completed.saturating_add(1);
        PacketOutcome::LinkEstablishedResponder
    }

    // =========================================================================
    // Encrypted Data / LinkState / Keepalive handlers (AEAD + ReplayWindow256)
    // =========================================================================

    fn open_authenticated_payload(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        hdr_bytes: &[u8; 26],
        ciphertext: &[u8],
    ) -> Result<(NodeId, InterfaceId, Vec<u8>), DropReason> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(DropReason::AeadAuthFailed);
        }
        let Some(&peer_node) = self.link_index.get(&hdr.link_id) else {
            return Err(DropReason::UnknownLink);
        };
        let Some(neighbor) = self.neighbors.get_mut(&peer_node) else {
            return Err(DropReason::UnknownLink);
        };
        if neighbor.peer_locator != peer_locator {
            return Err(DropReason::UnknownLink);
        }
        let iface = neighbor.iface;
        match neighbor.ratchet.open_frame(hdr.seq, hdr_bytes, ciphertext) {
            Ok(pt) => Ok((peer_node, iface, pt)),
            Err(CoreError::ReplayRejected) => Err(DropReason::ReplayRejected),
            Err(CoreError::EpochOutOfRange) => Err(DropReason::EpochOutOfRange),
            Err(_) => Err(DropReason::AeadAuthFailed),
        }
    }

    fn on_data_frame(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        hdr_bytes: &[u8; 26],
        ciphertext: &[u8],
    ) -> PacketOutcome {
        // SEC-L2-05: Hard drop on hop_limit == 0 or > MAX_L2_HOPS.
        if hdr.hop_limit == 0 || hdr.hop_limit > MAX_L2_HOPS {
            return self.drop_with(DropReason::HopLimitExceeded);
        }

        // SEC-L2-04 & SEC-L2-06: Full 26B header bound as AEAD AAD + post-AEAD ReplayWindow256.
        let (ingress_neighbor, ingress_iface, plaintext) =
            match self.open_authenticated_payload(peer_locator, hdr, hdr_bytes, ciphertext) {
                Ok(v) => v,
                Err(reason) => return self.drop_with(reason),
            };

        let Ok(data) = DataPlaintext::decode(&plaintext) else {
            return self.drop_with(DropReason::MalformedWire);
        };

        // SEC-L2-03: Zero L2 broadcast forwarding/delivery!
        if data.dst_node == NodeId::ZERO {
            return self.drop_with(DropReason::BroadcastForbidden);
        }
        // SEC-L2-04: Reject self-originated reflected frames.
        if data.src_node == NodeId::ZERO || data.src_node == self.identity.node_id() {
            return self.drop_with(DropReason::IdentitySpoof);
        }

        let is_switched = (hdr.flags & FLAG_SWITCHED) != 0;

        // SEC-L2-01: Prevent direct or transit neighbors from spoofing src_node.
        if !is_switched {
            if data.src_node != ingress_neighbor {
                return self.drop_with(DropReason::IdentitySpoof);
            }
        } else if data.src_node != ingress_neighbor {
            // Strict symmetric Reverse-Path Filtering (uRPF) on the verified shortest-path DAG:
            // `ingress_neighbor` MUST lie on an equal-cost shortest path back to `data.src_node`.
            let valid_rpf = self.config.forwarding_enabled
                && self
                    .routes
                    .get(&data.src_node)
                    .is_some_and(|r| r.next_hops.contains(&ingress_neighbor));
            if !valid_rpf {
                return self.drop_with(DropReason::IdentitySpoof);
            }
        }

        // Local termination
        if data.dst_node == self.identity.node_id() {
            if self.rx_queue.len() >= self.config.max_rx_queue {
                return self.drop_with(DropReason::RxQueueFull);
            }
            self.rx_queue.push_back(LinkFrame {
                link_id: hdr.link_id,
                iface: ingress_iface,
                src_node: data.src_node,
                dst_node: data.dst_node,
                payload: data.body,
            });
            self.stats.frames_delivered_local =
                self.stats.frames_delivered_local.saturating_add(1);
            return PacketOutcome::DataDeliveredLocal;
        }

        // Multi-hop switched forwarding along strict loop-free shortest-path ECMP DAG
        if !self.config.forwarding_enabled {
            return self.drop_with(DropReason::NoRoute);
        }

        // SEC-L2-05: Decrement hop_limit and hard-drop at 0!
        let next_hop_limit = hdr.hop_limit.saturating_sub(1);
        if next_hop_limit == 0 {
            return self.drop_with(DropReason::HopLimitExceeded);
        }

        // Split-horizon: NEVER forward back to `ingress_neighbor`!
        let local_salt = u64::from_be_bytes([
            self.identity.node_id().as_bytes()[0],
            self.identity.node_id().as_bytes()[1],
            self.identity.node_id().as_bytes()[2],
            self.identity.node_id().as_bytes()[3],
            self.identity.node_id().as_bytes()[4],
            self.identity.node_id().as_bytes()[5],
            self.identity.node_id().as_bytes()[6],
            self.identity.node_id().as_bytes()[7],
        ]);
        let flow_id = compute_flow_hash(&data.src_node, &data.dst_node, local_salt);
        let Some(next_hop) = self.select_ecmp_next_hop(
            &data.src_node,
            &data.dst_node,
            flow_id,
            Some(ingress_neighbor),
        ) else {
            return self.drop_with(DropReason::NoRoute);
        };

        if self
            .seal_and_transmit(
                next_hop,
                FrameType::Data,
                FLAG_SWITCHED,
                next_hop_limit,
                &plaintext,
            )
            .is_err()
        {
            return self.drop_with(DropReason::NoRoute);
        }
        self.stats.frames_forwarded = self.stats.frames_forwarded.saturating_add(1);
        PacketOutcome::DataForwarded
    }

    fn on_link_state_frame(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        hdr_bytes: &[u8; 26],
        ciphertext: &[u8],
    ) -> PacketOutcome {
        if hdr.hop_limit == 0 || hdr.hop_limit > MAX_L2_HOPS {
            return self.drop_with(DropReason::HopLimitExceeded);
        }
        let (ingress_neighbor, _iface, plaintext) =
            match self.open_authenticated_payload(peer_locator, hdr, hdr_bytes, ciphertext) {
                Ok(v) => v,
                Err(reason) => return self.drop_with(reason),
            };
        let Ok(lsa) = SignedLsa::decode(&plaintext) else {
            return self.drop_with(DropReason::InvalidLsa);
        };
        if lsa.lsa_seq == 0 {
            return self.drop_with(DropReason::InvalidLsa);
        }
        if lsa.segment_id != self.config.segment_id {
            return self.drop_with(DropReason::SegmentMismatch);
        }
        // SEC-L2-01: Verify LSA origin cryptographic identity binding + allowlist + Ed25519 signature.
        if lsa.origin == NodeId::ZERO
            || !verify_node_id_binding(&lsa.origin, &lsa.origin_ed25519_pub)
        {
            return self.drop_with(DropReason::IdentitySpoof);
        }
        if let Some(ref allowed) = self.config.allowed_peers {
            if lsa.origin != self.identity.node_id() && !allowed.contains(&lsa.origin) {
                return self.drop_with(DropReason::UntrustedPeer);
            }
        }
        let Ok(body) = lsa.encode_unsigned_body() else {
            return self.drop_with(DropReason::InvalidLsa);
        };
        if !verify_sig(&lsa.origin_ed25519_pub, L2_DOMAIN_LSA_SIG, &body, &lsa.signature) {
            return self.drop_with(DropReason::IdentitySpoof);
        }
        // Ignore stale or duplicate LSAs (also prevents flooding loops!).
        if lsa.origin == self.identity.node_id() {
            return PacketOutcome::LinkStateDuplicate;
        }
        if let Some(existing) = self.lsdb.get(&lsa.origin) {
            if lsa.lsa_seq <= existing.lsa_seq {
                return PacketOutcome::LinkStateDuplicate;
            }
        } else if self.lsdb.len() >= self.config.max_fabric_nodes {
            return self.drop_with(DropReason::TableFull);
        }

        self.lsdb.insert(lsa.origin, lsa);
        self.recompute_routes();
        self.stats.lsa_accepted = self.stats.lsa_accepted.saturating_add(1);

        // Propagate newer LSA to OTHER authenticated neighbors with decremented hop_limit.
        let next_hop_limit = hdr.hop_limit.saturating_sub(1);
        if self.config.forwarding_enabled && next_hop_limit > 0 {
            let targets: Vec<NodeId> = self
                .neighbors
                .keys()
                .copied()
                .filter(|n| *n != ingress_neighbor)
                .collect();
            for nh in targets {
                let _ = self.seal_and_transmit(
                    nh,
                    FrameType::LinkState,
                    FLAG_NONE,
                    next_hop_limit,
                    &plaintext,
                );
            }
        }
        PacketOutcome::LinkStateAccepted
    }

    fn on_keepalive_frame(
        &mut self,
        peer_locator: &str,
        hdr: &L2Header,
        hdr_bytes: &[u8; 26],
        ciphertext: &[u8],
    ) -> PacketOutcome {
        if hdr.hop_limit != 1 {
            return self.drop_with(DropReason::HopLimitExceeded);
        }
        let (_peer, _iface, pt) =
            match self.open_authenticated_payload(peer_locator, hdr, hdr_bytes, ciphertext) {
                Ok(v) => v,
                Err(reason) => return self.drop_with(reason),
            };
        if pt.len() != 8 {
            return self.drop_with(DropReason::MalformedWire);
        }
        PacketOutcome::KeepaliveAccepted
    }

    // =========================================================================
    // Internal helpers: sealing, neighbor install, LSDB & Dijkstra ECMP DAG
    // =========================================================================

    fn seal_and_transmit(
        &mut self,
        next_hop: NodeId,
        ftype: FrameType,
        flags: u8,
        hop_limit: u8,
        plaintext: &[u8],
    ) -> Result<(), L2Error> {
        let ct_len = plaintext
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or(L2Error::MalformedFrame)?;
        let ct_len_u16 = u16::try_from(ct_len).map_err(|_| L2Error::PayloadTooLarge {
            len: plaintext.len(),
            max: MAX_L2_PAYLOAD_LEN,
        })?;

        let (peer_locator, frame) = {
            let neighbor = self.neighbors.get_mut(&next_hop).ok_or(L2Error::NoRoute)?;
            let link_id = neighbor.link_id;
            let mut sealed_hdr = [0u8; 26];
            let mut hdr_ok = true;
            let (_seq, ct) = neighbor.ratchet.seal_with_header(plaintext, |seq| {
                let hdr = L2Header {
                    ftype,
                    flags,
                    hop_limit,
                    link_id,
                    seq,
                    payload_len: ct_len_u16,
                };
                match hdr.to_bytes() {
                    Ok(b) => {
                        sealed_hdr = b;
                        b.to_vec()
                    }
                    Err(_) => {
                        hdr_ok = false;
                        Vec::new()
                    }
                }
            })?;
            if !hdr_ok || ct.len() != ct_len {
                return Err(L2Error::CryptoError);
            }
            let mut wire = Vec::with_capacity(26 + ct.len());
            wire.extend_from_slice(&sealed_hdr);
            wire.extend_from_slice(&ct);
            (neighbor.peer_locator.clone(), wire)
        };

        self.underlay
            .send_raw(&peer_locator, &frame)
            .map_err(|e| L2Error::Underlay(e.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn install_neighbor(
        &mut self,
        node_id: NodeId,
        ed25519_pub: [u8; 32],
        x25519_pub: [u8; 32],
        link_id: LinkId,
        last_client_nonce: u64,
        iface: InterfaceId,
        peer_locator: String,
        metric: u16,
        ratchet: ForwardSecretRatchet,
    ) {
        if let Some(old) = self.neighbors.remove(&node_id) {
            self.link_index.remove(&old.link_id);
            self.iface_index.remove(&old.iface);
        }
        self.link_index.insert(link_id, node_id);
        self.iface_index.insert(iface, node_id);
        self.neighbors.insert(
            node_id,
            NeighborSession {
                node_id,
                ed25519_pub,
                x25519_pub,
                link_id,
                last_client_nonce,
                iface,
                peer_locator,
                metric: metric.max(1),
                ratchet,
            },
        );
        let _ = self.refresh_local_lsa();
        self.recompute_routes();
    }

    fn refresh_local_lsa(&mut self) -> Result<SignedLsa, L2Error> {
        self.local_lsa_seq = self
            .local_lsa_seq
            .checked_add(1)
            .ok_or(L2Error::CryptoError)?;
        let mut neighbors: Vec<LsaNeighbor> = self
            .neighbors
            .values()
            .take(MAX_LSA_NEIGHBORS)
            .map(|n| LsaNeighbor {
                node_id: n.node_id,
                metric: n.metric.max(1),
            })
            .collect();
        neighbors.sort();
        let mut lsa = SignedLsa {
            origin: self.identity.node_id(),
            origin_ed25519_pub: self.identity.ed25519_pub(),
            segment_id: self.config.segment_id,
            lsa_seq: self.local_lsa_seq,
            neighbors,
            signature: [0u8; 64],
        };
        let body = lsa.encode_unsigned_body()?;
        lsa.signature = self.identity.sign(L2_DOMAIN_LSA_SIG, &body)?;
        self.lsdb.insert(lsa.origin, lsa.clone());
        Ok(lsa)
    }

    /// Recompute shortest-path equal-cost multipath (ECMP) forwarding table via
    /// Dijkstra over verified bidirectional links.
    ///
    /// Loop-Freedom Proof (`SEC-L2-05`):
    /// - Every edge `(u, v)` has strictly positive symmetric weight `w(u, v) >= 1`.
    /// - Remote edges `(u, v)` are admitted ONLY if BOTH `u`'s signed LSA lists `v`
    ///   AND `v`'s signed LSA lists `u` (defeats single-switch route hijacking).
    /// - Every selected `next_hop` lies on a shortest path, hence satisfies
    ///   `dist(next_hop, dst) = dist(self, dst) - w(self, next_hop) < dist(self, dst)`.
    fn recompute_routes(&mut self) {
        let me = self.identity.node_id();
        // Build symmetric verified adjacency map: node -> Vec<(neighbor, weight)>
        let mut adj: BTreeMap<NodeId, Vec<(NodeId, u32)>> = BTreeMap::new();

        // Direct authenticated neighbors of `me` are unconditionally verified.
        let mut my_edges = Vec::with_capacity(self.neighbors.len());
        for (peer, sess) in &self.neighbors {
            let mut w = sess.metric.max(1) as u32;
            if let Some(peer_lsa) = self.lsdb.get(peer) {
                if let Some(back) = peer_lsa.neighbors.iter().find(|e| e.node_id == me) {
                    w = w.max(back.metric.max(1) as u32);
                }
            }
            my_edges.push((*peer, w));
        }
        adj.insert(me, my_edges);

        // Remote nodes: enforce bidirectional signed LSA confirmation!
        for (u, u_lsa) in &self.lsdb {
            if *u == me {
                continue;
            }
            let mut edges = Vec::new();
            for e in &u_lsa.neighbors {
                let v = e.node_id;
                if v == *u {
                    continue;
                }
                if v == me {
                    if let Some(sess) = self.neighbors.get(u) {
                        let w = (e.metric.max(1) as u32).max(sess.metric.max(1) as u32);
                        edges.push((me, w));
                    }
                } else if let Some(v_lsa) = self.lsdb.get(&v) {
                    if let Some(back) = v_lsa.neighbors.iter().find(|be| be.node_id == *u) {
                        let w = (e.metric.max(1) as u32).max(back.metric.max(1) as u32);
                        edges.push((v, w));
                    }
                }
            }
            adj.insert(*u, edges);
        }

        // Dijkstra tracking ALL equal-cost first hops from `me`.
        let mut dist: BTreeMap<NodeId, u32> = BTreeMap::new();
        let mut first_hops: BTreeMap<NodeId, BTreeSet<NodeId>> = BTreeMap::new();
        let mut heap: BinaryHeap<Reverse<(u32, NodeId)>> = BinaryHeap::new();

        dist.insert(me, 0);
        heap.push(Reverse((0, me)));

        while let Some(Reverse((d, u))) = heap.pop() {
            if dist.get(&u).copied().unwrap_or(u32::MAX) < d {
                continue;
            }
            let Some(neighbors) = adj.get(&u) else {
                continue;
            };
            let u_hops: Vec<NodeId> = if u == me {
                Vec::new()
            } else {
                first_hops
                    .get(&u)
                    .map(|s| s.iter().copied().collect())
                    .unwrap_or_default()
            };

            for &(v, w) in neighbors {
                let cand = d.saturating_add(w);
                let cur = dist.get(&v).copied().unwrap_or(u32::MAX);
                if cand < cur {
                    dist.insert(v, cand);
                    let mut set = BTreeSet::new();
                    if u == me {
                        set.insert(v);
                    } else {
                        set.extend(u_hops.iter().copied());
                    }
                    first_hops.insert(v, set);
                    heap.push(Reverse((cand, v)));
                } else if cand == cur && cand < u32::MAX {
                    let set = first_hops.entry(v).or_default();
                    if u == me {
                        set.insert(v);
                    } else {
                        set.extend(u_hops.iter().copied());
                    }
                }
            }
        }

        self.routes.clear();
        for (dst, cost) in dist {
            if dst == me {
                continue;
            }
            if let Some(hops) = first_hops.get(&dst) {
                let active_hops: Vec<NodeId> = hops
                    .iter()
                    .copied()
                    .filter(|nh| self.neighbors.contains_key(nh))
                    .collect();
                if !active_hops.is_empty() {
                    self.routes.insert(
                        dst,
                        RouteEntry {
                            cost,
                            next_hops: active_hops,
                        },
                    );
                }
            }
        }
    }

    fn select_ecmp_next_hop(
        &self,
        src: &NodeId,
        dst: &NodeId,
        flow_id: u64,
        exclude_ingress: Option<NodeId>,
    ) -> Option<NodeId> {
        let entry = self.routes.get(dst)?;
        let candidates: Vec<NodeId> = entry
            .next_hops
            .iter()
            .copied()
            .filter(|nh| Some(*nh) != exclude_ingress && self.neighbors.contains_key(nh))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let h = compute_flow_hash(src, dst, flow_id) as usize;
        Some(candidates[h % candidates.len()])
    }

    fn allocate_client_nonce(&self) -> u64 {
        loop {
            let n = random_nonzero_u64();
            if !self.pending_init.contains_key(&n) {
                return n;
            }
        }
    }

    fn allocate_link_id(&self) -> LinkId {
        loop {
            let id = LinkId(random_nonzero_u64());
            if !self.link_index.contains_key(&id) && !self.pending_resp.contains_key(&id) {
                return id;
            }
        }
    }

    fn allocate_free_iface(&self, peer_locator: &str) -> Result<InterfaceId, L2Error> {
        if let Some(binding) = self.port_bindings.get(peer_locator) {
            if !self.iface_index.contains_key(&binding.iface) {
                return Ok(binding.iface);
            }
        }
        for id in 1..=u16::MAX {
            let candidate = InterfaceId(id);
            if !self.iface_index.contains_key(&candidate)
                && !self.pending_init.values().any(|p| p.iface == candidate)
                && !self.port_bindings.values().any(|b| b.iface == candidate)
            {
                return Ok(candidate);
            }
        }
        Err(L2Error::TableFull)
    }

    fn resolve_responder_iface(
        &self,
        peer_node: &NodeId,
        peer_locator: &str,
    ) -> Option<(InterfaceId, u16)> {
        if let Some(existing) = self.neighbors.get(peer_node) {
            return Some((existing.iface, existing.metric));
        }
        if let Some(binding) = self.port_bindings.get(peer_locator) {
            if !self.iface_index.contains_key(&binding.iface) {
                return Some((binding.iface, binding.metric));
            }
        }
        for id in 1..=u16::MAX {
            let candidate = InterfaceId(id);
            if !self.iface_index.contains_key(&candidate)
                && !self.pending_init.values().any(|p| p.iface == candidate)
                && !self.port_bindings.values().any(|b| b.iface == candidate)
            {
                return Some((candidate, 1));
            }
        }
        None
    }

    fn drop_with(&mut self, reason: DropReason) -> PacketOutcome {
        self.stats.record_drop(reason);
        PacketOutcome::Dropped(reason)
    }
}

impl<U: UnderlayCarrier> LinkLayer for L2Node<U> {
    type Error = L2Error;

    fn local_node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    fn send_frame(
        &mut self,
        iface: InterfaceId,
        dst: NodeId,
        payload: &[u8],
    ) -> Result<(), Self::Error> {
        self.send_frame_with_options(iface, dst, 0, self.config.default_hop_limit, payload)
    }

    fn recv_frame(&mut self) -> Result<Option<LinkFrame>, Self::Error> {
        let _ = self.poll_underlay(MAX_POLL_BATCH)?;
        Ok(self.rx_queue.pop_front())
    }

    fn active_neighbors(&self) -> Vec<(InterfaceId, NodeId, LinkId)> {
        self.neighbors
            .values()
            .map(|n| (n.iface, n.node_id, n.link_id))
            .collect()
    }
}

/// Deterministic flow hash using `rnet_asm::crc32c` (SSE4.2 accelerated when `asm-accel` is enabled).
fn compute_flow_hash(src: &NodeId, dst: &NodeId, flow_id: u64) -> u64 {
    let mut buf = [0u8; 72];
    buf[0..32].copy_from_slice(src.as_bytes());
    buf[32..64].copy_from_slice(dst.as_bytes());
    buf[64..72].copy_from_slice(&flow_id.to_be_bytes());
    rnet_asm::crc32c(&buf) as u64
}
