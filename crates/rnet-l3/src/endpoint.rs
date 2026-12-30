//! Layer 3 host endpoint (`L3Endpoint`) and 2-AS/cross-host `LinkLayer` node
//! (`CrossHostAsNode`) implementing `rnet_core::traits::PathNetworkLayer`.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{LinkLayer, PathNetworkLayer, PathPacket, PathPolicy};
use rnet_core::types::{magic, AsId, InterfaceId, NodeId};

use crate::beacon::PathBeacon;
use crate::error::L3Error;
use crate::hop::validate_hop_chain_acyclic;
use crate::packet::{L3Packet, PacketType};
use crate::router::{BorderRouter, ForwardAction};
use crate::selector::{PathSelector, PathSelectorConfig};
use crate::trust::{AsAuthority, AsHostCert, AsTrustStore};

/// Current system Unix timestamp in seconds (fallback helper for live runs).
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Abstract attachment between an `L3Endpoint` and its local AS border router
/// or virtual network fabric.
pub trait L3Carrier {
    type Error: fmt::Debug + fmt::Display;

    fn send_l3_wire(&mut self, iface: InterfaceId, wire_bytes: &[u8]) -> Result<(), Self::Error>;
    fn recv_l3_wire(&mut self) -> Result<Option<(InterfaceId, Vec<u8>)>, Self::Error>;
}

/// Simple in-memory bounded queue carrier for unit tests and local harnesses.
#[derive(Debug, Default)]
pub struct MemoryCarrier {
    pub outbound: VecDeque<(InterfaceId, Vec<u8>)>,
    pub inbound: VecDeque<(InterfaceId, Vec<u8>)>,
    pub max_queue: usize,
}

impl MemoryCarrier {
    pub fn new(max_queue: usize) -> Self {
        Self {
            outbound: VecDeque::new(),
            inbound: VecDeque::new(),
            max_queue,
        }
    }

    pub fn push_inbound(&mut self, iface: InterfaceId, bytes: Vec<u8>) -> Result<(), L3Error> {
        if self.inbound.len() >= self.max_queue {
            return Err(L3Error::CacheFull);
        }
        self.inbound.push_back((iface, bytes));
        Ok(())
    }

    pub fn pop_outbound(&mut self) -> Option<(InterfaceId, Vec<u8>)> {
        self.outbound.pop_front()
    }
}

impl L3Carrier for MemoryCarrier {
    type Error = L3Error;

    fn send_l3_wire(&mut self, iface: InterfaceId, wire_bytes: &[u8]) -> Result<(), Self::Error> {
        if self.outbound.len() >= self.max_queue {
            return Err(L3Error::CacheFull);
        }
        self.outbound.push_back((iface, wire_bytes.to_vec()));
        Ok(())
    }

    fn recv_l3_wire(&mut self) -> Result<Option<(InterfaceId, Vec<u8>)>, Self::Error> {
        Ok(self.inbound.pop_front())
    }
}

/// Adapter exposing any `rnet_core::traits::LinkLayer` (such as `rnet-l2`) as an
/// `L3Carrier` by mapping each `InterfaceId` to the peer `NodeId` on that link.
pub struct LinkLayerCarrier<L: LinkLayer> {
    link: L,
    iface_peers: BTreeMap<InterfaceId, NodeId>,
}

impl<L: LinkLayer> LinkLayerCarrier<L> {
    pub fn new(link: L) -> Self {
        Self {
            link,
            iface_peers: BTreeMap::new(),
        }
    }

    /// Bind an L3 `InterfaceId` to the authenticated L2 peer `NodeId` reachable on it.
    pub fn bind_interface(&mut self, iface: InterfaceId, peer_node: NodeId) {
        self.iface_peers.insert(iface, peer_node);
    }

    #[inline]
    pub fn link(&self) -> &L {
        &self.link
    }

    #[inline]
    pub fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }
}

impl<L: LinkLayer> L3Carrier for LinkLayerCarrier<L> {
    type Error = L3Error;

    fn send_l3_wire(&mut self, iface: InterfaceId, wire_bytes: &[u8]) -> Result<(), Self::Error> {
        let peer = self
            .iface_peers
            .get(&iface)
            .copied()
            .ok_or(L3Error::NoPathAvailable)?;
        self.link
            .send_frame(iface, peer, wire_bytes)
            .map_err(|e| L3Error::Carrier(e.to_string()))
    }

    fn recv_l3_wire(&mut self) -> Result<Option<(InterfaceId, Vec<u8>)>, Self::Error> {
        match self
            .link
            .recv_frame()
            .map_err(|e| L3Error::Carrier(e.to_string()))?
        {
            Some(frame) => Ok(Some((frame.iface, frame.payload))),
            None => Ok(None),
        }
    }
}

/// Host L3 endpoint implementing `rnet_core::traits::PathNetworkLayer`.
///
/// Enforces:
/// - Geofenced `PathPolicy` selection on outbound packets (`PathSelector`)
/// - Cryptographic Ed25519 source authentication + `AsHostCert` (`SEC-L3-03`)
/// - End-to-end verification of received packets (final hop, acyclic path,
///   jurisdiction policy, temporal expiry, and source authentication)
pub struct L3Endpoint<C: L3Carrier> {
    identity: RnetIdentity,
    local_as: AsId,
    as_host_cert: Option<AsHostCert>,
    trust_store: AsTrustStore,
    selector: PathSelector,
    rx_policy: PathPolicy,
    require_as_host_cert: bool,
    tx_nonce: u64,
    fixed_now_unix: Option<u64>,
    carrier: C,
}

impl<C: L3Carrier> L3Endpoint<C> {
    /// Construct a hardened `L3Endpoint` (`require_as_host_cert = true`).
    pub fn new(
        identity: RnetIdentity,
        local_as: AsId,
        as_host_cert: Option<AsHostCert>,
        trust_store: AsTrustStore,
        rx_policy: PathPolicy,
        carrier: C,
    ) -> Self {
        Self {
            identity,
            local_as,
            as_host_cert,
            trust_store,
            selector: PathSelector::with_defaults(local_as),
            rx_policy,
            require_as_host_cert: true,
            tx_nonce: 0,
            fixed_now_unix: None,
            carrier,
        }
    }

    pub fn with_selector_config(mut self, config: PathSelectorConfig) -> Self {
        self.selector = PathSelector::new(self.local_as, config);
        self
    }

    pub fn with_require_as_host_cert(mut self, require: bool) -> Self {
        self.require_as_host_cert = require;
        self
    }

    /// Pin a deterministic clock for reproducible tests (passing `None` uses system time).
    pub fn set_clock(&mut self, fixed_now_unix: Option<u64>) {
        self.fixed_now_unix = fixed_now_unix;
    }

    #[inline]
    pub fn now_unix(&self) -> u64 {
        self.fixed_now_unix.unwrap_or_else(current_unix_secs)
    }

    #[inline]
    pub fn selector(&self) -> &PathSelector {
        &self.selector
    }

    #[inline]
    pub fn selector_mut(&mut self) -> &mut PathSelector {
        &mut self.selector
    }

    #[inline]
    pub fn trust_store(&self) -> &AsTrustStore {
        &self.trust_store
    }

    #[inline]
    pub fn carrier(&self) -> &C {
        &self.carrier
    }

    #[inline]
    pub fn carrier_mut(&mut self) -> &mut C {
        &mut self.carrier
    }

    /// Verify and admit a finalized `PathBeacon` into this endpoint's `PathSelector`.
    pub fn ingest_beacon(&mut self, beacon: &PathBeacon, rtt_us: u32) -> Result<crate::selector::PathId, L3Error> {
        let now = self.now_unix();
        self.selector.ingest_beacon(beacon, &self.trust_store, now, rtt_us)
    }

    /// Build a signed `L3Packet` using the best policy-compliant path without
    /// immediately transmitting it (useful for tests & `InterDomainLab`).
    pub fn craft_packet(
        &mut self,
        dst_as: AsId,
        dst_node: NodeId,
        policy: &PathPolicy,
        payload: &[u8],
    ) -> Result<L3Packet, L3Error> {
        let now = self.now_unix();
        let chosen = self.selector.select_path(dst_as, policy, now)?;
        let hops = chosen.verified.hops.clone();
        let path_nonce = chosen.verified.path_nonce;
        let path_timestamp = chosen.verified.path_timestamp;

        let nonce = self.tx_nonce;
        self.tx_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or(L3Error::InvalidParameter("tx_nonce exhausted"))?;

        L3Packet::build_signed(
            PacketType::Data,
            &self.identity,
            self.local_as,
            dst_as,
            dst_node,
            path_nonce,
            path_timestamp,
            hops,
            self.as_host_cert,
            nonce,
            payload.to_vec(),
        )
    }

    /// Verify a received `L3Packet` end-to-end before delivering to upper layers.
    pub fn verify_received_packet(&self, pkt: &L3Packet) -> Result<PathPacket, L3Error> {
        let now = self.now_unix();
        if pkt.ptype != PacketType::Data {
            return Err(L3Error::MalformedPacket);
        }
        if pkt.dst_as != self.local_as || !pkt.dst_node.ct_eq(&self.identity.node_id()) {
            return Err(L3Error::PolicyDenied);
        }
        validate_hop_chain_acyclic(&pkt.hops)?;
        let hop_count = pkt.hops.len();
        if pkt.curr_hf as usize != hop_count - 1 {
            return Err(L3Error::MalformedPacket);
        }
        if pkt.hops[0].as_id != pkt.src_as
            || pkt.hops[hop_count - 1].as_id != self.local_as
            || pkt.hops[hop_count - 1].egress != InterfaceId::LOCAL
        {
            return Err(L3Error::PolicyDenied);
        }
        if hop_count > self.rx_policy.max_hops as usize {
            return Err(L3Error::PolicyDenied);
        }
        for hf in &pkt.hops {
            let anchor = self.trust_store.get(hf.as_id).ok_or(L3Error::UntrustedAs)?;
            if hf.jurisdiction != anchor.jurisdiction {
                return Err(L3Error::PolicyDenied);
            }
            if !self.rx_policy.permits_jurisdiction(anchor.jurisdiction) {
                return Err(L3Error::PolicyDenied);
            }
            if now < pkt.path_timestamp || now > hf.expiry {
                return Err(L3Error::Expired);
            }
        }

        pkt.verify_source_auth(Some(&self.trust_store), self.require_as_host_cert, now)?;

        Ok(PathPacket {
            src_as: pkt.src_as,
            src_node: pkt.src_node,
            dst_as: pkt.dst_as,
            dst_node: pkt.dst_node,
            payload: pkt.payload.clone(),
        })
    }
}

impl<C: L3Carrier> PathNetworkLayer for L3Endpoint<C> {
    type Error = L3Error;

    fn local_as(&self) -> AsId {
        self.local_as
    }

    fn local_node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    fn send_packet(
        &mut self,
        dst_as: AsId,
        dst_node: NodeId,
        policy: &PathPolicy,
        payload: &[u8],
    ) -> Result<(), Self::Error> {
        let pkt = self.craft_packet(dst_as, dst_node, policy, payload)?;
        let wire = pkt.encode()?;
        self.carrier
            .send_l3_wire(InterfaceId::LOCAL, &wire)
            .map_err(|e| L3Error::Carrier(e.to_string()))
    }

    fn recv_packet(&mut self) -> Result<Option<PathPacket>, Self::Error> {
        let Some((_iface, wire)) = self
            .carrier
            .recv_l3_wire()
            .map_err(|e| L3Error::Carrier(e.to_string()))?
        else {
            return Ok(None);
        };
        let pkt = L3Packet::decode(&wire)?;
        let delivered = self.verify_received_packet(&pkt)?;
        Ok(Some(delivered))
    }
}

/// Complete single-AS / 2-AS live cross-host L3 node combining an AS's
/// `AsAuthority`, stateless `BorderRouter`, `PathSelector`, and host `RnetIdentity`
/// directly on top of any `rnet_core::traits::LinkLayer` (such as `rnet-l2` over
/// Windows <-> Linux UDP).
///
/// Implements `rnet_core::traits::PathNetworkLayer` end-to-end:
/// - Exchanges signed `PathBeacon`s directly over `LinkLayer` frames (`PacketType::Beacon`)
/// - Runs outbound packets through its local `BorderRouter` (stamping/checking Hop 0,
///   incrementing `curr_hf`, emitting on signed egress `InterfaceId`)
/// - Processes inbound `LinkFrame`s through its `BorderRouter` (forwarding transit packets
///   or verifying & queuing local deliveries) and silently drops malformed/tampered frames.
pub struct CrossHostAsNode<L: LinkLayer> {
    authority: AsAuthority,
    host_identity: RnetIdentity,
    host_cert: AsHostCert,
    trust_store: AsTrustStore,
    router: BorderRouter,
    selector: PathSelector,
    rx_policy: PathPolicy,
    link: L,
    /// Maps local egress `InterfaceId -> (neighbor_as, neighbor_l2_node_id)`.
    peers: BTreeMap<InterfaceId, (AsId, NodeId)>,
    delivered_queue: VecDeque<PathPacket>,
    max_delivered_queue: usize,
    tx_nonce: u64,
    fixed_now_unix: Option<u64>,
}

impl<L: LinkLayer> CrossHostAsNode<L> {
    /// Create a new cross-host AS node ready to peer over `link`.
    pub fn new(
        authority: AsAuthority,
        host_identity: RnetIdentity,
        trust_store: AsTrustStore,
        policy: PathPolicy,
        link: L,
        cert_expiry_unix: u64,
    ) -> Result<Self, L3Error> {
        let local_as = authority.as_id();
        let host_cert = authority.issue_host_cert(host_identity.node_id(), cert_expiry_unix)?;
        let router = BorderRouter::new(
            local_as,
            authority.jurisdiction(),
            authority.hf_secret().clone_secret(),
            policy.clone(),
            Some(trust_store.clone()),
        );
        Ok(Self {
            authority,
            host_identity,
            host_cert,
            trust_store,
            router,
            selector: PathSelector::with_defaults(local_as),
            rx_policy: policy,
            link,
            peers: BTreeMap::new(),
            delivered_queue: VecDeque::new(),
            max_delivered_queue: 256,
            tx_nonce: 0,
            fixed_now_unix: None,
        })
    }

    /// Register a directly attached neighbor AS on `iface` reachable at L2 `peer_l2_node`.
    pub fn add_peer_link(&mut self, iface: InterfaceId, peer_as: AsId, peer_l2_node: NodeId) -> Result<(), L3Error> {
        if iface == InterfaceId::LOCAL || peer_as == AsId::UNSPECIFIED {
            return Err(L3Error::InvalidParameter("peer link requires non-local iface and valid AsId"));
        }
        self.peers.insert(iface, (peer_as, peer_l2_node));
        Ok(())
    }

    pub fn set_clock(&mut self, fixed_now_unix: Option<u64>) {
        self.fixed_now_unix = fixed_now_unix;
    }

    #[inline]
    pub fn now_unix(&self) -> u64 {
        self.fixed_now_unix.unwrap_or_else(current_unix_secs)
    }

    #[inline]
    pub fn authority(&self) -> &AsAuthority {
        &self.authority
    }

    #[inline]
    pub fn router(&self) -> &BorderRouter {
        &self.router
    }

    #[inline]
    pub fn selector(&self) -> &PathSelector {
        &self.selector
    }

    #[inline]
    pub fn link(&self) -> &L {
        &self.link
    }

    #[inline]
    pub fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }

    /// Originate a signed transit PCB on `egress_iface` toward the peered neighbor AS
    /// and transmit it over `LinkLayer`.
    pub fn send_beacon(&mut self, egress_iface: InterfaceId, lifetime_secs: u64) -> Result<PathBeacon, L3Error> {
        let (peer_as, peer_l2_node) = self
            .peers
            .get(&egress_iface)
            .copied()
            .ok_or(L3Error::NoPathAvailable)?;
        let now = self.now_unix();
        let expiry = now
            .checked_add(lifetime_secs)
            .ok_or(L3Error::InvalidParameter("beacon expiry overflow"))?;
        let pcb = PathBeacon::originate(
            &self.authority,
            egress_iface,
            peer_as,
            now,
            expiry,
            self.authority.authorized_prefixes().to_vec(),
        )?;
        let wire = pcb.encode()?;
        self.link
            .send_frame(egress_iface, peer_l2_node, &wire)
            .map_err(|e| L3Error::Carrier(e.to_string()))?;
        Ok(pcb)
    }

    /// Ingest a finalized `PathBeacon` directly (e.g. received back from peer AS).
    pub fn ingest_finalized_beacon(&mut self, pcb: &PathBeacon, rtt_us: u32) -> Result<crate::selector::PathId, L3Error> {
        let now = self.now_unix();
        self.selector.ingest_beacon(pcb, &self.trust_store, now, rtt_us)
    }

    /// Poll one incoming `LinkFrame` from `LinkLayer` and handle it:
    /// - `PacketType::Beacon`:
    ///   - If transit PCB targeting this AS: verify, finalize, and send the finalized
    ///     PCB back to the sender over `frame.iface` so the sender can route to us!
    ///   - If finalized PCB originating from this AS: verify & admit into `PathSelector`!
    /// - `PacketType::Data` / `PacketType::PathProbe`:
    ///   - Process through `BorderRouter` (stateless HF MAC verification).
    ///   - On `Forward`: emit onto signed `egress` `LinkLayer` neighbor.
    ///   - On `DeliverLocal`: verify end-to-end `SourceAuth` + `rx_policy` and enqueue!
    /// - Any malformed/tampered/untrusted frame: SILENTLY DROPPED (0 bytes emitted!).
    pub fn poll_once(&mut self) -> Result<bool, L3Error> {
        let Some(frame) = self
            .link
            .recv_frame()
            .map_err(|e| L3Error::Carrier(e.to_string()))?
        else {
            return Ok(false);
        };
        let now = self.now_unix();
        let bytes = &frame.payload;

        // Fail-closed L2->L3 peering binding: frame must arrive on a bound interface
        // from the authenticated L2 peer NodeId registered for that interface.
        let Some(&(peer_as, peer_l2_node)) = self.peers.get(&frame.iface) else {
            return Ok(true);
        };
        if !frame.src_node.ct_eq(&peer_l2_node) {
            return Ok(true);
        }

        // Sniff 6-byte prefix safely to distinguish Beacon vs Data/PathProbe
        if bytes.len() >= 6
            && bytes[0..4] == magic::MAGIC_L3
            && bytes[4] == magic::PROTOCOL_VERSION
            && bytes[5] == PacketType::Beacon as u8
        {
            let Ok(pcb) = PathBeacon::decode(bytes) else {
                // Silent drop (0 wire bytes)
                return Ok(true);
            };
            // Case 1: Finalized PCB originated by US returning with peer's terminal hop
            if pcb.origin_as == self.authority.as_id() {
                if pcb.hops.last().map(|h| h.as_id) == Some(peer_as) {
                    let _ = self.selector.ingest_beacon(&pcb, &self.trust_store, now, 1_000);
                }
                return Ok(true);
            }
            // Case 2: Incoming transit PCB from peered neighbor targeting US ->
            // verify cryptographically, finalize, and return to peer
            if pcb.hops.last().map(|h| h.as_id) != Some(peer_as) {
                return Ok(true);
            }
            if let Ok(finalized) = pcb.finalize(
                &self.authority,
                &self.trust_store,
                frame.iface,
                now,
                pcb.expiry,
            ) {
                if let Ok(wire) = finalized.encode() {
                    let _ = self.link.send_frame(frame.iface, frame.src_node, &wire);
                }
            }
            return Ok(true);
        }

        // Data-plane packet -> stateless BorderRouter (silent drop on any failure!)
        match self.router.process_wire(frame.iface, bytes, now) {
            Ok(ForwardAction::Forward {
                egress, wire_bytes, ..
            }) => {
                if let Some(&(_next_as, next_l2)) = self.peers.get(&egress) {
                    self.link
                        .send_frame(egress, next_l2, &wire_bytes)
                        .map_err(|e| L3Error::Carrier(e.to_string()))?;
                }
            }
            Ok(ForwardAction::DeliverLocal { packet }) => {
                if self.verify_local_delivery(&packet, now).is_ok()
                    && self.delivered_queue.len() < self.max_delivered_queue
                {
                    self.delivered_queue.push_back(PathPacket {
                        src_as: packet.src_as,
                        src_node: packet.src_node,
                        dst_as: packet.dst_as,
                        dst_node: packet.dst_node,
                        payload: packet.payload,
                    });
                }
            }
            Err(_) => {
                // SEC-L3-06: Silent drop, 0 bytes emitted onto wire!
            }
        }
        Ok(true)
    }

    fn verify_local_delivery(&self, pkt: &L3Packet, now: u64) -> Result<(), L3Error> {
        if pkt.ptype != PacketType::Data {
            return Err(L3Error::MalformedPacket);
        }
        if pkt.dst_as != self.authority.as_id() || !pkt.dst_node.ct_eq(&self.host_identity.node_id())
        {
            return Err(L3Error::PolicyDenied);
        }
        if pkt.hops.len() > self.rx_policy.max_hops as usize {
            return Err(L3Error::PolicyDenied);
        }
        for hf in &pkt.hops {
            let anchor = self.trust_store.get(hf.as_id).ok_or(L3Error::UntrustedAs)?;
            if hf.jurisdiction != anchor.jurisdiction {
                return Err(L3Error::PolicyDenied);
            }
            if !self.rx_policy.permits_jurisdiction(anchor.jurisdiction) {
                return Err(L3Error::PolicyDenied);
            }
            if now < pkt.path_timestamp || now > hf.expiry {
                return Err(L3Error::Expired);
            }
        }
        pkt.verify_source_auth(Some(&self.trust_store), true, now)
    }
}

impl<L: LinkLayer> PathNetworkLayer for CrossHostAsNode<L> {
    type Error = L3Error;

    fn local_as(&self) -> AsId {
        self.authority.as_id()
    }

    fn local_node_id(&self) -> NodeId {
        self.host_identity.node_id()
    }

    fn send_packet(
        &mut self,
        dst_as: AsId,
        dst_node: NodeId,
        policy: &PathPolicy,
        payload: &[u8],
    ) -> Result<(), Self::Error> {
        let now = self.now_unix();
        let chosen = self.selector.select_path(dst_as, policy, now)?;
        let hops = chosen.verified.hops.clone();
        let path_nonce = chosen.verified.path_nonce;
        let path_timestamp = chosen.verified.path_timestamp;

        let nonce = self.tx_nonce;
        self.tx_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or(L3Error::InvalidParameter("tx_nonce exhausted"))?;

        let pkt = L3Packet::build_signed(
            PacketType::Data,
            &self.host_identity,
            self.authority.as_id(),
            dst_as,
            dst_node,
            path_nonce,
            path_timestamp,
            hops,
            Some(self.host_cert),
            nonce,
            payload.to_vec(),
        )?;

        // Pass through our own local BorderRouter on LOCAL ingress so Hop 0 MAC,
        // source auth, geofence, and curr_hf increment are strictly enforced!
        match self.router.forward_packet(InterfaceId::LOCAL, pkt, now)? {
            ForwardAction::Forward {
                egress, wire_bytes, ..
            } => {
                let (_peer_as, peer_l2) = self
                    .peers
                    .get(&egress)
                    .copied()
                    .ok_or(L3Error::NoPathAvailable)?;
                self.link
                    .send_frame(egress, peer_l2, &wire_bytes)
                    .map_err(|e| L3Error::Carrier(e.to_string()))
            }
            ForwardAction::DeliverLocal { packet } => {
                self.verify_local_delivery(&packet, now)?;
                if self.delivered_queue.len() >= self.max_delivered_queue {
                    return Err(L3Error::CacheFull);
                }
                self.delivered_queue.push_back(PathPacket {
                    src_as: packet.src_as,
                    src_node: packet.src_node,
                    dst_as: packet.dst_as,
                    dst_node: packet.dst_node,
                    payload: packet.payload,
                });
                Ok(())
            }
        }
    }

    fn recv_packet(&mut self) -> Result<Option<PathPacket>, Self::Error> {
        // Drain pending frames from underlying LinkLayer until a local packet arrives
        // or the link queue is empty (bounded per call to prevent livelock).
        for _ in 0..64 {
            if let Some(pkt) = self.delivered_queue.pop_front() {
                return Ok(Some(pkt));
            }
            if !self.poll_once()? {
                break;
            }
        }
        Ok(self.delivered_queue.pop_front())
    }
}
