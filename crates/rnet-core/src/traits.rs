//! Clean, zero-circular-dependency cross-layer traits connecting all layers of
//! RedeemedNet inside `rnet-stack`:
//!
//! `UnderlayCarrier -> LinkLayer (rnet-l2) -> PathNetworkLayer (rnet-l3) ->
//!  SessionTransport (newnet) -> NameResolver (rnet-name) -> AppService (rnet-app)`

use core::fmt;

use crate::types::{AsId, Epoch, InterfaceId, JurisdictionTag, LinkId, NodeId};

// =========================================================================
// 0. Physical / Underlay Carrier (UDP socket, in-memory link, TAP/raw L2)
// =========================================================================

/// Raw underlay packet delivered from a physical or virtual carrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnderlayPacket {
    /// Transport-specific peer locator (e.g., `"198.51.100.10:19001"` or `"mem://node-b"`).
    pub peer_locator: String,
    pub payload: Vec<u8>,
}

/// Underlay carrier interface allowing `rnet-l2` to run identically over
/// in-memory test links, live cross-host UDP sockets, or raw NIC/TAP devices.
pub trait UnderlayCarrier {
    type Error: fmt::Debug + fmt::Display;

    fn local_locator(&self) -> String;
    fn send_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), Self::Error>;
    fn try_recv_raw(&self) -> Result<Option<UnderlayPacket>, Self::Error>;
}

// =========================================================================
// 1. L2 Link Fabric (replaces Ethernet / ARP / STP — `rnet-l2`)
// =========================================================================

/// Authenticated L2 frame delivered upward to L3 (`rnet-l3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkFrame {
    pub link_id: LinkId,
    pub iface: InterfaceId,
    pub src_node: NodeId,
    pub dst_node: NodeId,
    pub payload: Vec<u8>,
}

/// Cryptographically authenticated, loop-free L2 link fabric interface.
pub trait LinkLayer {
    type Error: fmt::Debug + fmt::Display;

    fn local_node_id(&self) -> NodeId;
    fn send_frame(
        &mut self,
        iface: InterfaceId,
        dst: NodeId,
        payload: &[u8],
    ) -> Result<(), Self::Error>;
    fn recv_frame(&mut self) -> Result<Option<LinkFrame>, Self::Error>;
    fn active_neighbors(&self) -> Vec<(InterfaceId, NodeId, LinkId)>;
}

// =========================================================================
// 2. L3 Path-Aware Network Layer (replaces IP / BGP / NAT — `rnet-l3`)
// =========================================================================

/// Endpoint-enforced sovereignty, geofence, and hop-count path selection policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathPolicy {
    /// If non-empty, every traversed AS jurisdiction MUST appear in this allowlist.
    pub allowed_jurisdictions: Vec<JurisdictionTag>,
    /// Any path traversing an AS in this denylist is rejected fail-closed.
    pub denied_jurisdictions: Vec<JurisdictionTag>,
    /// Hard cap on path hop count.
    pub max_hops: u8,
}

impl Default for PathPolicy {
    fn default() -> Self {
        Self {
            allowed_jurisdictions: Vec::new(),
            denied_jurisdictions: Vec::new(),
            max_hops: 16,
        }
    }
}

impl PathPolicy {
    /// Returns `true` if `jur` satisfies both allowlist and denylist rules.
    pub fn permits_jurisdiction(&self, jur: JurisdictionTag) -> bool {
        if self.denied_jurisdictions.contains(&jur) {
            return false;
        }
        if !self.allowed_jurisdictions.is_empty() && !self.allowed_jurisdictions.contains(&jur) {
            return false;
        }
        true
    }
}

/// Authenticated L3 path-routed packet delivered upward to L4 (`newnet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathPacket {
    pub src_as: AsId,
    pub src_node: NodeId,
    pub dst_as: AsId,
    pub dst_node: NodeId,
    pub payload: Vec<u8>,
}

/// Path-aware SCION-style L3 network layer interface.
pub trait PathNetworkLayer {
    type Error: fmt::Debug + fmt::Display;

    fn local_as(&self) -> AsId;
    fn local_node_id(&self) -> NodeId;
    fn send_packet(
        &mut self,
        dst_as: AsId,
        dst_node: NodeId,
        policy: &PathPolicy,
        payload: &[u8],
    ) -> Result<(), Self::Error>;
    fn recv_packet(&mut self) -> Result<Option<PathPacket>, Self::Error>;
}

// =========================================================================
// 3. L4/L5 Authenticated Session Transport (`newnet`)
// =========================================================================

/// Stream/datagram unit exchanged over an authenticated L4/L5 session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionDatagram {
    pub peer_node: NodeId,
    pub stream_id: u64,
    pub payload: Vec<u8>,
}

/// Mutually authenticated, congestion-controlled session transport (`newnet`).
pub trait SessionTransport {
    type Error: fmt::Debug + fmt::Display;

    fn local_node_id(&self) -> NodeId;
    fn send_session_data(
        &mut self,
        peer_node: NodeId,
        stream_id: u64,
        data: &[u8],
    ) -> Result<(), Self::Error>;
    fn recv_session_data(&mut self) -> Result<Option<SessionDatagram>, Self::Error>;
}

// =========================================================================
// 4. L5.5 Blinded Naming & Identity Resolution (replaces DNS / WebPKI)
// =========================================================================

/// Cryptographically verified naming record returned by `rnet-name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRecord {
    pub name: String,
    pub target_node: NodeId,
    pub target_as: AsId,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub locator_hint: Option<String>,
    pub valid_until_unix: u64,
    pub epoch: Epoch,
}

/// Blinded DHT + Sparse Merkle Tree naming resolver interface.
pub trait NameResolver {
    type Error: fmt::Debug + fmt::Display;

    fn resolve(&mut self, name: &str, now_unix: u64) -> Result<ResolvedRecord, Self::Error>;
}

// =========================================================================
// 5. L7 Capability-Based Application Layer (replaces HTTP / Cookies)
// =========================================================================

/// Capability-authorized L7 request delivered to an `AppService`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRequest {
    pub caller: NodeId,
    pub resource: String,
    pub method: String,
    pub capability_bytes: Vec<u8>,
    pub body: Vec<u8>,
}

/// Integrity-anchored L7 response (optionally carrying a BLAKE3 Merkle root).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppResponse {
    pub status: u16,
    pub content_root_hash: Option<[u8; 32]>,
    pub body: Vec<u8>,
}

/// Capability-based L7 object / RPC application service interface (`rnet-app`).
pub trait AppService {
    type Error: fmt::Debug + fmt::Display;

    fn handle_request(&mut self, req: AppRequest) -> Result<AppResponse, Self::Error>;
}
