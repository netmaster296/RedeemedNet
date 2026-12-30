//! RedeemedNet Layer 2 (`rnet-l2`) — Replaces Ethernet, ARP/NDP, STP, 802.1Q, and MACsec.
//!
//! Enforces `#![forbid(unsafe_code)]` unconditionally and satisfies all security
//! gates `SEC-L2-01..06` and `SEC-ALL-01..04`:
//! - **Identity-bound links (`SEC-L2-01`):** Mutually authenticated Quad-DH X25519 + Ed25519
//!   handshake proving `NodeId == H(Ed25519_pk)` (eliminates ARP/NDP spoofing).
//! - **Bounded tables (`SEC-L2-02`):** Hard caps (`MAX_NEIGHBORS`, `MAX_PENDING`) with
//!   stateless cookies before any allocation; authenticated peers are never evicted by floods.
//! - **Anti-amplification & broadcast-free (`SEC-L2-03`):** Probes `< MIN_INIT_PROBE_LEN` (148B)
//!   silently dropped; 42B `CookieReply` (`0.28x <= 0.33x`); zero L2 broadcast forwarding.
//! - **Replay, reflection & reordering immunity (`SEC-L2-04`):** Per-link `ForwardSecretRatchet`
//!   with directional keys (`tx != rx`), monotonic 64-bit sequence numbers, 1000-pkt epoch
//!   ratchet, and post-AEAD `ReplayWindow256`.
//! - **Loop-free multipath switching (`SEC-L2-05`):** Authenticated bidirectional-edge LSDB +
//!   Dijkstra shortest-path ECMP DAG forwarding + strict `hop_limit` decrement (hard drop at 0).
//! - **MITM & tamper immunity (`SEC-L2-06`):** Transcript-bound mutual signatures + full 26B
//!   `RNL2` header bound as ChaCha20-Poly1305 AAD; zero plaintext fallback.

#![forbid(unsafe_code)]

pub mod error;
pub mod fabric;
pub mod handshake;
pub mod node;
pub mod underlay;
pub mod wire;

pub use error::{DropReason, L2Error, LinkStats, PacketOutcome};
pub use fabric::SwitchFabric;
pub use node::{L2Config, L2Node, RouteEntry, MAX_FABRIC_NODES, MAX_NEIGHBORS, MAX_PENDING};
pub use rnet_core::magic::MAGIC_L2;
pub use underlay::{
    InMemoryBus, InMemoryUnderlay, UdpUnderlay, UnderlayError, WireEvent, IN_MEMORY_QUEUE_CAP,
};
pub use wire::{
    DataPlaintext, FrameType, L2Header, LsaNeighbor, SignedLsa, COOKIE_REPLY_WIRE_LEN,
    DEFAULT_HOP_LIMIT, FLAG_NONE, FLAG_SWITCHED, L2_HEADER_LEN, MAX_L2_HOPS, MAX_L2_PAYLOAD_LEN,
    MAX_L2_WIRE_FRAME_LEN,
};
