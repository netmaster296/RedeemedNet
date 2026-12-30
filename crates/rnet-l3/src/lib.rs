//! RedeemedNet Layer 3 (`rnet-l3`) — SCION-inspired cryptographic path-aware
//! network layer replacing IPv4/IPv6, BGP-4, OSPF, and NAT (`MAGIC_L3` = `b"RNL3"`).
//!
//! Enforces `#![forbid(unsafe_code)]` unconditionally and satisfies all security
//! gates `SEC-ALL-01..04` and `SEC-L3-01..06`:
//! - **Control Plane (`beacon`, `trust`):** Chained per-AS Ed25519 Path Construction
//!   Beacons (PCBs) with prefix authorization, jurisdiction binding, cycle rejection,
//!   and strict temporal expiry.
//! - **Data Plane (`hop`, `packet`, `router`):** Packet-carried Hop Field chains
//!   authenticated via `rnet_asm::wc_mac_m127` with fresh per-hop HMAC-SHA256 OTP
//!   pads (`SEC-CORE-01`) verified in constant time (`rnet_asm::ct_eq_16`) by a
//!   zero-FIB stateless `BorderRouter` (silent drop, zero amplification).
//! - **Source Authentication (`packet`, `trust`):** Cryptographic binding of
//!   `(src_as, src_node)` via `NodeId == H(Ed25519_pk)`, full-header/path/payload
//!   Ed25519 signature, ingress AS verification, and AS-signed `AsHostCert`.
//! - **Path Selection & Failover (`selector`):** Bounded beacon/path caches,
//!   `PathPolicy` geofencing (`JurisdictionTag`), and AS-disjoint multipath failover.
//! - **Border Interop (`translator`):** AVX2-accelerated `LegacyBorderTranslator`
//!   backed by `rnet_asm::lpm_match_batch_32`.
//! - **Endpoints & Lab (`endpoint`, `lab`):** `L3Endpoint` and `CrossHostAsNode`
//!   implementing `rnet_core::traits::PathNetworkLayer` over any `LinkLayer`, plus
//!   `InterDomainLab` multi-AS topology simulator.

#![forbid(unsafe_code)]

pub mod beacon;
pub mod endpoint;
pub mod error;
pub mod hop;
pub mod lab;
pub mod packet;
pub mod router;
pub mod selector;
pub mod translator;
pub mod trust;

pub use beacon::{
    pcb_chain_hash, pcb_genesis_hash, PathBeacon, PcbHop, VerifiedPath, DOMAIN_PCB_PREV_HASH,
    DOMAIN_PCB_SIG, MAX_BEACON_LIFETIME_SECS, MAX_PCB_PREFIXES, MAX_PCB_WIRE_LEN,
    PCB_HOP_WIRE_LEN,
};
pub use endpoint::{
    current_unix_secs, CrossHostAsNode, L3Carrier, L3Endpoint, LinkLayerCarrier, MemoryCarrier,
};
pub use error::{DropReason, L3Error};
pub use hop::{
    initial_hf_chain_seed, validate_hop_chain_acyclic, HopField, PathDirection, DOMAIN_HF_SEED,
    HOP_FIELD_WIRE_LEN, MAX_HOPS,
};
pub use lab::{DeliveryTrace, InterDomainLab, LabAs, LinkPeer, MAX_SIM_STEPS};
pub use packet::{
    L3Packet, PacketType, SourceAuth, ALLOWED_FLAGS, DOMAIN_SRC_AUTH_SIG, FLAG_AS_HOST_CERT,
    FLAG_SRC_AUTH, L3_FIXED_HEADER_LEN, L3_PATH_META_LEN, MAX_PACKET_WIRE_LEN, MAX_PAYLOAD_LEN,
    SOURCE_AUTH_WIRE_LEN,
};
pub use router::{BorderRouter, ForwardAction, RouterStats};
pub use selector::{CachedPath, PathId, PathSelector, PathSelectorConfig};
pub use translator::{BorderMapping, LegacyBorderTranslator, DEFAULT_MAX_TRANSLATION_ROUTES};
pub use trust::{
    AsAuthority, AsHostCert, AsSecretKey, AsTrustAnchor, AsTrustStore, LegacyPrefix,
    AS_HOST_CERT_WIRE_LEN, DOMAIN_HF_KEY_R, DOMAIN_HF_MAC_MSG, DOMAIN_HF_MAC_PAD,
    DOMAIN_HF_PAD_KEY, DOMAIN_HOST_CERT, LPM_FAMILY_IPV4, LPM_FAMILY_IPV6,
};

pub use rnet_core::magic::MAGIC_L3;
