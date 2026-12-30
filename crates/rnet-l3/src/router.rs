//! Stateless line-rate `BorderRouter` (`SEC-L3-02`, `SEC-L3-03`, `SEC-L3-04`,
//! `SEC-L3-05`, `SEC-L3-06`).
//!
//! Zero BGP FIB! Verifies ONLY its own Hop Field MAC in constant time
//! (`rnet_asm::ct_eq_16` over `rnet_asm::wc_mac_m127`), validates ingress interface,
//! temporal expiry, acyclic hop list, monotonic `curr_hf` progress, data-plane
//! `JurisdictionTag` policy, and (at AS ingress) source authentication.
//!
//! SECURITY (`SEC-L3-06` / `SEC-ALL-03`): Invalid packets are SILENTLY DROPPED
//! with ZERO bytes emitted back onto the wire (0.0x amplification, zero oracle).

use std::collections::BTreeSet;

use rnet_core::traits::PathPolicy;
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag, NodeId};

use crate::beacon::MAX_BEACON_LIFETIME_SECS;
use crate::error::{DropReason, L3Error};
use crate::hop::{initial_hf_chain_seed, validate_hop_chain_acyclic, MAX_HOPS};
use crate::packet::L3Packet;
use crate::trust::{AsSecretKey, AsTrustStore};

/// Forwarding decision produced by `BorderRouter` for an authenticated packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardAction {
    /// Emit `wire_bytes` (with `curr_hf` incremented by 1) onto the signed `egress` interface.
    Forward {
        egress: InterfaceId,
        packet: L3Packet,
        wire_bytes: Vec<u8>,
    },
    /// Packet reached its destination AS (`egress == InterfaceId::LOCAL`); deliver to local host.
    DeliverLocal { packet: L3Packet },
}

/// Local diagnostic counters for a `BorderRouter` (never exposed to untrusted wire peers).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouterStats {
    pub forwarded: u64,
    pub delivered_local: u64,
    pub dropped: u64,
}

/// Stateless line-rate SCION-style L3 border router (zero BGP FIB).
#[derive(Debug)]
pub struct BorderRouter {
    local_as: AsId,
    jurisdiction: JurisdictionTag,
    hf_secret: AsSecretKey,
    policy: PathPolicy,
    trust_store: Option<AsTrustStore>,
    require_as_host_cert: bool,
    allowed_local_nodes: Option<BTreeSet<NodeId>>,
    stats: RouterStats,
}

impl BorderRouter {
    /// Construct a hardened stateless `BorderRouter` for `local_as`.
    ///
    /// Hardened defaults (`SEC-ALL-03`):
    /// - Enforces `require_as_host_cert = true` at AS ingress (`curr_hf == 0`).
    /// - Enforces `policy` (jurisdiction geofencing + `max_hops`) on the data plane.
    /// - Silently drops all invalid packets (zero wire response bytes).
    pub fn new(
        local_as: AsId,
        jurisdiction: JurisdictionTag,
        hf_secret: AsSecretKey,
        policy: PathPolicy,
        trust_store: Option<AsTrustStore>,
    ) -> Self {
        Self {
            local_as,
            jurisdiction,
            hf_secret,
            policy,
            trust_store,
            require_as_host_cert: true,
            allowed_local_nodes: None,
            stats: RouterStats::default(),
        }
    }

    /// Restrict local ingress (`curr_hf == 0`) to an explicit allowlist of local `NodeId`s.
    pub fn with_allowed_local_nodes(mut self, nodes: BTreeSet<NodeId>) -> Self {
        self.allowed_local_nodes = Some(nodes);
        self
    }

    /// Configure whether AS-issued `AsHostCert` is mandatory at local ingress
    /// (defaults to `true`).
    pub fn with_require_as_host_cert(mut self, require: bool) -> Self {
        self.require_as_host_cert = require;
        self
    }

    /// Update the data-plane `PathPolicy` enforced by this router.
    pub fn set_policy(&mut self, policy: PathPolicy) {
        self.policy = policy;
    }

    /// Update or install the `AsTrustStore` used for ingress `AsHostCert` verification.
    pub fn set_trust_store(&mut self, trust: AsTrustStore) {
        self.trust_store = Some(trust);
    }

    #[inline]
    pub const fn local_as(&self) -> AsId {
        self.local_as
    }

    #[inline]
    pub const fn jurisdiction(&self) -> JurisdictionTag {
        self.jurisdiction
    }

    #[inline]
    pub const fn stats(&self) -> &RouterStats {
        &self.stats
    }

    fn drop_with(&mut self, reason: DropReason) -> L3Error {
        self.stats.dropped = self.stats.dropped.saturating_add(1);
        L3Error::Dropped(reason)
    }

    /// Parse untrusted wire bytes arriving on `ingress_iface` and execute stateless
    /// forwarding verification.
    ///
    /// Returns `Ok(ForwardAction)` on success, or `Err(L3Error::Dropped(_))` on any
    /// violation (strict silent drop: 0 wire bytes emitted back to sender).
    pub fn process_wire(
        &mut self,
        ingress_iface: InterfaceId,
        wire_bytes: &[u8],
        now_unix: u64,
    ) -> Result<ForwardAction, L3Error> {
        let pkt = match L3Packet::decode(wire_bytes) {
            Ok(p) => p,
            Err(_) => return Err(self.drop_with(DropReason::MalformedHeader)),
        };
        self.forward_packet(ingress_iface, pkt, now_unix)
    }

    /// Execute stateless line-rate verification & forwarding on a decoded `L3Packet`.
    pub fn forward_packet(
        &mut self,
        ingress_iface: InterfaceId,
        mut pkt: L3Packet,
        now_unix: u64,
    ) -> Result<ForwardAction, L3Error> {
        let hop_count = pkt.hops.len();
        if hop_count == 0 || hop_count > MAX_HOPS {
            return Err(self.drop_with(DropReason::MalformedHeader));
        }
        if (pkt.curr_hf as usize) >= hop_count {
            return Err(self.drop_with(DropReason::InvalidHopIndex));
        }
        if hop_count > self.policy.max_hops as usize {
            return Err(self.drop_with(DropReason::GeofenceDenied));
        }

        // Reject cyclic AS hop lists or self-loop interfaces deterministically (`SEC-L3-04`)
        if validate_hop_chain_acyclic(&pkt.hops).is_err() {
            return Err(self.drop_with(DropReason::CyclicPath));
        }

        // Path endpoints must match packet src_as / dst_as
        if pkt.hops[0].as_id != pkt.src_as || pkt.hops[hop_count - 1].as_id != pkt.dst_as {
            return Err(self.drop_with(DropReason::DestinationMismatch));
        }

        let idx = pkt.curr_hf as usize;
        let hf = pkt.hops[idx];

        // Hop Field must belong to this AS
        if hf.as_id != self.local_as {
            return Err(self.drop_with(DropReason::WrongAs));
        }

        // Strict ingress interface check (blocks backward curr_hf reset & link spoofing)
        if hf.ingress != ingress_iface {
            return Err(self.drop_with(DropReason::WrongIngressInterface));
        }

        // Temporal validity check
        if hf.expiry < pkt.path_timestamp
            || hf.expiry.saturating_sub(pkt.path_timestamp) > MAX_BEACON_LIFETIME_SECS
            || now_unix < pkt.path_timestamp
            || now_unix > hf.expiry
        {
            return Err(self.drop_with(DropReason::Expired));
        }

        // Data-plane jurisdiction verification (`SEC-L3-05`):
        // 1. Current hop's tag MUST match this router's real jurisdiction.
        // 2. If a geofence policy is active without a trust store, fail closed.
        // 3. For EVERY hop along the packet's path, cross-check `h.jurisdiction`
        //    against `AsTrustStore[h.as_id]` (defeating colluding-AS jurisdiction
        //    spoofing) AND verify `self.policy.permits_jurisdiction(...)`.
        if hf.jurisdiction != self.jurisdiction {
            return Err(self.drop_with(DropReason::GeofenceDenied));
        }
        let has_geofence = !self.policy.allowed_jurisdictions.is_empty()
            || !self.policy.denied_jurisdictions.is_empty();
        if has_geofence && self.trust_store.is_none() {
            return Err(self.drop_with(DropReason::GeofenceDenied));
        }
        for h in &pkt.hops {
            if let Some(ref trust) = self.trust_store {
                let Some(anchor) = trust.get(h.as_id) else {
                    return Err(self.drop_with(DropReason::GeofenceDenied));
                };
                if h.jurisdiction != anchor.jurisdiction {
                    return Err(self.drop_with(DropReason::GeofenceDenied));
                }
                if !self.policy.permits_jurisdiction(anchor.jurisdiction) {
                    return Err(self.drop_with(DropReason::GeofenceDenied));
                }
            } else if !self.policy.permits_jurisdiction(h.jurisdiction) {
                return Err(self.drop_with(DropReason::GeofenceDenied));
            }
        }

        // Constant-time Hop Field MAC verification chained over prev_hf_mac (`SEC-L3-02`)
        let prev_mac = if idx == 0 {
            initial_hf_chain_seed(&pkt.path_nonce, pkt.path_timestamp)
        } else {
            pkt.hops[idx - 1].mac
        };
        if !self
            .hf_secret
            .verify_hf_mac(&prev_mac, &pkt.path_nonce, pkt.path_timestamp, &hf)
        {
            return Err(self.drop_with(DropReason::HopFieldMacFailed));
        }

        // Ingress AS source authentication check (`SEC-L3-03`):
        // Verify sender's cryptographic (src_as, src_node) identity before admitting
        // the packet into the inter-domain fabric.
        if idx == 0 {
            if ingress_iface != InterfaceId::LOCAL || pkt.src_as != self.local_as {
                return Err(self.drop_with(DropReason::SourceAuthFailed));
            }
            if let Some(ref allowed) = self.allowed_local_nodes {
                if !allowed.contains(&pkt.src_node) {
                    return Err(self.drop_with(DropReason::SourceAuthFailed));
                }
            }
            if pkt
                .verify_source_auth(self.trust_store.as_ref(), self.require_as_host_cert, now_unix)
                .is_err()
            {
                return Err(self.drop_with(DropReason::SourceAuthFailed));
            }
        }

        // Final hop vs transit hop dispatch
        if idx + 1 == hop_count {
            // Final hop MUST terminate locally (blocks last-hop truncation attacks!)
            if hf.egress != InterfaceId::LOCAL {
                return Err(self.drop_with(DropReason::TruncatedPath));
            }
            if pkt.dst_as != self.local_as {
                return Err(self.drop_with(DropReason::DestinationMismatch));
            }
            self.stats.delivered_local = self.stats.delivered_local.saturating_add(1);
            Ok(ForwardAction::DeliverLocal { packet: pkt })
        } else {
            // Transit hop MUST forward out a non-local interface
            if hf.egress == InterfaceId::LOCAL {
                return Err(self.drop_with(DropReason::TruncatedPath));
            }
            // Monotonic forward progress (`SEC-L3-04`)
            pkt.curr_hf = pkt
                .curr_hf
                .checked_add(1)
                .ok_or_else(|| self.drop_with(DropReason::InvalidHopIndex))?;
            let wire_bytes = pkt
                .encode()
                .map_err(|_| self.drop_with(DropReason::MalformedHeader))?;
            self.stats.forwarded = self.stats.forwarded.saturating_add(1);
            Ok(ForwardAction::Forward {
                egress: hf.egress,
                packet: pkt,
                wire_bytes,
            })
        }
    }
}
