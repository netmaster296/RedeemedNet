//! Multi-AS Network Simulator (`InterDomainLab`) for multi-jurisdiction path
//! construction, geofencing, multipath failover, and adversarial router testing.

use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

use rnet_core::traits::PathPolicy;
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag};

use crate::beacon::{PathBeacon, MAX_BEACON_LIFETIME_SECS};
use crate::error::L3Error;
use crate::hop::MAX_HOPS;
use crate::packet::L3Packet;
use crate::router::{BorderRouter, ForwardAction};
use crate::selector::{PathSelector, PathSelectorConfig};
use crate::trust::{AsAuthority, AsTrustStore, LegacyPrefix};

/// Hard simulator safety cap preventing infinite loops even under adversarial injection.
pub const MAX_SIM_STEPS: usize = MAX_HOPS + 2;

/// One physical bidirectional inter-AS link endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkPeer {
    pub remote_as: AsId,
    pub remote_iface: InterfaceId,
    pub latency_us: u32,
    pub up: bool,
}

/// Complete hop-by-hop trace of a packet delivered across `InterDomainLab`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryTrace {
    pub traversed_ases: Vec<(AsId, InterfaceId, InterfaceId, JurisdictionTag)>,
    pub total_latency_us: u32,
    pub delivered_packet: L3Packet,
}

/// Per-AS state inside `InterDomainLab`.
pub struct LabAs {
    pub authority: AsAuthority,
    pub router: BorderRouter,
    pub selector: PathSelector,
    pub links: BTreeMap<InterfaceId, LinkPeer>,
}

/// Multi-AS inter-domain network simulator executing real cryptographic PCB
/// flooding and stateless `BorderRouter` packet forwarding across N ASes.
pub struct InterDomainLab {
    ases: BTreeMap<AsId, LabAs>,
    trust_store: AsTrustStore,
    now_unix: u64,
}

impl InterDomainLab {
    pub fn new(now_unix: u64) -> Self {
        Self {
            ases: BTreeMap::new(),
            trust_store: AsTrustStore::new(),
            now_unix,
        }
    }

    #[inline]
    pub const fn now_unix(&self) -> u64 {
        self.now_unix
    }

    pub fn set_now_unix(&mut self, now_unix: u64) {
        self.now_unix = now_unix;
    }

    #[inline]
    pub fn trust_store(&self) -> &AsTrustStore {
        &self.trust_store
    }

    /// Add an AS to the simulator, registering its `AsTrustAnchor` in the
    /// shared `AsTrustStore` (set `trusted = false` for an untrusted rogue AS).
    pub fn add_as(
        &mut self,
        authority: AsAuthority,
        router_policy: PathPolicy,
        trusted: bool,
    ) -> Result<(), L3Error> {
        let as_id = authority.as_id();
        if trusted {
            self.trust_store.register(authority.trust_anchor())?;
            // Sync updated trust store to all existing routers
            for existing in self.ases.values_mut() {
                existing.router.set_trust_store(self.trust_store.clone());
            }
        }
        let router = BorderRouter::new(
            as_id,
            authority.jurisdiction(),
            authority.hf_secret().clone_secret(),
            router_policy,
            Some(self.trust_store.clone()),
        );
        let selector = PathSelector::new(as_id, PathSelectorConfig::default());
        self.ases.insert(
            as_id,
            LabAs {
                authority,
                router,
                selector,
                links: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Wire a bidirectional inter-AS physical link between `(as_a, if_a)` and `(as_b, if_b)`.
    pub fn connect_link(
        &mut self,
        as_a: AsId,
        if_a: InterfaceId,
        as_b: AsId,
        if_b: InterfaceId,
        latency_us: u32,
    ) -> Result<(), L3Error> {
        if as_a == as_b || if_a == InterfaceId::LOCAL || if_b == InterfaceId::LOCAL {
            return Err(L3Error::InvalidParameter("invalid inter-AS link"));
        }
        if !self.ases.contains_key(&as_a) || !self.ases.contains_key(&as_b) {
            return Err(L3Error::UntrustedAs);
        }
        self.ases
            .get_mut(&as_a)
            .ok_or(L3Error::UntrustedAs)?
            .links
            .insert(
                if_a,
                LinkPeer {
                    remote_as: as_b,
                    remote_iface: if_b,
                    latency_us,
                    up: true,
                },
            );
        self.ases
            .get_mut(&as_b)
            .ok_or(L3Error::UntrustedAs)?
            .links
            .insert(
                if_b,
                LinkPeer {
                    remote_as: as_a,
                    remote_iface: if_a,
                    latency_us,
                    up: true,
                },
            );
        Ok(())
    }

    /// Bring a physical inter-AS link up or down (for multipath failover testing).
    pub fn set_link_up(&mut self, as_a: AsId, if_a: InterfaceId, up: bool) -> Result<(), L3Error> {
        let peer = {
            let a = self.ases.get_mut(&as_a).ok_or(L3Error::UntrustedAs)?;
            let link = a.links.get_mut(&if_a).ok_or(L3Error::NoPathAvailable)?;
            link.up = up;
            *link
        };
        if let Some(b) = self.ases.get_mut(&peer.remote_as) {
            if let Some(rev) = b.links.get_mut(&peer.remote_iface) {
                rev.up = up;
            }
        }
        Ok(())
    }

    pub fn get_as(&self, as_id: AsId) -> Option<&LabAs> {
        self.ases.get(&as_id)
    }

    pub fn get_as_mut(&mut self, as_id: AsId) -> Option<&mut LabAs> {
        self.ases.get_mut(&as_id)
    }

    /// Flood cryptographically signed `PathBeacon`s across all active links
    /// from every trusted AS up to `max_hops`, verifying every hop and
    /// registering every finalized path into each origin AS's `PathSelector`.
    pub fn propagate_beacons(
        &mut self,
        max_hops: usize,
        beacon_lifetime_secs: u64,
    ) -> Result<usize, L3Error> {
        let capped_hops = max_hops.min(MAX_HOPS);
        let lifetime = beacon_lifetime_secs.min(MAX_BEACON_LIFETIME_SECS);
        let now = self.now_unix;
        let expiry = now
            .checked_add(lifetime)
            .ok_or(L3Error::InvalidParameter("beacon expiry overflow"))?;
        let trust = self.trust_store.clone();
        let all_as_ids: Vec<AsId> = self.ases.keys().copied().collect();

        let mut registered = 0usize;

        for origin_as in all_as_ids {
            if trust.get(origin_as).is_none() {
                continue;
            }

            // Register 1-hop intra-AS local path
            if let Some(origin) = self.ases.get(&origin_as) {
                let local_pcb = PathBeacon::originate_local(
                    &origin.authority,
                    now,
                    expiry,
                    origin.authority.authorized_prefixes().to_vec(),
                )?;
                let origin_mut = self.ases.get_mut(&origin_as).ok_or(L3Error::UntrustedAs)?;
                if origin_mut
                    .selector
                    .ingest_beacon(&local_pcb, &trust, now, 10)
                    .is_ok()
                {
                    registered += 1;
                }
            }

            if capped_hops < 2 {
                continue;
            }

            // BFS worklist: (transit_pcb, receiver_as, receiver_ingress_iface, cumulative_rtt_us)
            let mut queue: VecDeque<(PathBeacon, AsId, InterfaceId, u32)> = VecDeque::new();
            let initial_links: Vec<(InterfaceId, LinkPeer)> = self.ases[&origin_as]
                .links
                .iter()
                .filter(|(_, lp)| lp.up)
                .map(|(&if_id, &lp)| (if_id, lp))
                .collect();

            for (egress_if, lp) in initial_links {
                if trust.get(lp.remote_as).is_none() {
                    continue;
                }
                let origin = &self.ases[&origin_as];
                let pcb = PathBeacon::originate(
                    &origin.authority,
                    egress_if,
                    lp.remote_as,
                    now,
                    expiry,
                    origin.authority.authorized_prefixes().to_vec(),
                )?;
                queue.push_back((pcb, lp.remote_as, lp.remote_iface, lp.latency_us));
            }

            while let Some((transit_pcb, curr_as, ingress_if, rtt_us)) = queue.pop_front() {
                // 1. Finalize at curr_as and register into origin_as's PathSelector
                let finalized = {
                    let curr = &self.ases[&curr_as];
                    transit_pcb.finalize(&curr.authority, &trust, ingress_if, now, expiry)
                };
                if let Ok(fin_pcb) = finalized {
                    let origin_mut = self.ases.get_mut(&origin_as).ok_or(L3Error::UntrustedAs)?;
                    if origin_mut
                        .selector
                        .ingest_beacon(&fin_pcb, &trust, now, rtt_us)
                        .is_ok()
                    {
                        registered += 1;
                    }
                }

                // 2. If room for more hops, extend across all other up links (cycle-free)
                if transit_pcb.hops.len() + 1 < capped_hops {
                    let next_links: Vec<(InterfaceId, LinkPeer)> = self.ases[&curr_as]
                        .links
                        .iter()
                        .filter(|(&if_id, lp)| lp.up && if_id != ingress_if)
                        .map(|(&if_id, &lp)| (if_id, lp))
                        .collect();
                    for (egress_if, lp) in next_links {
                        if trust.get(lp.remote_as).is_none() {
                            continue;
                        }
                        if transit_pcb.hops.iter().any(|h| h.as_id == lp.remote_as) {
                            continue;
                        }
                        let extended = {
                            let curr = &self.ases[&curr_as];
                            transit_pcb.extend(
                                &curr.authority,
                                &trust,
                                ingress_if,
                                egress_if,
                                lp.remote_as,
                                now,
                                expiry,
                            )
                        };
                        if let Ok(ext_pcb) = extended {
                            queue.push_back((
                                ext_pcb,
                                lp.remote_as,
                                lp.remote_iface,
                                rtt_us.saturating_add(lp.latency_us),
                            ));
                        }
                    }
                }
            }
        }

        Ok(registered)
    }

    /// Forward an encoded wire `L3Packet` starting at `(origin_as, InterfaceId::LOCAL)`
    /// across the simulated multi-AS border router fabric, enforcing stateless HF MAC
    /// verification at every hop and returning the full `DeliveryTrace`.
    pub fn forward_wire(
        &mut self,
        origin_as: AsId,
        initial_ingress: InterfaceId,
        mut wire_bytes: Vec<u8>,
    ) -> Result<DeliveryTrace, L3Error> {
        let now = self.now_unix;
        let mut curr_as = origin_as;
        let mut curr_ingress = initial_ingress;
        let mut traversed = Vec::new();
        let mut total_latency_us = 0u32;

        for _step in 0..MAX_SIM_STEPS {
            let (action, jur) = {
                let node = self.ases.get_mut(&curr_as).ok_or(L3Error::UntrustedAs)?;
                let jur = node.router.jurisdiction();
                let act = node.router.process_wire(curr_ingress, &wire_bytes, now)?;
                (act, jur)
            };

            match action {
                ForwardAction::DeliverLocal { packet } => {
                    traversed.push((curr_as, curr_ingress, InterfaceId::LOCAL, jur));
                    return Ok(DeliveryTrace {
                        traversed_ases: traversed,
                        total_latency_us,
                        delivered_packet: packet,
                    });
                }
                ForwardAction::Forward {
                    egress,
                    wire_bytes: next_wire,
                    ..
                } => {
                    traversed.push((curr_as, curr_ingress, egress, jur));
                    let lp = self
                        .ases
                        .get(&curr_as)
                        .and_then(|a| a.links.get(&egress))
                        .copied()
                        .ok_or(L3Error::NoPathAvailable)?;
                    if !lp.up {
                        return Err(L3Error::NoPathAvailable);
                    }
                    total_latency_us = total_latency_us.saturating_add(lp.latency_us);
                    curr_as = lp.remote_as;
                    curr_ingress = lp.remote_iface;
                    wire_bytes = next_wire;
                }
            }
        }

        Err(L3Error::CyclicPath)
    }

    /// Build a standard 6-AS multi-jurisdiction topology with 3 AS-disjoint paths
    /// between `AS 100` (US) and `AS 400` (US):
    /// - `AS 100 (US) -> AS 500 (Jurisdiction 999, fast 2ms) -> AS 400 (US)` (tempting restricted path)
    /// - `AS 100 (US) -> AS 200 (CH, 10ms) -> AS 400 (US)` (primary compliant path)
    /// - `AS 100 (US) -> AS 300 (DE, 20ms) -> AS 400 (US)` (disjoint failover path)
    /// - Plus `AS 600 (GB)` attached to `AS 300` and `AS 400`.
    pub fn build_standard_6as_topology(now_unix: u64) -> Result<Self, L3Error> {
        let mut lab = Self::new(now_unix);

        let as100 = AsAuthority::generate(
            AsId(100),
            JurisdictionTag::US,
            vec![LegacyPrefix::v4(Ipv4Addr::new(10, 100, 0, 0), 16)?],
        )?;
        let as200 = AsAuthority::generate(
            AsId(200),
            JurisdictionTag::CH,
            vec![LegacyPrefix::v4(Ipv4Addr::new(10, 200, 0, 0), 16)?],
        )?;
        let as300 = AsAuthority::generate(
            AsId(300),
            JurisdictionTag::DE,
            vec![LegacyPrefix::v4(Ipv4Addr::new(10, 30, 0, 0), 16)?],
        )?;
        let as400 = AsAuthority::generate(
            AsId(400),
            JurisdictionTag::US,
            vec![LegacyPrefix::v4(Ipv4Addr::new(10, 40, 0, 0), 16)?],
        )?;
        let as500 = AsAuthority::generate(
            AsId(500),
            JurisdictionTag(999),
            vec![LegacyPrefix::v4(Ipv4Addr::new(10, 50, 0, 0), 16)?],
        )?;
        let as600 = AsAuthority::generate(
            AsId(600),
            JurisdictionTag::GB,
            vec![LegacyPrefix::v4(Ipv4Addr::new(10, 60, 0, 0), 16)?],
        )?;

        for auth in [as100, as200, as300, as400, as500, as600] {
            lab.add_as(auth, PathPolicy::default(), true)?;
        }

        // AS 100 <-> AS 200 (CH) <-> AS 400 (US): total 10_000 us
        lab.connect_link(AsId(100), InterfaceId(1), AsId(200), InterfaceId(1), 5_000)?;
        lab.connect_link(AsId(200), InterfaceId(2), AsId(400), InterfaceId(1), 5_000)?;

        // AS 100 <-> AS 300 (DE) <-> AS 400 (US): total 20_000 us
        lab.connect_link(AsId(100), InterfaceId(2), AsId(300), InterfaceId(1), 10_000)?;
        lab.connect_link(AsId(300), InterfaceId(2), AsId(400), InterfaceId(2), 10_000)?;

        // AS 100 <-> AS 500 (Jurisdiction 999) <-> AS 400 (US): fast 2_000 us!
        lab.connect_link(AsId(100), InterfaceId(3), AsId(500), InterfaceId(1), 1_000)?;
        lab.connect_link(AsId(500), InterfaceId(2), AsId(400), InterfaceId(3), 1_000)?;

        // AS 300 (DE) <-> AS 600 (GB) <-> AS 400 (US)
        lab.connect_link(AsId(300), InterfaceId(3), AsId(600), InterfaceId(1), 7_000)?;
        lab.connect_link(AsId(600), InterfaceId(2), AsId(400), InterfaceId(4), 6_000)?;

        lab.propagate_beacons(6, 3_600)?;
        Ok(lab)
    }
}
