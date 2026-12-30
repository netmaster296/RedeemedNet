//! Multi-switch broadcast-free, loop-free shortest-path ECMP L2 fabric (`SwitchFabric`).
//!
//! Replaces Spanning Tree Protocol (STP) by keeping ALL redundant links active
//! simultaneously using authenticated bidirectional Link-State Advertisements (LSAs),
//! Dijkstra equal-cost multipath DAG forwarding, and automatic link failover.

use std::collections::BTreeMap;

use rnet_core::identity::RnetIdentity;
use rnet_core::traits::LinkLayer;
use rnet_core::types::{InterfaceId, NodeId};

use crate::error::L2Error;
use crate::node::{L2Config, L2Node};
use crate::underlay::{InMemoryBus, InMemoryUnderlay};

/// Orchestrates a multi-switch L2 topology over `InMemoryBus` for testing
/// cyclic topologies, ECMP multipath load balancing, link failover, and
/// adversarial security properties.
pub struct SwitchFabric {
    bus: InMemoryBus,
    switches: BTreeMap<NodeId, L2Node<InMemoryUnderlay>>,
}

impl Default for SwitchFabric {
    fn default() -> Self {
        Self::new()
    }
}

impl SwitchFabric {
    pub fn new() -> Self {
        Self {
            bus: InMemoryBus::new(),
            switches: BTreeMap::new(),
        }
    }

    /// Borrow the underlying shared virtual wire bus (for link cuts, capture, or MITM tests).
    pub fn bus(&self) -> &InMemoryBus {
        &self.bus
    }

    /// Add a switch node to the fabric with its own virtual underlay port.
    pub fn add_switch(
        &mut self,
        locator: impl Into<String>,
        identity: RnetIdentity,
        config: L2Config,
    ) -> Result<NodeId, L2Error> {
        let node_id = identity.node_id();
        let underlay = self.bus.register(locator);
        let node = L2Node::new(identity, underlay, config)?;
        self.switches.insert(node_id, node);
        Ok(node_id)
    }

    /// Borrow a switch node by `NodeId`.
    pub fn switch(&self, id: &NodeId) -> Option<&L2Node<InMemoryUnderlay>> {
        self.switches.get(id)
    }

    /// Mutably borrow a switch node by `NodeId`.
    pub fn switch_mut(&mut self, id: &NodeId) -> Option<&mut L2Node<InMemoryUnderlay>> {
        self.switches.get_mut(id)
    }

    /// Establish a mutually authenticated L2 link (full stateless cookie + Quad-DH +
    /// Ed25519 handshake) between two switches in the fabric with symmetric `metric >= 1`.
    pub fn connect_switches(
        &mut self,
        a: NodeId,
        b: NodeId,
        metric: u16,
    ) -> Result<(), L2Error> {
        if a == b || metric == 0 {
            return Err(L2Error::InvalidConfig("distinct switches and metric >= 1 required"));
        }
        let loc_a = self
            .switches
            .get(&a)
            .ok_or(L2Error::NoRoute)?
            .local_locator();
        let loc_b = self
            .switches
            .get(&b)
            .ok_or(L2Error::NoRoute)?
            .local_locator();

        // Pre-bind responder metric for symmetric link weighting.
        {
            let sw_b = self.switches.get_mut(&b).ok_or(L2Error::NoRoute)?;
            let iface_b = next_unused_iface(sw_b);
            sw_b.bind_port(iface_b, loc_a.clone(), metric)?;
        }

        // Initiator `a` starts the 5-message handshake pinned to `b`'s NodeId.
        {
            let sw_a = self.switches.get_mut(&a).ok_or(L2Error::NoRoute)?;
            sw_a.initiate_link(InterfaceId::LOCAL, loc_b, Some(b), metric)?;
        }

        // Drive handshake flights between `a` and `b` (5 flights => <= 6 rounds).
        for _ in 0..8 {
            if let Some(sw_b) = self.switches.get_mut(&b) {
                let _ = sw_b.poll_underlay(16)?;
            }
            if let Some(sw_a) = self.switches.get_mut(&a) {
                let _ = sw_a.poll_underlay(16)?;
            }
            let a_up = self.switches.get(&a).is_some_and(|s| s.has_neighbor(&b));
            let b_up = self.switches.get(&b).is_some_and(|s| s.has_neighbor(&a));
            if a_up && b_up {
                return Ok(());
            }
        }
        Err(L2Error::CryptoError)
    }

    /// Cut the physical link between `a` and `b`, tear down both authenticated neighbor
    /// sessions, and converge the surviving fabric routes automatically.
    pub fn fail_link(&mut self, a: NodeId, b: NodeId) -> Result<usize, L2Error> {
        let loc_a = self
            .switches
            .get(&a)
            .ok_or(L2Error::NoRoute)?
            .local_locator();
        let loc_b = self
            .switches
            .get(&b)
            .ok_or(L2Error::NoRoute)?
            .local_locator();
        self.bus.set_link_down(&loc_a, &loc_b);
        if let Some(sw_a) = self.switches.get_mut(&a) {
            sw_a.disconnect_neighbor(&b);
        }
        if let Some(sw_b) = self.switches.get_mut(&b) {
            sw_b.disconnect_neighbor(&a);
        }
        self.drain_until_idle(64)
    }

    /// Broadcast signed LSAs from all switches and step until every switch has
    /// converged on the verified symmetric shortest-path ECMP topology.
    pub fn converge_topology(&mut self, max_rounds: usize) -> Result<usize, L2Error> {
        let ids: Vec<NodeId> = self.switches.keys().copied().collect();
        for id in ids {
            if let Some(sw) = self.switches.get_mut(&id) {
                let _ = sw.broadcast_local_lsa();
            }
        }
        self.drain_until_idle(max_rounds)
    }

    /// Execute one poll step across every switch in the fabric; returns total packets processed.
    pub fn step_all(&mut self) -> Result<usize, L2Error> {
        let ids: Vec<NodeId> = self.switches.keys().copied().collect();
        let mut total = 0usize;
        for id in ids {
            if let Some(sw) = self.switches.get_mut(&id) {
                total = total.saturating_add(sw.poll_underlay(64)?);
            }
        }
        Ok(total)
    }

    /// Repeatedly run `step_all` until no switch processes any packet, capped at `max_rounds`.
    /// Returns the number of rounds executed.
    pub fn drain_until_idle(&mut self, max_rounds: usize) -> Result<usize, L2Error> {
        let mut rounds = 0usize;
        while rounds < max_rounds {
            let processed = self.step_all()?;
            if processed == 0 {
                break;
            }
            rounds += 1;
        }
        Ok(rounds)
    }
}

fn next_unused_iface(node: &L2Node<InMemoryUnderlay>) -> InterfaceId {
    let used: Vec<InterfaceId> = node
        .active_neighbors()
        .into_iter()
        .map(|(iface, _, _)| iface)
        .collect();
    for id in 1..=u16::MAX {
        let cand = InterfaceId(id);
        if !used.contains(&cand) {
            return cand;
        }
    }
    InterfaceId(u16::MAX)
}
