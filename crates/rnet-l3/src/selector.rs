//! Geofenced, bounded-cache `PathSelector` with latency-ranked and AS-disjoint
//! multipath failover (`SEC-L3-05`, `SEC-L3-06`).

use std::collections::{BTreeMap, BTreeSet};

use rnet_core::traits::PathPolicy;
use rnet_core::types::AsId;

use crate::beacon::{PathBeacon, VerifiedPath};
use crate::error::L3Error;
use crate::trust::AsTrustStore;

/// Unique 32-byte identifier for a cached verified path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathId(pub [u8; 32]);

/// Hard capacity bounds for `PathSelector` preventing memory exhaustion under
/// beacon flooding (`SEC-L3-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathSelectorConfig {
    /// Maximum distinct destination ASes tracked in the cache.
    pub max_destinations: usize,
    /// Maximum cached paths retained per destination AS.
    pub max_paths_per_dest: usize,
    /// Global hard cap on total cached paths across all destinations.
    pub max_total_paths: usize,
    /// Seconds a failed path remains penalized during failover cooldown.
    pub failure_cooldown_secs: u64,
}

impl Default for PathSelectorConfig {
    fn default() -> Self {
        Self {
            max_destinations: 256,
            max_paths_per_dest: 8,
            max_total_paths: 1024,
            failure_cooldown_secs: 30,
        }
    }
}

/// Verified path entry held inside `PathSelector`'s bounded cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPath {
    pub id: PathId,
    pub topology_fp: [u8; 32],
    pub verified: VerifiedPath,
    pub rtt_us: u32,
    pub failed_until_unix: Option<u64>,
}

impl CachedPath {
    /// Returns `true` if this path is temporally valid and not in failure cooldown.
    #[inline]
    pub fn is_healthy(&self, now_unix: u64) -> bool {
        if now_unix < self.verified.path_timestamp || now_unix > self.verified.expiry {
            return false;
        }
        match self.failed_until_unix {
            Some(until) => now_unix >= until,
            None => true,
        }
    }

    /// Returns `true` if every hop complies with `policy` (`JurisdictionTag`
    /// allowlist/denylist + `max_hops`).
    pub fn complies_with(&self, policy: &PathPolicy) -> bool {
        if self.verified.hops.len() > policy.max_hops as usize {
            return false;
        }
        self.verified
            .hops
            .iter()
            .all(|hf| policy.permits_jurisdiction(hf.jurisdiction))
    }
}

/// Cryptographically gated, bounded-memory path selector supporting
/// `PathPolicy` geofencing and AS-disjoint multipath failover.
#[derive(Clone, Debug)]
pub struct PathSelector {
    local_as: AsId,
    config: PathSelectorConfig,
    by_dest: BTreeMap<AsId, Vec<CachedPath>>,
    total_paths: usize,
}

impl PathSelector {
    pub fn new(local_as: AsId, config: PathSelectorConfig) -> Self {
        Self {
            local_as,
            config,
            by_dest: BTreeMap::new(),
            total_paths: 0,
        }
    }

    pub fn with_defaults(local_as: AsId) -> Self {
        Self::new(local_as, PathSelectorConfig::default())
    }

    #[inline]
    pub const fn local_as(&self) -> AsId {
        self.local_as
    }

    #[inline]
    pub const fn config(&self) -> PathSelectorConfig {
        self.config
    }

    #[inline]
    pub const fn total_paths(&self) -> usize {
        self.total_paths
    }

    pub fn paths_for_dest(&self, dst_as: AsId) -> usize {
        self.by_dest.get(&dst_as).map_or(0, Vec::len)
    }

    /// Verify a finalized `PathBeacon` cryptographically against `trust` at
    /// `now_unix` and admit it into the bounded cache.
    pub fn ingest_beacon(
        &mut self,
        beacon: &PathBeacon,
        trust: &AsTrustStore,
        now_unix: u64,
        rtt_us: u32,
    ) -> Result<PathId, L3Error> {
        let verified = beacon.verify_finalized(trust, now_unix)?;
        self.ingest_verified_path(verified, now_unix, rtt_us)
    }

    /// Insert an already-verified path into the bounded cache, enforcing strict
    /// per-destination and global capacity caps (`SEC-L3-06`).
    pub fn ingest_verified_path(
        &mut self,
        verified: VerifiedPath,
        now_unix: u64,
        rtt_us: u32,
    ) -> Result<PathId, L3Error> {
        if verified.src_as != self.local_as {
            return Err(L3Error::PolicyDenied);
        }
        if now_unix < verified.path_timestamp || now_unix > verified.expiry {
            return Err(L3Error::Expired);
        }

        // Reclaim expired slots before checking capacity bounds
        self.prune_expired(now_unix);

        let dst_as = verified.dst_as;
        let topology_fp = verified.topology_fingerprint();
        let id = PathId(verified.instance_id());
        let entry = CachedPath {
            id,
            topology_fp,
            verified,
            rtt_us,
            failed_until_unix: None,
        };

        // Refresh existing identical topology path in place (zero cache growth)
        if let Some(list) = self.by_dest.get_mut(&dst_as) {
            if let Some(existing) = list.iter_mut().find(|p| p.topology_fp == topology_fp) {
                *existing = entry;
                return Ok(id);
            }

            if list.len() >= self.config.max_paths_per_dest {
                // Evict worst entry only if new path is strictly better by (failed, rtt, hops)
                if let Some((worst_idx, worst)) = list.iter().enumerate().max_by_key(|(_, p)| {
                    (
                        !p.is_healthy(now_unix),
                        p.rtt_us,
                        p.verified.hops.len(),
                    )
                }) {
                    let new_rank = (false, entry.rtt_us, entry.verified.hops.len());
                    let worst_rank = (
                        !worst.is_healthy(now_unix),
                        worst.rtt_us,
                        worst.verified.hops.len(),
                    );
                    if new_rank < worst_rank {
                        list[worst_idx] = entry;
                        return Ok(id);
                    }
                }
                return Err(L3Error::CacheFull);
            }

            if self.total_paths >= self.config.max_total_paths {
                return Err(L3Error::CacheFull);
            }
            list.push(entry);
            self.total_paths += 1;
            return Ok(id);
        }

        // New destination AS
        if self.by_dest.len() >= self.config.max_destinations
            || self.total_paths >= self.config.max_total_paths
            || self.config.max_paths_per_dest == 0
        {
            return Err(L3Error::CacheFull);
        }
        self.by_dest.insert(dst_as, vec![entry]);
        self.total_paths += 1;
        Ok(id)
    }

    /// Select the best healthy path to `dst_as` that strictly satisfies `policy`
    /// (`allowed_jurisdictions`, `denied_jurisdictions`, `max_hops`) at `now_unix`
    /// (`SEC-L3-05`).
    pub fn select_path(
        &self,
        dst_as: AsId,
        policy: &PathPolicy,
        now_unix: u64,
    ) -> Result<&CachedPath, L3Error> {
        let list = self.by_dest.get(&dst_as).ok_or(L3Error::NoPathAvailable)?;
        list.iter()
            .filter(|p| p.is_healthy(now_unix) && p.complies_with(policy))
            .min_by_key(|p| (p.rtt_us, p.verified.hops.len(), p.id))
            .ok_or(L3Error::NoPathAvailable)
    }

    /// Select up to `max_count` healthy, policy-compliant paths to `dst_as`,
    /// preferring maximally AS-disjoint backup paths for multipath failover.
    pub fn select_disjoint_paths(
        &self,
        dst_as: AsId,
        policy: &PathPolicy,
        now_unix: u64,
        max_count: usize,
    ) -> Vec<&CachedPath> {
        if max_count == 0 {
            return Vec::new();
        }
        let Some(list) = self.by_dest.get(&dst_as) else {
            return Vec::new();
        };
        let mut eligible: Vec<&CachedPath> = list
            .iter()
            .filter(|p| p.is_healthy(now_unix) && p.complies_with(policy))
            .collect();
        if eligible.is_empty() {
            return Vec::new();
        }
        eligible.sort_by_key(|p| (p.rtt_us, p.verified.hops.len(), p.id));

        let mut chosen: Vec<&CachedPath> = Vec::with_capacity(max_count.min(eligible.len()));
        let mut used_transit: BTreeSet<AsId> = BTreeSet::new();

        // Pick best primary path first
        let first = eligible.remove(0);
        for as_id in first.verified.transit_ases() {
            used_transit.insert(as_id);
        }
        chosen.push(first);

        // Greedily pick next paths minimizing overlap with already-chosen transit ASes
        while chosen.len() < max_count && !eligible.is_empty() {
            let best_pos = eligible
                .iter()
                .enumerate()
                .min_by_key(|(_, cand)| {
                    let overlap = cand
                        .verified
                        .transit_ases()
                        .iter()
                        .filter(|a| used_transit.contains(a))
                        .count();
                    (overlap, cand.rtt_us, cand.verified.hops.len(), cand.id)
                })
                .map(|(i, _)| i);
            if let Some(pos) = best_pos {
                let next = eligible.remove(pos);
                for as_id in next.verified.transit_ases() {
                    used_transit.insert(as_id);
                }
                chosen.push(next);
            } else {
                break;
            }
        }
        chosen
    }

    /// Mark a path as failed so subsequent `select_path` calls fail over immediately
    /// to an alternate healthy disjoint path.
    pub fn mark_path_failed(&mut self, id: PathId, now_unix: u64) -> bool {
        let until = now_unix.saturating_add(self.config.failure_cooldown_secs);
        for list in self.by_dest.values_mut() {
            if let Some(p) = list.iter_mut().find(|p| p.id == id) {
                p.failed_until_unix = Some(until);
                return true;
            }
        }
        false
    }

    /// Restore a previously failed path and update its measured RTT.
    pub fn mark_path_healthy(&mut self, id: PathId, rtt_us: u32) -> bool {
        for list in self.by_dest.values_mut() {
            if let Some(p) = list.iter_mut().find(|p| p.id == id) {
                p.failed_until_unix = None;
                p.rtt_us = rtt_us;
                return true;
            }
        }
        false
    }

    /// Purge all expired paths from the cache and return how many were removed.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let mut removed = 0usize;
        self.by_dest.retain(|_, list| {
            let before = list.len();
            list.retain(|p| now_unix <= p.verified.expiry);
            removed += before - list.len();
            !list.is_empty()
        });
        self.total_paths = self.total_paths.saturating_sub(removed);
        removed
    }
}
