//! AVX2-accelerated `LegacyBorderTranslator` mapping legacy IPv4/IPv6 CIDR
//! prefixes to RedeemedNet `(AsId, NodeId)` using `rnet_asm::lpm_match_batch_32`.

use std::net::IpAddr;

use rnet_core::types::{AsId, JurisdictionTag, NodeId};

use crate::beacon::VerifiedPath;
use crate::error::L3Error;
use crate::trust::{AsTrustStore, LegacyPrefix};

/// Default maximum number of IPv4/IPv6 translation routes (bounded RAM).
pub const DEFAULT_MAX_TRANSLATION_ROUTES: usize = 4096;

/// Verified mapping between a legacy IPv4/IPv6 prefix and a RedeemedNet `(AsId, NodeId)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BorderMapping {
    pub prefix: LegacyPrefix,
    pub target_as: AsId,
    pub target_node: NodeId,
    pub jurisdiction: JurisdictionTag,
}

/// Border ingress/egress translator mapping legacy IPv4/IPv6 traffic into
/// RedeemedNet `(AsId, NodeId)` identities using `rnet_asm::lpm_match_batch_32`.
///
/// Enforces cryptographic prefix authorization against `AsTrustStore` so
/// BGP-style rogue prefix announcements cannot poison border translation.
#[derive(Clone, Debug)]
pub struct LegacyBorderTranslator {
    max_routes: usize,
    lpm_entries: Vec<([u8; 32], u16)>,
    mappings: Vec<BorderMapping>,
}

impl LegacyBorderTranslator {
    pub fn new(max_routes: usize) -> Self {
        Self {
            max_routes,
            lpm_entries: Vec::new(),
            mappings: Vec::new(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_MAX_TRANSLATION_ROUTES)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.mappings.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.mappings.is_empty()
    }

    /// Insert or update a legacy prefix mapping ONLY after proving `target_as`
    /// is trusted and cryptographically authorized to originate `prefix`.
    pub fn insert_verified(
        &mut self,
        prefix: LegacyPrefix,
        target_as: AsId,
        target_node: NodeId,
        trust: &AsTrustStore,
    ) -> Result<(), L3Error> {
        let anchor = trust.get(target_as).ok_or(L3Error::UntrustedAs)?;
        if !trust.is_prefix_authorized(target_as, &prefix) {
            return Err(L3Error::UnauthorizedPrefix);
        }

        let mapping = BorderMapping {
            prefix,
            target_as,
            target_node,
            jurisdiction: anchor.jurisdiction,
        };
        let lpm = prefix.to_lpm_entry();

        if let Some(idx) = self.mappings.iter().position(|m| m.prefix == prefix) {
            self.lpm_entries[idx] = lpm;
            self.mappings[idx] = mapping;
            return Ok(());
        }

        if self.mappings.len() >= self.max_routes {
            return Err(L3Error::CacheFull);
        }
        self.lpm_entries.push(lpm);
        self.mappings.push(mapping);
        Ok(())
    }

    /// Register all authorized prefixes announced in a verified `PathBeacon`
    /// (`VerifiedPath`), mapping them to `(path.src_as, target_node)`.
    pub fn insert_from_verified_path(
        &mut self,
        path: &VerifiedPath,
        target_node: NodeId,
        trust: &AsTrustStore,
    ) -> Result<usize, L3Error> {
        let mut count = 0usize;
        for &prefix in &path.announced_prefixes {
            self.insert_verified(prefix, path.src_as, target_node, trust)?;
            count += 1;
        }
        Ok(count)
    }

    /// Perform longest-prefix match (LPM) for a legacy IPv4 or IPv6 address
    /// using `rnet_asm::lpm_match_batch_32` (AVX2-accelerated when `asm-accel`
    /// is enabled; bit-identical pure-safe fallback otherwise).
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<&BorderMapping> {
        let key = LegacyPrefix::ip_to_lpm_key(ip);
        let idx = rnet_asm::lpm_match_batch_32(&key, &self.lpm_entries)?;
        self.mappings.get(idx)
    }

    /// Reverse border egress lookup mapping `(AsId, NodeId)` back to its
    /// registered legacy IPv4/IPv6 prefix (if any).
    pub fn reverse_lookup(&self, target_as: AsId, target_node: NodeId) -> Option<&BorderMapping> {
        self.mappings
            .iter()
            .find(|m| m.target_as == target_as && m.target_node.ct_eq(&target_node))
    }
}
