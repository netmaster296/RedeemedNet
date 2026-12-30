//! Cryptographically chained Path Construction Beacons (`PathBeacon` / PCB)
//! replacing BGP-4 (`SEC-L3-01`, `SEC-L3-04`, `SEC-L3-05`, `SEC-L3-06`).

use rand::RngCore;
use sha2::{Digest, Sha256};

use rnet_core::identity::verify_sig;
use rnet_core::types::{magic, AsId, InterfaceId, JurisdictionTag};
use rnet_core::wire::{WireReader, WireWriter};

use crate::error::L3Error;
use crate::hop::{initial_hf_chain_seed, HopField, PathDirection, HOP_FIELD_WIRE_LEN, MAX_HOPS};
use crate::packet::PacketType;
use crate::trust::{AsAuthority, AsTrustStore, LegacyPrefix};

/// Domain tag for chained per-AS Ed25519 PCB hop signatures.
pub const DOMAIN_PCB_SIG: &[u8] = b"rnet-v1:l3:pcb-sig";
/// Domain tag for SHA-256 chaining of `prev_sig_hash` across PCB hops.
pub const DOMAIN_PCB_PREV_HASH: &[u8] = b"rnet-v1:l3:pcb-prev-hash\0";
/// Maximum legacy prefixes announced inside a single PCB.
pub const MAX_PCB_PREFIXES: usize = 16;
/// Maximum allowed validity lifetime for a PCB (`24 hours`).
pub const MAX_BEACON_LIFETIME_SECS: u64 = 86_400;
/// Hard wire byte cap for an encoded `PathBeacon`.
pub const MAX_PCB_WIRE_LEN: usize = 4096;

/// Single AS hop entry inside a cryptographically chained `PathBeacon`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcbHop {
    pub as_id: AsId,
    pub jurisdiction: JurisdictionTag,
    pub ingress: InterfaceId,
    pub egress: InterfaceId,
    /// The authorized next AS allowed to extend this beacon (`AsId::UNSPECIFIED` when finalized).
    pub next_as: AsId,
    pub dir: PathDirection,
    pub expiry: u64,
    /// Data-plane Hop Field MAC stamped by `as_id` using `wc_mac_m127`.
    pub hop_mac: [u8; 16],
    /// SHA-256 hash chaining all preceding AS signatures in this PCB.
    pub prev_sig_hash: [u8; 32],
    /// Ed25519 signature by `as_id` over cumulative beacon state + this hop.
    pub as_signature: [u8; 64],
}

impl PcbHop {
    /// Extract the data-plane `HopField` represented by this PCB hop.
    #[inline]
    pub const fn to_hop_field(&self) -> HopField {
        HopField {
            as_id: self.as_id,
            ingress: self.ingress,
            egress: self.egress,
            jurisdiction: self.jurisdiction,
            dir: self.dir,
            expiry: self.expiry,
            mac: self.hop_mac,
        }
    }

    fn write_to(&self, w: &mut WireWriter) -> Result<(), L3Error> {
        w.write_as_id(self.as_id)?;
        w.write_jurisdiction(self.jurisdiction)?;
        w.write_interface_id(self.ingress)?;
        w.write_interface_id(self.egress)?;
        w.write_as_id(self.next_as)?;
        w.write_u8(self.dir as u8)?;
        w.write_u64(self.expiry)?;
        w.write_bytes(&self.hop_mac)?;
        w.write_bytes(&self.prev_sig_hash)?;
        w.write_bytes(&self.as_signature)?;
        Ok(())
    }

    fn read_from(r: &mut WireReader<'_>) -> Result<Self, L3Error> {
        let as_id = r.read_as_id()?;
        let jurisdiction = r.read_jurisdiction()?;
        let ingress = r.read_interface_id()?;
        let egress = r.read_interface_id()?;
        let next_as = r.read_as_id()?;
        let dir = PathDirection::from_u8(r.read_u8()?)?;
        let expiry = r.read_u64()?;
        let hop_mac = r.read_array::<16>()?;
        let prev_sig_hash = r.read_array::<32>()?;
        let as_signature = r.read_array::<64>()?;
        Ok(Self {
            as_id,
            jurisdiction,
            ingress,
            egress,
            next_as,
            dir,
            expiry,
            hop_mac,
            prev_sig_hash,
            as_signature,
        })
    }
}

/// Exact encoded byte length of one `PcbHop`:
/// `4 + 2 + 2 + 2 + 4 + 1 + 8 + 16 + 32 + 64 = 135`.
pub const PCB_HOP_WIRE_LEN: usize = 4 + 2 + 2 + 2 + 4 + 1 + 8 + 16 + 32 + 64;

/// Cryptographically chained Path Construction Beacon (`PCB`) replacing BGP-4.
///
/// Every AS along the path appends a `PcbHop` signed with its Ed25519 key over:
/// - `beacon_nonce`, `timestamp`, `origin_as`, `announced_prefixes`
/// - `hop_index`, `prev_sig_hash` (binding every earlier AS signature)
/// - `(as_id, jurisdiction, ingress, egress, next_as, dir, expiry, hop_mac)`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathBeacon {
    pub beacon_nonce: [u8; 16],
    pub timestamp: u64,
    pub expiry: u64,
    pub origin_as: AsId,
    pub announced_prefixes: Vec<LegacyPrefix>,
    pub hops: Vec<PcbHop>,
}

/// Cryptographically verified, finalized path extracted from a `PathBeacon`
/// ready for `PathSelector` admission and `L3Packet` header stamping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPath {
    pub path_nonce: [u8; 16],
    pub path_timestamp: u64,
    pub expiry: u64,
    pub src_as: AsId,
    pub dst_as: AsId,
    pub announced_prefixes: Vec<LegacyPrefix>,
    pub hops: Vec<HopField>,
}

impl VerifiedPath {
    /// Deterministic 32-byte structural fingerprint of the AS/interface/jurisdiction path.
    pub fn topology_fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"rnet-v1:l3:path-fp\0");
        h.update(self.src_as.to_be_bytes());
        h.update(self.dst_as.to_be_bytes());
        for hf in &self.hops {
            h.update(hf.as_id.to_be_bytes());
            h.update(hf.ingress.to_be_bytes());
            h.update(hf.egress.to_be_bytes());
            h.update(hf.jurisdiction.to_be_bytes());
            h.update([hf.dir as u8]);
        }
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// Unique 32-byte identifier binding both topology and cryptographic beacon instance.
    pub fn instance_id(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"rnet-v1:l3:path-id\0");
        h.update(self.path_nonce);
        h.update(self.path_timestamp.to_be_bytes());
        h.update(self.topology_fingerprint());
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// All intermediate transit ASes (excluding `src_as` and `dst_as`).
    pub fn transit_ases(&self) -> Vec<AsId> {
        if self.hops.len() <= 2 {
            return Vec::new();
        }
        self.hops[1..self.hops.len() - 1]
            .iter()
            .map(|h| h.as_id)
            .collect()
    }
}

/// Genesis `prev_sig_hash` for hop 0 of a `PathBeacon`.
pub fn pcb_genesis_hash(beacon_nonce: &[u8; 16], timestamp: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_PCB_PREV_HASH);
    h.update(b"genesis");
    h.update(beacon_nonce);
    h.update(timestamp.to_be_bytes());
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Chained `prev_sig_hash` for hop `i + 1` given hop `i`'s `prev_sig_hash` and `as_signature`.
pub fn pcb_chain_hash(prev_sig_hash: &[u8; 32], as_signature: &[u8; 64]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_PCB_PREV_HASH);
    h.update(b"chain");
    h.update(prev_sig_hash);
    h.update(as_signature);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_pcb_hop_preimage(
    beacon_nonce: &[u8; 16],
    timestamp: u64,
    beacon_expiry: u64,
    origin_as: AsId,
    announced_prefixes: &[LegacyPrefix],
    hop_index: u8,
    prev_sig_hash: &[u8; 32],
    as_id: AsId,
    jurisdiction: JurisdictionTag,
    ingress: InterfaceId,
    egress: InterfaceId,
    next_as: AsId,
    dir: PathDirection,
    hop_expiry: u64,
    hop_mac: &[u8; 16],
) -> Result<Vec<u8>, L3Error> {
    let mut w = WireWriter::with_max_len(1024);
    w.write_bytes(beacon_nonce)?;
    w.write_u64(timestamp)?;
    w.write_u64(beacon_expiry)?;
    w.write_as_id(origin_as)?;
    w.write_u8(announced_prefixes.len() as u8)?;
    for p in announced_prefixes {
        p.write_to(&mut w)?;
    }
    w.write_u8(hop_index)?;
    w.write_bytes(prev_sig_hash)?;
    w.write_as_id(as_id)?;
    w.write_jurisdiction(jurisdiction)?;
    w.write_interface_id(ingress)?;
    w.write_interface_id(egress)?;
    w.write_as_id(next_as)?;
    w.write_u8(dir as u8)?;
    w.write_u64(hop_expiry)?;
    w.write_bytes(hop_mac)?;
    Ok(w.into_vec())
}

impl PathBeacon {
    /// Originate a fresh transit PCB from `origin` toward `next_as` via `egress`
    /// using a CSPRNG 128-bit `beacon_nonce` (`OsRng`).
    pub fn originate(
        origin: &AsAuthority,
        egress: InterfaceId,
        next_as: AsId,
        timestamp: u64,
        expiry: u64,
        announced_prefixes: Vec<LegacyPrefix>,
    ) -> Result<Self, L3Error> {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Self::originate_with_nonce(
            origin,
            nonce,
            egress,
            next_as,
            PathDirection::Forward,
            timestamp,
            expiry,
            announced_prefixes,
        )
    }

    /// Originate a finalized 1-hop intra-AS path beacon (`src_as == dst_as`).
    pub fn originate_local(
        origin: &AsAuthority,
        timestamp: u64,
        expiry: u64,
        announced_prefixes: Vec<LegacyPrefix>,
    ) -> Result<Self, L3Error> {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Self::originate_with_nonce(
            origin,
            nonce,
            InterfaceId::LOCAL,
            AsId::UNSPECIFIED,
            PathDirection::Forward,
            timestamp,
            expiry,
            announced_prefixes,
        )
    }

    /// Originate a PCB with an explicit `beacon_nonce` and `dir`.
    #[allow(clippy::too_many_arguments)]
    pub fn originate_with_nonce(
        origin: &AsAuthority,
        beacon_nonce: [u8; 16],
        egress: InterfaceId,
        next_as: AsId,
        dir: PathDirection,
        timestamp: u64,
        expiry: u64,
        announced_prefixes: Vec<LegacyPrefix>,
    ) -> Result<Self, L3Error> {
        if expiry < timestamp || expiry.saturating_sub(timestamp) > MAX_BEACON_LIFETIME_SECS {
            return Err(L3Error::InvalidParameter("invalid beacon lifetime"));
        }
        if announced_prefixes.len() > MAX_PCB_PREFIXES {
            return Err(L3Error::InvalidParameter("too many announced prefixes"));
        }
        if (egress == InterfaceId::LOCAL) != (next_as == AsId::UNSPECIFIED) {
            return Err(L3Error::InvalidParameter(
                "local egress must pair with AsId::UNSPECIFIED next_as",
            ));
        }
        if next_as == origin.as_id() {
            return Err(L3Error::CyclicPath);
        }

        let beta0 = initial_hf_chain_seed(&beacon_nonce, timestamp);
        let hf = origin.stamp_hop_field(
            &beta0,
            &beacon_nonce,
            timestamp,
            InterfaceId::LOCAL,
            egress,
            dir,
            expiry,
        );
        let prev_sig_hash = pcb_genesis_hash(&beacon_nonce, timestamp);
        let preimage = build_pcb_hop_preimage(
            &beacon_nonce,
            timestamp,
            expiry,
            origin.as_id(),
            &announced_prefixes,
            0,
            &prev_sig_hash,
            origin.as_id(),
            origin.jurisdiction(),
            InterfaceId::LOCAL,
            egress,
            next_as,
            dir,
            expiry,
            &hf.mac,
        )?;
        let as_signature = origin
            .identity()
            .sign(DOMAIN_PCB_SIG, &preimage)
            .map_err(|_| L3Error::AuthFailed)?;

        let hop = PcbHop {
            as_id: origin.as_id(),
            jurisdiction: origin.jurisdiction(),
            ingress: InterfaceId::LOCAL,
            egress,
            next_as,
            dir,
            expiry,
            hop_mac: hf.mac,
            prev_sig_hash,
            as_signature,
        };

        Ok(Self {
            beacon_nonce,
            timestamp,
            expiry,
            origin_as: origin.as_id(),
            announced_prefixes,
            hops: vec![hop],
        })
    }

    /// Cryptographically verify an incoming transit PCB destined for `as_auth`
    /// and extend it onward to `next_as` via `egress` (with `hop_expiry <= beacon.expiry`).
    #[allow(clippy::too_many_arguments)]
    pub fn extend(
        &self,
        as_auth: &AsAuthority,
        trust: &AsTrustStore,
        ingress: InterfaceId,
        egress: InterfaceId,
        next_as: AsId,
        now_unix: u64,
        hop_expiry: u64,
    ) -> Result<Self, L3Error> {
        if ingress == InterfaceId::LOCAL || egress == InterfaceId::LOCAL {
            return Err(L3Error::InvalidParameter(
                "transit PCB extension requires non-local ingress and egress",
            ));
        }
        if ingress == egress {
            return Err(L3Error::CyclicPath);
        }
        if next_as == AsId::UNSPECIFIED {
            return Err(L3Error::InvalidParameter("transit extension requires next_as"));
        }
        self.append_hop_checked(as_auth, trust, ingress, egress, next_as, now_unix, hop_expiry)
    }

    /// Cryptographically verify an incoming transit PCB destined for `as_auth`
    /// and finalize it as a terminal path ending at `as_auth` (`egress = LOCAL`).
    pub fn finalize(
        &self,
        as_auth: &AsAuthority,
        trust: &AsTrustStore,
        ingress: InterfaceId,
        now_unix: u64,
        hop_expiry: u64,
    ) -> Result<Self, L3Error> {
        if ingress == InterfaceId::LOCAL {
            return Err(L3Error::InvalidParameter(
                "finalized multi-hop PCB requires non-local ingress",
            ));
        }
        self.append_hop_checked(
            as_auth,
            trust,
            ingress,
            InterfaceId::LOCAL,
            AsId::UNSPECIFIED,
            now_unix,
            hop_expiry,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_hop_checked(
        &self,
        as_auth: &AsAuthority,
        trust: &AsTrustStore,
        ingress: InterfaceId,
        egress: InterfaceId,
        next_as: AsId,
        now_unix: u64,
        hop_expiry: u64,
    ) -> Result<Self, L3Error> {
        // First verify the entire incoming transit PCB fail-closed!
        self.verify_transit(trust, as_auth.as_id(), now_unix)?;

        if self.hops.len() >= MAX_HOPS {
            return Err(L3Error::PolicyDenied);
        }
        // Prevent AS loops (neither current AS nor next_as may already appear in path)
        for existing in &self.hops {
            if existing.as_id == as_auth.as_id()
                || (next_as != AsId::UNSPECIFIED && existing.as_id == next_as)
            {
                return Err(L3Error::CyclicPath);
            }
        }
        if next_as == as_auth.as_id() {
            return Err(L3Error::CyclicPath);
        }

        let eff_expiry = hop_expiry.min(self.expiry);
        if eff_expiry < self.timestamp || now_unix > eff_expiry {
            return Err(L3Error::Expired);
        }

        let prev_hop = self.hops.last().ok_or(L3Error::MalformedPacket)?;
        let dir = prev_hop.dir;
        let hf = as_auth.stamp_hop_field(
            &prev_hop.hop_mac,
            &self.beacon_nonce,
            self.timestamp,
            ingress,
            egress,
            dir,
            eff_expiry,
        );
        let prev_sig_hash = pcb_chain_hash(&prev_hop.prev_sig_hash, &prev_hop.as_signature);
        let hop_index = u8::try_from(self.hops.len()).map_err(|_| L3Error::MalformedPacket)?;

        let preimage = build_pcb_hop_preimage(
            &self.beacon_nonce,
            self.timestamp,
            self.expiry,
            self.origin_as,
            &self.announced_prefixes,
            hop_index,
            &prev_sig_hash,
            as_auth.as_id(),
            as_auth.jurisdiction(),
            ingress,
            egress,
            next_as,
            dir,
            eff_expiry,
            &hf.mac,
        )?;
        let as_signature = as_auth
            .identity()
            .sign(DOMAIN_PCB_SIG, &preimage)
            .map_err(|_| L3Error::AuthFailed)?;

        let mut extended = self.clone();
        extended.hops.push(PcbHop {
            as_id: as_auth.as_id(),
            jurisdiction: as_auth.jurisdiction(),
            ingress,
            egress,
            next_as,
            dir,
            expiry: eff_expiry,
            hop_mac: hf.mac,
            prev_sig_hash,
            as_signature,
        });
        Ok(extended)
    }

    /// Verify a transit PCB arriving at `expected_receiver_as` prior to extension/finalization.
    pub fn verify_transit(
        &self,
        trust: &AsTrustStore,
        expected_receiver_as: AsId,
        now_unix: u64,
    ) -> Result<(), L3Error> {
        self.verify_internal(trust, now_unix, Some(expected_receiver_as))
            .map(|_| ())
    }

    /// Verify a finalized PCB (`SEC-L3-01`, `SEC-L3-04`, `SEC-L3-05`) and return
    /// a `VerifiedPath` eligible for `PathSelector` ingestion.
    pub fn verify_finalized(
        &self,
        trust: &AsTrustStore,
        now_unix: u64,
    ) -> Result<VerifiedPath, L3Error> {
        self.verify_internal(trust, now_unix, None)
    }

    fn verify_internal(
        &self,
        trust: &AsTrustStore,
        now_unix: u64,
        expected_next_for_transit: Option<AsId>,
    ) -> Result<VerifiedPath, L3Error> {
        if self.hops.is_empty() || self.hops.len() > MAX_HOPS {
            return Err(L3Error::MalformedPacket);
        }
        if self.announced_prefixes.len() > MAX_PCB_PREFIXES {
            return Err(L3Error::MalformedPacket);
        }
        if self.expiry < self.timestamp
            || self.expiry.saturating_sub(self.timestamp) > MAX_BEACON_LIFETIME_SECS
        {
            return Err(L3Error::Expired);
        }
        if now_unix < self.timestamp || now_unix > self.expiry {
            return Err(L3Error::Expired);
        }

        // First hop must belong to origin_as and start from LOCAL ingress
        let first = &self.hops[0];
        if first.as_id != self.origin_as || first.ingress != InterfaceId::LOCAL {
            return Err(L3Error::AuthFailed);
        }

        // Verify origin AS is trusted AND authorized for every announced prefix (anti-hijack!)
        if trust.get(self.origin_as).is_none() {
            return Err(L3Error::UntrustedAs);
        }
        for pfx in &self.announced_prefixes {
            if !trust.is_prefix_authorized(self.origin_as, pfx) {
                return Err(L3Error::UnauthorizedPrefix);
            }
        }

        let mut seen_ases: Vec<AsId> = Vec::with_capacity(self.hops.len());
        let mut expected_prev_hash = pcb_genesis_hash(&self.beacon_nonce, self.timestamp);
        let mut min_expiry = self.expiry;
        let expected_dir = first.dir;

        for (idx, hop) in self.hops.iter().enumerate() {
            if hop.as_id == AsId::UNSPECIFIED {
                return Err(L3Error::MalformedPacket);
            }
            if seen_ases.contains(&hop.as_id) {
                return Err(L3Error::CyclicPath);
            }
            seen_ases.push(hop.as_id);

            let anchor = trust.get(hop.as_id).ok_or(L3Error::UntrustedAs)?;

            // Enforce authenticated JurisdictionTag matches the AS's trusted jurisdiction!
            if hop.jurisdiction != anchor.jurisdiction {
                return Err(L3Error::AuthFailed);
            }

            // Consistent direction across the path
            if hop.dir != expected_dir {
                return Err(L3Error::AuthFailed);
            }

            // Per-hop temporal validity
            if hop.expiry > self.expiry || hop.expiry < self.timestamp || now_unix > hop.expiry {
                return Err(L3Error::Expired);
            }
            min_expiry = min_expiry.min(hop.expiry);

            // Signature hash chain continuity (blocks omission/insertion/reordering!)
            if !rnet_asm::ct_eq_32(&hop.prev_sig_hash, &expected_prev_hash) {
                return Err(L3Error::AuthFailed);
            }

            if idx > 0 {
                // Predecessor MUST have authorized this exact AS as `next_as`!
                if self.hops[idx - 1].next_as != hop.as_id {
                    return Err(L3Error::AuthFailed);
                }
                if hop.ingress == InterfaceId::LOCAL {
                    return Err(L3Error::MalformedPacket);
                }
            }

            let is_last = idx + 1 == self.hops.len();
            if !is_last {
                if hop.egress == InterfaceId::LOCAL || hop.next_as == AsId::UNSPECIFIED {
                    return Err(L3Error::MalformedPacket);
                }
                if idx > 0 && hop.ingress == hop.egress {
                    return Err(L3Error::CyclicPath);
                }
            } else {
                match expected_next_for_transit {
                    Some(receiver) => {
                        if hop.egress == InterfaceId::LOCAL || hop.next_as != receiver {
                            return Err(L3Error::AuthFailed);
                        }
                        if idx > 0 && hop.ingress == hop.egress {
                            return Err(L3Error::CyclicPath);
                        }
                    }
                    None => {
                        if hop.egress != InterfaceId::LOCAL || hop.next_as != AsId::UNSPECIFIED {
                            return Err(L3Error::MalformedPacket);
                        }
                    }
                }
            }

            let preimage = build_pcb_hop_preimage(
                &self.beacon_nonce,
                self.timestamp,
                self.expiry,
                self.origin_as,
                &self.announced_prefixes,
                idx as u8,
                &hop.prev_sig_hash,
                hop.as_id,
                hop.jurisdiction,
                hop.ingress,
                hop.egress,
                hop.next_as,
                hop.dir,
                hop.expiry,
                &hop.hop_mac,
            )?;

            if !verify_sig(&anchor.ed25519_pub, DOMAIN_PCB_SIG, &preimage, &hop.as_signature) {
                return Err(L3Error::AuthFailed);
            }

            expected_prev_hash = pcb_chain_hash(&hop.prev_sig_hash, &hop.as_signature);
        }

        let dst_as = self.hops.last().ok_or(L3Error::MalformedPacket)?.as_id;
        let hops: Vec<HopField> = self.hops.iter().map(PcbHop::to_hop_field).collect();
        debug_assert_eq!(HOP_FIELD_WIRE_LEN, 35);

        Ok(VerifiedPath {
            path_nonce: self.beacon_nonce,
            path_timestamp: self.timestamp,
            expiry: min_expiry,
            src_as: self.origin_as,
            dst_as,
            announced_prefixes: self.announced_prefixes.clone(),
            hops,
        })
    }

    /// Encode this `PathBeacon` in strict bounded big-endian wire format (`MAGIC_L3`, `PacketType::Beacon`).
    pub fn encode(&self) -> Result<Vec<u8>, L3Error> {
        if self.hops.is_empty() || self.hops.len() > MAX_HOPS {
            return Err(L3Error::MalformedPacket);
        }
        if self.announced_prefixes.len() > MAX_PCB_PREFIXES {
            return Err(L3Error::MalformedPacket);
        }
        let mut w = WireWriter::with_max_len(MAX_PCB_WIRE_LEN);
        w.write_magic(magic::MAGIC_L3)?;
        w.write_u8(magic::PROTOCOL_VERSION)?;
        w.write_u8(PacketType::Beacon as u8)?;
        w.write_u8(self.hops.len() as u8)?;
        w.write_u8(self.announced_prefixes.len() as u8)?;
        w.write_bytes(&self.beacon_nonce)?;
        w.write_u64(self.timestamp)?;
        w.write_u64(self.expiry)?;
        w.write_as_id(self.origin_as)?;
        for pfx in &self.announced_prefixes {
            pfx.write_to(&mut w)?;
        }
        for hop in &self.hops {
            hop.write_to(&mut w)?;
        }
        Ok(w.into_vec())
    }

    /// Decode a `PathBeacon` from untrusted wire bytes with pre-allocation bounds
    /// and trailing-byte rejection (`SEC-CORE-04`, `SEC-L3-06`).
    pub fn decode(bytes: &[u8]) -> Result<Self, L3Error> {
        if bytes.len() > MAX_PCB_WIRE_LEN {
            return Err(L3Error::MalformedPacket);
        }
        let mut r = WireReader::new(bytes);
        r.expect_magic(magic::MAGIC_L3)?;
        if r.read_u8()? != magic::PROTOCOL_VERSION {
            return Err(L3Error::MalformedPacket);
        }
        if r.read_u8()? != PacketType::Beacon as u8 {
            return Err(L3Error::MalformedPacket);
        }
        let hop_count = r.read_u8()? as usize;
        let pfx_count = r.read_u8()? as usize;
        if hop_count == 0 || hop_count > MAX_HOPS || pfx_count > MAX_PCB_PREFIXES {
            return Err(L3Error::MalformedPacket);
        }

        // Exact pre-allocation length check before allocating any Vec!
        let fixed_after = 16usize + 8 + 8 + 4;
        let expected_rem = fixed_after
            .checked_add(pfx_count.checked_mul(18).ok_or(L3Error::MalformedPacket)?)
            .and_then(|v| v.checked_add(hop_count.checked_mul(PCB_HOP_WIRE_LEN)?))
            .ok_or(L3Error::MalformedPacket)?;
        if r.remaining() != expected_rem {
            return Err(L3Error::MalformedPacket);
        }

        let beacon_nonce = r.read_array::<16>()?;
        let timestamp = r.read_u64()?;
        let expiry = r.read_u64()?;
        let origin_as = r.read_as_id()?;

        let mut announced_prefixes = Vec::with_capacity(pfx_count);
        for _ in 0..pfx_count {
            announced_prefixes.push(LegacyPrefix::read_from(&mut r)?);
        }
        let mut hops = Vec::with_capacity(hop_count);
        for _ in 0..hop_count {
            hops.push(PcbHop::read_from(&mut r)?);
        }
        r.finish()?;

        Ok(Self {
            beacon_nonce,
            timestamp,
            expiry,
            origin_as,
            announced_prefixes,
            hops,
        })
    }
}
