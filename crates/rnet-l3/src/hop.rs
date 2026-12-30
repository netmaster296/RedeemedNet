//! Packet-carried Hop Field (`HopField`) chain and path direction primitives
//! (`SEC-L3-02`, `SEC-L3-04`, `SEC-L3-05`).

use sha2::{Digest, Sha256};

use rnet_core::types::{AsId, InterfaceId, JurisdictionTag};
use rnet_core::wire::{WireReader, WireWriter};

use crate::error::L3Error;

/// Hard maximum number of AS hops permitted in any L3 packet or PCB.
pub const MAX_HOPS: usize = 16;

/// Exact encoded byte length of a single `HopField` on the wire:
/// `as_id(4) + ingress(2) + egress(2) + jurisdiction(2) + dir(1) + expiry(8) + mac(16) = 35`.
pub const HOP_FIELD_WIRE_LEN: usize = 4 + 2 + 2 + 2 + 1 + 8 + 16;

/// Domain tag for deriving the initial `prev_hf_mac` chain anchor (`beta_0`).
pub const DOMAIN_HF_SEED: &[u8] = b"rnet-v1:l3:hf-seed\0";

/// Traversal direction bound cryptographically inside every Hop Field MAC.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathDirection {
    /// Forward beacon-construction traversal direction (`src_as -> dst_as`).
    Forward = 0,
    /// Reverse path segment traversal direction (`dst_as -> src_as`).
    Reverse = 1,
}

impl PathDirection {
    pub fn from_u8(v: u8) -> Result<Self, L3Error> {
        match v {
            0 => Ok(PathDirection::Forward),
            1 => Ok(PathDirection::Reverse),
            _ => Err(L3Error::MalformedPacket),
        }
    }
}

/// Cryptographically chained Hop Field carried inside every `L3Packet` header.
///
/// Each transit AS verifies ONLY its own `HopField` MAC in constant time
/// (`rnet_asm::ct_eq_16`) without maintaining any BGP FIB or per-flow state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopField {
    pub as_id: AsId,
    pub ingress: InterfaceId,
    pub egress: InterfaceId,
    pub jurisdiction: JurisdictionTag,
    pub dir: PathDirection,
    pub expiry: u64,
    pub mac: [u8; 16],
}

impl HopField {
    /// Encode this Hop Field in canonical big-endian wire order (35 bytes).
    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), L3Error> {
        w.write_as_id(self.as_id)?;
        w.write_interface_id(self.ingress)?;
        w.write_interface_id(self.egress)?;
        w.write_jurisdiction(self.jurisdiction)?;
        w.write_u8(self.dir as u8)?;
        w.write_u64(self.expiry)?;
        w.write_bytes(&self.mac)?;
        Ok(())
    }

    /// Decode a single Hop Field from bounded wire bytes.
    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, L3Error> {
        let as_id = r.read_as_id()?;
        let ingress = r.read_interface_id()?;
        let egress = r.read_interface_id()?;
        let jurisdiction = r.read_jurisdiction()?;
        let dir = PathDirection::from_u8(r.read_u8()?)?;
        let expiry = r.read_u64()?;
        let mac = r.read_array::<16>()?;
        Ok(Self {
            as_id,
            ingress,
            egress,
            jurisdiction,
            dir,
            expiry,
            mac,
        })
    }
}

/// Compute the initial 16-byte Hop Field MAC chaining anchor (`beta_0`) for hop 0
/// from the unique per-path `path_nonce` and `path_timestamp`.
///
/// Binding `beta_0` to `(path_nonce, path_timestamp)` ensures Hop Fields from
/// one valid path can never be spliced into another path.
pub fn initial_hf_chain_seed(path_nonce: &[u8; 16], path_timestamp: u64) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(DOMAIN_HF_SEED);
    h.update(path_nonce);
    h.update(path_timestamp.to_be_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Check that a Hop Field slice contains no duplicate `AsId` entries (cycle free)
/// and no `AsId::UNSPECIFIED` entries.
pub fn validate_hop_chain_acyclic(hops: &[HopField]) -> Result<(), L3Error> {
    if hops.is_empty() || hops.len() > MAX_HOPS {
        return Err(L3Error::MalformedPacket);
    }
    for (i, hf) in hops.iter().enumerate() {
        if hf.as_id == AsId::UNSPECIFIED {
            return Err(L3Error::MalformedPacket);
        }
        // Reject self-loop interface on transit hops
        if hf.ingress != InterfaceId::LOCAL
            && hf.egress != InterfaceId::LOCAL
            && hf.ingress == hf.egress
        {
            return Err(L3Error::CyclicPath);
        }
        for prev in &hops[..i] {
            if prev.as_id == hf.as_id {
                return Err(L3Error::CyclicPath);
            }
        }
    }
    Ok(())
}
