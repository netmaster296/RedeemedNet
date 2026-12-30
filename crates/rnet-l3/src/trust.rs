//! Autonomous System trust anchors, prefix authorization, host certificates,
//! and Drop-zeroizing AS Hop-Field secret keys (`SEC-L3-01`, `SEC-L3-03`, `SEC-CORE-05/06`).

use core::fmt;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand::RngCore;
use sha2::{Digest, Sha256};

use rnet_core::crypto::{hkdf_derive, hmac_sha256_parts, SecretBytes};
use rnet_core::identity::{verify_sig, RnetIdentity};
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag, NodeId};
use rnet_core::wire::{WireReader, WireWriter};

use crate::error::L3Error;
use crate::hop::{HopField, PathDirection};

/// Domain tag for AS Ed25519 host-membership certificates (`AsHostCert`).
pub const DOMAIN_HOST_CERT: &[u8] = b"rnet-v1:l3:host-cert";
/// Domain tag for HKDF derivation of an AS's 128-bit M127 evaluation key `r`.
pub const DOMAIN_HF_KEY_R: &[u8] = b"rnet-v1:l3:hf-key-r";
/// Domain tag for HKDF derivation of an AS's HMAC-SHA256 OTP pad key.
pub const DOMAIN_HF_PAD_KEY: &[u8] = b"rnet-v1:l3:hf-pad-key";
/// Domain tag for fresh per-hop OTP pad derivation (`SEC-CORE-01`).
pub const DOMAIN_HF_MAC_PAD: &[u8] = b"rnet-v1:l3:hf-mac-pad";
/// Domain tag prefix inside the Hop Field MAC message payload.
pub const DOMAIN_HF_MAC_MSG: &[u8] = b"rnet-v1:l3:hf-mac\0";
/// Domain tag for deterministic test-only AS secret derivation.
const DOMAIN_TEST_AS_SECRET: &[u8] = b"rnet-v1:l3:test-as-secret\0";

/// Address family discriminator byte placed at `key[0]` in the 256-bit LPM key space.
pub const LPM_FAMILY_IPV4: u8 = 0x04;
/// Address family discriminator byte placed at `key[0]` in the 256-bit LPM key space.
pub const LPM_FAMILY_IPV6: u8 = 0x06;

/// Canonical IPv4 or IPv6 CIDR prefix for BGP-replacement prefix authorization
/// and `LegacyBorderTranslator` border interop.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LegacyPrefix {
    /// `LPM_FAMILY_IPV4` (0x04) or `LPM_FAMILY_IPV6` (0x06).
    family: u8,
    /// Network address bytes (`[..4]` used for IPv4, `[..16]` for IPv6), host bits zeroed.
    addr: [u8; 16],
    /// Prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    prefix_len: u8,
}

impl fmt::Debug for LegacyPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LegacyPrefix({self})")
    }
}

impl fmt::Display for LegacyPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.family == LPM_FAMILY_IPV4 {
            let ip = Ipv4Addr::new(self.addr[0], self.addr[1], self.addr[2], self.addr[3]);
            write!(f, "{ip}/{}", self.prefix_len)
        } else {
            let ip = Ipv6Addr::from(self.addr);
            write!(f, "{ip}/{}", self.prefix_len)
        }
    }
}

impl LegacyPrefix {
    /// Construct a canonical IPv4 CIDR prefix (`prefix_len <= 32`), zeroing host bits.
    pub fn v4(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, L3Error> {
        if prefix_len > 32 {
            return Err(L3Error::InvalidParameter("IPv4 prefix_len must be <= 32"));
        }
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&ip.octets());
        mask_prefix_bits(&mut addr[..4], prefix_len);
        Ok(Self {
            family: LPM_FAMILY_IPV4,
            addr,
            prefix_len,
        })
    }

    /// Construct a canonical IPv6 CIDR prefix (`prefix_len <= 128`), zeroing host bits.
    pub fn v6(ip: Ipv6Addr, prefix_len: u8) -> Result<Self, L3Error> {
        if prefix_len > 128 {
            return Err(L3Error::InvalidParameter("IPv6 prefix_len must be <= 128"));
        }
        let mut addr = ip.octets();
        mask_prefix_bits(&mut addr, prefix_len);
        Ok(Self {
            family: LPM_FAMILY_IPV6,
            addr,
            prefix_len,
        })
    }

    /// Convert an `IpAddr` into a host-specific 32-byte LPM lookup key.
    pub fn ip_to_lpm_key(ip: IpAddr) -> [u8; 32] {
        let mut key = [0u8; 32];
        match ip {
            IpAddr::V4(v4) => {
                key[0] = LPM_FAMILY_IPV4;
                key[1..5].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                key[0] = LPM_FAMILY_IPV6;
                key[1..17].copy_from_slice(&v6.octets());
            }
        }
        key
    }

    /// Encode this prefix as `(key_32, lpm_prefix_len)` for `rnet_asm::lpm_match_batch_32`.
    /// Includes the 8-bit family discriminator so IPv4 and IPv6 prefixes are strictly disjoint.
    pub fn to_lpm_entry(&self) -> ([u8; 32], u16) {
        let mut key = [0u8; 32];
        key[0] = self.family;
        if self.family == LPM_FAMILY_IPV4 {
            key[1..5].copy_from_slice(&self.addr[..4]);
        } else {
            key[1..17].copy_from_slice(&self.addr);
        }
        (key, 8 + self.prefix_len as u16)
    }

    /// Returns `true` if `self` covers `other` (same family, `self.prefix_len <= other.prefix_len`,
    /// and all prefix bits match via `rnet_asm::common_prefix_len_32`).
    pub fn covers(&self, other: &Self) -> bool {
        if self.family != other.family || self.prefix_len > other.prefix_len {
            return false;
        }
        let (k_self, plen_self) = self.to_lpm_entry();
        let (k_other, _) = other.to_lpm_entry();
        rnet_asm::common_prefix_len_32(&k_self, &k_other) >= plen_self as u32
    }

    #[inline]
    pub const fn family(&self) -> u8 {
        self.family
    }

    #[inline]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Serialize prefix in canonical big-endian wire form (18 bytes).
    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), L3Error> {
        w.write_u8(self.family)?;
        w.write_u8(self.prefix_len)?;
        w.write_bytes(&self.addr)?;
        Ok(())
    }

    /// Parse and validate a canonical prefix from wire bytes.
    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, L3Error> {
        let family = r.read_u8()?;
        let prefix_len = r.read_u8()?;
        let addr = r.read_array::<16>()?;
        match family {
            LPM_FAMILY_IPV4 => {
                if prefix_len > 32 {
                    return Err(L3Error::MalformedPacket);
                }
                // Reject non-canonical trailing bytes or non-zero host bits
                if addr[4..].iter().any(|&b| b != 0) {
                    return Err(L3Error::MalformedPacket);
                }
                let mut check = [0u8; 4];
                check.copy_from_slice(&addr[..4]);
                mask_prefix_bits(&mut check, prefix_len);
                if check != addr[..4] {
                    return Err(L3Error::MalformedPacket);
                }
                Ok(Self {
                    family,
                    addr,
                    prefix_len,
                })
            }
            LPM_FAMILY_IPV6 => {
                if prefix_len > 128 {
                    return Err(L3Error::MalformedPacket);
                }
                let mut check = addr;
                mask_prefix_bits(&mut check, prefix_len);
                if check != addr {
                    return Err(L3Error::MalformedPacket);
                }
                Ok(Self {
                    family,
                    addr,
                    prefix_len,
                })
            }
            _ => Err(L3Error::MalformedPacket),
        }
    }
}

fn mask_prefix_bits(bytes: &mut [u8], prefix_len: u8) {
    let full_bytes = (prefix_len / 8) as usize;
    let rem_bits = prefix_len % 8;
    for (idx, b) in bytes.iter_mut().enumerate() {
        if idx < full_bytes {
            continue;
        } else if idx == full_bytes && rem_bits > 0 {
            let mask = !((1u8 << (8 - rem_bits)) - 1);
            *b &= mask;
        } else {
            *b = 0;
        }
    }
}

/// Verified trust anchor for an Autonomous System in the control/data plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsTrustAnchor {
    pub as_id: AsId,
    pub ed25519_pub: [u8; 32],
    pub jurisdiction: JurisdictionTag,
    /// Legacy IPv4/IPv6 prefixes this AS is authorized to originate in PCBs.
    pub authorized_prefixes: Vec<LegacyPrefix>,
}

/// Cryptographic trust registry mapping `AsId -> AsTrustAnchor`.
///
/// Enforces fail-closed validation: any AS absent from this store is untrusted.
#[derive(Clone, Debug, Default)]
pub struct AsTrustStore {
    anchors: BTreeMap<AsId, AsTrustAnchor>,
}

impl AsTrustStore {
    pub fn new() -> Self {
        Self {
            anchors: BTreeMap::new(),
        }
    }

    /// Register or replace a trusted AS anchor.
    pub fn register(&mut self, anchor: AsTrustAnchor) -> Result<(), L3Error> {
        if anchor.as_id == AsId::UNSPECIFIED {
            return Err(L3Error::InvalidParameter("AsId::UNSPECIFIED cannot be trusted"));
        }
        self.anchors.insert(anchor.as_id, anchor);
        Ok(())
    }

    #[inline]
    pub fn get(&self, as_id: AsId) -> Option<&AsTrustAnchor> {
        self.anchors.get(&as_id)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Verify that `as_id` is trusted AND cryptographically authorized to
    /// originate `prefix` (including more-specific sub-prefixes of an authorized block).
    pub fn is_prefix_authorized(&self, as_id: AsId, prefix: &LegacyPrefix) -> bool {
        let Some(anchor) = self.anchors.get(&as_id) else {
            return false;
        };
        anchor
            .authorized_prefixes
            .iter()
            .any(|auth| auth.covers(prefix))
    }
}

/// Cryptographic certificate issued by an Autonomous System binding a host's
/// `NodeId` to `as_id` until `expiry_unix` (`SEC-L3-03`).
///
/// Wire size: `8 + 64 = 72` bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AsHostCert {
    pub expiry_unix: u64,
    pub as_signature: [u8; 64],
}

pub const AS_HOST_CERT_WIRE_LEN: usize = 8 + 64;

impl fmt::Debug for AsHostCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsHostCert")
            .field("expiry_unix", &self.expiry_unix)
            .field("as_signature", &hex::encode(&self.as_signature[..8]))
            .finish()
    }
}

impl AsHostCert {
    fn signing_preimage(as_id: AsId, node_id: NodeId, expiry_unix: u64) -> [u8; 44] {
        let mut buf = [0u8; 44];
        buf[0..4].copy_from_slice(&as_id.to_be_bytes());
        buf[4..36].copy_from_slice(node_id.as_bytes());
        buf[36..44].copy_from_slice(&expiry_unix.to_be_bytes());
        buf
    }

    /// Issue a host membership certificate signed by the AS's Ed25519 identity.
    pub fn issue(
        as_id: AsId,
        as_identity: &RnetIdentity,
        host_node: NodeId,
        expiry_unix: u64,
    ) -> Result<Self, L3Error> {
        if as_id == AsId::UNSPECIFIED {
            return Err(L3Error::InvalidParameter("AsId::UNSPECIFIED cannot issue host certs"));
        }
        let preimage = Self::signing_preimage(as_id, host_node, expiry_unix);
        let as_signature = as_identity
            .sign(DOMAIN_HOST_CERT, &preimage)
            .map_err(|_| L3Error::AuthFailed)?;
        Ok(Self {
            expiry_unix,
            as_signature,
        })
    }

    /// Verify that `as_id` in `trust` genuinely certified `host_node` and that
    /// the certificate has not expired at `now_unix`.
    pub fn verify(
        &self,
        as_id: AsId,
        host_node: NodeId,
        trust: &AsTrustStore,
        now_unix: u64,
    ) -> Result<(), L3Error> {
        if now_unix > self.expiry_unix {
            return Err(L3Error::Expired);
        }
        let anchor = trust.get(as_id).ok_or(L3Error::UntrustedAs)?;
        let preimage = Self::signing_preimage(as_id, host_node, self.expiry_unix);
        if !verify_sig(
            &anchor.ed25519_pub,
            DOMAIN_HOST_CERT,
            &preimage,
            &self.as_signature,
        ) {
            return Err(L3Error::AuthFailed);
        }
        Ok(())
    }

    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), L3Error> {
        w.write_u64(self.expiry_unix)?;
        w.write_bytes(&self.as_signature)?;
        Ok(())
    }

    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, L3Error> {
        let expiry_unix = r.read_u64()?;
        let as_signature = r.read_array::<64>()?;
        Ok(Self {
            expiry_unix,
            as_signature,
        })
    }
}

/// Per-AS symmetric secret key used by stateless `BorderRouter`s to stamp and
/// verify 16-byte chained Hop Field MACs using `rnet_asm::wc_mac_m127`.
///
/// Scrubs all key material via `rnet_asm::secure_zero` on `Drop` and redacts `Debug`.
pub struct AsSecretKey {
    as_id: AsId,
    hf_key_r: SecretBytes<16>,
    hf_pad_key: SecretBytes<32>,
}

impl fmt::Debug for AsSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsSecretKey")
            .field("as_id", &self.as_id)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl AsSecretKey {
    /// Generate a fresh AS Hop Field secret key from the OS CSPRNG (`OsRng`).
    pub fn generate(as_id: AsId) -> Self {
        let mut master = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut master);
        let key = Self::from_master_secret(as_id, master);
        rnet_asm::secure_zero(&mut master);
        key
    }

    /// Derive domain-separated M127 evaluation and OTP pad keys from a 32-byte
    /// master secret, immediately scrubbing the input master copy.
    pub fn from_master_secret(as_id: AsId, mut master: [u8; 32]) -> Self {
        let salt = as_id.to_be_bytes();
        let hf_key_r = hkdf_derive::<16>(&master, &salt, DOMAIN_HF_KEY_R, &[])
            .expect("fixed 16B HKDF expansion never fails");
        let hf_pad_key = hkdf_derive::<32>(&master, &salt, DOMAIN_HF_PAD_KEY, &[])
            .expect("fixed 32B HKDF expansion never fails");
        rnet_asm::secure_zero(&mut master);
        Self {
            as_id,
            hf_key_r,
            hf_pad_key,
        }
    }

    /// Deterministic constructor for reproducible unit and integration tests ONLY.
    ///
    /// SECURITY: NEVER call this in production daemons (`SEC-STACK-01`).
    pub fn from_seed(as_id: AsId, seed: u64) -> Self {
        let mut h = Sha256::new();
        h.update(DOMAIN_TEST_AS_SECRET);
        h.update(as_id.to_be_bytes());
        h.update(seed.to_be_bytes());
        let digest = h.finalize();
        let mut master = [0u8; 32];
        master.copy_from_slice(&digest);
        let key = Self::from_master_secret(as_id, master);
        rnet_asm::secure_zero(&mut master);
        key
    }

    /// Clone secret material into a new `Drop`-zeroizing `AsSecretKey` (e.g. to
    /// provision multiple border routers belonging to the same AS).
    pub fn clone_secret(&self) -> Self {
        Self {
            as_id: self.as_id,
            hf_key_r: SecretBytes::new(*self.hf_key_r.as_bytes()),
            hf_pad_key: SecretBytes::new(*self.hf_pad_key.as_bytes()),
        }
    }

    #[inline]
    pub const fn as_id(&self) -> AsId {
        self.as_id
    }

    /// Derive the fresh 16-byte per-hop OTP pad for `wc_mac_m127` (`SEC-CORE-01`).
    ///
    /// Binds ALL hop fields `(path_nonce, path_timestamp, expiry, as_id, ingress,
    /// egress, dir, jurisdiction, prev_hf_mac)` so multi-egress beacon fan-out
    /// (e.g. finalizing on `LOCAL` and extending on `if2`/`if3`) NEVER reuses an
    /// OTP pad under the same `hf_key_r`.
    fn derive_hf_pad(
        &self,
        prev_hf_mac: &[u8; 16],
        path_nonce: &[u8; 16],
        path_timestamp: u64,
        hf: &HopField,
    ) -> [u8; 16] {
        let ts_be = path_timestamp.to_be_bytes();
        let exp_be = hf.expiry.to_be_bytes();
        let as_be = hf.as_id.to_be_bytes();
        let in_be = hf.ingress.to_be_bytes();
        let out_be = hf.egress.to_be_bytes();
        let dir_b = [hf.dir as u8];
        let jur_be = hf.jurisdiction.to_be_bytes();

        let mut pad_full = hmac_sha256_parts(
            self.hf_pad_key.as_bytes(),
            DOMAIN_HF_MAC_PAD,
            &[
                path_nonce,
                &ts_be,
                &exp_be,
                &as_be,
                &in_be,
                &out_be,
                &dir_b,
                &jur_be,
                prev_hf_mac,
            ],
        );
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&pad_full[..16]);
        rnet_asm::secure_zero(&mut pad_full);
        pad
    }

    /// Compute the 16-byte chained Hop Field MAC using `rnet_asm::wc_mac_m127`
    /// with a fresh per-hop domain-separated OTP pad derived via
    /// `rnet_core::crypto::hmac_sha256_parts` (`SEC-CORE-01`, `SEC-L3-02`, `SEC-L3-05`).
    pub fn compute_hf_mac(
        &self,
        prev_hf_mac: &[u8; 16],
        path_nonce: &[u8; 16],
        path_timestamp: u64,
        hf: &HopField,
    ) -> [u8; 16] {
        let ts_be = path_timestamp.to_be_bytes();
        let exp_be = hf.expiry.to_be_bytes();
        let as_be = hf.as_id.to_be_bytes();
        let in_be = hf.ingress.to_be_bytes();
        let out_be = hf.egress.to_be_bytes();
        let dir_b = [hf.dir as u8];
        let jur_be = hf.jurisdiction.to_be_bytes();

        let mut pad = self.derive_hf_pad(prev_hf_mac, path_nonce, path_timestamp, hf);

        // Canonical fixed-length authenticated message (77 bytes) binding every
        // forwarding-plane field and jurisdiction tag.
        let mut msg = [0u8; 18 + 16 + 8 + 8 + 4 + 2 + 2 + 1 + 2 + 16];
        let mut o = 0usize;
        msg[o..o + 18].copy_from_slice(DOMAIN_HF_MAC_MSG);
        o += 18;
        msg[o..o + 16].copy_from_slice(prev_hf_mac);
        o += 16;
        msg[o..o + 8].copy_from_slice(&ts_be);
        o += 8;
        msg[o..o + 8].copy_from_slice(&exp_be);
        o += 8;
        msg[o..o + 4].copy_from_slice(&as_be);
        o += 4;
        msg[o..o + 2].copy_from_slice(&in_be);
        o += 2;
        msg[o..o + 2].copy_from_slice(&out_be);
        o += 2;
        msg[o] = dir_b[0];
        o += 1;
        msg[o..o + 2].copy_from_slice(&jur_be);
        o += 2;
        msg[o..o + 16].copy_from_slice(path_nonce);

        let tag = rnet_asm::wc_mac_m127(self.hf_key_r.as_bytes(), &pad, &msg);
        rnet_asm::secure_zero(&mut pad);
        tag
    }

    /// Constant-time verification of a Hop Field's 16-byte MAC (`rnet_asm::ct_eq_16`).
    pub fn verify_hf_mac(
        &self,
        prev_hf_mac: &[u8; 16],
        path_nonce: &[u8; 16],
        path_timestamp: u64,
        hf: &HopField,
    ) -> bool {
        let expected = self.compute_hf_mac(prev_hf_mac, path_nonce, path_timestamp, hf);
        rnet_asm::ct_eq_16(&expected, &hf.mac)
    }
}

/// Complete Autonomous System control-plane authority holding both the AS's
/// Ed25519 identity (for signing PCBs and `AsHostCert`s) and its symmetric
/// `AsSecretKey` (for stamping/verifying data-plane Hop Field MACs).
pub struct AsAuthority {
    as_id: AsId,
    jurisdiction: JurisdictionTag,
    identity: RnetIdentity,
    hf_secret: AsSecretKey,
    authorized_prefixes: Vec<LegacyPrefix>,
}

impl fmt::Debug for AsAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsAuthority")
            .field("as_id", &self.as_id)
            .field("jurisdiction", &self.jurisdiction)
            .field("ed25519_pub", &hex::encode(self.identity.ed25519_pub()))
            .field("authorized_prefixes", &self.authorized_prefixes)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl AsAuthority {
    /// Generate a fresh AS authority backed by OS CSPRNG (`OsRng`).
    pub fn generate(
        as_id: AsId,
        jurisdiction: JurisdictionTag,
        authorized_prefixes: Vec<LegacyPrefix>,
    ) -> Result<Self, L3Error> {
        if as_id == AsId::UNSPECIFIED {
            return Err(L3Error::InvalidParameter("AsId::UNSPECIFIED is reserved"));
        }
        Ok(Self {
            as_id,
            jurisdiction,
            identity: RnetIdentity::generate(),
            hf_secret: AsSecretKey::generate(as_id),
            authorized_prefixes,
        })
    }

    /// Deterministic constructor for reproducible tests ONLY (`SEC-STACK-01`).
    pub fn from_seed(
        as_id: AsId,
        jurisdiction: JurisdictionTag,
        seed: u64,
        authorized_prefixes: Vec<LegacyPrefix>,
    ) -> Result<Self, L3Error> {
        if as_id == AsId::UNSPECIFIED {
            return Err(L3Error::InvalidParameter("AsId::UNSPECIFIED is reserved"));
        }
        Ok(Self {
            as_id,
            jurisdiction,
            identity: RnetIdentity::from_seed(seed),
            hf_secret: AsSecretKey::from_seed(as_id, seed),
            authorized_prefixes,
        })
    }

    #[inline]
    pub const fn as_id(&self) -> AsId {
        self.as_id
    }

    #[inline]
    pub const fn jurisdiction(&self) -> JurisdictionTag {
        self.jurisdiction
    }

    #[inline]
    pub fn identity(&self) -> &RnetIdentity {
        &self.identity
    }

    #[inline]
    pub fn hf_secret(&self) -> &AsSecretKey {
        &self.hf_secret
    }

    #[inline]
    pub fn authorized_prefixes(&self) -> &[LegacyPrefix] {
        &self.authorized_prefixes
    }

    /// Export the public `AsTrustAnchor` for installation in `AsTrustStore`.
    pub fn trust_anchor(&self) -> AsTrustAnchor {
        AsTrustAnchor {
            as_id: self.as_id,
            ed25519_pub: self.identity.ed25519_pub(),
            jurisdiction: self.jurisdiction,
            authorized_prefixes: self.authorized_prefixes.clone(),
        }
    }

    /// Issue a signed `AsHostCert` authorizing `host_node` to originate packets
    /// from this AS until `expiry_unix`.
    pub fn issue_host_cert(
        &self,
        host_node: NodeId,
        expiry_unix: u64,
    ) -> Result<AsHostCert, L3Error> {
        AsHostCert::issue(self.as_id, &self.identity, host_node, expiry_unix)
    }

    /// Stamp a Hop Field with this AS's chained M127 MAC.
    pub fn stamp_hop_field(
        &self,
        prev_hf_mac: &[u8; 16],
        path_nonce: &[u8; 16],
        path_timestamp: u64,
        ingress: InterfaceId,
        egress: InterfaceId,
        dir: PathDirection,
        expiry: u64,
    ) -> HopField {
        let mut hf = HopField {
            as_id: self.as_id,
            ingress,
            egress,
            jurisdiction: self.jurisdiction,
            dir,
            expiry,
            mac: [0u8; 16],
        };
        hf.mac = self
            .hf_secret
            .compute_hf_mac(prev_hf_mac, path_nonce, path_timestamp, &hf);
        hf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec_core_01_hf_otp_pad_unique_across_multi_egress_fanout() {
        let secret = AsSecretKey::from_seed(AsId(200), 42);
        let prev = [0x5Au8; 16];
        let nonce = [0xA5u8; 16];
        let ts = 1_750_000_000u64;

        let base = HopField {
            as_id: AsId(200),
            ingress: InterfaceId(1),
            egress: InterfaceId::LOCAL,
            jurisdiction: JurisdictionTag::CH,
            dir: PathDirection::Forward,
            expiry: ts + 3600,
            mac: [0u8; 16],
        };
        let variants = [
            base,
            HopField {
                egress: InterfaceId(2),
                ..base
            },
            HopField {
                egress: InterfaceId(3),
                ..base
            },
            HopField {
                ingress: InterfaceId(4),
                ..base
            },
            HopField {
                expiry: ts + 1800,
                ..base
            },
            HopField {
                jurisdiction: JurisdictionTag::DE,
                ..base
            },
            HopField {
                dir: PathDirection::Reverse,
                ..base
            },
        ];

        let mut pads = Vec::new();
        for v in &variants {
            let p = secret.derive_hf_pad(&prev, &nonce, ts, v);
            assert!(
                !pads.contains(&p),
                "OTP pad reused across distinct HopField variant {v:?}"
            );
            pads.push(p);
        }
    }
}
