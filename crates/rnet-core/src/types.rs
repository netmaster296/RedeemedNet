//! Strongly-typed RedeemedNet network identifiers and canonical wire magic bytes.

use core::cmp::Ordering;
use core::fmt;

use sha2::{Digest, Sha256};

/// Canonical 4-byte protocol magic constants and wire version for all RedeemedNet layers.
pub mod magic {
    /// Current RedeemedNet wire protocol version.
    pub const PROTOCOL_VERSION: u8 = 1;
    /// L2 authenticated link fabric (`rnet-l2`, replaces Ethernet/ARP/STP).
    pub const MAGIC_L2: [u8; 4] = *b"RNL2";
    /// L3 path-aware SCION-style network layer (`rnet-l3`, replaces IP/BGP/NAT).
    pub const MAGIC_L3: [u8; 4] = *b"RNL3";
    /// L4/L5 `newnet` Wire v2 session transport (`netmaster296/newnet`).
    pub const MAGIC_L4_NEWNET: [u8; 4] = *b"NEW1";
    /// L5.5 blinded Kademlia DHT & SMT naming (`rnet-name`, replaces DNS/WebPKI).
    pub const MAGIC_NAME: [u8; 4] = *b"RNNM";
    /// L7 capability-based object & RPC protocol (`rnet-app`, replaces HTTP/Cookies).
    pub const MAGIC_APP: [u8; 4] = *b"RNAP";
    /// Unified full-stack outer demux envelope (`rnet-stack`).
    pub const MAGIC_STACK: [u8; 4] = *b"RNST";
    /// Encrypted-at-rest storage container (`rnet-core::crypto`).
    pub const MAGIC_AT_REST: [u8; 4] = *b"RNAR";
}

/// Cryptographic 256-bit node identifier derived canonically as
/// `SHA-256("rnet-v1:core:node-id\0" || ed25519_public_key)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    /// All-zero sentinel node identifier.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Construct directly from raw 32 bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the canonical `NodeId` from a 32-byte Ed25519 verifying key.
    pub fn from_ed25519_pub(ed25519_pub: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"rnet-v1:core:node-id\0");
        h.update(ed25519_pub);
        let digest = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    /// Constant-time equality using `rnet_asm::ct_eq_32`.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        rnet_asm::ct_eq_32(&self.0, &other.0)
    }

    /// 256-bit XOR distance (AVX2-accelerated when `asm-accel` is enabled).
    #[inline]
    pub fn xor_distance(&self, other: &Self) -> [u8; 32] {
        rnet_asm::xor_distance_32(&self.0, &other.0)
    }

    /// MSB-first common prefix bit length (`0..=256`).
    #[inline]
    pub fn common_prefix_len(&self, other: &Self) -> u32 {
        rnet_asm::common_prefix_len_32(&self.0, &other.0)
    }

    /// Classic Kademlia k-bucket index (`0..=255`, `None` if equal).
    #[inline]
    pub fn kademlia_bucket(&self, other: &Self) -> Option<u8> {
        rnet_asm::kademlia_bucket_index(&self.0, &other.0)
    }

    /// Compare two peer IDs by XOR distance from `self`.
    #[inline]
    pub fn cmp_distance(&self, a: &Self, b: &Self) -> Ordering {
        rnet_asm::xor_distance_cmp(&self.0, &a.0, &b.0)
    }

    /// Lowercase 64-character hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Short 16-hex-char fingerprint for concise diagnostics.
    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..8])
    }

    /// Parse a lowercase or `rn1-`-prefixed 64-hex-character `NodeId`.
    pub fn from_hex(s: &str) -> Option<Self> {
        let stripped = s.strip_prefix("rn1-").unwrap_or(s);
        if stripped.len() != 64 {
            return None;
        }
        let raw = hex::decode(stripped).ok()?;
        let arr: [u8; 32] = raw.as_slice().try_into().ok()?;
        Some(Self(arr))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId(rn1-{})", self.short_hex())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rn1-{}", self.to_hex())
    }
}

/// Autonomous System identifier for L3 path-aware routing (`rnet-l3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AsId(pub u32);

impl AsId {
    pub const UNSPECIFIED: Self = Self(0);

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    #[inline]
    pub const fn from_be_bytes(b: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(b))
    }
}

impl fmt::Display for AsId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AS{}", self.0)
    }
}

/// Authenticated L2 point-to-point or virtual link session identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LinkId(pub u64);

impl LinkId {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    #[inline]
    pub const fn from_be_bytes(b: [u8; 8]) -> Self {
        Self(u64::from_be_bytes(b))
    }
}

impl fmt::Display for LinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "link:{:016x}", self.0)
    }
}

/// Switch / border-router ingress or egress interface identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct InterfaceId(pub u16);

impl InterfaceId {
    /// Local host termination (no external egress hop).
    pub const LOCAL: Self = Self(0);

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    #[inline]
    pub const fn from_be_bytes(b: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(b))
    }
}

impl fmt::Display for InterfaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "if{}", self.0)
    }
}

/// Monotonic key, cookie, beacon, or naming epoch counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Epoch(pub u64);

impl Epoch {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    #[inline]
    pub const fn from_be_bytes(b: [u8; 8]) -> Self {
        Self(u64::from_be_bytes(b))
    }
}

impl fmt::Display for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "epoch:{}", self.0)
    }
}

/// Cryptographically authenticated jurisdiction / sovereignty policy tag
/// (ISO-3166 numeric codes or private ISD policy tags) carried in L3 PCBs & HFs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct JurisdictionTag(pub u16);

impl JurisdictionTag {
    pub const UNSPECIFIED: Self = Self(0);
    pub const US: Self = Self(840);
    pub const GB: Self = Self(826);
    pub const CH: Self = Self(756);
    pub const DE: Self = Self(276);
    pub const JP: Self = Self(392);
    pub const EU_BLOC: Self = Self(901);

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    #[inline]
    pub const fn from_be_bytes(b: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(b))
    }
}

impl fmt::Display for JurisdictionTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JUR({})", self.0)
    }
}
