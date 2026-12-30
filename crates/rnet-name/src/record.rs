//! Self-certifying zones, canonical name normalization, atomic signed naming
//! records, subzone delegations, and blinded AEAD storage boxes (`SEC-NAME-01`, `SEC-NAME-02`).

use core::fmt;
use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;
use rand::RngCore;
use rnet_core::magic::{MAGIC_NAME, PROTOCOL_VERSION};
use rnet_core::{
    aead_open, aead_seal, hkdf_derive, verify_sig, AsId, Epoch, NodeId, RnetIdentity, SecretBytes,
    WireReader, WireWriter,
};

use crate::error::NameError;

/// Maximum length of a single canonical label in bytes (RFC 1035 / GNS compatible).
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum total canonical name length in bytes.
pub const MAX_NAME_LEN: usize = 255;
/// Maximum number of subzone delegation hops permitted during resolution.
pub const MAX_DELEGATION_DEPTH: usize = 8;
/// Maximum locator hint length in bytes.
pub const MAX_LOCATOR_HINT_LEN: usize = 256;
/// Maximum number of capability strings attached to a `NameRecord`.
pub const MAX_CAPABILITIES: usize = 16;
/// Maximum byte length of a single capability string.
pub const MAX_CAPABILITY_LEN: usize = 64;
/// Maximum encrypted record box wire length accepted on the DHT.
pub const MAX_ENCRYPTED_BOX_LEN: usize = 8_192;
/// Apex label used when resolving a petname anchor directly.
pub const APEX_LABEL: &str = "@";

const WIRE_TAG_NAME_RECORD: u8 = 0x10;
const WIRE_TAG_DELEGATION_RECORD: u8 = 0x11;
const WIRE_TAG_SIGNED_NAME_RECORD: u8 = 0x12;
const WIRE_TAG_SIGNED_DELEGATION_RECORD: u8 = 0x13;
const WIRE_TAG_ZONE_ENTRY_ENDPOINT: u8 = 0x14;
const WIRE_TAG_ZONE_ENTRY_DELEGATION: u8 = 0x15;
const WIRE_TAG_ENCRYPTED_BOX: u8 = 0x16;

/// Self-certifying zone root public key (raw 32-byte Ed25519 verifying key).
///
/// Replaces ICANN root zones and X.509 WebPKI Certificate Authorities: trust
/// is anchored directly in the zone's cryptographic public key (GNS RFC 9498).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZoneKey(pub [u8; 32]);

impl ZoneKey {
    /// Construct from raw 32-byte Ed25519 public key bytes (validates curve point).
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, NameError> {
        VerifyingKey::from_bytes(&bytes).map_err(|_| NameError::AuthenticationFailed)?;
        Ok(Self(bytes))
    }

    /// Extract the zone root public key from an `RnetIdentity`.
    pub fn from_identity(identity: &RnetIdentity) -> Self {
        Self(identity.ed25519_pub())
    }

    /// Borrow the raw 32-byte verifying key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality comparison using `rnet_asm::ct_eq_32`.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        rnet_asm::ct_eq_32(&self.0, &other.0)
    }

    /// Canonical RedeemedNet `NodeId` associated with this zone key.
    pub fn node_id(&self) -> NodeId {
        NodeId::from_ed25519_pub(&self.0)
    }

    /// Validate that this key decodes to a valid Ed25519 verifying point.
    pub fn validate(&self) -> Result<(), NameError> {
        VerifyingKey::from_bytes(&self.0).map_err(|_| NameError::AuthenticationFailed)?;
        Ok(())
    }

    /// Lowercase 64-character hex representation.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse a lowercase 64-character hex string (optionally prefixed with `zk-`).
    pub fn from_hex(s: &str) -> Option<Self> {
        let stripped = s.strip_prefix("zk-").unwrap_or(s);
        if stripped.len() != 64 {
            return None;
        }
        let raw = hex::decode(stripped).ok()?;
        let arr: [u8; 32] = raw.as_slice().try_into().ok()?;
        Self::from_bytes(arr).ok()
    }
}

impl fmt::Debug for ZoneKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZoneKey(zk-{})", hex::encode(&self.0[..8]))
    }
}

impl fmt::Display for ZoneKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "zk-{}", self.to_hex())
    }
}

// =========================================================================
// Canonical Label / Name Normalization & Blinded Derivations (SEC-NAME-01)
// =========================================================================

/// Normalize and strictly validate a single zone label (`1..=63` ASCII `[a-z0-9_-]`
/// or the single-character apex marker `"@"`).
pub fn normalize_label(label: &str) -> Result<String, NameError> {
    if label == APEX_LABEL {
        return Ok(APEX_LABEL.to_string());
    }
    if label.is_empty() {
        return Err(NameError::InvalidName("empty label"));
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(NameError::InvalidName("label exceeds 63 bytes"));
    }
    let lower = label.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(NameError::InvalidName("label cannot start or end with '-'"));
    }
    if !bytes
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
    {
        return Err(NameError::InvalidName("label contains disallowed characters"));
    }
    Ok(lower)
}

/// Normalize a dot-separated hierarchical RedeemedNet name into canonical lowercase
/// labels (left-to-right: `[leaf, ..., subzone, anchor]`).
///
/// Strips at most one optional trailing dot. Enforces `1..=255` total length,
/// per-label syntax/length bounds (allowing a `zk-<64-hex>` self-certifying root
/// anchor in the rightmost position), and rejects empty labels or control chars.
pub fn normalize_name(name: &str) -> Result<Vec<String>, NameError> {
    if name.is_empty() {
        return Err(NameError::InvalidName("empty name"));
    }
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN {
        return Err(NameError::InvalidName("name length out of bounds (1..=255)"));
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(NameError::InvalidName("leading or double trailing dot"));
    }
    let raw_parts: Vec<&str> = trimmed.split('.').collect();
    if raw_parts.len() > MAX_DELEGATION_DEPTH + 2 {
        return Err(NameError::DelegationDepthExceeded);
    }
    let mut out = Vec::with_capacity(raw_parts.len());
    for (idx, part) in raw_parts.iter().enumerate() {
        let is_rightmost = idx + 1 == raw_parts.len();
        if is_rightmost && part.to_ascii_lowercase().starts_with("zk-") {
            let lower = part.to_ascii_lowercase();
            if ZoneKey::from_hex(&lower).is_none() {
                return Err(NameError::InvalidName("invalid self-certifying zk- zone anchor"));
            }
            out.push(lower);
        } else {
            if *part == APEX_LABEL {
                return Err(NameError::InvalidName("apex '@' cannot appear in hierarchical query"));
            }
            out.push(normalize_label(part)?);
        }
    }
    Ok(out)
}

/// Compute the domain-separated 256-bit `label_hash` binding `(zone_key, canonical_label)`.
///
/// Prevents cross-zone or cross-label record transplantation and serves as the
/// 256-bit key in the zone's Sparse Merkle Tree.
pub fn hash_label(zone_key: &ZoneKey, canonical_label: &str) -> [u8; 32] {
    let key = blake3::derive_key("rnet-v1:name:label-hash", &zone_key.0);
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(&(canonical_label.len() as u16).to_be_bytes());
    h.update(canonical_label.as_bytes());
    *h.finalize().as_bytes()
}

/// Derive the blinded 256-bit DHT `storage_key` (`SEC-NAME-01`):
/// `BLAKE3_keyed(derive_key("rnet-v1:name:blind-key", zone_pub), epoch_salt || len(label) || label)`.
///
/// DHT storage and routing peers observe ONLY this opaque 32-byte key and NEVER
/// see the plaintext label or zone public key.
pub fn derive_storage_key(
    zone_key: &ZoneKey,
    epoch_salt: &[u8; 32],
    canonical_label: &str,
) -> [u8; 32] {
    let key = blake3::derive_key("rnet-v1:name:blind-key", &zone_key.0);
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(epoch_salt);
    h.update(&(canonical_label.len() as u16).to_be_bytes());
    h.update(canonical_label.as_bytes());
    *h.finalize().as_bytes()
}

/// Derive the 256-bit DHT lookup key for a zone's public `SignedTreeHead`.
///
/// Depends only on `zone_key`, leaking zero queried label information.
pub fn derive_sth_storage_key(zone_key: &ZoneKey) -> [u8; 32] {
    blake3::derive_key("rnet-v1:name:sth-key", &zone_key.0)
}

/// Derive the label-scoped AEAD `box_key` (`SEC-NAME-01`):
/// `HKDF-SHA256(ikm = zone_pub, salt = "rnet-v1:name:box-salt", domain = "rnet-v1:name:box-key", context = len(label) || label)`.
///
/// Returned inside `SecretBytes<32>` so the derived key is automatically
/// scrubbed via `rnet_asm::secure_zero` on `Drop`.
pub fn derive_box_key(
    zone_key: &ZoneKey,
    canonical_label: &str,
) -> Result<SecretBytes<32>, NameError> {
    let mut ctx = Vec::with_capacity(2 + canonical_label.len());
    ctx.extend_from_slice(&(canonical_label.len() as u16).to_be_bytes());
    ctx.extend_from_slice(canonical_label.as_bytes());
    Ok(hkdf_derive::<32>(
        &zone_key.0,
        b"rnet-v1:name:box-salt",
        b"rnet-v1:name:box-key",
        &ctx,
    )?)
}

fn validate_safe_text(s: &str, max_len: usize) -> Result<(), NameError> {
    if s.len() > max_len {
        return Err(NameError::InvalidName("metadata string exceeds bound"));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(NameError::InvalidName("control character rejected"));
    }
    Ok(())
}

// =========================================================================
// Unified Atomic Endpoint Record & Subzone Delegation (SEC-NAME-02)
// =========================================================================

/// Unified atomic endpoint naming record replacing DNS A/AAAA/SRV/TXT + X.509 TLS certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameRecord {
    pub label_hash: [u8; 32],
    pub target_node: NodeId,
    pub target_as: AsId,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub locator_hint: Option<String>,
    pub capabilities: Vec<String>,
    pub monotonic_version: u64,
    pub inception_unix: u64,
    pub expiration_unix: u64,
    pub epoch: Epoch,
}

impl NameRecord {
    /// Validate structural, cryptographic key-binding, and timestamp-window invariants.
    pub fn validate_semantics(&self) -> Result<(), NameError> {
        if self.monotonic_version == 0 {
            return Err(NameError::RollbackDetected);
        }
        if self.inception_unix > self.expiration_unix {
            return Err(NameError::MalformedPacket("inception exceeds expiration"));
        }
        // Validate Ed25519 verifying key & strict binding to target_node
        VerifyingKey::from_bytes(&self.ed25519_pub)
            .map_err(|_| NameError::AuthenticationFailed)?;
        let derived_node = NodeId::from_ed25519_pub(&self.ed25519_pub);
        if !rnet_asm::ct_eq_32(self.target_node.as_bytes(), derived_node.as_bytes()) {
            return Err(NameError::AuthenticationFailed);
        }
        // Reject low-order all-zero X25519 public key
        if rnet_asm::ct_eq_32(&self.x25519_pub, &[0u8; 32]) {
            return Err(NameError::AuthenticationFailed);
        }
        if let Some(ref hint) = self.locator_hint {
            validate_safe_text(hint, MAX_LOCATOR_HINT_LEN)?;
        }
        if self.capabilities.len() > MAX_CAPABILITIES {
            return Err(NameError::MalformedPacket("too many capabilities"));
        }
        for cap in &self.capabilities {
            if cap.is_empty() {
                return Err(NameError::MalformedPacket("empty capability"));
            }
            validate_safe_text(cap, MAX_CAPABILITY_LEN)?;
        }
        Ok(())
    }

    /// Encode into canonical big-endian wire bytes (used as signing preimage).
    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        self.validate_semantics()?;
        let mut w = WireWriter::with_max_len(4096);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_NAME_RECORD)?;
        w.write_bytes(&self.label_hash)?;
        w.write_node_id(&self.target_node)?;
        w.write_as_id(self.target_as)?;
        w.write_bytes(&self.ed25519_pub)?;
        w.write_bytes(&self.x25519_pub)?;
        match &self.locator_hint {
            Some(h) => {
                w.write_u8(1)?;
                w.write_str_u16(h)?;
            }
            None => {
                w.write_u8(0)?;
            }
        }
        w.write_u8(self.capabilities.len() as u8)?;
        for cap in &self.capabilities {
            w.write_str_u16(cap)?;
        }
        w.write_u64(self.monotonic_version)?;
        w.write_u64(self.inception_unix)?;
        w.write_u64(self.expiration_unix)?;
        w.write_epoch(self.epoch)?;
        Ok(w.into_vec())
    }

    /// Decode strictly from canonical big-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        let ver = r.read_u8()?;
        if ver != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        let tag = r.read_u8()?;
        if tag != WIRE_TAG_NAME_RECORD {
            return Err(NameError::MalformedPacket("unexpected record tag"));
        }
        let label_hash = r.read_array::<32>()?;
        let target_node = r.read_node_id()?;
        let target_as = r.read_as_id()?;
        let ed25519_pub = r.read_array::<32>()?;
        let x25519_pub = r.read_array::<32>()?;
        let has_hint = r.read_u8()?;
        let locator_hint = match has_hint {
            0 => None,
            1 => Some(r.read_str_u16(MAX_LOCATOR_HINT_LEN)?.to_string()),
            _ => return Err(NameError::MalformedPacket("invalid locator option flag")),
        };
        let cap_count = r.read_u8()? as usize;
        if cap_count > MAX_CAPABILITIES || cap_count.saturating_mul(2) > r.remaining() {
            return Err(NameError::MalformedPacket("capability count exceeds limit"));
        }
        let mut capabilities = Vec::with_capacity(cap_count);
        for _ in 0..cap_count {
            capabilities.push(r.read_str_u16(MAX_CAPABILITY_LEN)?.to_string());
        }
        let monotonic_version = r.read_u64()?;
        let inception_unix = r.read_u64()?;
        let expiration_unix = r.read_u64()?;
        let epoch = r.read_epoch()?;
        r.finish()?;

        let rec = Self {
            label_hash,
            target_node,
            target_as,
            ed25519_pub,
            x25519_pub,
            locator_hint,
            capabilities,
            monotonic_version,
            inception_unix,
            expiration_unix,
            epoch,
        };
        rec.validate_semantics()?;
        Ok(rec)
    }
}

/// Zone-signed unified atomic endpoint record (`SEC-NAME-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNameRecord {
    pub zone_key: ZoneKey,
    pub record: NameRecord,
    pub signature: [u8; 64],
}

impl SignedNameRecord {
    /// Sign `record` using the zone's `RnetIdentity` under domain `"rnet-v1:name:record-sig"`.
    pub fn sign(zone_identity: &RnetIdentity, record: NameRecord) -> Result<Self, NameError> {
        let zone_key = ZoneKey::from_identity(zone_identity);
        let preimage = record.encode()?;
        let signature = zone_identity.sign(b"rnet-v1:name:record-sig", &preimage)?;
        Ok(Self {
            zone_key,
            record,
            signature,
        })
    }

    /// Verify zone key match, label hash binding, Ed25519 `verify_strict` signature,
    /// `inception <= now_unix <= expiration`, and all record key-binding invariants.
    pub fn verify(
        &self,
        expected_zone: &ZoneKey,
        canonical_label: &str,
        now_unix: u64,
    ) -> Result<(), NameError> {
        if !self.zone_key.ct_eq(expected_zone) {
            return Err(NameError::AuthenticationFailed);
        }
        self.zone_key.validate()?;
        self.record.validate_semantics()?;

        let expected_label_hash = hash_label(expected_zone, canonical_label);
        if !rnet_asm::ct_eq_32(&self.record.label_hash, &expected_label_hash) {
            return Err(NameError::AuthenticationFailed);
        }
        let preimage = self.record.encode()?;
        if !verify_sig(
            &self.zone_key.0,
            b"rnet-v1:name:record-sig",
            &preimage,
            &self.signature,
        ) {
            return Err(NameError::AuthenticationFailed);
        }
        if now_unix < self.record.inception_unix {
            return Err(NameError::RecordPremature);
        }
        if now_unix > self.record.expiration_unix {
            return Err(NameError::RecordExpired);
        }
        Ok(())
    }

    /// Encode signed record with `MAGIC_NAME` framing.
    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        let rec_bytes = self.record.encode()?;
        let mut w = WireWriter::with_max_len(4096 + 128);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_SIGNED_NAME_RECORD)?;
        w.write_bytes(&self.zone_key.0)?;
        w.write_len_prefixed_u16(&rec_bytes)?;
        w.write_bytes(&self.signature)?;
        Ok(w.into_vec())
    }

    /// Decode signed record strictly (caller MUST still invoke `verify()`!).
    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_SIGNED_NAME_RECORD {
            return Err(NameError::MalformedPacket("unexpected signed record tag"));
        }
        let zone_key = ZoneKey::from_bytes(r.read_array::<32>()?)?;
        let rec_bytes = r.read_len_prefixed_u16(4096)?;
        let record = NameRecord::decode(rec_bytes)?;
        let signature = r.read_array::<64>()?;
        r.finish()?;
        Ok(Self {
            zone_key,
            record,
            signature,
        })
    }
}

/// Cryptographic subzone delegation binding a label in a parent zone to a child `ZoneKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationRecord {
    pub label_hash: [u8; 32],
    pub child_zone: ZoneKey,
    pub child_witnesses: Vec<[u8; 32]>,
    pub child_witness_threshold: u8,
    pub monotonic_version: u64,
    pub inception_unix: u64,
    pub expiration_unix: u64,
    pub epoch: Epoch,
}

impl DelegationRecord {
    pub fn validate_semantics(&self) -> Result<(), NameError> {
        if self.monotonic_version == 0 {
            return Err(NameError::RollbackDetected);
        }
        if self.inception_unix > self.expiration_unix {
            return Err(NameError::InvalidDelegation);
        }
        self.child_zone.validate()?;
        if self.child_witnesses.len() > 64 {
            return Err(NameError::InvalidDelegation);
        }
        let mut seen = BTreeSet::new();
        for w in &self.child_witnesses {
            VerifyingKey::from_bytes(w).map_err(|_| NameError::InvalidDelegation)?;
            if !seen.insert(*w) {
                return Err(NameError::InvalidPolicy("duplicate delegated child witness key"));
            }
        }
        if !self.child_witnesses.is_empty() {
            let t = self.child_witness_threshold as usize;
            if t == 0 || t > self.child_witnesses.len() || t * 2 <= self.child_witnesses.len() {
                return Err(NameError::InvalidPolicy(
                    "delegated child witness threshold must be strict majority",
                ));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        self.validate_semantics()?;
        let mut w = WireWriter::with_max_len(4096);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_DELEGATION_RECORD)?;
        w.write_bytes(&self.label_hash)?;
        w.write_bytes(&self.child_zone.0)?;
        w.write_u8(self.child_witnesses.len() as u8)?;
        for wk in &self.child_witnesses {
            w.write_bytes(wk)?;
        }
        w.write_u8(self.child_witness_threshold)?;
        w.write_u64(self.monotonic_version)?;
        w.write_u64(self.inception_unix)?;
        w.write_u64(self.expiration_unix)?;
        w.write_epoch(self.epoch)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_DELEGATION_RECORD {
            return Err(NameError::MalformedPacket("unexpected delegation tag"));
        }
        let label_hash = r.read_array::<32>()?;
        let child_zone = ZoneKey::from_bytes(r.read_array::<32>()?)?;
        let wcount = r.read_u8()? as usize;
        if wcount > 64 || wcount.saturating_mul(32) > r.remaining() {
            return Err(NameError::InvalidDelegation);
        }
        let mut child_witnesses = Vec::with_capacity(wcount);
        for _ in 0..wcount {
            child_witnesses.push(r.read_array::<32>()?);
        }
        let child_witness_threshold = r.read_u8()?;
        let monotonic_version = r.read_u64()?;
        let inception_unix = r.read_u64()?;
        let expiration_unix = r.read_u64()?;
        let epoch = r.read_epoch()?;
        r.finish()?;
        let rec = Self {
            label_hash,
            child_zone,
            child_witnesses,
            child_witness_threshold,
            monotonic_version,
            inception_unix,
            expiration_unix,
            epoch,
        };
        rec.validate_semantics()?;
        Ok(rec)
    }
}

/// Parent-zone signed cryptographic subzone delegation (`SEC-NAME-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDelegationRecord {
    pub parent_zone: ZoneKey,
    pub delegation: DelegationRecord,
    pub signature: [u8; 64],
}

impl SignedDelegationRecord {
    pub fn sign(
        parent_identity: &RnetIdentity,
        delegation: DelegationRecord,
    ) -> Result<Self, NameError> {
        let parent_zone = ZoneKey::from_identity(parent_identity);
        let preimage = delegation.encode()?;
        let signature = parent_identity.sign(b"rnet-v1:name:delegation-sig", &preimage)?;
        Ok(Self {
            parent_zone,
            delegation,
            signature,
        })
    }

    pub fn verify(
        &self,
        expected_parent: &ZoneKey,
        canonical_label: &str,
        now_unix: u64,
    ) -> Result<(), NameError> {
        if !self.parent_zone.ct_eq(expected_parent) {
            return Err(NameError::InvalidDelegation);
        }
        self.parent_zone.validate()?;
        self.delegation.validate_semantics()?;

        let expected_label_hash = hash_label(expected_parent, canonical_label);
        if !rnet_asm::ct_eq_32(&self.delegation.label_hash, &expected_label_hash) {
            return Err(NameError::InvalidDelegation);
        }
        let preimage = self.delegation.encode()?;
        if !verify_sig(
            &self.parent_zone.0,
            b"rnet-v1:name:delegation-sig",
            &preimage,
            &self.signature,
        ) {
            return Err(NameError::AuthenticationFailed);
        }
        if now_unix < self.delegation.inception_unix {
            return Err(NameError::RecordPremature);
        }
        if now_unix > self.delegation.expiration_unix {
            return Err(NameError::RecordExpired);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        let del_bytes = self.delegation.encode()?;
        let mut w = WireWriter::with_max_len(4096 + 128);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_SIGNED_DELEGATION_RECORD)?;
        w.write_bytes(&self.parent_zone.0)?;
        w.write_len_prefixed_u16(&del_bytes)?;
        w.write_bytes(&self.signature)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_SIGNED_DELEGATION_RECORD {
            return Err(NameError::MalformedPacket("unexpected signed delegation tag"));
        }
        let parent_zone = ZoneKey::from_bytes(r.read_array::<32>()?)?;
        let del_bytes = r.read_len_prefixed_u16(4096)?;
        let delegation = DelegationRecord::decode(del_bytes)?;
        let signature = r.read_array::<64>()?;
        r.finish()?;
        Ok(Self {
            parent_zone,
            delegation,
            signature,
        })
    }
}

/// Unified signed entry committed to a zone's Sparse Merkle Tree and blinded DHT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZoneEntry {
    Endpoint(SignedNameRecord),
    Delegation(SignedDelegationRecord),
}

impl ZoneEntry {
    pub fn label_hash(&self) -> [u8; 32] {
        match self {
            ZoneEntry::Endpoint(r) => r.record.label_hash,
            ZoneEntry::Delegation(d) => d.delegation.label_hash,
        }
    }

    pub fn monotonic_version(&self) -> u64 {
        match self {
            ZoneEntry::Endpoint(r) => r.record.monotonic_version,
            ZoneEntry::Delegation(d) => d.delegation.monotonic_version,
        }
    }

    pub fn zone_key(&self) -> ZoneKey {
        match self {
            ZoneEntry::Endpoint(r) => r.zone_key,
            ZoneEntry::Delegation(d) => d.parent_zone,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        let mut w = WireWriter::with_max_len(4096 + 160);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        match self {
            ZoneEntry::Endpoint(r) => {
                w.write_u8(WIRE_TAG_ZONE_ENTRY_ENDPOINT)?;
                let b = r.encode()?;
                w.write_len_prefixed_u16(&b)?;
            }
            ZoneEntry::Delegation(d) => {
                w.write_u8(WIRE_TAG_ZONE_ENTRY_DELEGATION)?;
                let b = d.encode()?;
                w.write_len_prefixed_u16(&b)?;
            }
        }
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        let tag = r.read_u8()?;
        let inner = r.read_len_prefixed_u16(4096 + 128)?;
        r.finish()?;
        match tag {
            WIRE_TAG_ZONE_ENTRY_ENDPOINT => Ok(ZoneEntry::Endpoint(SignedNameRecord::decode(inner)?)),
            WIRE_TAG_ZONE_ENTRY_DELEGATION => {
                Ok(ZoneEntry::Delegation(SignedDelegationRecord::decode(inner)?))
            }
            _ => Err(NameError::MalformedPacket("unknown zone entry tag")),
        }
    }

    /// Domain-separated BLAKE3 digest of this canonical signed entry committed as the SMT leaf value.
    pub fn value_hash(&self) -> Result<[u8; 32], NameError> {
        let encoded = self.encode()?;
        let mut h = blake3::Hasher::new();
        h.update(b"rnet-v1:name:entry-hash\0");
        h.update(&encoded);
        Ok(*h.finalize().as_bytes())
    }
}

// =========================================================================
// Blinded AEAD Encrypted Record Box (SEC-NAME-01)
// =========================================================================

/// AEAD-encrypted record container stored on DHT nodes (`SEC-NAME-01`).
///
/// DHT storage and routing nodes see ONLY `storage_key`, `version`, `box_salt`,
/// `nonce`, and `ciphertext` — zero plaintext label, zero zone key, and zero
/// plaintext record bytes ever appear on the wire or in DHT storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedRecordBox {
    pub storage_key: [u8; 32],
    pub version: u64,
    pub box_salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl EncryptedRecordBox {
    fn build_aad(
        storage_key: &[u8; 32],
        version: u64,
        box_salt: &[u8; 16],
        nonce: &[u8; 12],
    ) -> [u8; 74] {
        // MAGIC_NAME (4) + ver (1) + tag (1) + storage_key (32) + version (8) + box_salt (16) + nonce (12) = 74
        let mut aad = [0u8; 74];
        aad[0..4].copy_from_slice(&MAGIC_NAME);
        aad[4] = PROTOCOL_VERSION;
        aad[5] = WIRE_TAG_ENCRYPTED_BOX;
        aad[6..38].copy_from_slice(storage_key);
        aad[38..46].copy_from_slice(&version.to_be_bytes());
        aad[46..62].copy_from_slice(box_salt);
        aad[62..74].copy_from_slice(nonce);
        aad
    }

    /// Seal `plaintext` under `box_key` (`HKDF("rnet-v1:name:box-key", zone_pub || label)`)
    /// with a fresh CSPRNG `box_salt` + 96-bit `nonce` and explicit `(storage_key, version)` AAD.
    pub fn seal(
        zone_key: &ZoneKey,
        epoch_salt: &[u8; 32],
        canonical_label: &str,
        version: u64,
        plaintext: &[u8],
    ) -> Result<Self, NameError> {
        if version == 0 {
            return Err(NameError::RollbackDetected);
        }
        if plaintext.len() + 128 > MAX_ENCRYPTED_BOX_LEN {
            return Err(NameError::CapacityExceeded);
        }
        let storage_key = derive_storage_key(zone_key, epoch_salt, canonical_label);
        let box_key = derive_box_key(zone_key, canonical_label)?;

        let mut box_salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut box_salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let seal_key = hkdf_derive::<32>(
            box_key.as_bytes(),
            &box_salt,
            b"rnet-v1:name:box-seal",
            &version.to_be_bytes(),
        )?;
        let aad = Self::build_aad(&storage_key, version, &box_salt, &nonce);
        let ciphertext = aead_seal(seal_key.as_bytes(), &nonce, &aad, plaintext)?;
        Ok(Self {
            storage_key,
            version,
            box_salt,
            nonce,
            ciphertext,
        })
    }

    /// Open and authenticate this encrypted box for `(zone_key, epoch_salt, canonical_label)`.
    ///
    /// Fails closed if `storage_key` does not match, `box_key` (wrong label/zone)
    /// does not match, or any header/AAD/ciphertext bit was tampered.
    pub fn open(
        &self,
        zone_key: &ZoneKey,
        epoch_salt: &[u8; 32],
        canonical_label: &str,
    ) -> Result<Vec<u8>, NameError> {
        if self.version == 0 || self.ciphertext.len() < 16 {
            return Err(NameError::AuthenticationFailed);
        }
        let expected_storage_key = derive_storage_key(zone_key, epoch_salt, canonical_label);
        if !rnet_asm::ct_eq_32(&self.storage_key, &expected_storage_key) {
            return Err(NameError::AuthenticationFailed);
        }
        let box_key = derive_box_key(zone_key, canonical_label)?;
        let seal_key = hkdf_derive::<32>(
            box_key.as_bytes(),
            &self.box_salt,
            b"rnet-v1:name:box-seal",
            &self.version.to_be_bytes(),
        )?;
        let aad = Self::build_aad(&self.storage_key, self.version, &self.box_salt, &self.nonce);
        let pt = aead_open(seal_key.as_bytes(), &self.nonce, &aad, &self.ciphertext)?;
        Ok(pt)
    }

    /// Encode box to bounded `MAGIC_NAME` wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, NameError> {
        let mut w = WireWriter::with_max_len(MAX_ENCRYPTED_BOX_LEN);
        w.write_magic(MAGIC_NAME)?;
        w.write_u8(PROTOCOL_VERSION)?;
        w.write_u8(WIRE_TAG_ENCRYPTED_BOX)?;
        w.write_bytes(&self.storage_key)?;
        w.write_u64(self.version)?;
        w.write_bytes(&self.box_salt)?;
        w.write_bytes(&self.nonce)?;
        w.write_len_prefixed_u16(&self.ciphertext)?;
        Ok(w.into_vec())
    }

    /// Decode box strictly from `MAGIC_NAME` wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, NameError> {
        if bytes.len() > MAX_ENCRYPTED_BOX_LEN {
            return Err(NameError::MalformedPacket("encrypted box exceeds max size"));
        }
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_NAME)?;
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(NameError::MalformedPacket("unsupported protocol version"));
        }
        if r.read_u8()? != WIRE_TAG_ENCRYPTED_BOX {
            return Err(NameError::MalformedPacket("unexpected encrypted box tag"));
        }
        let storage_key = r.read_array::<32>()?;
        let version = r.read_u64()?;
        let box_salt = r.read_array::<16>()?;
        let nonce = r.read_array::<12>()?;
        let ct = r.read_len_prefixed_u16(MAX_ENCRYPTED_BOX_LEN - 76)?.to_vec();
        r.finish()?;
        if ct.len() < 16 {
            return Err(NameError::MalformedPacket("truncated AEAD ciphertext"));
        }
        Ok(Self {
            storage_key,
            version,
            box_salt,
            nonce,
            ciphertext: ct,
        })
    }
}
