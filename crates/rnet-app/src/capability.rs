//! Unforgeable, monotonically attenuable capability tokens (`SEC-APP-01`,
//! `SEC-APP-02`, `SEC-APP-04`).
//!
//! Architecture:
//! - Root grant minted and Ed25519-signed (`verify_strict`) by the authority's
//!   `RnetIdentity`, plus an initial secret-keyed Macaroon HMAC-SHA256 chain
//!   tag computed under the authority's private `mac_root_key`.
//! - Holders can attenuate tokens offline by appending strictly narrower
//!   `Caveat`s (`ActionSubset`, `PathPrefix`, `MaxExpiry`, `NotBefore`,
//!   `HolderBinding`, `AudienceBinding`, `MaxUses`), advancing the one-way
//!   HMAC-SHA256 chain tag (`tag_{i+1} = HMAC(tag_i, i || caveat)`).
//! - Because `mac_root_key` never leaves the authority/verifier and HMAC-SHA256
//!   is one-way, delegatees cannot strip, reorder, or alter caveats.
//! - Verifiers enforce strict monotonic narrowing across the full caveat chain,
//!   constant-time verification (`rnet_asm::ct_eq_32`), binding to
//!   `(holder, audience, session_binding_hash, now_unix)`, two-phase bounded
//!   `MaxUses` replay tracking, and `Drop` zeroization (`rnet_asm::secure_zero`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use rand::RngCore;
use rnet_core::{
    hkdf_derive, hmac_sha256_parts, verify_sig, NodeId, RnetIdentity, SecretBytes, WireReader,
    WireWriter,
};

use crate::error::AppError;
use crate::validate::{is_path_within_prefix, validate_resource_path, MAX_RESOURCE_LEN};

/// Canonical 4-byte container magic for serialized capability tokens.
pub const CAP_TOKEN_MAGIC: [u8; 4] = *b"RNC1";
/// Maximum permitted caveat chain depth (`SEC-APP-04`).
pub const MAX_CAVEAT_DEPTH: usize = 32;
/// Maximum encoded length of a single serialized caveat.
pub const MAX_CAVEAT_ENCODED_LEN: usize = MAX_RESOURCE_LEN + 64;
/// Maximum encoded byte length of an entire serialized capability token.
pub const MAX_CAPABILITY_LEN: usize = 16 * 1024;
/// Maximum number of tracked `MaxUses` nonce entries globally before fail-closed.
pub const MAX_TRACKED_NONCES: usize = 4096;
/// Maximum number of simultaneously tracked `MaxUses` nonces per `token_id`.
pub const MAX_NONCES_PER_TOKEN: usize = 16;
/// Maximum number of simultaneously tracked `MaxUses` nonces per `holder` `NodeId`.
pub const MAX_NONCES_PER_HOLDER: usize = 64;
/// Maximum number of explicitly revoked token IDs cached by a verifier.
pub const MAX_REVOKED_TOKENS: usize = 4096;

/// Private RAII byte buffer that scrubs its heap storage on `Drop`.
struct ZeroizingVec(Vec<u8>);

impl ZeroizingVec {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.0);
    }
}

const DOMAIN_CAP_ROOT_SIG: &[u8] = b"rnet-v1:app:cap-root-sig";
const DOMAIN_CAP_MAC_ROOT: &[u8] = b"rnet-v1:app:cap-mac-root";
const DOMAIN_CAP_MAC_CAVEAT: &[u8] = b"rnet-v1:app:cap-mac-caveat";
const DOMAIN_CAP_USE_KEY: &[u8] = b"rnet-v1:app:cap-use-key\x00";
const DOMAIN_CAP_DERIVED_MAC: &[u8] = b"rnet-v1:app:cap-derived-mac-root";

const CAVEAT_TAG_ACTION_SUBSET: u8 = 1;
const CAVEAT_TAG_PATH_PREFIX: u8 = 2;
const CAVEAT_TAG_MAX_EXPIRY: u8 = 3;
const CAVEAT_TAG_NOT_BEFORE: u8 = 4;
const CAVEAT_TAG_HOLDER_BINDING: u8 = 5;
const CAVEAT_TAG_AUDIENCE_BINDING: u8 = 6;
const CAVEAT_TAG_MAX_USES: u8 = 7;

/// Bitmask of authorized Layer 7 application methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MethodMask(u16);

impl MethodMask {
    pub const GET: Self = Self(1 << 0);
    pub const HEAD: Self = Self(1 << 1);
    pub const PUT: Self = Self(1 << 2);
    pub const POST: Self = Self(1 << 3);
    pub const DELETE: Self = Self(1 << 4);
    pub const RPC: Self = Self(1 << 5);
    pub const ADMIN: Self = Self(1 << 6);

    /// Read-only methods (`GET | HEAD`).
    pub const READ_ONLY: Self = Self(Self::GET.0 | Self::HEAD.0);
    /// Standard object read/write methods (`GET | HEAD | PUT | POST | DELETE`).
    pub const READ_WRITE: Self =
        Self(Self::GET.0 | Self::HEAD.0 | Self::PUT.0 | Self::POST.0 | Self::DELETE.0);
    /// Union of all defined method bits.
    pub const ALL: Self = Self(
        Self::GET.0
            | Self::HEAD.0
            | Self::PUT.0
            | Self::POST.0
            | Self::DELETE.0
            | Self::RPC.0
            | Self::ADMIN.0,
    );

    /// Construct from raw wire bits, rejecting zero or unknown reserved bits.
    pub const fn from_bits(bits: u16) -> Option<Self> {
        if bits == 0 || (bits & !Self::ALL.0) != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    #[inline]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Combine two method masks via bitwise union.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if `self` is non-empty and contains no unknown bits.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0 && (self.0 & !Self::ALL.0) == 0
    }

    /// Returns `true` iff every bit set in `self` is also set in `parent`
    /// and `self` is non-empty (strict monotonic subset check).
    #[inline]
    pub const fn is_subset_of(self, parent: Self) -> bool {
        self.is_valid() && parent.is_valid() && (self.0 & !parent.0) == 0
    }

    /// Parse a canonical uppercase method name into a single-bit `MethodMask`.
    pub fn from_method_name(method: &str) -> Option<Self> {
        match method {
            "GET" => Some(Self::GET),
            "HEAD" => Some(Self::HEAD),
            "PUT" => Some(Self::PUT),
            "POST" => Some(Self::POST),
            "DELETE" => Some(Self::DELETE),
            "RPC" => Some(Self::RPC),
            "ADMIN" => Some(Self::ADMIN),
            _ => None,
        }
    }
}

/// Root grant signed by the issuing service's Ed25519 identity.
#[derive(Clone, PartialEq, Eq)]
pub struct CapabilityRoot {
    pub token_id: [u8; 16],
    pub issuer: NodeId,
    pub audience: NodeId,
    pub holder: NodeId,
    pub allowed_methods: MethodMask,
    pub path_prefix: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub session_binding_hash: [u8; 32],
}

impl fmt::Debug for CapabilityRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityRoot")
            .field("token_id", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("holder", &self.holder)
            .field("allowed_methods", &self.allowed_methods)
            .field("path_prefix", &self.path_prefix)
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field("session_binding_hash", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CapabilityRoot {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.token_id);
        rnet_asm::secure_zero(&mut self.session_binding_hash);
    }
}

impl CapabilityRoot {
    fn validate(&self) -> Result<(), AppError> {
        if self.issuer == NodeId::ZERO
            || self.audience == NodeId::ZERO
            || self.holder == NodeId::ZERO
        {
            return Err(AppError::CapabilityDenied);
        }
        if rnet_asm::ct_eq_32(&self.session_binding_hash, &[0u8; 32]) {
            return Err(AppError::CapabilityDenied);
        }
        if !self.allowed_methods.is_valid() {
            return Err(AppError::CapabilityDenied);
        }
        validate_resource_path(&self.path_prefix).map_err(|_| AppError::CapabilityDenied)?;
        if self.not_before > self.expires_at {
            return Err(AppError::CapabilityDenied);
        }
        Ok(())
    }

    fn encode_canonical(&self) -> Result<ZeroizingVec, AppError> {
        let mut w = WireWriter::with_max_len(256 + self.path_prefix.len());
        self.write_to(&mut w)?;
        Ok(ZeroizingVec(w.into_vec()))
    }

    fn write_to(&self, w: &mut WireWriter) -> Result<(), AppError> {
        w.write_u8(rnet_core::magic::PROTOCOL_VERSION)?;
        w.write_bytes(&self.token_id)?;
        w.write_node_id(&self.issuer)?;
        w.write_node_id(&self.audience)?;
        w.write_node_id(&self.holder)?;
        w.write_u16(self.allowed_methods.bits())?;
        w.write_str_u16(&self.path_prefix)?;
        w.write_u64(self.not_before)?;
        w.write_u64(self.expires_at)?;
        w.write_bytes(&self.session_binding_hash)?;
        Ok(())
    }

    fn read_from(r: &mut WireReader<'_>) -> Result<Self, AppError> {
        let ver = r.read_u8()?;
        if ver != rnet_core::magic::PROTOCOL_VERSION {
            return Err(AppError::MalformedFrame);
        }
        let token_id = r.read_array::<16>()?;
        let issuer = r.read_node_id()?;
        let audience = r.read_node_id()?;
        let holder = r.read_node_id()?;
        let raw_methods = r.read_u16()?;
        let allowed_methods = MethodMask::from_bits(raw_methods).ok_or(AppError::MalformedFrame)?;
        let path_prefix = r.read_str_u16(MAX_RESOURCE_LEN)?.to_string();
        validate_resource_path(&path_prefix)?;
        let not_before = r.read_u64()?;
        let expires_at = r.read_u64()?;
        let session_binding_hash = r.read_array::<32>()?;
        Ok(Self {
            token_id,
            issuer,
            audience,
            holder,
            allowed_methods,
            path_prefix,
            not_before,
            expires_at,
            session_binding_hash,
        })
    }
}

/// Parameters for minting a new root capability token.
#[derive(Clone, Debug)]
pub struct RootGrantSpec {
    pub audience: NodeId,
    pub holder: NodeId,
    pub allowed_methods: MethodMask,
    pub path_prefix: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub session_binding_hash: [u8; 32],
}

/// Strictly monotonic narrowing caveat appended to a `CapabilityToken`.
#[derive(Clone, PartialEq, Eq)]
pub enum Caveat {
    /// Restrict allowed methods to a non-empty subset of the current mask.
    ActionSubset(MethodMask),
    /// Restrict authorized resource paths to a narrower hierarchical prefix.
    PathPrefix(String),
    /// Shorten the token expiration deadline (`new_exp <= current_exp`).
    MaxExpiry(u64),
    /// Tighten the start validity timestamp (`new_nb >= current_nb`).
    NotBefore(u64),
    /// Re-affirm / pin the authorized holder `NodeId` (must match root holder).
    HolderBinding(NodeId),
    /// Re-affirm / pin the target service audience `NodeId` (must match root audience).
    AudienceBinding(NodeId),
    /// Bound the maximum number of authorized uses tracked under a unique nonce.
    MaxUses { nonce: [u8; 16], max_uses: u32 },
}

impl fmt::Debug for Caveat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Caveat::ActionSubset(m) => f.debug_tuple("ActionSubset").field(m).finish(),
            Caveat::PathPrefix(p) => f.debug_tuple("PathPrefix").field(p).finish(),
            Caveat::MaxExpiry(t) => f.debug_tuple("MaxExpiry").field(t).finish(),
            Caveat::NotBefore(t) => f.debug_tuple("NotBefore").field(t).finish(),
            Caveat::HolderBinding(h) => f.debug_tuple("HolderBinding").field(h).finish(),
            Caveat::AudienceBinding(a) => f.debug_tuple("AudienceBinding").field(a).finish(),
            Caveat::MaxUses { max_uses, .. } => f
                .debug_struct("MaxUses")
                .field("nonce", &"[REDACTED]")
                .field("max_uses", max_uses)
                .finish(),
        }
    }
}

impl Drop for Caveat {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl Caveat {
    /// Scrub sensitive nonce material in place.
    pub fn zeroize_secrets(&mut self) {
        if let Caveat::MaxUses { nonce, .. } = self {
            rnet_asm::secure_zero(nonce);
        }
    }

    /// Encode this caveat into canonical big-endian wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, AppError> {
        let mut w = WireWriter::with_max_len(MAX_CAVEAT_ENCODED_LEN);
        match self {
            Caveat::ActionSubset(m) => {
                if !m.is_valid() {
                    return Err(AppError::InvalidParameter("invalid method mask"));
                }
                w.write_u8(CAVEAT_TAG_ACTION_SUBSET)?;
                w.write_u16(m.bits())?;
            }
            Caveat::PathPrefix(p) => {
                validate_resource_path(p)?;
                w.write_u8(CAVEAT_TAG_PATH_PREFIX)?;
                w.write_str_u16(p)?;
            }
            Caveat::MaxExpiry(exp) => {
                w.write_u8(CAVEAT_TAG_MAX_EXPIRY)?;
                w.write_u64(*exp)?;
            }
            Caveat::NotBefore(nb) => {
                w.write_u8(CAVEAT_TAG_NOT_BEFORE)?;
                w.write_u64(*nb)?;
            }
            Caveat::HolderBinding(h) => {
                w.write_u8(CAVEAT_TAG_HOLDER_BINDING)?;
                w.write_node_id(h)?;
            }
            Caveat::AudienceBinding(a) => {
                w.write_u8(CAVEAT_TAG_AUDIENCE_BINDING)?;
                w.write_node_id(a)?;
            }
            Caveat::MaxUses { nonce, max_uses } => {
                w.write_u8(CAVEAT_TAG_MAX_USES)?;
                w.write_bytes(nonce)?;
                w.write_u32(*max_uses)?;
            }
        }
        Ok(w.into_vec())
    }

    /// Decode a canonical caveat slice and reject trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        let mut r = WireReader::new(bytes);
        let tag = r.read_u8()?;
        let cav = match tag {
            CAVEAT_TAG_ACTION_SUBSET => {
                let bits = r.read_u16()?;
                let m = MethodMask::from_bits(bits).ok_or(AppError::MalformedFrame)?;
                Caveat::ActionSubset(m)
            }
            CAVEAT_TAG_PATH_PREFIX => {
                let p = r.read_str_u16(MAX_RESOURCE_LEN)?.to_string();
                validate_resource_path(&p)?;
                Caveat::PathPrefix(p)
            }
            CAVEAT_TAG_MAX_EXPIRY => Caveat::MaxExpiry(r.read_u64()?),
            CAVEAT_TAG_NOT_BEFORE => Caveat::NotBefore(r.read_u64()?),
            CAVEAT_TAG_HOLDER_BINDING => Caveat::HolderBinding(r.read_node_id()?),
            CAVEAT_TAG_AUDIENCE_BINDING => Caveat::AudienceBinding(r.read_node_id()?),
            CAVEAT_TAG_MAX_USES => {
                let nonce = r.read_array::<16>()?;
                let max_uses = r.read_u32()?;
                Caveat::MaxUses { nonce, max_uses }
            }
            _ => return Err(AppError::MalformedFrame),
        };
        r.finish()?;
        Ok(cav)
    }
}

/// Cryptographically signed and Macaroon-chained capability token (`SEC-APP-01`,
/// `SEC-APP-02`, `SEC-APP-04`).
///
/// Automatically scrubs its secret MAC chain tail, signature, token ID, session
/// binding hash, and caveat nonces via `rnet_asm::secure_zero` on `Drop`, and
/// redacts all secret fields in `Debug`.
#[derive(Clone)]
pub struct CapabilityToken {
    root: CapabilityRoot,
    root_sig: [u8; 64],
    caveats: Vec<Caveat>,
    mac_tag: [u8; 32],
}

impl Drop for CapabilityToken {
    fn drop(&mut self) {
        self.zeroize_in_place();
    }
}

impl fmt::Debug for CapabilityToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityToken")
            .field("root", &self.root)
            .field("root_sig", &"[REDACTED]")
            .field("caveats", &self.caveats)
            .field("mac_tag", &"[REDACTED]")
            .finish()
    }
}

impl CapabilityToken {
    /// Scrub all secret token fields in place via `rnet_asm::secure_zero`.
    pub fn zeroize_in_place(&mut self) {
        rnet_asm::secure_zero(&mut self.mac_tag);
        rnet_asm::secure_zero(&mut self.root_sig);
        rnet_asm::secure_zero(&mut self.root.token_id);
        rnet_asm::secure_zero(&mut self.root.session_binding_hash);
        for c in &mut self.caveats {
            c.zeroize_secrets();
        }
    }

    #[inline]
    pub fn root(&self) -> &CapabilityRoot {
        &self.root
    }

    #[inline]
    pub fn caveats(&self) -> &[Caveat] {
        &self.caveats
    }

    #[inline]
    pub fn caveat_depth(&self) -> usize {
        self.caveats.len()
    }

    /// Inspect raw bytes only for zeroization verification in tests.
    #[inline]
    pub fn is_zeroized(&self) -> bool {
        let z32 = [0u8; 32];
        let z16 = [0u8; 16];
        let sig_zero = rnet_asm::ct_eq_slice(&self.root_sig, &[0u8; 64]);
        let caveats_zero = self.caveats.iter().all(|c| match c {
            Caveat::MaxUses { nonce, .. } => rnet_asm::ct_eq_16(nonce, &z16),
            _ => true,
        });
        rnet_asm::ct_eq_32(&self.mac_tag, &z32)
            & sig_zero
            & rnet_asm::ct_eq_16(&self.root.token_id, &z16)
            & rnet_asm::ct_eq_32(&self.root.session_binding_hash, &z32)
            & caveats_zero
    }

    /// Offline-attenuate this capability token by appending a strictly narrower
    /// `Caveat` and advancing the one-way Macaroon HMAC-SHA256 chain.
    ///
    /// Rejects non-monotonic widening attempts and caveat chains exceeding
    /// `MAX_CAVEAT_DEPTH`.
    pub fn attenuate(&self, caveat: Caveat) -> Result<Self, AppError> {
        if self.caveats.len() >= MAX_CAVEAT_DEPTH {
            return Err(AppError::LimitExceeded);
        }
        // Validate existing chain monotonicity and check the proposed caveat.
        let mut eff = evaluate_monotonic_state(&self.root, &self.caveats)?;
        apply_caveat_monotonic(&mut eff, &caveat)?;

        let idx = u32::try_from(self.caveats.len()).map_err(|_| AppError::LimitExceeded)?;
        let cav_bytes = ZeroizingVec(caveat.encode()?);
        let next_tag = hmac_sha256_parts(
            &self.mac_tag,
            DOMAIN_CAP_MAC_CAVEAT,
            &[&idx.to_be_bytes(), cav_bytes.as_slice()],
        );

        let mut next_caveats = Vec::with_capacity(self.caveats.len() + 1);
        next_caveats.extend(self.caveats.iter().cloned());
        next_caveats.push(caveat);

        Ok(Self {
            root: self.root.clone(),
            root_sig: self.root_sig,
            caveats: next_caveats,
            mac_tag: next_tag,
        })
    }

    /// Encode this token into canonical big-endian wire bytes (`RNC1`).
    pub fn encode(&self) -> Result<Vec<u8>, AppError> {
        if self.caveats.len() > MAX_CAVEAT_DEPTH {
            return Err(AppError::LimitExceeded);
        }
        let mut w = WireWriter::with_max_len(MAX_CAPABILITY_LEN);
        w.write_magic(CAP_TOKEN_MAGIC)?;
        w.write_u8(rnet_core::magic::PROTOCOL_VERSION)?;
        self.root.write_to(&mut w)?;
        w.write_bytes(&self.root_sig)?;
        w.write_u16(self.caveats.len() as u16)?;
        for cav in &self.caveats {
            let encoded = ZeroizingVec(cav.encode()?);
            w.write_len_prefixed_u16(encoded.as_slice())?;
        }
        w.write_bytes(&self.mac_tag)?;
        Ok(w.into_vec())
    }

    /// Decode a wire-encoded capability token with strict pre-allocation caps
    /// (`MAX_CAPABILITY_LEN`, `MAX_CAVEAT_DEPTH`, `WireReader::finish()`).
    pub fn decode(bytes: &[u8]) -> Result<Self, AppError> {
        if bytes.len() > MAX_CAPABILITY_LEN {
            return Err(AppError::LimitExceeded);
        }
        let mut r = WireReader::new(bytes);
        r.expect_magic(CAP_TOKEN_MAGIC)?;
        let ver = r.read_u8()?;
        if ver != rnet_core::magic::PROTOCOL_VERSION {
            return Err(AppError::MalformedFrame);
        }
        let root = CapabilityRoot::read_from(&mut r)?;
        let root_sig = SecretBytes::new(r.read_array::<64>()?);
        let caveat_count = r.read_u16()? as usize;
        if caveat_count > MAX_CAVEAT_DEPTH {
            return Err(AppError::LimitExceeded);
        }
        // Each encoded caveat takes at least 2-byte length prefix + 1-byte tag,
        // plus 32-byte trailing mac_tag. Fail fast before allocating!
        let min_remaining = caveat_count
            .checked_mul(3)
            .and_then(|n| n.checked_add(32))
            .ok_or(AppError::LimitExceeded)?;
        if min_remaining > r.remaining() {
            return Err(AppError::MalformedFrame);
        }
        let mut caveats = Vec::with_capacity(caveat_count);
        for _ in 0..caveat_count {
            let raw_cav = r.read_len_prefixed_u16(MAX_CAVEAT_ENCODED_LEN)?;
            caveats.push(Caveat::decode(raw_cav)?);
        }
        let mac_tag = SecretBytes::new(r.read_array::<32>()?);
        let token = Self {
            root,
            root_sig: *root_sig.as_bytes(),
            caveats,
            mac_tag: *mac_tag.as_bytes(),
        };
        r.finish()?;
        Ok(token)
    }
}

/// Request-level verification context supplied by the authenticated session
/// and application layer (`SEC-APP-02`).
#[derive(Clone, Copy, Debug)]
pub struct CapabilityContext<'a> {
    /// Cryptographically authenticated caller `NodeId` from L4/L5 session.
    pub holder: NodeId,
    /// 32-byte channel binding hash of the active authenticated session.
    pub session_binding_hash: [u8; 32],
    /// Method requested by the caller.
    pub method: MethodMask,
    /// Canonical resource path requested by the caller.
    pub resource: &'a str,
    /// Current Unix epoch timestamp in seconds.
    pub now_unix: u64,
}

/// Verified effective capability attributes returned after successful check.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedCapability {
    pub token_id: [u8; 16],
    pub issuer: NodeId,
    pub audience: NodeId,
    pub holder: NodeId,
    pub effective_methods: MethodMask,
    pub effective_prefix: String,
    pub effective_not_before: u64,
    pub effective_expires_at: u64,
}

impl fmt::Debug for VerifiedCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCapability")
            .field("token_id", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("holder", &self.holder)
            .field("effective_methods", &self.effective_methods)
            .field("effective_prefix", &self.effective_prefix)
            .field("effective_not_before", &self.effective_not_before)
            .field("effective_expires_at", &self.effective_expires_at)
            .finish()
    }
}

impl Drop for VerifiedCapability {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.token_id);
    }
}

struct EffectiveState {
    methods: MethodMask,
    prefix: String,
    not_before: u64,
    expires_at: u64,
    holder: NodeId,
    audience: NodeId,
    max_uses_floor: Option<u32>,
    /// Deduplicated per-nonce use caps `(nonce_bytes -> tightest_max_uses)`.
    nonce_caps: BTreeMap<[u8; 16], u32>,
}

fn evaluate_monotonic_state(
    root: &CapabilityRoot,
    caveats: &[Caveat],
) -> Result<EffectiveState, AppError> {
    root.validate()?;
    let mut state = EffectiveState {
        methods: root.allowed_methods,
        prefix: root.path_prefix.clone(),
        not_before: root.not_before,
        expires_at: root.expires_at,
        holder: root.holder,
        audience: root.audience,
        max_uses_floor: None,
        nonce_caps: BTreeMap::new(),
    };
    for cav in caveats {
        apply_caveat_monotonic(&mut state, cav)?;
    }
    Ok(state)
}

fn apply_caveat_monotonic(state: &mut EffectiveState, caveat: &Caveat) -> Result<(), AppError> {
    match caveat {
        Caveat::ActionSubset(m) => {
            if !m.is_subset_of(state.methods) {
                return Err(AppError::CapabilityDenied);
            }
            state.methods = *m;
        }
        Caveat::PathPrefix(p) => {
            if !is_path_within_prefix(p, &state.prefix) {
                return Err(AppError::CapabilityDenied);
            }
            state.prefix = p.clone();
        }
        Caveat::MaxExpiry(exp) => {
            if *exp > state.expires_at || *exp < state.not_before {
                return Err(AppError::CapabilityDenied);
            }
            state.expires_at = *exp;
        }
        Caveat::NotBefore(nb) => {
            if *nb < state.not_before || *nb > state.expires_at {
                return Err(AppError::CapabilityDenied);
            }
            state.not_before = *nb;
        }
        Caveat::HolderBinding(h) => {
            if *h == NodeId::ZERO || !h.ct_eq(&state.holder) {
                return Err(AppError::CapabilityDenied);
            }
        }
        Caveat::AudienceBinding(a) => {
            if *a == NodeId::ZERO || !a.ct_eq(&state.audience) {
                return Err(AppError::CapabilityDenied);
            }
        }
        Caveat::MaxUses { nonce, max_uses } => {
            if *max_uses == 0 {
                return Err(AppError::CapabilityDenied);
            }
            if let Some(prev) = state.max_uses_floor {
                if *max_uses > prev {
                    return Err(AppError::CapabilityDenied);
                }
            }
            state.max_uses_floor = Some(*max_uses);
            state
                .nonce_caps
                .entry(*nonce)
                .and_modify(|cur| {
                    if *max_uses < *cur {
                        *cur = *max_uses;
                    }
                })
                .or_insert(*max_uses);
        }
    }
    Ok(())
}

fn derive_use_key(audience: &NodeId, token_id: &[u8; 16], nonce: &[u8; 16]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN_CAP_USE_KEY);
    h.update(audience.as_bytes());
    h.update(token_id);
    h.update(nonce);
    *h.finalize().as_bytes()
}

struct TrustedIssuer {
    ed25519_pub: [u8; 32],
    mac_root_key: SecretBytes<32>,
}

impl fmt::Debug for TrustedIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedIssuer")
            .field("ed25519_pub", &hex::encode(self.ed25519_pub))
            .field("mac_root_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug)]
struct NonceEntry {
    uses: u32,
    expires_at: u64,
    token_id: [u8; 16],
    holder: NodeId,
}

/// Service-side capability token verifier with trusted issuer registry,
/// token revocation list, and bounded per-token/per-holder/global two-phase
/// `MaxUses` replay tracker.
pub struct CapabilityVerifier {
    audience: NodeId,
    trusted_issuers: BTreeMap<NodeId, TrustedIssuer>,
    revoked_tokens: BTreeSet<[u8; 16]>,
    nonce_uses: BTreeMap<[u8; 32], NonceEntry>,
    nonces_per_token: BTreeMap<[u8; 16], usize>,
    nonces_per_holder: BTreeMap<NodeId, usize>,
    max_tracked_nonces: usize,
    max_nonces_per_token: usize,
    max_nonces_per_holder: usize,
}

impl fmt::Debug for CapabilityVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityVerifier")
            .field("audience", &self.audience)
            .field("trusted_issuer_count", &self.trusted_issuers.len())
            .field("revoked_count", &self.revoked_tokens.len())
            .field("tracked_nonces", &self.nonce_uses.len())
            .finish()
    }
}

impl CapabilityVerifier {
    /// Create a fail-closed verifier bound to `audience` with no trusted issuers
    /// until explicitly registered.
    pub fn new(audience: NodeId) -> Self {
        Self {
            audience,
            trusted_issuers: BTreeMap::new(),
            revoked_tokens: BTreeSet::new(),
            nonce_uses: BTreeMap::new(),
            nonces_per_token: BTreeMap::new(),
            nonces_per_holder: BTreeMap::new(),
            max_tracked_nonces: MAX_TRACKED_NONCES,
            max_nonces_per_token: MAX_NONCES_PER_TOKEN,
            max_nonces_per_holder: MAX_NONCES_PER_HOLDER,
        }
    }

    #[inline]
    pub fn audience(&self) -> NodeId {
        self.audience
    }

    /// Register a trusted issuer's Ed25519 public key and secret Macaroon root key.
    pub fn add_trusted_issuer(
        &mut self,
        ed25519_pub: [u8; 32],
        mac_root_key: SecretBytes<32>,
    ) -> NodeId {
        let issuer_id = NodeId::from_ed25519_pub(&ed25519_pub);
        self.trusted_issuers.insert(
            issuer_id,
            TrustedIssuer {
                ed25519_pub,
                mac_root_key,
            },
        );
        issuer_id
    }

    /// Revoke a specific capability `token_id` (bounded by `MAX_REVOKED_TOKENS`).
    pub fn revoke_token(&mut self, token_id: [u8; 16]) -> Result<(), AppError> {
        if self.revoked_tokens.len() >= MAX_REVOKED_TOKENS
            && !self.revoked_tokens.contains(&token_id)
        {
            return Err(AppError::LimitExceeded);
        }
        self.revoked_tokens.insert(token_id);
        Ok(())
    }

    /// Purge expired `MaxUses` replay entries strictly older than `now_unix`,
    /// reclaiming per-token and per-holder quota counters.
    pub fn purge_expired_nonces(&mut self, now_unix: u64) {
        let mut expired = Vec::new();
        for (&k, entry) in &self.nonce_uses {
            if entry.expires_at < now_unix {
                expired.push(k);
            }
        }
        for k in expired {
            if let Some(entry) = self.nonce_uses.remove(&k) {
                decrement_quota(&mut self.nonces_per_token, &entry.token_id);
                decrement_quota(&mut self.nonces_per_holder, &entry.holder);
            }
        }
    }

    /// Verify a `CapabilityToken` against `ctx` in constant time, enforcing
    /// Ed25519 `verify_strict`, Macaroon HMAC-SHA256 chain integrity, strictly
    /// monotonic caveats, `(holder, audience, session, now_unix)` bindings,
    /// revocation, and two-phase `MaxUses` replay tracking (`SEC-APP-01`,
    /// `SEC-APP-02`).
    pub fn verify(
        &mut self,
        token: &CapabilityToken,
        ctx: &CapabilityContext<'_>,
    ) -> Result<VerifiedCapability, AppError> {
        if token.caveats.len() > MAX_CAVEAT_DEPTH {
            return Err(AppError::LimitExceeded);
        }
        if self.audience == NodeId::ZERO
            || ctx.holder == NodeId::ZERO
            || rnet_asm::ct_eq_32(&ctx.session_binding_hash, &[0u8; 32])
            || !ctx.method.is_valid()
            || validate_resource_path(ctx.resource).is_err()
        {
            return Err(AppError::CapabilityDenied);
        }

        // 1. Lookup trusted issuer (fail-closed if unknown) BEFORE evaluating
        //    untrusted caveat semantics (Cryptographic Doom Principle).
        let issuer_entry = self
            .trusted_issuers
            .get(&token.root.issuer)
            .ok_or(AppError::CapabilityDenied)?;
        let derived_issuer_id = NodeId::from_ed25519_pub(&issuer_entry.ed25519_pub);
        let issuer_ok = rnet_asm::ct_eq_32(
            derived_issuer_id.as_bytes(),
            token.root.issuer.as_bytes(),
        );

        // 2. Strictly verify Ed25519 root signature (`verify_strict`).
        let root_bytes = token
            .root
            .encode_canonical()
            .map_err(|_| AppError::CapabilityDenied)?;
        let sig_ok = verify_sig(
            &issuer_entry.ed25519_pub,
            DOMAIN_CAP_ROOT_SIG,
            root_bytes.as_slice(),
            &token.root_sig,
        );

        // 3. Recompute Macaroon HMAC-SHA256 caveat chain from secret `mac_root_key`
        //    inside a `Drop`-zeroizing `SecretBytes<32>` so even early `?` scrubs!
        let mut expected_tag = SecretBytes::new(hmac_sha256_parts(
            issuer_entry.mac_root_key.as_bytes(),
            DOMAIN_CAP_MAC_ROOT,
            &[root_bytes.as_slice(), &token.root_sig],
        ));
        for (idx, cav) in token.caveats.iter().enumerate() {
            let cav_bytes = ZeroizingVec(cav.encode().map_err(|_| AppError::CapabilityDenied)?);
            let idx_u32 = u32::try_from(idx).map_err(|_| AppError::LimitExceeded)?;
            let next = SecretBytes::new(hmac_sha256_parts(
                expected_tag.as_bytes(),
                DOMAIN_CAP_MAC_CAVEAT,
                &[&idx_u32.to_be_bytes(), cav_bytes.as_slice()],
            ));
            expected_tag = next;
        }
        let mac_ok = rnet_asm::ct_eq_32(expected_tag.as_bytes(), &token.mac_tag);
        drop(expected_tag);
        drop(root_bytes);

        // 4. Constant-time root binding verification (no short-circuit between CT checks).
        let holder_ok = rnet_asm::ct_eq_32(token.root.holder.as_bytes(), ctx.holder.as_bytes());
        let audience_ok =
            rnet_asm::ct_eq_32(token.root.audience.as_bytes(), self.audience.as_bytes());
        let session_ok = rnet_asm::ct_eq_32(
            &token.root.session_binding_hash,
            &ctx.session_binding_hash,
        );

        if !(issuer_ok & sig_ok & mac_ok & holder_ok & audience_ok & session_ok) {
            return Err(AppError::CapabilityDenied);
        }

        // 5. Evaluate strict monotonic narrowing across root + all authenticated caveats.
        let eff = evaluate_monotonic_state(&token.root, &token.caveats)?;

        // 6. Check revocation, temporal window, method subset, and path containment.
        if self.revoked_tokens.contains(&token.root.token_id) {
            return Err(AppError::CapabilityDenied);
        }
        if ctx.now_unix < eff.not_before || ctx.now_unix > eff.expires_at {
            return Err(AppError::CapabilityDenied);
        }
        if !ctx.method.is_subset_of(eff.methods) {
            return Err(AppError::CapabilityDenied);
        }
        if !is_path_within_prefix(ctx.resource, &eff.prefix) {
            return Err(AppError::CapabilityDenied);
        }

        // 7. Two-phase `MaxUses` replay check & commit (never mutates on failure).
        //    Enforces per-token, per-holder, and global quotas so one low-privilege
        //    token/holder cannot exhaust replay slots for honest users (`SEC-APP-04`).
        if !eff.nonce_caps.is_empty() {
            let mut keys = Vec::with_capacity(eff.nonce_caps.len());
            let mut new_entries_needed = 0usize;
            for (nonce, cap) in &eff.nonce_caps {
                let use_key = derive_use_key(&self.audience, &token.root.token_id, nonce);
                if let Some(entry) = self.nonce_uses.get(&use_key) {
                    if entry.uses >= *cap {
                        return Err(AppError::CapabilityDenied);
                    }
                } else {
                    new_entries_needed += 1;
                }
                keys.push(use_key);
            }

            if new_entries_needed > 0 {
                let exceeds = |v: &Self| {
                    let tok_n = v
                        .nonces_per_token
                        .get(&token.root.token_id)
                        .copied()
                        .unwrap_or(0);
                    let holder_n = v.nonces_per_holder.get(&eff.holder).copied().unwrap_or(0);
                    tok_n.saturating_add(new_entries_needed) > v.max_nonces_per_token
                        || holder_n.saturating_add(new_entries_needed) > v.max_nonces_per_holder
                        || v.nonce_uses.len().saturating_add(new_entries_needed)
                            > v.max_tracked_nonces
                };
                if exceeds(self) {
                    self.purge_expired_nonces(ctx.now_unix);
                    if exceeds(self) {
                        return Err(AppError::CapabilityDenied);
                    }
                }
            }

            // Phase 2: All checks passed — commit use increments.
            // Pin retention deadline to `token.root.expires_at` (never shortened
            // by child `MaxExpiry`) so purging an expired child cannot enable
            // replay of an unexpired parent token sharing the same `(token_id, nonce)`.
            let retention_exp = token.root.expires_at;
            for use_key in keys {
                if let Some(e) = self.nonce_uses.get_mut(&use_key) {
                    e.uses = e.uses.saturating_add(1);
                    if retention_exp > e.expires_at {
                        e.expires_at = retention_exp;
                    }
                } else {
                    self.nonce_uses.insert(
                        use_key,
                        NonceEntry {
                            uses: 1,
                            expires_at: retention_exp,
                            token_id: token.root.token_id,
                            holder: eff.holder,
                        },
                    );
                    *self.nonces_per_token.entry(token.root.token_id).or_insert(0) += 1;
                    *self.nonces_per_holder.entry(eff.holder).or_insert(0) += 1;
                }
            }
        }

        Ok(VerifiedCapability {
            token_id: token.root.token_id,
            issuer: token.root.issuer,
            audience: eff.audience,
            holder: eff.holder,
            effective_methods: eff.methods,
            effective_prefix: eff.prefix,
            effective_not_before: eff.not_before,
            effective_expires_at: eff.expires_at,
        })
    }
}

/// Combined capability minting authority and verifier for a service identity.
pub struct CapabilityAuthority {
    identity: RnetIdentity,
    mac_root_key: SecretBytes<32>,
    verifier: CapabilityVerifier,
}

impl fmt::Debug for CapabilityAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityAuthority")
            .field("node_id", &self.identity.node_id())
            .field("mac_root_key", &"[REDACTED]")
            .field("verifier", &self.verifier)
            .finish()
    }
}

impl CapabilityAuthority {
    /// Construct a fresh capability authority with an `OsRng`-generated secret
    /// Macaroon root key (`SEC-STACK-01`).
    pub fn new(identity: RnetIdentity) -> Self {
        let mac_root_key = SecretBytes::<32>::random();
        Self::with_mac_root_key(identity, mac_root_key)
    }

    /// Construct a capability authority with an explicit secret Macaroon root key.
    pub fn with_mac_root_key(identity: RnetIdentity, mac_root_key: SecretBytes<32>) -> Self {
        let mut verifier = CapabilityVerifier::new(identity.node_id());
        let verifier_copy = SecretBytes::new(*mac_root_key.as_bytes());
        verifier.add_trusted_issuer(identity.ed25519_pub(), verifier_copy);
        Self {
            identity,
            mac_root_key,
            verifier,
        }
    }

    /// Derive a deterministic Macaroon root key bound to `identity` and `salt`
    /// via domain-separated HKDF-SHA256 (useful for reproducible service replicas).
    pub fn derived_from_identity(identity: RnetIdentity, salt: &[u8]) -> Result<Self, AppError> {
        let x_sec = identity.x25519_secret_copy();
        let mac_root_key = hkdf_derive::<32>(
            x_sec.as_bytes(),
            salt,
            DOMAIN_CAP_DERIVED_MAC,
            identity.node_id().as_bytes(),
        )?;
        Ok(Self::with_mac_root_key(identity, mac_root_key))
    }

    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    #[inline]
    pub fn ed25519_pub(&self) -> [u8; 32] {
        self.identity.ed25519_pub()
    }

    #[inline]
    pub fn verifier(&self) -> &CapabilityVerifier {
        &self.verifier
    }

    #[inline]
    pub fn verifier_mut(&mut self) -> &mut CapabilityVerifier {
        &mut self.verifier
    }

    /// Create an independent `CapabilityVerifier` for another service audience
    /// that trusts this authority as an issuer.
    pub fn verifier_for_audience(&self, audience: NodeId) -> CapabilityVerifier {
        let mut v = CapabilityVerifier::new(audience);
        v.add_trusted_issuer(
            self.identity.ed25519_pub(),
            SecretBytes::new(*self.mac_root_key.as_bytes()),
        );
        v
    }

    /// Mint a new Ed25519-signed, Macaroon-chained root `CapabilityToken` with
    /// a fresh `OsRng` 128-bit `token_id`.
    pub fn mint(&self, spec: RootGrantSpec) -> Result<CapabilityToken, AppError> {
        let mut token_id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut token_id);
        self.mint_with_id(token_id, spec)
    }

    /// Mint a root `CapabilityToken` with a caller-supplied 128-bit `token_id`.
    pub fn mint_with_id(
        &self,
        token_id: [u8; 16],
        spec: RootGrantSpec,
    ) -> Result<CapabilityToken, AppError> {
        let root = CapabilityRoot {
            token_id,
            issuer: self.identity.node_id(),
            audience: spec.audience,
            holder: spec.holder,
            allowed_methods: spec.allowed_methods,
            path_prefix: spec.path_prefix,
            not_before: spec.not_before,
            expires_at: spec.expires_at,
            session_binding_hash: spec.session_binding_hash,
        };
        root.validate()
            .map_err(|_| AppError::InvalidParameter("invalid root capability grant"))?;

        let root_bytes = root.encode_canonical()?;
        let root_sig = SecretBytes::new(self.identity.sign(DOMAIN_CAP_ROOT_SIG, root_bytes.as_slice())?);
        let mac_tag = hmac_sha256_parts(
            self.mac_root_key.as_bytes(),
            DOMAIN_CAP_MAC_ROOT,
            &[root_bytes.as_slice(), root_sig.as_bytes()],
        );

        Ok(CapabilityToken {
            root,
            root_sig: *root_sig.as_bytes(),
            caveats: Vec::new(),
            mac_tag,
        })
    }

    /// Verify a token presented directly to this service authority.
    pub fn verify(
        &mut self,
        token: &CapabilityToken,
        ctx: &CapabilityContext<'_>,
    ) -> Result<VerifiedCapability, AppError> {
        self.verifier.verify(token, ctx)
    }

    /// Revoke a token ID on this authority's verifier.
    pub fn revoke_token(&mut self, token_id: [u8; 16]) -> Result<(), AppError> {
        self.verifier.revoke_token(token_id)
    }
}

fn decrement_quota<K: Ord>(map: &mut BTreeMap<K, usize>, key: &K) {
    let remove = match map.get_mut(key) {
        Some(n) if *n > 1 => {
            *n -= 1;
            false
        }
        Some(_) => true,
        None => false,
    };
    if remove {
        map.remove(key);
    }
}
