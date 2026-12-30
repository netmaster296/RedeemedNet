//! Error types for `rnet-name` with non-oracle wire error codes (`SEC-ALL-03`).

use core::fmt;

use rnet_core::{CoreError, WireError};

/// Generic, non-oracle wire error code returned over untrusted DHT RPCs (`SEC-ALL-03`).
/// Never reveals cryptographic failure cause, internal routing topology, or key details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireRpcErrorCode {
    /// Generic opaque rejection (invalid signature, challenge, bounds, or policy).
    Rejected = 1,
    /// Requested blinded key was not found on this peer.
    NotFound = 2,
    /// Peer capacity or rate limit reached.
    Busy = 3,
}

impl WireRpcErrorCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Rejected),
            2 => Some(Self::NotFound),
            3 => Some(Self::Busy),
            _ => None,
        }
    }
}

/// Errors returned by `rnet-name` operations.
///
/// Display output is intentionally generic and never prints private keys,
/// derived AEAD keys, or sensitive internal topology details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameError {
    /// Name or label failed canonical syntax/length validation.
    InvalidName(&'static str),
    /// Petname anchor or zone key could not be located.
    ZoneNotFound,
    /// Blinded DHT lookup found no valid authenticated record.
    NotFound,
    /// Cryptographic signature, AEAD tag, or key binding verification failed.
    AuthenticationFailed,
    /// Record validity window has expired (`now_unix > expiration_unix`).
    RecordExpired,
    /// Record validity window has not yet started (`now_unix < inception_unix`).
    RecordPremature,
    /// Older record version or older STH tree version rejected against monotonic floor.
    RollbackDetected,
    /// Conflicting zone views or broken append-only STH consistency detected.
    EquivocationDetected,
    /// STH lacks the configured strict-majority witness signature quorum.
    InsufficientWitnessQuorum,
    /// Sparse Merkle Tree inclusion or consistency proof verification failed.
    InvalidSmtProof,
    /// Subzone delegation record is invalid or unauthorized.
    InvalidDelegation,
    /// Subzone delegation chain exceeded `MAX_DELEGATION_DEPTH`.
    DelegationDepthExceeded,
    /// Witness policy or configuration parameters failed fail-closed validation.
    InvalidPolicy(&'static str),
    /// DHT peer failed identity binding, signed challenge, or diversity policy.
    PeerRejected,
    /// Bounded storage, bucket, or challenge table capacity reached.
    CapacityExceeded,
    /// Legacy RFC 1035 `:53` / DoH bridge is disabled by default (`SEC-NAME-05`).
    LegacyDisabled,
    /// Malformed, truncated, or hostile packet rejected cleanly.
    MalformedPacket(&'static str),
    /// Bounded binary wire framing error.
    Wire(WireError),
    /// Core cryptographic primitive error.
    Crypto(CoreError),
}

impl From<WireError> for NameError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

impl From<CoreError> for NameError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::AuthFailed => Self::AuthenticationFailed,
            other => Self::Crypto(other),
        }
    }
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NameError::InvalidName(msg) => write!(f, "invalid canonical name: {msg}"),
            NameError::ZoneNotFound => write!(f, "zone anchor not found"),
            NameError::NotFound => write!(f, "name record not found"),
            NameError::AuthenticationFailed => write!(f, "cryptographic authentication failed"),
            NameError::RecordExpired => write!(f, "naming record expired"),
            NameError::RecordPremature => write!(f, "naming record not yet valid"),
            NameError::RollbackDetected => write!(f, "monotonic version rollback rejected"),
            NameError::EquivocationDetected => {
                write!(f, "split-view zone equivocation detected")
            }
            NameError::InsufficientWitnessQuorum => {
                write!(f, "insufficient witness quorum on signed tree head")
            }
            NameError::InvalidSmtProof => write!(f, "sparse merkle tree proof verification failed"),
            NameError::InvalidDelegation => write!(f, "invalid subzone delegation"),
            NameError::DelegationDepthExceeded => write!(f, "subzone delegation depth exceeded"),
            NameError::InvalidPolicy(msg) => write!(f, "invalid naming policy: {msg}"),
            NameError::PeerRejected => write!(f, "peer rejected by authentication or diversity policy"),
            NameError::CapacityExceeded => write!(f, "bounded table capacity exceeded"),
            NameError::LegacyDisabled => write!(f, "legacy DNS compatibility bridge is disabled"),
            NameError::MalformedPacket(msg) => write!(f, "malformed packet: {msg}"),
            NameError::Wire(e) => write!(f, "wire framing error: {e}"),
            NameError::Crypto(e) => write!(f, "crypto error: {e}"),
        }
    }
}

impl std::error::Error for NameError {}
