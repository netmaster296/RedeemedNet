//! Fail-closed, non-oracle error types for RedeemedNet L3 (`rnet-l3`).

use core::fmt;
use rnet_core::wire::WireError;

/// Internal reason a border router silently dropped an untrusted packet.
///
/// SECURITY (`SEC-ALL-03` / `SEC-L3-06`): Drop reasons are for local diagnostics
/// and testing only and MUST NEVER be serialized onto the wire to untrusted peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    MalformedHeader,
    InvalidHopIndex,
    WrongAs,
    WrongIngressInterface,
    CyclicPath,
    Expired,
    HopFieldMacFailed,
    GeofenceDenied,
    SourceAuthFailed,
    TruncatedPath,
    DestinationMismatch,
}

/// Errors returned by `rnet-l3` control-plane, data-plane, and endpoint operations.
///
/// All `Display` outputs are deliberately generic and non-oracle: they never
/// disclose cryptographic keys, expected MACs, or internal topology details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L3Error {
    /// Strict bounded wire decoding or encoding failure.
    Wire(WireError),
    /// Malformed header, invalid packet type, or illegal parameter.
    MalformedPacket,
    /// Cryptographic authentication or signature verification failed.
    AuthFailed,
    /// Autonomous System is not registered in the local trust store.
    UntrustedAs,
    /// Announced prefix is not authorized for the originating AS (hijack blocked).
    UnauthorizedPrefix,
    /// Path or beacon contains a cyclic AS loop or self-loop interface.
    CyclicPath,
    /// Beacon, hop field, or host certificate is expired or not yet valid.
    Expired,
    /// Path or packet violated the active `PathPolicy` geofence or hop cap.
    PolicyDenied,
    /// No healthy policy-compliant path exists to the requested destination AS.
    NoPathAvailable,
    /// Bounded cache or table reached hard capacity.
    CacheFull,
    /// Router silently dropped an untrusted packet (zero bytes emitted on wire).
    Dropped(DropReason),
    /// Underlying link or carrier transport error.
    Carrier(String),
    /// Invalid configuration or API argument.
    InvalidParameter(&'static str),
}

impl From<WireError> for L3Error {
    fn from(e: WireError) -> Self {
        L3Error::Wire(e)
    }
}

impl fmt::Display for L3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            L3Error::Wire(_) => write!(f, "L3 wire framing error"),
            L3Error::MalformedPacket => write!(f, "malformed L3 packet"),
            L3Error::AuthFailed => write!(f, "L3 cryptographic verification failed"),
            L3Error::UntrustedAs => write!(f, "untrusted autonomous system"),
            L3Error::UnauthorizedPrefix => write!(f, "prefix unauthorized for origin AS"),
            L3Error::CyclicPath => write!(f, "cyclic L3 path rejected"),
            L3Error::Expired => write!(f, "L3 beacon, hop, or certificate expired"),
            L3Error::PolicyDenied => write!(f, "L3 path policy denied"),
            L3Error::NoPathAvailable => write!(f, "no compliant L3 path available"),
            L3Error::CacheFull => write!(f, "L3 bounded cache at capacity"),
            L3Error::Dropped(_) => write!(f, "L3 packet dropped"),
            L3Error::Carrier(msg) => write!(f, "L3 carrier error: {msg}"),
            L3Error::InvalidParameter(msg) => write!(f, "invalid L3 parameter: {msg}"),
        }
    }
}

impl std::error::Error for L3Error {}
