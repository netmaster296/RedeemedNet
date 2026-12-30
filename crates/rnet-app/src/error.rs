//! Generic, fail-closed, non-oracle error types for `rnet-app` (`SEC-ALL-03`).
//!
//! Error messages intentionally omit secret bytes, expected MACs/signatures,
//! internal policy rules, or caveat-level failure reasons so untrusted wire
//! callers cannot extract signing or authorization oracles.

use core::fmt;

use rnet_core::{CoreError, WireError};

/// Unified error type for Layer 7 capability, Merkle, framing, server, and
/// bridge operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    /// Capability authentication, signature, MAC chain, caveat narrowing,
    /// expiry, binding, revocation, or use-limit verification failed.
    /// Intentionally uniform to prevent authorization/MAC oracles (`SEC-ALL-03`).
    CapabilityDenied,
    /// BLAKE3 Merkle commitment, chunk proof, chunk index/length, or stream
    /// completeness verification failed (`SEC-APP-03`).
    IntegrityFailed,
    /// Wire frame, container, or protocol header was malformed or contained
    /// disallowed control/smuggling bytes (`SEC-APP-04`).
    MalformedFrame,
    /// Wire input or request exceeded a hard pre-allocation security bound
    /// (`MAX_FRAME_LEN`, `MAX_HEADERS`, `MAX_HEADER_BYTES`, `MAX_CAVEAT_DEPTH`,
    /// storage quota, etc.) (`SEC-APP-04`).
    LimitExceeded,
    /// Multiplexer concurrent stream cap reached (`MAX_CONCURRENT_STREAMS`).
    StreamLimitExceeded,
    /// Requested object or RPC route does not exist.
    NotFound,
    /// Caller supplied an invalid local parameter (e.g., bad chunk size or
    /// invalid root grant parameters).
    InvalidParameter(&'static str),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::CapabilityDenied => write!(f, "capability verification failed"),
            AppError::IntegrityFailed => write!(f, "merkle integrity verification failed"),
            AppError::MalformedFrame => write!(f, "malformed application frame"),
            AppError::LimitExceeded => write!(f, "application resource limit exceeded"),
            AppError::StreamLimitExceeded => write!(f, "concurrent stream limit exceeded"),
            AppError::NotFound => write!(f, "resource not found"),
            AppError::InvalidParameter(msg) => write!(f, "invalid parameter: {msg}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<WireError> for AppError {
    fn from(err: WireError) -> Self {
        match err {
            WireError::LengthLimitExceeded { .. } | WireError::BufferOverflow { .. } => {
                AppError::LimitExceeded
            }
            WireError::UnexpectedEof { .. }
            | WireError::InvalidMagic { .. }
            | WireError::InvalidUtf8
            | WireError::TrailingBytes(_)
            | WireError::InvalidValue(_) => AppError::MalformedFrame,
        }
    }
}

impl From<CoreError> for AppError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::AuthFailed | CoreError::ReplayRejected | CoreError::EpochOutOfRange => {
                AppError::CapabilityDenied
            }
            CoreError::InvalidParameter(msg) => AppError::InvalidParameter(msg),
            CoreError::MalformedContainer
            | CoreError::NonceExhausted
            | CoreError::WeakSharedSecret => AppError::MalformedFrame,
        }
    }
}
