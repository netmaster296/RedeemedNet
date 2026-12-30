//! Error types, packet processing dispositions, and diagnostic counters for `rnet-l2`.
//!
//! All wire-facing errors follow `SEC-ALL-03` (generic, non-oracle messages
//! that never leak secret material, signature internals, or internal topology).

use core::fmt;

use rnet_core::crypto::CoreError;
use rnet_core::wire::WireError;

/// Errors returned by `rnet-l2` local operations and framing helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L2Error {
    /// Local payload or frame exceeds hard L2 size bounds.
    PayloadTooLarge { len: usize, max: usize },
    /// Broadcast (`NodeId::ZERO`) or self-loopback destinations are forbidden.
    InvalidDestination,
    /// Invalid local interface identifier (e.g., `InterfaceId::LOCAL` where a physical port is required).
    InvalidInterface,
    /// Requested destination or interface has no authenticated neighbor or route.
    NoRoute,
    /// Neighbor or pending-handshake table has reached its hard capacity cap.
    TableFull,
    /// Cryptographic authentication, key derivation, or ratchet failure.
    CryptoError,
    /// Malformed or out-of-bounds binary wire encoding.
    MalformedFrame,
    /// Underlay carrier I/O error.
    Underlay(String),
    /// Invalid configuration parameter.
    InvalidConfig(&'static str),
}

impl fmt::Display for L2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            L2Error::PayloadTooLarge { len, max } => {
                write!(f, "L2 payload too large ({len} > {max} bytes)")
            }
            L2Error::InvalidDestination => write!(f, "invalid L2 destination"),
            L2Error::InvalidInterface => write!(f, "invalid L2 interface"),
            L2Error::NoRoute => write!(f, "no authenticated L2 neighbor or route"),
            L2Error::TableFull => write!(f, "L2 table capacity reached"),
            L2Error::CryptoError => write!(f, "L2 cryptographic error"),
            L2Error::MalformedFrame => write!(f, "malformed L2 wire frame"),
            L2Error::Underlay(msg) => write!(f, "L2 underlay error: {msg}"),
            L2Error::InvalidConfig(msg) => write!(f, "invalid L2 config: {msg}"),
        }
    }
}

impl std::error::Error for L2Error {}

impl From<WireError> for L2Error {
    fn from(_: WireError) -> Self {
        L2Error::MalformedFrame
    }
}

impl From<CoreError> for L2Error {
    fn from(_: CoreError) -> Self {
        L2Error::CryptoError
    }
}

/// Outcome of processing a single untrusted underlay packet.
///
/// Exposed for local diagnostics and adversarial test assertions; never
/// transmitted back over the wire (`SEC-ALL-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketOutcome {
    /// Emitted a stateless 42-byte `CookieReply` in response to a valid probe.
    CookieReplySent,
    /// Processed `CookieReply` and transmitted `HandshakeInit`.
    HandshakeInitSent,
    /// Verified cookie & initiator identity; transmitted `HandshakeResp`.
    HandshakeRespSent,
    /// Initiator verified responder and transmitted `HandshakeFinish`; link is UP.
    LinkEstablishedInitiator,
    /// Responder verified `HandshakeFinish`; link is UP.
    LinkEstablishedResponder,
    /// Decrypted and queued an authenticated `Data` frame for local delivery.
    DataDeliveredLocal,
    /// Decrypted and forwarded an authenticated `Data` frame along shortest-path DAG.
    DataForwarded,
    /// Verified and accepted an authenticated `LinkState` advertisement.
    LinkStateAccepted,
    /// Verified an already-known `LinkState` advertisement (no re-flood).
    LinkStateDuplicate,
    /// Verified an authenticated `Keepalive` frame.
    KeepaliveAccepted,
    /// Silently dropped due to policy, bounds, or cryptographic rejection.
    Dropped(DropReason),
}

/// Specific local reason a packet was silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    MalformedWire,
    ShortProbe,
    OversizedProbe,
    RateLimited,
    BadCookie,
    IdentitySpoof,
    UntrustedPeer,
    SegmentMismatch,
    TableFull,
    PendingFull,
    UnknownLink,
    AeadAuthFailed,
    ReplayRejected,
    EpochOutOfRange,
    HopLimitExceeded,
    BroadcastForbidden,
    NoRoute,
    RxQueueFull,
    InvalidLsa,
}

/// Cumulative counters tracking accepted and dropped L2 events.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkStats {
    pub cookie_replies_sent: u64,
    pub handshakes_completed: u64,
    pub frames_sent: u64,
    pub frames_delivered_local: u64,
    pub frames_forwarded: u64,
    pub lsa_accepted: u64,
    pub dropped_malformed: u64,
    pub dropped_short_probe: u64,
    pub dropped_rate_limited: u64,
    pub dropped_bad_cookie: u64,
    pub dropped_identity_spoof: u64,
    pub dropped_untrusted_peer: u64,
    pub dropped_segment_mismatch: u64,
    pub dropped_table_full: u64,
    pub dropped_pending_full: u64,
    pub dropped_unknown_link: u64,
    pub dropped_aead_auth: u64,
    pub dropped_replay: u64,
    pub dropped_epoch_out_of_range: u64,
    pub dropped_hop_limit: u64,
    pub dropped_broadcast: u64,
    pub dropped_no_route: u64,
    pub dropped_rx_queue_full: u64,
    pub dropped_invalid_lsa: u64,
}

impl LinkStats {
    pub(crate) fn record_drop(&mut self, reason: DropReason) {
        match reason {
            DropReason::MalformedWire | DropReason::OversizedProbe => {
                self.dropped_malformed = self.dropped_malformed.saturating_add(1);
            }
            DropReason::ShortProbe => {
                self.dropped_short_probe = self.dropped_short_probe.saturating_add(1);
            }
            DropReason::RateLimited => {
                self.dropped_rate_limited = self.dropped_rate_limited.saturating_add(1);
            }
            DropReason::BadCookie => {
                self.dropped_bad_cookie = self.dropped_bad_cookie.saturating_add(1);
            }
            DropReason::IdentitySpoof => {
                self.dropped_identity_spoof = self.dropped_identity_spoof.saturating_add(1);
            }
            DropReason::UntrustedPeer => {
                self.dropped_untrusted_peer = self.dropped_untrusted_peer.saturating_add(1);
            }
            DropReason::SegmentMismatch => {
                self.dropped_segment_mismatch = self.dropped_segment_mismatch.saturating_add(1);
            }
            DropReason::TableFull => {
                self.dropped_table_full = self.dropped_table_full.saturating_add(1);
            }
            DropReason::PendingFull => {
                self.dropped_pending_full = self.dropped_pending_full.saturating_add(1);
            }
            DropReason::UnknownLink => {
                self.dropped_unknown_link = self.dropped_unknown_link.saturating_add(1);
            }
            DropReason::AeadAuthFailed => {
                self.dropped_aead_auth = self.dropped_aead_auth.saturating_add(1);
            }
            DropReason::ReplayRejected => {
                self.dropped_replay = self.dropped_replay.saturating_add(1);
            }
            DropReason::EpochOutOfRange => {
                self.dropped_epoch_out_of_range =
                    self.dropped_epoch_out_of_range.saturating_add(1);
            }
            DropReason::HopLimitExceeded => {
                self.dropped_hop_limit = self.dropped_hop_limit.saturating_add(1);
            }
            DropReason::BroadcastForbidden => {
                self.dropped_broadcast = self.dropped_broadcast.saturating_add(1);
            }
            DropReason::NoRoute => {
                self.dropped_no_route = self.dropped_no_route.saturating_add(1);
            }
            DropReason::RxQueueFull => {
                self.dropped_rx_queue_full = self.dropped_rx_queue_full.saturating_add(1);
            }
            DropReason::InvalidLsa => {
                self.dropped_invalid_lsa = self.dropped_invalid_lsa.saturating_add(1);
            }
        }
    }
}
