//! Safe LAN UDP underlay carrier with simultaneous UDP hole-punching,
//! strict allowed-peer filtering, and hard packet-size bounds.
//!
//! Designed for live 2-machine RedeemedNet traffic across dual hosts
//! (e.g. `192.0.2.10:190xx` <-> `198.51.100.20:190xx`) with ZERO firewall
//! modifications required: both peers emit authenticated fixed-size
//! `PT_PUNCH_SYN` datagrams to open stateful return pinholes on both host
//! firewalls simultaneously.

use core::fmt;
use std::collections::{HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use rand::RngCore;
use rnet_core::crypto::{hmac_sha256_parts, SecretBytes};
use rnet_core::traits::{UnderlayCarrier, UnderlayPacket};
use rnet_core::types::magic::{MAGIC_STACK, PROTOCOL_VERSION};

/// First designated safe testbed UDP/TCP port (isolated from standard
/// well-known/service ports such as `:22`, `:53`, `:80`, `:443`, `:8080`, `:8443`).
pub const SAFE_TEST_PORT_MIN: u16 = 19_000;
/// Last designated safe testbed UDP/TCP port (well below standard OS ephemeral ranges).
pub const SAFE_TEST_PORT_MAX: u16 = 19_100;

/// Default maximum underlay datagram payload size (conservative LAN MTU margin).
pub const DEFAULT_MAX_PACKET_LEN: usize = 1_400;
/// Hard upper bound on any datagram accepted or transmitted by `HolepunchUdpCarrier`.
pub const HARD_MAX_PACKET_LEN: usize = 4_096;
/// Minimum configurable maximum packet length.
pub const MIN_MAX_PACKET_LEN: usize = 64;

/// Maximum raw datagrams drained per `try_recv_raw()` call before returning `Ok(None)`
/// (prevents CPU starvation under unauthorized UDP flood).
const MAX_DRAIN_PER_POLL: usize = 64;
/// Maximum early application datagrams buffered during `hole_punch_rendezvous`.
const MAX_EARLY_QUEUE: usize = 64;
/// Maximum tracked `(peer, nonce)` SYN-ACK entries to bound replay responses.
const MAX_RECENT_SYN_NONCES: usize = 64;
/// Hard cap on `PT_PUNCH_ACK` replies emitted per `(peer, nonce)` in `try_recv_raw`
/// / rendezvous (prevents unbounded ACK replay storms, `FINDING-STACK-4`).
const MAX_ACKS_PER_NONCE: u8 = 4;

const PT_PUNCH_SYN: u8 = 0xF0;
const PT_PUNCH_ACK: u8 = 0xF1;
const PUNCH_FRAME_LEN: usize = 4 + 1 + 1 + 8 + 16; // 30 bytes fixed (1.0x ratio, zero amp)
const DOMAIN_HOLEPUNCH: &[u8] = b"rnet-v1:stack:holepunch";

/// Returns `true` iff `port` falls inside the designated safe testbed range `19000..=19100`.
#[inline]
pub const fn is_safe_test_port(port: u16) -> bool {
    port >= SAFE_TEST_PORT_MIN && port <= SAFE_TEST_PORT_MAX
}

/// Errors returned by `HolepunchUdpCarrier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HolepunchError {
    Io(String),
    InvalidPeerLocator(String),
    PeerNotAllowed(SocketAddr),
    PacketTooLarge { len: usize, max: usize },
    InvalidConfig(&'static str),
    MissingPunchSecret,
    RendezvousTimeout { peer: SocketAddr, probes_sent: u64 },
}

impl fmt::Display for HolepunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HolepunchError::Io(e) => write!(f, "underlay UDP I/O error: {e}"),
            HolepunchError::InvalidPeerLocator(s) => write!(f, "invalid peer socket locator: {s}"),
            HolepunchError::PeerNotAllowed(a) => write!(f, "peer {a} rejected by strict allowlist"),
            HolepunchError::PacketTooLarge { len, max } => {
                write!(f, "packet length {len} exceeds underlay cap {max}")
            }
            HolepunchError::InvalidConfig(msg) => write!(f, "invalid holepunch config: {msg}"),
            HolepunchError::MissingPunchSecret => {
                write!(f, "authenticated hole-punch secret required for rendezvous")
            }
            HolepunchError::RendezvousTimeout { peer, probes_sent } => write!(
                f,
                "UDP hole-punch rendezvous with {peer} timed out after {probes_sent} probes"
            ),
        }
    }
}

impl std::error::Error for HolepunchError {}

/// Configuration for `HolepunchUdpCarrier`.
///
/// SECURITY (`SEC-STACK-01` / `SEC-STACK-04`):
/// - Requires an explicit `bind_addr` (e.g. `192.0.2.10:19010` or `198.51.100.20:19010`).
/// - Enforces fail-closed `allowed_peers` filtering on both TX and RX.
/// - Never embeds hardcoded secrets; `punch_secret` must be supplied explicitly
///   when using authenticated `hole_punch_rendezvous`.
pub struct HolepunchConfig {
    pub bind_addr: SocketAddr,
    pub allowed_peers: Vec<SocketAddr>,
    pub max_packet_len: usize,
    pub punch_secret: Option<SecretBytes<32>>,
}

impl HolepunchConfig {
    pub fn new(bind_addr: SocketAddr, allowed_peers: Vec<SocketAddr>) -> Self {
        Self {
            bind_addr,
            allowed_peers,
            max_packet_len: DEFAULT_MAX_PACKET_LEN,
            punch_secret: None,
        }
    }

    pub fn with_max_packet_len(mut self, max_packet_len: usize) -> Self {
        self.max_packet_len = max_packet_len;
        self
    }

    pub fn with_punch_secret(mut self, secret: SecretBytes<32>) -> Self {
        self.punch_secret = Some(secret);
        self
    }
}

/// Snapshot of runtime counters for `HolepunchUdpCarrier`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HolepunchStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub dropped_unlisted_peer: u64,
    pub dropped_oversized: u64,
    pub dropped_bad_punch: u64,
    pub punch_probes_sent: u64,
    pub punch_acks_sent: u64,
    pub punch_acks_received: u64,
}

/// Outcome of a successful simultaneous UDP hole-punch rendezvous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RendezvousResult {
    pub peer: SocketAddr,
    pub probes_sent: u64,
    pub elapsed: Duration,
}

struct HolepunchCounters {
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    dropped_unlisted_peer: AtomicU64,
    dropped_oversized: AtomicU64,
    dropped_bad_punch: AtomicU64,
    punch_probes_sent: AtomicU64,
    punch_acks_sent: AtomicU64,
    punch_acks_received: AtomicU64,
}

impl HolepunchCounters {
    fn new() -> Self {
        Self {
            tx_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            dropped_unlisted_peer: AtomicU64::new(0),
            dropped_oversized: AtomicU64::new(0),
            dropped_bad_punch: AtomicU64::new(0),
            punch_probes_sent: AtomicU64::new(0),
            punch_acks_sent: AtomicU64::new(0),
            punch_acks_received: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> HolepunchStats {
        HolepunchStats {
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            dropped_unlisted_peer: self.dropped_unlisted_peer.load(Ordering::Relaxed),
            dropped_oversized: self.dropped_oversized.load(Ordering::Relaxed),
            dropped_bad_punch: self.dropped_bad_punch.load(Ordering::Relaxed),
            punch_probes_sent: self.punch_probes_sent.load(Ordering::Relaxed),
            punch_acks_sent: self.punch_acks_sent.load(Ordering::Relaxed),
            punch_acks_received: self.punch_acks_received.load(Ordering::Relaxed),
        }
    }
}

/// Non-blocking LAN UDP carrier implementing `rnet_core::traits::UnderlayCarrier`
/// with strict peer allowlisting, hard datagram bounds, and authenticated
/// simultaneous UDP hole-punching.
pub struct HolepunchUdpCarrier {
    socket: UdpSocket,
    local_addr: SocketAddr,
    allowed_peers: HashSet<SocketAddr>,
    max_packet_len: usize,
    punch_secret: Option<SecretBytes<32>>,
    early_rx: Mutex<VecDeque<UnderlayPacket>>,
    recent_syn_acks: Mutex<VecDeque<(SocketAddr, [u8; 8], u8)>>,
    counters: HolepunchCounters,
}

impl fmt::Debug for HolepunchUdpCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HolepunchUdpCarrier")
            .field("local_addr", &self.local_addr)
            .field("allowed_peers_len", &self.allowed_peers.len())
            .field("max_packet_len", &self.max_packet_len)
            .field("has_punch_secret", &self.punch_secret.is_some())
            .finish()
    }
}

impl HolepunchUdpCarrier {
    /// Bind a non-blocking UDP socket with strict allowlist and size bounds.
    pub fn bind(cfg: HolepunchConfig) -> Result<Self, HolepunchError> {
        if cfg.max_packet_len < MIN_MAX_PACKET_LEN || cfg.max_packet_len > HARD_MAX_PACKET_LEN {
            return Err(HolepunchError::InvalidConfig(
                "max_packet_len must be within 64..=4096",
            ));
        }
        let socket = UdpSocket::bind(cfg.bind_addr).map_err(|e| HolepunchError::Io(e.to_string()))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| HolepunchError::Io(e.to_string()))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| HolepunchError::Io(e.to_string()))?;
        let allowed_peers: HashSet<SocketAddr> = cfg.allowed_peers.into_iter().collect();
        Ok(Self {
            socket,
            local_addr,
            allowed_peers,
            max_packet_len: cfg.max_packet_len,
            punch_secret: cfg.punch_secret,
            early_rx: Mutex::new(VecDeque::new()),
            recent_syn_acks: Mutex::new(VecDeque::new()),
            counters: HolepunchCounters::new(),
        })
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[inline]
    pub fn max_packet_len(&self) -> usize {
        self.max_packet_len
    }

    #[inline]
    pub fn is_peer_allowed(&self, peer: &SocketAddr) -> bool {
        self.allowed_peers.contains(peer)
    }

    pub fn stats(&self) -> HolepunchStats {
        self.counters.snapshot()
    }

    /// Send raw bytes directly to a parsed `SocketAddr` (enforcing allowlist & size bound).
    pub fn send_to_addr(&self, peer: SocketAddr, bytes: &[u8]) -> Result<(), HolepunchError> {
        if !self.allowed_peers.contains(&peer) {
            return Err(HolepunchError::PeerNotAllowed(peer));
        }
        if bytes.len() > self.max_packet_len {
            return Err(HolepunchError::PacketTooLarge {
                len: bytes.len(),
                max: self.max_packet_len,
            });
        }
        self.socket
            .send_to(bytes, peer)
            .map_err(|e| HolepunchError::Io(e.to_string()))?;
        self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.counters
            .tx_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Perform simultaneous authenticated UDP hole-punching against an allowlisted
    /// `peer`, opening stateful return pinholes in both hosts' firewalls without
    /// modifying OS firewall rules.
    ///
    /// Any valid non-punch application packets arriving from `peer` immediately
    /// after the peer finishes rendezvous are preserved in a bounded queue and
    /// returned first by `try_recv_raw()`.
    pub fn hole_punch_rendezvous(
        &self,
        peer: SocketAddr,
        timeout: Duration,
        probe_interval: Duration,
    ) -> Result<RendezvousResult, HolepunchError> {
        if !self.allowed_peers.contains(&peer) {
            return Err(HolepunchError::PeerNotAllowed(peer));
        }
        let secret = self
            .punch_secret
            .as_ref()
            .ok_or(HolepunchError::MissingPunchSecret)?;

        let mut local_nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut local_nonce);
        let syn_frame = build_punch_frame(
            secret,
            self.local_addr,
            peer,
            PT_PUNCH_SYN,
            &local_nonce,
        );

        let start = Instant::now();
        let deadline = start + timeout;
        let interval = probe_interval.max(Duration::from_millis(5));
        let mut last_send: Option<Instant> = None;
        let mut probes_sent: u64 = 0;
        let mut got_our_ack = false;
        let mut saw_peer_syn = false;
        let mut ack_received_at: Option<Instant> = None;
        let mut buf = [0u8; HARD_MAX_PACKET_LEN + 1];

        while Instant::now() < deadline {
            let need_send = !got_our_ack
                && last_send.map_or(true, |t| t.elapsed() >= interval);
            if need_send {
                let _ = self.socket.send_to(&syn_frame, peer);
                probes_sent += 1;
                self.counters
                    .punch_probes_sent
                    .fetch_add(1, Ordering::Relaxed);
                last_send = Some(Instant::now());
            }

            let mut progressed = false;
            for _ in 0..MAX_DRAIN_PER_POLL {
                match self.socket.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        progressed = true;
                        if !self.allowed_peers.contains(&src) {
                            self.counters
                                .dropped_unlisted_peer
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if n > self.max_packet_len {
                            self.counters
                                .dropped_oversized
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let pkt = &buf[..n];
                        if is_punch_candidate(pkt) {
                            match verify_punch_frame(secret, src, self.local_addr, pkt) {
                                Some((PT_PUNCH_SYN, peer_nonce)) if src == peer => {
                                    saw_peer_syn = true;
                                    if self.allow_syn_ack(src, peer_nonce) {
                                        let ack = build_punch_frame(
                                            secret,
                                            self.local_addr,
                                            src,
                                            PT_PUNCH_ACK,
                                            &peer_nonce,
                                        );
                                        let _ = self.socket.send_to(&ack, src);
                                        self.counters
                                            .punch_acks_sent
                                            .fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        self.counters
                                            .dropped_bad_punch
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                Some((PT_PUNCH_ACK, echoed_nonce))
                                    if src == peer && echoed_nonce == local_nonce =>
                                {
                                    self.counters
                                        .punch_acks_received
                                        .fetch_add(1, Ordering::Relaxed);
                                    if !got_our_ack {
                                        got_our_ack = true;
                                        ack_received_at = Some(Instant::now());
                                    }
                                }
                                _ => {
                                    self.counters
                                        .dropped_bad_punch
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            continue;
                        }

                        // Early real data packet from an allowlisted peer: preserve it!
                        let mut q = self.early_rx.lock().unwrap();
                        if q.len() < MAX_EARLY_QUEUE {
                            q.push_back(UnderlayPacket {
                                peer_locator: src.to_string(),
                                payload: pkt.to_vec(),
                            });
                        }
                        if src == peer && !got_our_ack {
                            // Peer already considers the pinhole open and sent traffic!
                            got_our_ack = true;
                            saw_peer_syn = true;
                            ack_received_at = Some(Instant::now());
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(HolepunchError::Io(e.to_string())),
                }
            }

            if got_our_ack {
                // Once both directions are verified (or 30ms grace after our ACK),
                // return cleanly so upper layers can immediately handshake.
                let grace_done = ack_received_at
                    .map_or(false, |t| t.elapsed() >= Duration::from_millis(30));
                if saw_peer_syn || grace_done {
                    return Ok(RendezvousResult {
                        peer,
                        probes_sent,
                        elapsed: start.elapsed(),
                    });
                }
            }

            if !progressed {
                thread::sleep(Duration::from_millis(2));
            }
        }

        Err(HolepunchError::RendezvousTimeout { peer, probes_sent })
    }

    fn allow_syn_ack(&self, peer: SocketAddr, nonce: [u8; 8]) -> bool {
        let mut ring = self.recent_syn_acks.lock().unwrap();
        for entry in ring.iter_mut() {
            if entry.0 == peer && entry.1 == nonce {
                if entry.2 >= MAX_ACKS_PER_NONCE {
                    return false;
                }
                entry.2 += 1;
                return true;
            }
        }
        if ring.len() >= MAX_RECENT_SYN_NONCES {
            ring.pop_front();
        }
        ring.push_back((peer, nonce, 1));
        true
    }
}

impl UnderlayCarrier for HolepunchUdpCarrier {
    type Error = HolepunchError;

    fn local_locator(&self) -> String {
        self.local_addr.to_string()
    }

    fn send_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), Self::Error> {
        let peer: SocketAddr = peer_locator
            .parse()
            .map_err(|_| HolepunchError::InvalidPeerLocator(peer_locator.to_string()))?;
        self.send_to_addr(peer, bytes)
    }

    fn try_recv_raw(&self) -> Result<Option<UnderlayPacket>, Self::Error> {
        if let Some(early) = self.early_rx.lock().unwrap().pop_front() {
            self.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
            self.counters
                .rx_bytes
                .fetch_add(early.payload.len() as u64, Ordering::Relaxed);
            return Ok(Some(early));
        }

        let mut buf = [0u8; HARD_MAX_PACKET_LEN + 1];
        for _ in 0..MAX_DRAIN_PER_POLL {
            match self.socket.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if !self.allowed_peers.contains(&src) {
                        self.counters
                            .dropped_unlisted_peer
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if n > self.max_packet_len {
                        self.counters
                            .dropped_oversized
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let pkt = &buf[..n];
                    if is_punch_candidate(pkt) {
                        if let Some(ref secret) = self.punch_secret {
                            match verify_punch_frame(secret, src, self.local_addr, pkt) {
                                Some((PT_PUNCH_SYN, peer_nonce)) => {
                                    // Peer is still completing rendezvous: answer bounded ACKs cleanly.
                                    if self.allow_syn_ack(src, peer_nonce) {
                                        let ack = build_punch_frame(
                                            secret,
                                            self.local_addr,
                                            src,
                                            PT_PUNCH_ACK,
                                            &peer_nonce,
                                        );
                                        let _ = self.socket.send_to(&ack, src);
                                        self.counters
                                            .punch_acks_sent
                                            .fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        self.counters
                                            .dropped_bad_punch
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                Some((PT_PUNCH_ACK, _)) => {
                                    self.counters
                                        .punch_acks_received
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                _ => {
                                    self.counters
                                        .dropped_bad_punch
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else {
                            self.counters
                                .dropped_bad_punch
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }

                    self.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                    self.counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    return Ok(Some(UnderlayPacket {
                        peer_locator: src.to_string(),
                        payload: pkt.to_vec(),
                    }));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(HolepunchError::Io(e.to_string())),
            }
        }
        Ok(None)
    }
}

#[inline]
fn is_punch_candidate(pkt: &[u8]) -> bool {
    pkt.len() == PUNCH_FRAME_LEN
        && pkt[0..4] == MAGIC_STACK
        && pkt[4] == PROTOCOL_VERSION
        && (pkt[5] == PT_PUNCH_SYN || pkt[5] == PT_PUNCH_ACK)
}

fn build_punch_frame(
    secret: &SecretBytes<32>,
    sender: SocketAddr,
    receiver: SocketAddr,
    ptype: u8,
    nonce: &[u8; 8],
) -> [u8; PUNCH_FRAME_LEN] {
    let mut frame = [0u8; PUNCH_FRAME_LEN];
    frame[0..4].copy_from_slice(&MAGIC_STACK);
    frame[4] = PROTOCOL_VERSION;
    frame[5] = ptype;
    frame[6..14].copy_from_slice(nonce);
    let sender_s = sender.to_string();
    let receiver_s = receiver.to_string();
    let mac = hmac_sha256_parts(
        secret.as_bytes(),
        DOMAIN_HOLEPUNCH,
        &[sender_s.as_bytes(), receiver_s.as_bytes(), &frame[0..14]],
    );
    frame[14..30].copy_from_slice(&mac[..16]);
    frame
}

fn verify_punch_frame(
    secret: &SecretBytes<32>,
    expected_sender: SocketAddr,
    expected_receiver: SocketAddr,
    pkt: &[u8],
) -> Option<(u8, [u8; 8])> {
    if !is_punch_candidate(pkt) {
        return None;
    }
    let sender_s = expected_sender.to_string();
    let receiver_s = expected_receiver.to_string();
    let expected = hmac_sha256_parts(
        secret.as_bytes(),
        DOMAIN_HOLEPUNCH,
        &[sender_s.as_bytes(), receiver_s.as_bytes(), &pkt[0..14]],
    );
    let mut exp16 = [0u8; 16];
    let mut got16 = [0u8; 16];
    exp16.copy_from_slice(&expected[..16]);
    got16.copy_from_slice(&pkt[14..30]);
    if !rnet_asm::ct_eq_16(&exp16, &got16) {
        return None;
    }
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&pkt[6..14]);
    Some((pkt[5], nonce))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn safe_port_range_excludes_standard_service_ports() {
        for forbidden in [22u16, 53, 80, 443, 5353, 8080, 8443, 18999, 19101, 32768] {
            assert!(
                !is_safe_test_port(forbidden),
                "port {forbidden} must not be classified as safe testbed port"
            );
        }
        assert!(is_safe_test_port(19_000));
        assert!(is_safe_test_port(19_050));
        assert!(is_safe_test_port(19_100));
    }

    #[test]
    fn simultaneous_udp_holepunch_and_underlay_carrier_roundtrip() {
        // Reserve two ephemeral loopback sockets so we know exact addresses
        let probe_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = probe_a.local_addr().unwrap();
        let probe_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_b = probe_b.local_addr().unwrap();
        drop(probe_a);
        drop(probe_b);

        let shared_secret = [0x5Au8; 32];
        let carrier_a = Arc::new(
            HolepunchUdpCarrier::bind(
                HolepunchConfig::new(addr_a, vec![addr_b])
                    .with_punch_secret(SecretBytes::new(shared_secret)),
            )
            .unwrap(),
        );
        let carrier_b = Arc::new(
            HolepunchUdpCarrier::bind(
                HolepunchConfig::new(addr_b, vec![addr_a])
                    .with_punch_secret(SecretBytes::new(shared_secret)),
            )
            .unwrap(),
        );

        let ca = Arc::clone(&carrier_a);
        let cb = Arc::clone(&carrier_b);
        let ta = thread::spawn(move || {
            ca.hole_punch_rendezvous(addr_b, Duration::from_secs(2), Duration::from_millis(10))
                .unwrap()
        });
        let tb = thread::spawn(move || {
            cb.hole_punch_rendezvous(addr_a, Duration::from_secs(2), Duration::from_millis(10))
                .unwrap()
        });

        let res_a = ta.join().unwrap();
        let res_b = tb.join().unwrap();
        assert_eq!(res_a.peer, addr_b);
        assert_eq!(res_b.peer, addr_a);
        assert!(res_a.probes_sent >= 1);
        assert!(res_b.probes_sent >= 1);

        // Exchange UnderlayCarrier payloads in both directions
        carrier_a.send_raw(&carrier_b.local_locator(), b"RNL2-hello-b").unwrap();
        carrier_b.send_raw(&carrier_a.local_locator(), b"RNL2-hello-a").unwrap();

        let deadline = Instant::now() + Duration::from_secs(1);
        let mut got_a = None;
        let mut got_b = None;
        while Instant::now() < deadline && (got_a.is_none() || got_b.is_none()) {
            if got_b.is_none() {
                got_b = carrier_b.try_recv_raw().unwrap();
            }
            if got_a.is_none() {
                got_a = carrier_a.try_recv_raw().unwrap();
            }
            thread::sleep(Duration::from_millis(2));
        }
        let pkt_b = got_b.expect("B received payload from A");
        let pkt_a = got_a.expect("A received payload from B");
        assert_eq!(pkt_b.payload, b"RNL2-hello-b");
        assert_eq!(pkt_b.peer_locator, addr_a.to_string());
        assert_eq!(pkt_a.payload, b"RNL2-hello-a");
        assert_eq!(pkt_a.peer_locator, addr_b.to_string());
    }

    #[test]
    fn strict_allowlist_size_bounds_and_punch_auth_enforced() {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = probe.local_addr().unwrap();
        drop(probe);

        let carrier = HolepunchUdpCarrier::bind(
            HolepunchConfig::new("127.0.0.1:0".parse().unwrap(), vec![peer_addr])
                .with_max_packet_len(256)
                .with_punch_secret(SecretBytes::new([0x11u8; 32])),
        )
        .unwrap();

        // Rogue unlisted sender must be silently dropped on RX and rejected on TX
        let rogue = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rogue_addr = rogue.local_addr().unwrap();
        assert_eq!(
            carrier.send_raw(&rogue_addr.to_string(), b"nope"),
            Err(HolepunchError::PeerNotAllowed(rogue_addr))
        );
        rogue.send_to(b"spoofed-packet", carrier.local_addr()).unwrap();
        thread::sleep(Duration::from_millis(15));
        assert_eq!(carrier.try_recv_raw().unwrap(), None);
        assert_eq!(carrier.stats().dropped_unlisted_peer, 1);

        // Oversized TX rejected before syscall
        let big = vec![0xAAu8; 257];
        assert!(matches!(
            carrier.send_raw(&peer_addr.to_string(), &big),
            Err(HolepunchError::PacketTooLarge { len: 257, max: 256 })
        ));

        // Oversized RX from an allowlisted peer silently dropped
        let allowed_sock = UdpSocket::bind(peer_addr).unwrap();
        allowed_sock.send_to(&big, carrier.local_addr()).unwrap();
        // Forged punch packet with wrong secret dropped as bad_punch
        let bad_punch = build_punch_frame(
            &SecretBytes::new([0x22u8; 32]),
            peer_addr,
            carrier.local_addr(),
            PT_PUNCH_SYN,
            &[7u8; 8],
        );
        allowed_sock.send_to(&bad_punch, carrier.local_addr()).unwrap();
        thread::sleep(Duration::from_millis(15));
        assert_eq!(carrier.try_recv_raw().unwrap(), None);
        assert_eq!(carrier.stats().dropped_oversized, 1);
        assert_eq!(carrier.stats().dropped_bad_punch, 1);
    }

    #[test]
    fn punch_syn_reflection_rejected_and_replay_acks_strictly_bounded() {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = probe.local_addr().unwrap();
        drop(probe);

        let secret = [0x66u8; 32];
        let carrier = HolepunchUdpCarrier::bind(
            HolepunchConfig::new("127.0.0.1:0".parse().unwrap(), vec![peer_addr])
                .with_punch_secret(SecretBytes::new(secret)),
        )
        .unwrap();
        let peer_sock = UdpSocket::bind(peer_addr).unwrap();

        // 1. Self-reflection attack: A's outbound SYN (A -> B) bounced back to A from B
        // MUST fail directional (sender, receiver) MAC verification with 0 ACKs emitted!
        let reflected = build_punch_frame(
            &SecretBytes::new(secret),
            carrier.local_addr(),
            peer_addr,
            PT_PUNCH_SYN,
            &[0xAAu8; 8],
        );
        peer_sock.send_to(&reflected, carrier.local_addr()).unwrap();
        thread::sleep(Duration::from_millis(15));
        assert_eq!(carrier.try_recv_raw().unwrap(), None);
        assert_eq!(carrier.stats().punch_acks_sent, 0);
        assert_eq!(carrier.stats().dropped_bad_punch, 1);

        // 2. Authentic SYN (B -> A) replayed 10 times MUST emit at most MAX_ACKS_PER_NONCE (4) ACKs
        let valid_syn = build_punch_frame(
            &SecretBytes::new(secret),
            peer_addr,
            carrier.local_addr(),
            PT_PUNCH_SYN,
            &[0xBBu8; 8],
        );
        for _ in 0..10 {
            peer_sock.send_to(&valid_syn, carrier.local_addr()).unwrap();
        }
        thread::sleep(Duration::from_millis(20));
        assert_eq!(carrier.try_recv_raw().unwrap(), None);
        assert_eq!(carrier.stats().punch_acks_sent, MAX_ACKS_PER_NONCE as u64);
        assert_eq!(
            carrier.stats().dropped_bad_punch,
            1 + (10 - MAX_ACKS_PER_NONCE as u64)
        );
    }
}
