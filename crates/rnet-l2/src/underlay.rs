//! Concrete `UnderlayCarrier` implementations for `rnet-l2`:
//! - `InMemoryUnderlay` / `InMemoryBus`: deterministic virtual wire fabric for
//!   multi-switch topologies, link failover, and adversarial MITM tests.
//! - `UdpUnderlay`: real non-blocking OS UDP socket bound to an explicit
//!   `SocketAddr` for live cross-machine (Windows <-> Linux) links.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};

use rnet_core::traits::{UnderlayCarrier, UnderlayPacket};

use crate::wire::MAX_L2_WIRE_FRAME_LEN;

/// Maximum queued incoming packets per virtual port on `InMemoryBus`.
pub const IN_MEMORY_QUEUE_CAP: usize = 4096;

/// Error returned by `InMemoryUnderlay` or `UdpUnderlay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnderlayError {
    PacketTooLarge { len: usize, max: usize },
    InvalidLocator(String),
    PeerNotAllowed(String),
    Io(String),
    LockPoisoned,
}

impl fmt::Display for UnderlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnderlayError::PacketTooLarge { len, max } => {
                write!(f, "underlay packet too large ({len} > {max})")
            }
            UnderlayError::InvalidLocator(loc) => write!(f, "invalid underlay locator: {loc}"),
            UnderlayError::PeerNotAllowed(loc) => write!(f, "underlay peer not allowed: {loc}"),
            UnderlayError::Io(msg) => write!(f, "underlay I/O error: {msg}"),
            UnderlayError::LockPoisoned => write!(f, "underlay internal lock poisoned"),
        }
    }
}

impl std::error::Error for UnderlayError {}

/// Wire-level packet captured or intercepted on an `InMemoryBus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireEvent {
    pub src_locator: String,
    pub dst_locator: String,
    pub payload: Vec<u8>,
}

struct InMemoryBusInner {
    queues: BTreeMap<String, VecDeque<UnderlayPacket>>,
    down_links: BTreeSet<(String, String)>,
    hold_mode: bool,
    in_flight: VecDeque<WireEvent>,
    capture_enabled: bool,
    captured: Vec<WireEvent>,
}

/// Shared deterministic in-memory network bus connecting multiple `InMemoryUnderlay` ports.
///
/// Supports:
/// - Arbitrary multi-switch topologies (including cycles & redundant multipath links)
/// - Simulated physical link failures (`set_link_down` / `set_link_up`)
/// - Wire packet capture (`set_capture`) and active MITM interception (`set_hold_mode`)
/// - Direct raw packet injection (`inject_raw`) for adversarial testing
#[derive(Clone)]
pub struct InMemoryBus {
    inner: Arc<Mutex<InMemoryBusInner>>,
}

impl Default for InMemoryBus {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for InMemoryBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryBus").finish()
    }
}

impl InMemoryBus {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(InMemoryBusInner {
                queues: BTreeMap::new(),
                down_links: BTreeSet::new(),
                hold_mode: false,
                in_flight: VecDeque::new(),
                capture_enabled: false,
                captured: Vec::new(),
            })),
        }
    }

    /// Register a new virtual port locator (e.g. `"mem://sw-a"`) and return its carrier.
    pub fn register(&self, locator: impl Into<String>) -> InMemoryUnderlay {
        let loc = locator.into();
        if let Ok(mut guard) = self.inner.lock() {
            guard.queues.entry(loc.clone()).or_default();
        }
        InMemoryUnderlay {
            locator: loc,
            bus: self.clone(),
        }
    }

    /// Cut the bidirectional virtual link between `a` and `b` (packets dropped silently).
    pub fn set_link_down(&self, a: &str, b: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.down_links.insert((a.to_string(), b.to_string()));
            guard.down_links.insert((b.to_string(), a.to_string()));
        }
    }

    /// Restore a previously cut virtual link between `a` and `b`.
    pub fn set_link_up(&self, a: &str, b: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.down_links.remove(&(a.to_string(), b.to_string()));
            guard.down_links.remove(&(b.to_string(), a.to_string()));
        }
    }

    /// Enable or disable passive wire capture of all sent frames.
    pub fn set_capture(&self, enabled: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.capture_enabled = enabled;
        }
    }

    /// Drain all passively captured wire events.
    pub fn take_captured(&self) -> Vec<WireEvent> {
        self.inner
            .lock()
            .map(|mut g| core::mem::take(&mut g.captured))
            .unwrap_or_default()
    }

    /// Enable or disable active MITM hold mode. When enabled, `send_raw` buffers
    /// frames into the in-flight queue instead of delivering them immediately.
    pub fn set_hold_mode(&self, enabled: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.hold_mode = enabled;
        }
    }

    /// Pop the next held in-flight wire event (active MITM interception).
    pub fn pop_in_flight(&self) -> Option<WireEvent> {
        self.inner
            .lock()
            .ok()
            .and_then(|mut g| g.in_flight.pop_front())
    }

    /// Drain all held in-flight wire events.
    pub fn take_all_in_flight(&self) -> Vec<WireEvent> {
        self.inner
            .lock()
            .map(|mut g| g.in_flight.drain(..).collect())
            .unwrap_or_default()
    }

    /// Flush all held in-flight packets to their destination RX queues.
    pub fn flush_in_flight(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            while let Some(ev) = guard.in_flight.pop_front() {
                deliver_locked(&mut guard, ev);
            }
        }
    }

    /// Directly inject an arbitrary raw packet into `dst_locator`'s RX queue,
    /// appearing to arrive from `src_locator`.
    pub fn inject_raw(&self, src_locator: &str, dst_locator: &str, payload: Vec<u8>) {
        if let Ok(mut guard) = self.inner.lock() {
            deliver_locked(
                &mut guard,
                WireEvent {
                    src_locator: src_locator.to_string(),
                    dst_locator: dst_locator.to_string(),
                    payload,
                },
            );
        }
    }

    /// Inspect current queued RX count at a locator.
    pub fn queued_rx_len(&self, locator: &str) -> usize {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.queues.get(locator).map(VecDeque::len))
            .unwrap_or(0)
    }
}

fn deliver_locked(guard: &mut InMemoryBusInner, ev: WireEvent) {
    if guard
        .down_links
        .contains(&(ev.src_locator.clone(), ev.dst_locator.clone()))
    {
        return;
    }
    if let Some(q) = guard.queues.get_mut(&ev.dst_locator) {
        if q.len() < IN_MEMORY_QUEUE_CAP {
            q.push_back(UnderlayPacket {
                peer_locator: ev.src_locator,
                payload: ev.payload,
            });
        }
    }
}

/// Virtual port implementing `rnet_core::traits::UnderlayCarrier` over `InMemoryBus`.
#[derive(Clone, Debug)]
pub struct InMemoryUnderlay {
    locator: String,
    bus: InMemoryBus,
}

impl InMemoryUnderlay {
    pub fn bus(&self) -> &InMemoryBus {
        &self.bus
    }
}

impl UnderlayCarrier for InMemoryUnderlay {
    type Error = UnderlayError;

    fn local_locator(&self) -> String {
        self.locator.clone()
    }

    fn send_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), Self::Error> {
        if bytes.len() > MAX_L2_WIRE_FRAME_LEN {
            return Err(UnderlayError::PacketTooLarge {
                len: bytes.len(),
                max: MAX_L2_WIRE_FRAME_LEN,
            });
        }
        let mut guard = self
            .bus
            .inner
            .lock()
            .map_err(|_| UnderlayError::LockPoisoned)?;
        let ev = WireEvent {
            src_locator: self.locator.clone(),
            dst_locator: peer_locator.to_string(),
            payload: bytes.to_vec(),
        };
        if guard.capture_enabled {
            guard.captured.push(ev.clone());
        }
        if guard.hold_mode {
            guard.in_flight.push_back(ev);
        } else {
            deliver_locked(&mut guard, ev);
        }
        Ok(())
    }

    fn try_recv_raw(&self) -> Result<Option<UnderlayPacket>, Self::Error> {
        let mut guard = self
            .bus
            .inner
            .lock()
            .map_err(|_| UnderlayError::LockPoisoned)?;
        Ok(guard.queues.get_mut(&self.locator).and_then(VecDeque::pop_front))
    }
}

/// Real non-blocking OS UDP underlay carrier bound to an explicit `SocketAddr`
/// for live cross-host (Windows <-> Linux) RedeemedNet L2 links.
pub struct UdpUnderlay {
    socket: UdpSocket,
    local_addr: SocketAddr,
    allowed_peers: Option<BTreeSet<SocketAddr>>,
    rx_buf: Mutex<Vec<u8>>,
}

impl fmt::Debug for UdpUnderlay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpUnderlay")
            .field("local_addr", &self.local_addr)
            .field("has_peer_allowlist", &self.allowed_peers.is_some())
            .finish()
    }
}

impl UdpUnderlay {
    /// Bind a non-blocking UDP socket to the exact specified `SocketAddr`.
    pub fn bind(addr: SocketAddr) -> Result<Self, UnderlayError> {
        let socket = UdpSocket::bind(addr).map_err(|e| UnderlayError::Io(e.to_string()))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| UnderlayError::Io(e.to_string()))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| UnderlayError::Io(e.to_string()))?;
        Ok(Self {
            socket,
            local_addr,
            allowed_peers: None,
            rx_buf: Mutex::new(vec![0u8; MAX_L2_WIRE_FRAME_LEN + 1]),
        })
    }

    /// Restrict inbound and outbound UDP datagrams to an explicit peer allowlist.
    pub fn with_allowed_peers<I: IntoIterator<Item = SocketAddr>>(mut self, peers: I) -> Self {
        self.allowed_peers = Some(peers.into_iter().collect());
        self
    }

    /// Return the resolved local bound `SocketAddr`.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl UnderlayCarrier for UdpUnderlay {
    type Error = UnderlayError;

    fn local_locator(&self) -> String {
        self.local_addr.to_string()
    }

    fn send_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), Self::Error> {
        if bytes.len() > MAX_L2_WIRE_FRAME_LEN {
            return Err(UnderlayError::PacketTooLarge {
                len: bytes.len(),
                max: MAX_L2_WIRE_FRAME_LEN,
            });
        }
        let dst: SocketAddr = peer_locator
            .parse()
            .map_err(|_| UnderlayError::InvalidLocator(peer_locator.to_string()))?;
        if let Some(ref allowed) = self.allowed_peers {
            if !allowed.contains(&dst) {
                return Err(UnderlayError::PeerNotAllowed(peer_locator.to_string()));
            }
        }
        self.socket
            .send_to(bytes, dst)
            .map_err(|e| UnderlayError::Io(e.to_string()))?;
        Ok(())
    }

    fn try_recv_raw(&self) -> Result<Option<UnderlayPacket>, Self::Error> {
        let mut buf = self
            .rx_buf
            .lock()
            .map_err(|_| UnderlayError::LockPoisoned)?;
        match self.socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if n > MAX_L2_WIRE_FRAME_LEN {
                    // Silently drop oversized datagrams.
                    return Ok(None);
                }
                if let Some(ref allowed) = self.allowed_peers {
                    if !allowed.contains(&src) {
                        return Ok(None);
                    }
                }
                Ok(Some(UnderlayPacket {
                    peer_locator: src.to_string(),
                    payload: buf[..n].to_vec(),
                }))
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            // On Windows, an ICMP Port Unreachable for a prior UDP send can surface
            // as WSAECONNRESET (10054) on the next recv_from; ignore it safely.
            Err(e) if e.raw_os_error() == Some(10054) || e.kind() == ErrorKind::ConnectionReset => {
                Ok(None)
            }
            Err(e) => Err(UnderlayError::Io(e.to_string())),
        }
    }
}
