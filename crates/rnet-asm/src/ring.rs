//! Bounded, lock-free Single-Producer Single-Consumer (SPSC) packet ring buffer.
//!
//! Implemented in 100% pure-safe Rust using `Acquire`/`Release` atomic index
//! handoffs over cache-line-padded `head` and `tail` counters and pre-allocated
//! atomic word slots. Compiles identically under `#![forbid(unsafe_code)]`.

use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;
use std::sync::atomic::{compiler_fence, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Hard upper bound on ring slot count (prevents accidental OOM allocation).
pub const MAX_RING_CAPACITY: usize = 65_536;
/// Hard upper bound on individual packet size in bytes (64 KiB).
pub const MAX_RING_PACKET_LEN: usize = 65_536;

/// Errors returned by bounded SPSC packet ring operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingError {
    /// Requested capacity is zero or exceeds `MAX_RING_CAPACITY`.
    InvalidCapacity { requested: usize, max: usize },
    /// Requested maximum packet size is zero or exceeds `MAX_RING_PACKET_LEN`.
    InvalidPacketLimit { requested: usize, max: usize },
    /// The ring buffer is full; no existing entry was overwritten.
    Full,
    /// Packet exceeds the configured `max_packet_len` of this ring.
    PacketTooLarge { len: usize, max: usize },
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RingError::InvalidCapacity { requested, max } => {
                write!(f, "invalid ring capacity {requested} (must be 1..={max})")
            }
            RingError::InvalidPacketLimit { requested, max } => {
                write!(f, "invalid max packet length {requested} (must be 1..={max})")
            }
            RingError::Full => write!(f, "SPSC packet ring is full"),
            RingError::PacketTooLarge { len, max } => {
                write!(f, "packet length {len} exceeds ring max {max}")
            }
        }
    }
}

impl std::error::Error for RingError {}

#[repr(align(64))]
struct CachePadded<T>(T);

struct PacketSlot {
    len: AtomicUsize,
    words: Box<[AtomicU64]>,
}

impl PacketSlot {
    fn new(word_count: usize) -> Self {
        let mut words = Vec::with_capacity(word_count);
        for _ in 0..word_count {
            words.push(AtomicU64::new(0));
        }
        Self {
            len: AtomicUsize::new(0),
            words: words.into_boxed_slice(),
        }
    }

    fn write_bytes(&self, pkt: &[u8]) {
        let full_words = pkt.len() / 8;
        for i in 0..full_words {
            let base = i * 8;
            let w = u64::from_le_bytes([
                pkt[base],
                pkt[base + 1],
                pkt[base + 2],
                pkt[base + 3],
                pkt[base + 4],
                pkt[base + 5],
                pkt[base + 6],
                pkt[base + 7],
            ]);
            self.words[i].store(w, Ordering::Relaxed);
        }
        let rem = pkt.len() % 8;
        if rem > 0 {
            let mut tail = [0u8; 8];
            tail[..rem].copy_from_slice(&pkt[full_words * 8..]);
            self.words[full_words].store(u64::from_le_bytes(tail), Ordering::Relaxed);
        }
        self.len.store(pkt.len(), Ordering::Relaxed);
    }

    fn read_bytes_into(&self, max_len: usize, out: &mut Vec<u8>, scrub: bool) -> usize {
        let len = self.len.load(Ordering::Relaxed).min(max_len);
        out.clear();
        out.reserve(len);
        let full_words = len / 8;
        for i in 0..full_words {
            let w = self.words[i].load(Ordering::Relaxed);
            out.extend_from_slice(&w.to_le_bytes());
            if scrub {
                self.words[i].store(0, Ordering::Relaxed);
            }
        }
        let rem = len % 8;
        if rem > 0 {
            let w = self.words[full_words].load(Ordering::Relaxed);
            let bytes = w.to_le_bytes();
            out.extend_from_slice(&bytes[..rem]);
            if scrub {
                self.words[full_words].store(0, Ordering::Relaxed);
            }
        }
        if scrub {
            self.len.store(0, Ordering::Relaxed);
        }
        len
    }

    fn zero_all(&self) {
        self.len.store(core::hint::black_box(0), Ordering::Relaxed);
        for w in self.words.iter() {
            w.store(core::hint::black_box(0u64), Ordering::Relaxed);
        }
    }
}

struct RingInner {
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
    capacity: usize,
    mask: usize,
    max_packet_len: usize,
    slots: Box<[PacketSlot]>,
}

impl Drop for RingInner {
    fn drop(&mut self) {
        for slot in self.slots.iter() {
            slot.zero_all();
        }
        core::hint::black_box(&self.slots);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Factory for a bounded, lock-free SPSC packet ring buffer.
pub struct SpscPacketRing;

impl SpscPacketRing {
    /// Create a bounded lock-free SPSC packet ring returning statically
    /// separated `(PacketRingProducer, PacketRingConsumer)` handles.
    ///
    /// `requested_capacity` is rounded up to the next power of two (minimum `2`)
    /// up to `MAX_RING_CAPACITY`.
    pub fn bounded(
        requested_capacity: usize,
        max_packet_len: usize,
    ) -> Result<(PacketRingProducer, PacketRingConsumer), RingError> {
        if requested_capacity == 0 || requested_capacity > MAX_RING_CAPACITY {
            return Err(RingError::InvalidCapacity {
                requested: requested_capacity,
                max: MAX_RING_CAPACITY,
            });
        }
        if max_packet_len == 0 || max_packet_len > MAX_RING_PACKET_LEN {
            return Err(RingError::InvalidPacketLimit {
                requested: max_packet_len,
                max: MAX_RING_PACKET_LEN,
            });
        }
        let capacity = requested_capacity.max(2).next_power_of_two();
        if capacity > MAX_RING_CAPACITY {
            return Err(RingError::InvalidCapacity {
                requested: requested_capacity,
                max: MAX_RING_CAPACITY,
            });
        }
        let word_count = max_packet_len.div_ceil(8);
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(PacketSlot::new(word_count));
        }
        let inner = Arc::new(RingInner {
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
            capacity,
            mask: capacity - 1,
            max_packet_len,
            slots: slots.into_boxed_slice(),
        });
        let producer = PacketRingProducer {
            inner: Arc::clone(&inner),
            _not_sync: PhantomData,
        };
        let consumer = PacketRingConsumer {
            inner,
            _not_sync: PhantomData,
        };
        Ok((producer, consumer))
    }
}

/// Exclusive producer half of a lock-free SPSC packet ring (`Send + !Sync`).
pub struct PacketRingProducer {
    inner: Arc<RingInner>,
    _not_sync: PhantomData<Cell<()>>,
}

/// Exclusive consumer half of a lock-free SPSC packet ring (`Send + !Sync`).
pub struct PacketRingConsumer {
    inner: Arc<RingInner>,
    _not_sync: PhantomData<Cell<()>>,
}

impl PacketRingProducer {
    /// Fixed slot capacity of the ring (always a power of two).
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Maximum packet length accepted by this ring.
    pub fn max_packet_len(&self) -> usize {
        self.inner.max_packet_len
    }

    /// Approximate number of queued packets currently in the ring.
    pub fn len(&self) -> usize {
        let t = self.inner.tail.0.load(Ordering::Relaxed);
        let h = self.inner.head.0.load(Ordering::Acquire);
        t.wrapping_sub(h)
    }

    /// Returns `true` if no packets are currently queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if all slots are currently occupied.
    pub fn is_full(&self) -> bool {
        self.len() >= self.inner.capacity
    }

    /// Attempt to push a packet slice into the ring without blocking or
    /// overwriting unread packets.
    pub fn try_push(&mut self, pkt: &[u8]) -> Result<(), RingError> {
        if pkt.len() > self.inner.max_packet_len {
            return Err(RingError::PacketTooLarge {
                len: pkt.len(),
                max: self.inner.max_packet_len,
            });
        }
        let tail = self.inner.tail.0.load(Ordering::Relaxed);
        let head = self.inner.head.0.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= self.inner.capacity {
            return Err(RingError::Full);
        }
        let slot = &self.inner.slots[tail & self.inner.mask];
        slot.write_bytes(pkt);
        self.inner.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Attempt to push an owned packet buffer, returning `(err, pkt)` unchanged
    /// if the ring is full or the packet exceeds `max_packet_len`.
    pub fn try_push_owned(&mut self, pkt: Vec<u8>) -> Result<(), (RingError, Vec<u8>)> {
        match self.try_push(&pkt) {
            Ok(()) => Ok(()),
            Err(e) => Err((e, pkt)),
        }
    }
}

impl PacketRingConsumer {
    /// Fixed slot capacity of the ring (always a power of two).
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Maximum packet length accepted by this ring.
    pub fn max_packet_len(&self) -> usize {
        self.inner.max_packet_len
    }

    /// Approximate number of queued packets currently ready to pop.
    pub fn len(&self) -> usize {
        let h = self.inner.head.0.load(Ordering::Relaxed);
        let t = self.inner.tail.0.load(Ordering::Acquire);
        t.wrapping_sub(h)
    }

    /// Returns `true` if no packets are ready to pop.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Attempt to pop the next packet into `out` without allocating if `out`
    /// already has sufficient capacity.
    pub fn try_pop_into(&mut self, out: &mut Vec<u8>) -> Option<usize> {
        self.pop_impl(out, false)
    }

    /// Attempt to pop the next packet into `out` and immediately zero the
    /// consumed ring slot (useful for decrypted payload rings).
    pub fn try_pop_into_zeroing(&mut self, out: &mut Vec<u8>) -> Option<usize> {
        self.pop_impl(out, true)
    }

    /// Attempt to pop the next packet as a newly allocated `Vec<u8>`.
    pub fn try_pop(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.try_pop_into(&mut out).map(|_| out)
    }

    fn pop_impl(&mut self, out: &mut Vec<u8>, scrub: bool) -> Option<usize> {
        let head = self.inner.head.0.load(Ordering::Relaxed);
        let tail = self.inner.tail.0.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let slot = &self.inner.slots[head & self.inner.mask];
        let len = slot.read_bytes_into(self.inner.max_packet_len, out, scrub);
        self.inner.head.0.store(head.wrapping_add(1), Ordering::Release);
        Some(len)
    }
}

impl fmt::Debug for PacketRingProducer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketRingProducer")
            .field("capacity", &self.inner.capacity)
            .field("max_packet_len", &self.inner.max_packet_len)
            .field("queued", &self.len())
            .finish()
    }
}

impl fmt::Debug for PacketRingConsumer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketRingConsumer")
            .field("capacity", &self.inner.capacity)
            .field("max_packet_len", &self.inner.max_packet_len)
            .field("queued", &self.len())
            .finish()
    }
}
