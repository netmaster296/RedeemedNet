//! RFC 6479 style 256-bit sliding anti-replay window.
//!
//! Designed for strict two-phase usage (SEC-CORE-07):
//! 1. Call `check(seq)` *before* expensive AEAD decryption to reject stale or
//!    duplicate sequence numbers without mutating window state.
//! 2. Call `accept(seq)` *only after* cryptographic MAC/AEAD verification
//!    succeeds, ensuring forged high sequence numbers can never shift or poison
//!    the window.

/// Fixed 256-packet sliding anti-replay window (`[highest - 255, highest]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayWindow256 {
    initialized: bool,
    highest: u64,
    /// Bit `k` (`0 <= k < 256`, word `k / 64`, bit `k % 64`) tracks whether
    /// sequence number `highest - k` has been cryptographically accepted.
    bitmap: [u64; 4],
}

impl Default for ReplayWindow256 {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow256 {
    /// Width of the sliding window in sequence numbers.
    pub const WINDOW_SIZE: u64 = 256;

    /// Create an empty, uninitialized anti-replay window.
    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; 4],
        }
    }

    /// Return the highest accepted sequence number so far, if any.
    #[inline]
    pub const fn highest(&self) -> Option<u64> {
        if self.initialized {
            Some(self.highest)
        } else {
            None
        }
    }

    /// Reset the window to its empty initial state.
    pub fn reset(&mut self) {
        self.initialized = false;
        self.highest = 0;
        self.bitmap = [0u64; 4];
    }

    /// Pure read-only freshness check. Call BEFORE AEAD decryption; never
    /// mutates window state.
    pub fn check(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.highest {
            return true;
        }
        let diff = self.highest - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = (diff % 64) as u32;
        ((self.bitmap[word] >> bit) & 1) == 0
    }

    /// Mark `seq` as accepted. MUST be called ONLY AFTER MAC/AEAD verification
    /// succeeds. Returns `false` (with zero mutation) if `seq` is a replay or
    /// falls behind the 256-packet window.
    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.check(seq) {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = [1, 0, 0, 0];
            return true;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            self.shift_left(shift);
            self.bitmap[0] |= 1;
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            let word = (diff / 64) as usize;
            let bit = (diff % 64) as u32;
            self.bitmap[word] |= 1u64 << bit;
        }
        true
    }

    /// Convenience helper for already-authenticated sequence numbers.
    #[inline]
    pub fn check_and_accept(&mut self, seq: u64) -> bool {
        self.accept(seq)
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= Self::WINDOW_SIZE {
            self.bitmap = [0u64; 4];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        let mut next = [0u64; 4];
        for dst in word_shift..4 {
            let src = dst - word_shift;
            let mut val = self.bitmap[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                val |= self.bitmap[src - 1] >> (64 - bit_shift);
            }
            next[dst] = val;
        }
        self.bitmap = next;
    }
}
