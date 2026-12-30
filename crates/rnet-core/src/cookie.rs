//! Stateless anti-amplification cookie engine using Wegman-Carter M127 +
//! HMAC-SHA256 one-time pads and rotating epoch keys (`SEC-CORE-01/05/06/07`).

use core::fmt;

use crate::crypto::{hkdf_derive, hmac_sha256_parts, CoreError, SecretBytes};
use crate::types::Epoch;
use crate::wire::{WireError, WireReader, WireWriter};

/// Minimum unauthenticated initial probe length in bytes required before a
/// responder may emit a stateless cookie reply (ensures `< 0.30x` amplification).
pub const MIN_INIT_PROBE_LEN: usize = 148;

/// Encoded byte length of a `CookieToken` (`epoch: u64` + `tag: [u8; 16]`).
pub const COOKIE_TOKEN_LEN: usize = 24;

/// Enforce the anti-amplification invariant on unauthenticated responses:
/// `probe_len >= MIN_INIT_PROBE_LEN` and `reply_len * 3 <= probe_len` (`<= 0.33x`).
#[inline]
pub const fn verify_anti_amplification(probe_len: usize, reply_len: usize) -> bool {
    probe_len >= MIN_INIT_PROBE_LEN && reply_len.saturating_mul(3) <= probe_len
}

/// Wire-serializable stateless return-routability cookie token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CookieToken {
    pub epoch: Epoch,
    pub tag: [u8; 16],
}

impl fmt::Debug for CookieToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieToken")
            .field("epoch", &self.epoch)
            .field("tag", &hex::encode(self.tag))
            .finish()
    }
}

impl CookieToken {
    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), WireError> {
        w.write_epoch(self.epoch)?;
        w.write_bytes(&self.tag)
    }

    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let epoch = r.read_epoch()?;
        let tag = r.read_array::<16>()?;
        Ok(Self { epoch, tag })
    }
}

/// Stateless anti-amplification cookie engine with rotating epoch keys.
///
/// - Holds `current_key` (for `current_epoch`) and `previous_key` (1-epoch
///   grace window for `current_epoch - 1`), ALWAYS distinct (`current != previous`
///   even on `from_seed`, fixing RedeemedAegis `[T-09]`).
/// - Derives a fresh 16-byte HMAC-SHA256 one-time pad per `(domain, epoch, peer_context)`
///   and authenticates with register-resident x86_64 ASM `rnet_asm::wc_mac_m127`.
/// - Verifies tags in constant time using `rnet_asm::ct_eq_16`.
/// - Scrubs retired keys immediately on rotation and on `Drop`.
pub struct CookieEngine {
    current_epoch: Epoch,
    current_key: SecretBytes<32>,
    previous_key: SecretBytes<32>,
    exhausted: bool,
}

impl fmt::Debug for CookieEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieEngine")
            .field("current_epoch", &self.current_epoch)
            .field("exhausted", &self.exhausted)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl CookieEngine {
    /// Create a fresh cookie engine with distinct OS-CSPRNG current & previous keys.
    pub fn generate(initial_epoch: Epoch) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_key: SecretBytes::random(),
            previous_key: SecretBytes::random(),
            exhausted: false,
        }
    }

    /// Deterministic constructor for reproducible tests. Guarantees distinct
    /// domain-separated `current_key != previous_key` (`SEC-CORE-07`).
    pub fn from_seed(mut seed: [u8; 32], initial_epoch: Epoch) -> Self {
        let current_key = hkdf_derive::<32>(
            &seed,
            &initial_epoch.to_be_bytes(),
            b"rnet-v1:core:cookie-cur",
            &[],
        )
        .expect("fixed 32B HKDF expansion never fails");
        let previous_key = hkdf_derive::<32>(
            &seed,
            &initial_epoch.to_be_bytes(),
            b"rnet-v1:core:cookie-prev",
            &[],
        )
        .expect("fixed 32B HKDF expansion never fails");
        rnet_asm::secure_zero(&mut seed);
        Self {
            current_epoch: initial_epoch,
            current_key,
            previous_key,
            exhausted: false,
        }
    }

    #[inline]
    pub const fn current_epoch(&self) -> Epoch {
        self.current_epoch
    }

    /// Returns `true` if the epoch counter has overflowed `u64::MAX` and the
    /// engine has entered its fail-closed exhausted state.
    #[inline]
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Fallible rotation to `current_epoch + 1` with a fresh CSPRNG key.
    /// Fails closed (scrubbing keys and marking `exhausted = true`) instead of
    /// saturating or reusing `Epoch(u64::MAX)` (`SEC-CORE-02`/`07`).
    pub fn try_rotate(&mut self) -> Result<Epoch, CoreError> {
        if self.exhausted {
            return Err(CoreError::NonceExhausted);
        }
        let Some(next_epoch) = self.current_epoch.next() else {
            self.exhausted = true;
            // Overwrite & Drop-scrub both keys immediately!
            self.current_key = SecretBytes::new([0u8; 32]);
            self.previous_key = SecretBytes::new([0u8; 32]);
            return Err(CoreError::NonceExhausted);
        };
        let fresh = SecretBytes::<32>::random();
        let old_current = core::mem::replace(&mut self.current_key, fresh);
        // Replacing `self.previous_key` drops & `secure_zero`s the retired key!
        self.previous_key = old_current;
        self.current_epoch = next_epoch;
        Ok(next_epoch)
    }

    /// Fallible deterministic forward-ratchet rotation for reproducible tests.
    /// Fails closed at `Epoch(u64::MAX)` without saturating or reusing salts.
    pub fn try_rotate_deterministic(&mut self) -> Result<Epoch, CoreError> {
        if self.exhausted {
            return Err(CoreError::NonceExhausted);
        }
        let Some(next_epoch) = self.current_epoch.next() else {
            self.exhausted = true;
            self.current_key = SecretBytes::new([0u8; 32]);
            self.previous_key = SecretBytes::new([0u8; 32]);
            return Err(CoreError::NonceExhausted);
        };
        let fresh = hkdf_derive::<32>(
            self.current_key.as_bytes(),
            &next_epoch.to_be_bytes(),
            b"rnet-v1:core:cookie-rotate",
            &[],
        )
        .expect("fixed 32B HKDF expansion never fails");
        let old_current = core::mem::replace(&mut self.current_key, fresh);
        self.previous_key = old_current;
        self.current_epoch = next_epoch;
        Ok(next_epoch)
    }

    /// Rotate to `current_epoch + 1` with a fresh CSPRNG key, demoting the
    /// prior `current_key` to the 1-epoch grace slot and scrubbing the retired
    /// `previous_key` via `Drop` (`secure_zero`). Fails closed if `u64::MAX`
    /// is exceeded (see `try_rotate` / `is_exhausted`).
    pub fn rotate(&mut self) {
        let _ = self.try_rotate();
    }

    /// Deterministic forward-ratchet rotation for reproducible tests.
    /// Fails closed if `u64::MAX` is exceeded (see `try_rotate_deterministic`).
    pub fn rotate_deterministic(&mut self) {
        let _ = self.try_rotate_deterministic();
    }

    /// Issue a stateless cookie bound to `(domain, current_epoch, peer_context)`.
    ///
    /// `domain` should identify the layer/purpose (e.g. `b"rnet-v1:l2:cookie"`).
    /// `peer_context` should bind the peer locator / source IP + port + client nonce.
    pub fn issue(&self, domain: &[u8], peer_context: &[u8]) -> CookieToken {
        if self.exhausted {
            // Fail-closed: never emit a verifiable token after epoch exhaustion.
            let decoy = SecretBytes::<16>::random();
            return CookieToken {
                epoch: self.current_epoch,
                tag: *decoy.as_bytes(),
            };
        }
        let tag = compute_cookie_tag(&self.current_key, self.current_epoch, domain, peer_context);
        CookieToken {
            epoch: self.current_epoch,
            tag,
        }
    }

    /// Verify a cookie token in constant time against `current_epoch` or the
    /// immediately preceding grace epoch (`current_epoch - 1`). Fails closed
    /// when the engine is exhausted.
    pub fn verify(&self, domain: &[u8], peer_context: &[u8], token: &CookieToken) -> bool {
        if self.exhausted {
            return false;
        }
        let key = if token.epoch == self.current_epoch {
            &self.current_key
        } else if token.epoch.0.checked_add(1) == Some(self.current_epoch.0) {
            &self.previous_key
        } else {
            return false;
        };
        let expected = compute_cookie_tag(key, token.epoch, domain, peer_context);
        rnet_asm::ct_eq_16(&expected, &token.tag)
    }
}

fn compute_cookie_tag(
    key: &SecretBytes<32>,
    epoch: Epoch,
    domain: &[u8],
    peer_context: &[u8],
) -> [u8; 16] {
    let kb = key.as_bytes();
    let mut key_r = [0u8; 16];
    key_r.copy_from_slice(&kb[..16]);

    // Fresh per-(domain, epoch, peer_context) OTP derived via HMAC-SHA256
    let ep_bytes = epoch.to_be_bytes();
    let mut pad_full = hmac_sha256_parts(
        &kb[16..32],
        b"rnet-v1:core:cookie-pad",
        &[domain, &ep_bytes, peer_context],
    );
    let mut pad = [0u8; 16];
    pad.copy_from_slice(&pad_full[..16]);

    let mut msg = Vec::with_capacity(4 + domain.len() + 8 + peer_context.len());
    msg.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(&ep_bytes);
    msg.extend_from_slice(peer_context);

    let tag = rnet_asm::wc_mac_m127(&key_r, &pad, &msg);
    rnet_asm::secure_zero(&mut key_r);
    rnet_asm::secure_zero(&mut pad);
    rnet_asm::secure_zero(&mut pad_full);
    tag
}
