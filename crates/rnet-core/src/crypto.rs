//! Domain-separated HKDF-SHA256, HMAC-SHA256, AEAD (ChaCha20-Poly1305) with
//! mandatory header AAD binding, zeroizing secret wrappers, encrypted-at-rest
//! envelopes, and a one-way forward-secret epoch ratchet.

use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::replay::ReplayWindow256;
use crate::types::magic::MAGIC_AT_REST;

type HmacSha256 = Hmac<Sha256>;

/// Cryptographic and session framing errors (generic, non-oracle messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// AEAD authentication failed or ciphertext/header was tampered.
    AuthFailed,
    /// Packet sequence number was replayed or fell behind the anti-replay window.
    ReplayRejected,
    /// Transmit counter reached `u64::MAX`; session must re-handshake.
    NonceExhausted,
    /// Packet epoch is retired (forward-secrecy scrubbed) or too far ahead.
    EpochOutOfRange,
    /// Diffie-Hellman output was low-order / non-contributory.
    WeakSharedSecret,
    /// Invalid caller parameter (e.g. `rotate_every == 0` or domain too long).
    InvalidParameter(&'static str),
    /// Malformed or truncated cryptographic container.
    MalformedContainer,
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::AuthFailed => write!(f, "cryptographic authentication failed"),
            CoreError::ReplayRejected => write!(f, "replayed or stale sequence rejected"),
            CoreError::NonceExhausted => write!(f, "nonce counter exhausted; rekey required"),
            CoreError::EpochOutOfRange => write!(f, "key epoch retired or out of window"),
            CoreError::WeakSharedSecret => write!(f, "non-contributory DH shared secret"),
            CoreError::InvalidParameter(msg) => write!(f, "invalid crypto parameter: {msg}"),
            CoreError::MalformedContainer => write!(f, "malformed cryptographic container"),
        }
    }
}

impl std::error::Error for CoreError {}

/// Fixed-size secret byte container that scrubs itself via
/// `rnet_asm::secure_zero` on `Drop` and redacts all `Debug` output.
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Wrap raw secret bytes, immediately scrubbing the caller's stack copy
    /// when passed by mutable reference via `take`.
    #[inline]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Take secret bytes from a mutable array and immediately scrub the source.
    #[inline]
    pub fn take(src: &mut [u8; N]) -> Self {
        let out = Self(*src);
        rnet_asm::secure_zero(src);
        out
    }

    /// Generate `N` cryptographically random bytes via `OsRng`.
    pub fn random() -> Self {
        let mut buf = [0u8; N];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        Self(buf)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Constant-time comparison against another `SecretBytes<N>`.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        rnet_asm::ct_eq_slice(&self.0, &other.0)
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.0);
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

/// Domain-separated HKDF-SHA256 key derivation (`SEC-CORE-01`).
///
/// `domain` MUST follow the versioned convention `"rnet-v1:<layer>:<purpose>"`.
/// Info framing is unambiguously length-prefixed:
/// `"rnet-v1:core:kdf\0" || (domain.len() as u16 BE) || domain || context`.
pub fn hkdf_derive<const N: usize>(
    ikm: &[u8],
    salt: &[u8],
    domain: &[u8],
    context: &[u8],
) -> Result<SecretBytes<N>, CoreError> {
    if domain.is_empty() || domain.len() > u16::MAX as usize {
        return Err(CoreError::InvalidParameter("domain length must be 1..=65535"));
    }
    let hk = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, ikm);
    let mut info = Vec::with_capacity(16 + 2 + domain.len() + context.len());
    info.extend_from_slice(b"rnet-v1:core:kdf\0");
    info.extend_from_slice(&(domain.len() as u16).to_be_bytes());
    info.extend_from_slice(domain);
    info.extend_from_slice(context);

    let mut out = [0u8; N];
    hk.expand(&info, &mut out)
        .map_err(|_| CoreError::InvalidParameter("HKDF output length exceeded"))?;
    Ok(SecretBytes(out))
}

/// Domain-separated HMAC-SHA256 over length-prefixed field parts (`SEC-CORE-01`).
/// Length-prefixing every part prevents cross-field boundary ambiguity.
pub fn hmac_sha256_parts(key: &[u8], domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(b"rnet-v1:core:hmac\0");
    mac.update(&(domain.len() as u32).to_be_bytes());
    mac.update(domain);
    mac.update(&(parts.len() as u32).to_be_bytes());
    for part in parts {
        mac.update(&(part.len() as u32).to_be_bytes());
        mac.update(part);
    }
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Construct a deterministic 96-bit AEAD nonce from a 32-bit directional/domain
/// tag and a strictly monotonic 64-bit packet counter (big-endian).
#[inline]
pub fn build_nonce_96(direction_or_epoch: u32, counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&direction_or_epoch.to_be_bytes());
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

/// Seal plaintext using `ChaCha20-Poly1305` with mandatory explicit header AAD
/// binding (`SEC-CORE-03`).
pub fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::AuthFailed)
}

/// Open and authenticate ciphertext using `ChaCha20-Poly1305` with mandatory
/// explicit header AAD binding (`SEC-CORE-03`).
pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if ciphertext.len() < 16 {
        return Err(CoreError::AuthFailed);
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CoreError::AuthFailed)
}

/// Encrypted-at-rest envelope header length:
/// `MAGIC_AT_REST (4) + version (1) + salt (16) + nonce (12) = 33 bytes`.
pub const AT_REST_HEADER_LEN: usize = 4 + 1 + 16 + 12;

/// Encrypt a sensitive blob for storage at rest (`SEC-CORE-02`):
/// generates a fresh CSPRNG 16-byte salt + 12-byte nonce, derives a single-use
/// HKDF-SHA256 key under `domain`, binds the container header + caller `aad`,
/// and immediately scrubs the derived key on drop.
pub fn seal_at_rest(
    master_key: &[u8; 32],
    domain: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let derived = hkdf_derive::<32>(master_key, &salt, domain, &nonce)?;

    let mut header = [0u8; AT_REST_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_AT_REST);
    header[4] = crate::types::magic::PROTOCOL_VERSION;
    header[5..21].copy_from_slice(&salt);
    header[21..33].copy_from_slice(&nonce);

    let mut full_aad = Vec::with_capacity(AT_REST_HEADER_LEN + 4 + aad.len());
    full_aad.extend_from_slice(&header);
    full_aad.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    full_aad.extend_from_slice(aad);

    let ct = aead_seal(derived.as_bytes(), &nonce, &full_aad, plaintext)?;
    let mut out = Vec::with_capacity(AT_REST_HEADER_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt and authenticate a blob produced by `seal_at_rest`.
pub fn open_at_rest(
    master_key: &[u8; 32],
    domain: &[u8],
    aad: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if blob.len() < AT_REST_HEADER_LEN + 16 {
        return Err(CoreError::MalformedContainer);
    }
    if blob[0..4] != MAGIC_AT_REST || blob[4] != crate::types::magic::PROTOCOL_VERSION {
        return Err(CoreError::MalformedContainer);
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    salt.copy_from_slice(&blob[5..21]);
    nonce.copy_from_slice(&blob[21..33]);

    let derived = hkdf_derive::<32>(master_key, &salt, domain, &nonce)?;

    let mut full_aad = Vec::with_capacity(AT_REST_HEADER_LEN + 4 + aad.len());
    full_aad.extend_from_slice(&blob[..AT_REST_HEADER_LEN]);
    full_aad.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    full_aad.extend_from_slice(aad);

    aead_open(
        derived.as_bytes(),
        &nonce,
        &full_aad,
        &blob[AT_REST_HEADER_LEN..],
    )
}

// =========================================================================
// Forward-Secret One-Way Directional Epoch Ratchet (SEC-CORE-02/03/06/07)
// =========================================================================

/// Default packet cadence between forward-secret key ratchets.
pub const DEFAULT_RATCHET_INTERVAL: u64 = 1_000;
/// Maximum forward epoch jump allowed on a single unverified packet (CPU DoS bound).
pub const MAX_EPOCH_SKIP: u64 = 8;

const DIR_TAG_INITIATOR: u32 = 0x0000_0001;
const DIR_TAG_RESPONDER: u32 = 0x0000_0002;

fn ratchet_step(
    chain_key: &SecretBytes<32>,
    epoch: u64,
) -> Result<(SecretBytes<32>, SecretBytes<32>), CoreError> {
    let ctx = epoch.to_be_bytes();
    let next_chain = hkdf_derive::<32>(
        chain_key.as_bytes(),
        &[],
        b"rnet-v1:core:ratchet-chain",
        &ctx,
    )?;
    let epoch_key = hkdf_derive::<32>(
        chain_key.as_bytes(),
        &[],
        b"rnet-v1:core:ratchet-epoch",
        &ctx,
    )?;
    Ok((next_chain, epoch_key))
}

/// Forward-secret directional AEAD session cipher with integrated `ReplayWindow256`.
///
/// Guarantees:
/// - Separate directional keys (`tx != rx`) and directional nonce prefixes
///   (blocks self-reflection and cross-direction nonce reuse).
/// - Strict monotonic 64-bit TX counter (returns `NonceExhausted` before wrap).
/// - One-way HKDF epoch chain with ZERO retained static root key and AT MOST
///   one immediately preceding RX grace key for UDP packet reordering.
/// - Retired chain keys and epoch keys are immediately scrubbed via
///   `rnet_asm::secure_zero`.
/// - Anti-replay check occurs BEFORE AEAD open; window & epoch state mutate
///   ONLY AFTER AEAD verification succeeds!
pub struct ForwardSecretRatchet {
    rotate_every: u64,
    tx_dir_tag: u32,
    rx_dir_tag: u32,

    tx_counter: u64,
    tx_exhausted: bool,
    tx_epoch: u64,
    tx_chain: SecretBytes<32>,
    tx_key: SecretBytes<32>,

    rx_epoch: u64,
    rx_chain: SecretBytes<32>,
    rx_key: SecretBytes<32>,
    rx_prev_epoch: Option<(u64, SecretBytes<32>)>,
    rx_replay: ReplayWindow256,
}

impl fmt::Debug for ForwardSecretRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardSecretRatchet")
            .field("rotate_every", &self.rotate_every)
            .field("tx_counter", &self.tx_counter)
            .field("tx_epoch", &self.tx_epoch)
            .field("rx_epoch", &self.rx_epoch)
            .field("has_grace_key", &self.rx_prev_epoch.is_some())
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl ForwardSecretRatchet {
    /// Initialize a directional forward-secret session from a 32-byte handshake
    /// shared secret (bound to `session_context`, e.g., handshake transcript hash).
    ///
    /// Note: The initial shared secret is NOT retained inside this struct; only
    /// ratcheted one-way chain keys survive.
    pub fn new(
        shared_secret: &[u8; 32],
        session_context: &[u8],
        is_initiator: bool,
        rotate_every: u64,
    ) -> Result<Self, CoreError> {
        if rotate_every == 0 {
            return Err(CoreError::InvalidParameter("rotate_every must be >= 1"));
        }
        let init_to_resp = hkdf_derive::<32>(
            shared_secret,
            session_context,
            b"rnet-v1:core:ratchet-tx",
            b"init->resp",
        )?;
        let resp_to_init = hkdf_derive::<32>(
            shared_secret,
            session_context,
            b"rnet-v1:core:ratchet-rx",
            b"resp->init",
        )?;
        let (tx_seed, rx_seed, tx_dir_tag, rx_dir_tag) = if is_initiator {
            (init_to_resp, resp_to_init, DIR_TAG_INITIATOR, DIR_TAG_RESPONDER)
        } else {
            (resp_to_init, init_to_resp, DIR_TAG_RESPONDER, DIR_TAG_INITIATOR)
        };
        let (tx_chain, tx_key) = ratchet_step(&tx_seed, 0)?;
        let (rx_chain, rx_key) = ratchet_step(&rx_seed, 0)?;
        // `tx_seed` and `rx_seed` are automatically `secure_zero`ed on drop here!
        Ok(Self {
            rotate_every,
            tx_dir_tag,
            rx_dir_tag,
            tx_counter: 0,
            tx_exhausted: false,
            tx_epoch: 0,
            tx_chain,
            tx_key,
            rx_epoch: 0,
            rx_chain,
            rx_key,
            rx_prev_epoch: None,
            rx_replay: ReplayWindow256::new(),
        })
    }

    /// Current transmit epoch index.
    #[inline]
    pub fn tx_epoch(&self) -> u64 {
        self.tx_epoch
    }

    /// Current receive epoch index.
    #[inline]
    pub fn rx_epoch(&self) -> u64 {
        self.rx_epoch
    }

    /// Next sequence number that will be assigned by `seal_frame`.
    #[inline]
    pub fn next_tx_seq(&self) -> Option<u64> {
        if self.tx_exhausted {
            None
        } else {
            Some(self.tx_counter)
        }
    }

    /// Seal `plaintext` under the next monotonic TX sequence number and bind
    /// `aad_builder(seq)` as AEAD Associated Data (so the caller can include the
    /// exact assigned `seq` inside the authenticated header bytes!).
    pub fn seal_with_header<F>(
        &mut self,
        plaintext: &[u8],
        aad_builder: F,
    ) -> Result<(u64, Vec<u8>), CoreError>
    where
        F: FnOnce(u64) -> Vec<u8>,
    {
        if self.tx_exhausted {
            return Err(CoreError::NonceExhausted);
        }
        let seq = self.tx_counter;
        let target_epoch = seq / self.rotate_every;
        while self.tx_epoch < target_epoch {
            let next_ep = self.tx_epoch + 1;
            let (next_chain, next_key) = ratchet_step(&self.tx_chain, next_ep)?;
            // Old `tx_chain` and `tx_key` are dropped and `secure_zero`ed immediately!
            self.tx_chain = next_chain;
            self.tx_key = next_key;
            self.tx_epoch = next_ep;
        }
        let nonce = build_nonce_96(self.tx_dir_tag, seq);
        let aad = aad_builder(seq);
        let ct = aead_seal(self.tx_key.as_bytes(), &nonce, &aad, plaintext)?;
        match self.tx_counter.checked_add(1) {
            Some(next) => self.tx_counter = next,
            None => self.tx_exhausted = true,
        }
        Ok((seq, ct))
    }

    /// Seal `plaintext` with static `aad` bytes and return `(seq, ciphertext)`.
    pub fn seal_frame(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<(u64, Vec<u8>), CoreError> {
        self.seal_with_header(plaintext, |_| aad.to_vec())
    }

    /// Verify anti-replay freshness, authenticate & decrypt `ciphertext` under
    /// `aad`, and ONLY on AEAD success commit epoch ratcheting and replay mark.
    pub fn open_frame(
        &mut self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        // 1. Pre-AEAD replay check (read-only)
        if !self.rx_replay.check(seq) {
            return Err(CoreError::ReplayRejected);
        }
        let target_epoch = seq / self.rotate_every;
        let nonce = build_nonce_96(self.rx_dir_tag, seq);

        // 2. Match current epoch
        if target_epoch == self.rx_epoch {
            let pt = aead_open(self.rx_key.as_bytes(), &nonce, aad, ciphertext)?;
            self.rx_replay.accept(seq);
            return Ok(pt);
        }

        // 3. Match 1-epoch grace key (if present) for in-flight UDP reordering
        if let Some((grace_ep, ref grace_key)) = self.rx_prev_epoch {
            if target_epoch == grace_ep {
                let pt = aead_open(grace_key.as_bytes(), &nonce, aad, ciphertext)?;
                self.rx_replay.accept(seq);
                return Ok(pt);
            }
        }

        // 4. Retired epoch (< rx_epoch and not in grace slot): permanently gone!
        if target_epoch < self.rx_epoch {
            return Err(CoreError::EpochOutOfRange);
        }

        // 5. Bounded forward epoch advance (tentative until AEAD succeeds!)
        let jump = target_epoch - self.rx_epoch;
        if jump > MAX_EPOCH_SKIP {
            return Err(CoreError::EpochOutOfRange);
        }

        let mut cand_chain = SecretBytes::new(*self.rx_chain.as_bytes());
        let mut cand_key = SecretBytes::new(*self.rx_key.as_bytes());
        let mut prev_candidate: Option<(u64, SecretBytes<32>)> = None;

        for ep in (self.rx_epoch + 1)..=target_epoch {
            if ep == target_epoch {
                // Save immediately preceding epoch as potential grace key
                let prev_ep = ep - 1;
                prev_candidate = Some((prev_ep, SecretBytes::new(*cand_key.as_bytes())));
            }
            let (next_chain, next_key) = ratchet_step(&cand_chain, ep)?;
            cand_chain = next_chain;
            cand_key = next_key;
        }

        // Authenticate BEFORE committing any state change!
        let pt = aead_open(cand_key.as_bytes(), &nonce, aad, ciphertext)?;

        // AEAD passed: commit new epoch & scrub retired keys via Drop!
        self.rx_prev_epoch = prev_candidate;
        self.rx_chain = cand_chain;
        self.rx_key = cand_key;
        self.rx_epoch = target_epoch;
        self.rx_replay.accept(seq);
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec_core_02_ratchet_hard_fails_before_u64_max_wrap() {
        let shared = [0x5Au8; 32];
        let mut sender = ForwardSecretRatchet::new(&shared, b"ctx", true, u64::MAX).unwrap();
        // Fast-forward internal TX counter to the very last representable u64 sequence
        sender.tx_counter = u64::MAX;
        sender.tx_epoch = u64::MAX / sender.rotate_every;

        assert_eq!(sender.next_tx_seq(), Some(u64::MAX));
        let (seq, ct) = sender.seal_frame(b"final-hdr", b"last-packet").unwrap();
        assert_eq!(seq, u64::MAX);
        assert!(!ct.is_empty());

        // Must be exhausted now and NEVER wrap tx_counter back to 0!
        assert_eq!(sender.next_tx_seq(), None);
        assert_eq!(
            sender.seal_frame(b"after-max", b"must-fail"),
            Err(CoreError::NonceExhausted)
        );
        assert_eq!(sender.tx_counter, u64::MAX);
    }
}
