//! Cryptographic node identity (`Ed25519` + `X25519`), `newnet` binding,
//! strict `0600`/`icacls` keyfile persistence, and guaranteed `Drop` erasure.

use core::fmt;
use std::io::{Read, Write};
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use newnet::identity::{
    make_handover, verify_cert, verify_handover, CertInfo, HandoverInfo, Identity as NewnetIdentity,
    IdentityError as NewnetIdentityError,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use crate::crypto::{hkdf_derive, CoreError, SecretBytes};
use crate::types::NodeId;

/// Keyfile header tag for RedeemedNet private identities.
pub const KEYFILE_TAG: &str = "rnet-identity-v1";
/// Maximum valid keyfile label length.
pub const MAX_LABEL_LEN: usize = 64;

/// Errors returned by strict keyfile persistence & loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityFileError {
    BadLabel,
    BadFormat,
    Exists,
    PermissionsTooOpen,
    Io(String),
}

impl fmt::Display for IdentityFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityFileError::BadLabel => write!(f, "invalid identity label"),
            IdentityFileError::BadFormat => write!(f, "malformed identity keyfile"),
            IdentityFileError::Exists => write!(f, "identity keyfile already exists"),
            IdentityFileError::PermissionsTooOpen => {
                write!(f, "identity keyfile permissions are too open (require 0600)")
            }
            IdentityFileError::Io(e) => write!(f, "identity keyfile I/O error: {e}"),
        }
    }
}

impl std::error::Error for IdentityFileError {}

/// Permanent cryptographic RedeemedNet node identity holding an `Ed25519`
/// signing key and an `X25519` static Diffie-Hellman key, bound directly to a
/// `NodeId` and seamlessly convertible to/from `newnet::identity::Identity`.
///
/// All private key material is scrubbed via `rnet_asm::secure_zero` on `Drop`
/// and redacted in `Debug` output.
pub struct RnetIdentity {
    ed25519_secret: [u8; 32],
    x25519_secret: [u8; 32],
    ed25519_pub: [u8; 32],
    x25519_pub: [u8; 32],
    node_id: NodeId,
}

impl Clone for RnetIdentity {
    fn clone(&self) -> Self {
        Self {
            ed25519_secret: self.ed25519_secret,
            x25519_secret: self.x25519_secret,
            ed25519_pub: self.ed25519_pub,
            x25519_pub: self.x25519_pub,
            node_id: self.node_id,
        }
    }
}

impl Drop for RnetIdentity {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.ed25519_secret);
        rnet_asm::secure_zero(&mut self.x25519_secret);
    }
}

impl fmt::Debug for RnetIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RnetIdentity")
            .field("node_id", &self.node_id)
            .field("ed25519_pub", &hex::encode(self.ed25519_pub))
            .field("x25519_pub", &hex::encode(self.x25519_pub))
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl RnetIdentity {
    /// Generate a fresh cryptographic identity using the OS CSPRNG (`OsRng`).
    pub fn generate() -> Self {
        let mut master = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut master);
        let id = Self::from_master_secret(master);
        rnet_asm::secure_zero(&mut master);
        id
    }

    /// Derive a domain-separated `Ed25519` + `X25519` identity from a 32-byte
    /// master secret via HKDF-SHA256, scrubbing all intermediate material.
    pub fn from_master_secret(mut master: [u8; 32]) -> Self {
        let ed = hkdf_derive::<32>(&master, b"rnet-v1:core:id-salt", b"rnet-v1:core:ed25519", &[])
            .expect("fixed 32B HKDF expansion never fails");
        let x = hkdf_derive::<32>(&master, b"rnet-v1:core:id-salt", b"rnet-v1:core:x25519", &[])
            .expect("fixed 32B HKDF expansion never fails");
        rnet_asm::secure_zero(&mut master);
        Self::from_raw_secrets(*ed.as_bytes(), *x.as_bytes())
    }

    /// Deterministic constructor for reproducible unit and integration tests ONLY.
    ///
    /// SECURITY: NEVER call this in production binaries or daemons (SEC-STACK-01).
    pub fn from_seed(seed: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"rnet-v1:core:test-seed\0");
        h.update(seed.to_be_bytes());
        let digest = h.finalize();
        let mut master = [0u8; 32];
        master.copy_from_slice(&digest);
        let id = Self::from_master_secret(master);
        rnet_asm::secure_zero(&mut master);
        id
    }

    /// Construct directly from raw `(ed25519_secret, x25519_secret)` pair.
    pub fn from_raw_secrets(mut ed25519_secret: [u8; 32], mut x25519_secret: [u8; 32]) -> Self {
        let ed_sign = SigningKey::from_bytes(&ed25519_secret);
        let ed25519_pub = ed_sign.verifying_key().to_bytes();
        let x_static = StaticSecret::from(x25519_secret);
        let x25519_pub = XPublic::from(&x_static).to_bytes();
        let node_id = NodeId::from_ed25519_pub(&ed25519_pub);
        let out = Self {
            ed25519_secret,
            x25519_secret,
            ed25519_pub,
            x25519_pub,
            node_id,
        };
        rnet_asm::secure_zero(&mut ed25519_secret);
        rnet_asm::secure_zero(&mut x25519_secret);
        out
    }

    /// Construct an `RnetIdentity` preserving the exact Ed25519 + X25519 keys
    /// of an existing `newnet::identity::Identity`.
    pub fn from_newnet_identity(id: &NewnetIdentity) -> Self {
        Self::from_raw_secrets(id.ed_sign.to_bytes(), id.x_static.to_bytes())
    }

    /// Convert into an exact-key `newnet::identity::Identity` for L4/L5 `newnet`
    /// sessions and `RedeemedAegis` interop.
    pub fn to_newnet_identity(&self) -> NewnetIdentity {
        let ed_sign = SigningKey::from_bytes(&self.ed25519_secret);
        let x_static = StaticSecret::from(self.x25519_secret);
        let x_pub = XPublic::from(&x_static);
        NewnetIdentity {
            ed_sign,
            x_static,
            x_pub,
        }
    }

    /// Canonical 256-bit RedeemedNet `NodeId`.
    #[inline]
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// RedeemedAegis / `newnet` compatible 128-bit identity string
    /// (`nn1-<hex(SHA-256(ed25519_pub)[..16])>`).
    pub fn newnet_compat_id(&self) -> String {
        newnet_compat_node_id(&self.ed25519_pub)
    }

    /// Raw 32-byte Ed25519 verifying key bytes.
    #[inline]
    pub const fn ed25519_pub(&self) -> [u8; 32] {
        self.ed25519_pub
    }

    /// `ed25519_dalek::VerifyingKey` handle.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from_bytes(&self.ed25519_pub)
            .expect("derived Ed25519 public key is always valid")
    }

    /// Raw 32-byte X25519 static public key bytes.
    #[inline]
    pub const fn x25519_pub(&self) -> [u8; 32] {
        self.x25519_pub
    }

    /// Raw 32-byte X25519 static secret bytes (returned inside a `Drop`-zeroizing
    /// `SecretBytes<32>` wrapper for Noise_IK / Snow key injection).
    pub fn x25519_secret_copy(&self) -> SecretBytes<32> {
        SecretBytes::new(self.x25519_secret)
    }

    /// Issue a signed `NEWNET-CERT1` binding this node's Ed25519 identity to its
    /// X25519 static key with explicit Unix-epoch `expiry_unix`.
    pub fn make_newnet_cert(&self, expiry_unix: u64) -> Vec<u8> {
        self.to_newnet_identity().make_cert(expiry_unix)
    }

    /// Issue a signed `NEWNET-HAND1` key-rotation handover from `self` to
    /// `successor`.
    pub fn make_newnet_handover(&self, successor: &RnetIdentity, expiry_unix: u64) -> Vec<u8> {
        make_handover(
            &self.to_newnet_identity(),
            &successor.to_newnet_identity(),
            expiry_unix,
        )
    }

    /// Produce a domain-separated Ed25519 signature (`SEC-CORE-01`).
    ///
    /// Signs `"rnet-v1:core:sig\0" || (domain.len() as u16 BE) || domain || msg`.
    pub fn sign(&self, domain: &[u8], msg: &[u8]) -> Result<[u8; 64], CoreError> {
        let preimage = build_sig_preimage(domain, msg)?;
        let sk = SigningKey::from_bytes(&self.ed25519_secret);
        let sig = sk.sign(&preimage);
        Ok(sig.to_bytes())
    }

    /// Perform X25519 static Diffie-Hellman with a peer public key, enforcing
    /// RFC 7748 contributory (non-zero shared secret) rejection in constant time.
    pub fn diffie_hellman(&self, peer_x25519_pub: &[u8; 32]) -> Result<SecretBytes<32>, CoreError> {
        let static_sec = StaticSecret::from(self.x25519_secret);
        let peer_pk = XPublic::from(*peer_x25519_pub);
        let mut raw = static_sec.diffie_hellman(&peer_pk).to_bytes();
        let is_zero = rnet_asm::ct_eq_32(&raw, &[0u8; 32]);
        if is_zero {
            rnet_asm::secure_zero(&mut raw);
            return Err(CoreError::WeakSharedSecret);
        }
        Ok(SecretBytes::take(&mut raw))
    }

    /// Save this private identity to a brand-new keyfile with strict owner-only
    /// permissions (`0o600` on Unix, owner-only `icacls` DACL on Windows).
    /// Refuses to overwrite an existing file (`IdentityFileError::Exists`).
    ///
    /// On Windows, an empty 0-byte file is created first and locked down via
    /// `icacls` BEFORE any secret bytes are written to disk (`SEC-CORE-05`).
    pub fn save_keyfile_new(&self, path: &Path, label: &str) -> Result<(), IdentityFileError> {
        if !is_valid_label(label) {
            return Err(IdentityFileError::BadLabel);
        }
        create_private_parent_dir(path.parent().unwrap_or(Path::new(".")))?;

        let mut encoded = encode_keyfile_bytes(label, &self.ed25519_secret, &self.x25519_secret);

        #[cfg(windows)]
        let mut f = {
            // 1. Create empty 0-byte file atomically (no secrets on disk yet!)
            let empty_res = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path);
            match empty_res {
                Ok(empty_file) => drop(empty_file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    rnet_asm::secure_zero(&mut encoded);
                    return Err(IdentityFileError::Exists);
                }
                Err(e) => {
                    rnet_asm::secure_zero(&mut encoded);
                    return Err(IdentityFileError::Io(e.to_string()));
                }
            }
            // 2. Lock down DACL to owner-only BEFORE writing any private key material
            if let Err(e) = restrict_windows_acl(path) {
                rnet_asm::secure_zero(&mut encoded);
                return Err(e);
            }
            // 3. Re-open the already-restricted regular file to write secret bytes
            match std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
            {
                Ok(f) => f,
                Err(e) => {
                    rnet_asm::secure_zero(&mut encoded);
                    let _ = std::fs::remove_file(path);
                    return Err(IdentityFileError::Io(e.to_string()));
                }
            }
        };

        #[cfg(not(windows))]
        let mut f = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    rnet_asm::secure_zero(&mut encoded);
                    return Err(IdentityFileError::Exists);
                }
                Err(e) => {
                    rnet_asm::secure_zero(&mut encoded);
                    return Err(IdentityFileError::Io(e.to_string()));
                }
            }
        };

        let write_res = f.write_all(&encoded).and_then(|_| f.sync_all());
        rnet_asm::secure_zero(&mut encoded);
        drop(f);

        if let Err(e) = write_res {
            let _ = std::fs::remove_file(path);
            return Err(IdentityFileError::Io(e.to_string()));
        }

        Ok(())
    }

    /// Load a private identity from disk: opens the fd first (eliminating
    /// stat-then-open TOCTOU), checks regular-file metadata & Unix `0o077`
    /// permission mask on the open fd, reads at most `513` bytes via
    /// `Read::take` (preventing OOM/FIFO hangs), and scrubs the raw buffer on
    /// every exit path.
    pub fn load_keyfile(path: &Path) -> Result<(String, Self), IdentityFileError> {
        const MAX_KEYFILE_BYTES: usize = 512;

        let file = std::fs::File::open(path).map_err(|e| IdentityFileError::Io(e.to_string()))?;
        let md = file
            .metadata()
            .map_err(|e| IdentityFileError::Io(e.to_string()))?;
        if !md.is_file() {
            return Err(IdentityFileError::BadFormat);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if unix_mode_is_too_open(md.permissions().mode()) {
                return Err(IdentityFileError::PermissionsTooOpen);
            }
        }

        let mut raw = Vec::with_capacity(MAX_KEYFILE_BYTES + 1);
        let read_res = file
            .take((MAX_KEYFILE_BYTES + 1) as u64)
            .read_to_end(&mut raw);
        if let Err(e) = read_res {
            rnet_asm::secure_zero(&mut raw);
            return Err(IdentityFileError::Io(e.to_string()));
        }
        if raw.len() > MAX_KEYFILE_BYTES {
            rnet_asm::secure_zero(&mut raw);
            return Err(IdentityFileError::BadFormat);
        }
        let parsed = decode_keyfile_bytes(&raw);
        rnet_asm::secure_zero(&mut raw);
        parsed
    }
}

/// Strictly verify a domain-separated Ed25519 signature (rejects malleable /
/// small-order signatures via `verify_strict`).
pub fn verify_sig(ed25519_pub: &[u8; 32], domain: &[u8], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(preimage) = build_sig_preimage(domain, msg) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(ed25519_pub) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(&preimage, &signature).is_ok()
}

/// Verify a `NEWNET-CERT1` certificate against an Ed25519 public key at `now_unix`.
pub fn verify_newnet_cert(
    ed25519_pub: &[u8; 32],
    cert: &[u8],
    now_unix: u64,
) -> Result<CertInfo, NewnetIdentityError> {
    let vk = VerifyingKey::from_bytes(ed25519_pub)
        .map_err(|_| NewnetIdentityError::BadCertSignature)?;
    verify_cert(&vk, cert, now_unix)
}

/// Verify a `NEWNET-HAND1` rotation handover against a pinned Ed25519 key.
pub fn verify_newnet_handover(
    pinned_ed25519_pub: &[u8; 32],
    handover: &[u8],
    now_unix: u64,
) -> Result<HandoverInfo, NewnetIdentityError> {
    let vk = VerifyingKey::from_bytes(pinned_ed25519_pub)
        .map_err(|_| NewnetIdentityError::HandoverBadSignature)?;
    verify_handover(&vk, handover, now_unix)
}

/// Compute the RedeemedAegis-compatible `nn1-...` 128-bit identity string.
pub fn newnet_compat_node_id(ed25519_pub: &[u8; 32]) -> String {
    let digest = Sha256::digest(ed25519_pub);
    format!("nn1-{}", hex::encode(&digest[..16]))
}

/// Returns `true` if a POSIX file mode exposes any group or other permission
/// bit (`mode & 0o077 != 0`), matching the OpenSSH private-key rule.
#[inline]
pub const fn unix_mode_is_too_open(mode: u32) -> bool {
    (mode & 0o077) != 0
}

/// Validate a keyfile label (`1..=64` ASCII `[a-z0-9._-]`).
pub fn is_valid_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_LABEL_LEN
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn build_sig_preimage(domain: &[u8], msg: &[u8]) -> Result<Vec<u8>, CoreError> {
    if domain.is_empty() || domain.len() > u16::MAX as usize {
        return Err(CoreError::InvalidParameter("signature domain length must be 1..=65535"));
    }
    let mut out = Vec::with_capacity(17 + 2 + domain.len() + msg.len());
    out.extend_from_slice(b"rnet-v1:core:sig\0");
    out.extend_from_slice(&(domain.len() as u16).to_be_bytes());
    out.extend_from_slice(domain);
    out.extend_from_slice(msg);
    Ok(out)
}

fn encode_keyfile_bytes(label: &str, ed: &[u8; 32], x: &[u8; 32]) -> Vec<u8> {
    let mut ed_hex = hex::encode(ed).into_bytes();
    let mut x_hex = hex::encode(x).into_bytes();
    let mut out = Vec::with_capacity(KEYFILE_TAG.len() + label.len() + 132);
    out.extend_from_slice(KEYFILE_TAG.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(label.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&ed_hex);
    out.push(b'\n');
    out.extend_from_slice(&x_hex);
    out.push(b'\n');
    rnet_asm::secure_zero(&mut ed_hex);
    rnet_asm::secure_zero(&mut x_hex);
    out
}

fn decode_lower_hex_32(s: &str) -> Option<SecretBytes<32>> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let mut raw = hex::decode(s).ok()?;
    let res = <[u8; 32]>::try_from(raw.as_slice())
        .ok()
        .map(SecretBytes::new);
    rnet_asm::secure_zero(&mut raw);
    res
}

fn decode_keyfile_bytes(raw: &[u8]) -> Result<(String, RnetIdentity), IdentityFileError> {
    if raw.len() > 512 {
        return Err(IdentityFileError::BadFormat);
    }
    let text = core::str::from_utf8(raw).map_err(|_| IdentityFileError::BadFormat)?;
    let mut lines = text.lines();
    if lines.next() != Some(KEYFILE_TAG) {
        return Err(IdentityFileError::BadFormat);
    }
    let label = lines.next().ok_or(IdentityFileError::BadFormat)?;
    if !is_valid_label(label) {
        return Err(IdentityFileError::BadLabel);
    }
    let ed_line = lines.next().ok_or(IdentityFileError::BadFormat)?;
    let x_line = lines.next().ok_or(IdentityFileError::BadFormat)?;
    if lines.next().is_some() {
        return Err(IdentityFileError::BadFormat);
    }
    // Both secrets are wrapped in `SecretBytes<32>` so early `?` returns still
    // scrub `ed_secret` via `Drop` (`SEC-CORE-06`).
    let ed_secret = decode_lower_hex_32(ed_line).ok_or(IdentityFileError::BadFormat)?;
    let x_secret = decode_lower_hex_32(x_line).ok_or(IdentityFileError::BadFormat)?;
    let id = RnetIdentity::from_raw_secrets(*ed_secret.as_bytes(), *x_secret.as_bytes());
    Ok((label.to_string(), id))
}

#[cfg(unix)]
fn create_private_parent_dir(dir: &Path) -> Result<(), IdentityFileError> {
    use std::os::unix::fs::DirBuilderExt;
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true).mode(0o700);
    b.create(dir)
        .map_err(|e| IdentityFileError::Io(e.to_string()))
}

#[cfg(not(unix))]
fn create_private_parent_dir(dir: &Path) -> Result<(), IdentityFileError> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| IdentityFileError::Io(e.to_string()))
}

#[cfg(windows)]
fn restrict_windows_acl(path: &Path) -> Result<(), IdentityFileError> {
    let (Ok(domain), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) else {
        let _ = std::fs::remove_file(path);
        return Err(IdentityFileError::Io(
            "USERDOMAIN or USERNAME not set".to_string(),
        ));
    };
    let grant = format!("{domain}\\{user}:F");
    let out = match std::process::Command::new("icacls")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(&grant)
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(path);
            return Err(IdentityFileError::Io(e.to_string()));
        }
    };
    if !out.status.success() {
        let _ = std::fs::remove_file(path);
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(IdentityFileError::Io(format!(
            "icacls failed ({:?}): {stderr}",
            out.status.code()
        )));
    }
    Ok(())
}
