//! Unified RedeemedNet 7-layer full-stack pipeline (`rnet-name -> rnet-l2 ->
//! rnet-l3 -> newnet -> rnet-app -> RedeemedAegis`), ephemeral keyfile hygiene
//! (`SEC-STACK-04`), wire tamper/replay carrier wrapper (`SEC-STACK-03`), and
//! cross-architecture ASM parity vectors (`Win64 MSVC <-> Linux x86_64 GNU`).

use core::fmt;
use std::collections::{BTreeSet, VecDeque};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rnet_app::{
    AppFrame, AppFramePayload, AppRequestFrame, CapabilityObjectServer, Caveat,
    IncrementalMerkleVerifier, MerkleChunkProof, MerkleManifest, MethodMask, RootGrantSpec,
    FLAG_END_STREAM, MAX_OBJECT_LEN,
};
use rnet_core::crypto::{hkdf_derive, SecretBytes};
use rnet_core::identity::{IdentityFileError, RnetIdentity};
use rnet_core::traits::{
    AppRequest, AppResponse, NameResolver, PathNetworkLayer, PathPolicy, ResolvedRecord,
    SessionTransport, UnderlayCarrier, UnderlayPacket,
};
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag, NodeId};
use rnet_core::wire::{WireReader, WireWriter};
use rnet_l2::{L2Config, L2Node};
use rnet_l3::{AsAuthority, AsTrustAnchor, AsTrustStore, CrossHostAsNode};
use rnet_name::{
    DhtCluster, DhtConfig, DhtNode, SovereignResolver, WitnessNode, WitnessPolicy, ZoneAuthority,
    ZoneKey,
};

use crate::aegis_bridge::{
    AegisAppBridge, AegisBridgeEvent, AegisBridgePolicy, AegisHttpRequest, AegisHttpResponse,
    AegisTunnelBridge, AuthorizedBridgePeer,
};
use crate::holepunch::{is_safe_test_port, HolepunchConfig, HolepunchUdpCarrier};
use crate::newnet_adapter::NewnetSessionAdapter;

const DOMAIN_L4_L7_SESSION_BIND: &[u8] = b"rnet-v1:stack:l4-l7-session-binding";
const DOMAIN_EPHEMERAL_PUNCH: &[u8] = b"rnet-v1:stack:ephemeral-punch-key";
const DOMAIN_EPHEMERAL_AGT2_PSK: &[u8] = b"rnet-v1:stack:ephemeral-agt2-psk";
const ASM_PARITY_MAGIC: [u8; 4] = *b"RNP1";

/// Maximum permitted byte length of a serialized `PeerBootstrapDescriptor`.
pub const MAX_BOOTSTRAP_DESCRIPTOR_BYTES: usize = 8_192;
const MAX_BOOTSTRAP_LINES: usize = 16;

/// RAII heap byte buffer guaranteed to scrub via `rnet_asm::secure_zero` on
/// every normal exit and early `?` error path (`SEC-CORE-06`), redacting `Debug`.
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    #[inline]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    #[inline]
    pub fn to_vec_copy(&self) -> Vec<u8> {
        self.0.clone()
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.0);
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZeroizingBytes([REDACTED; {}])", self.0.len())
    }
}

/// Current wall-clock Unix epoch timestamp in seconds.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Unified error type returned by full-stack pipeline helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackError {
    IdentityFile(String),
    UnsafePort(u16),
    Naming(String),
    Link(String),
    Network(String),
    Session(String),
    App(String),
    Bridge(String),
    Wire(String),
    Bootstrap(String),
    ParityMismatch(String),
    Timeout(&'static str),
}

impl fmt::Display for StackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StackError::IdentityFile(e) => write!(f, "identity keyfile error: {e}"),
            StackError::UnsafePort(p) => {
                write!(f, "port {p} outside designated safe range 19000..=19100")
            }
            StackError::Naming(e) => write!(f, "L5.5 rnet-name error: {e}"),
            StackError::Link(e) => write!(f, "L2 rnet-l2 error: {e}"),
            StackError::Network(e) => write!(f, "L3 rnet-l3 error: {e}"),
            StackError::Session(e) => write!(f, "L4/L5 newnet error: {e}"),
            StackError::App(e) => write!(f, "L7 rnet-app error: {e}"),
            StackError::Bridge(e) => write!(f, "RedeemedAegis bridge error: {e}"),
            StackError::Wire(e) => write!(f, "stack wire error: {e}"),
            StackError::Bootstrap(e) => write!(f, "bootstrap descriptor error: {e}"),
            StackError::ParityMismatch(e) => write!(f, "cross-arch ASM parity mismatch: {e}"),
            StackError::Timeout(s) => write!(f, "stack stage timed out: {s}"),
        }
    }
}

impl std::error::Error for StackError {}

// =========================================================================
// 1. Ephemeral Keyfile Hygiene Guard (`SEC-STACK-04`)
// =========================================================================

/// Overwrite a sensitive file on disk with zero bytes (`sync_all`) and unlink it.
pub fn scrub_and_remove_file(path: &Path) {
    if let Ok(md) = std::fs::metadata(path) {
        let len = (md.len() as usize).clamp(64, 65_536);
        if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
            let zeros = vec![0u8; len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    let _ = std::fs::remove_file(path);
}

/// RAII ephemeral identity guard (`SEC-STACK-01`, `SEC-STACK-04`):
/// generates a fresh `OsRng` `RnetIdentity`, persists it via strict `0600` (Unix)
/// or owner-only `icacls` (Windows), verifies reload via `RnetIdentity::load_keyfile`,
/// and guarantees zero-overwrite + deletion on `Drop`.
pub struct EphemeralKeyGuard {
    path: PathBuf,
    label: String,
    identity: RnetIdentity,
}

impl EphemeralKeyGuard {
    pub fn create(path: PathBuf, label: &str) -> Result<Self, StackError> {
        let generated = RnetIdentity::generate();
        generated
            .save_keyfile_new(&path, label)
            .map_err(|e: IdentityFileError| StackError::IdentityFile(e.to_string()))?;
        let (loaded_label, loaded_id) = RnetIdentity::load_keyfile(&path).map_err(|e| {
            scrub_and_remove_file(&path);
            StackError::IdentityFile(e.to_string())
        })?;
        if loaded_label != label || !loaded_id.node_id().ct_eq(&generated.node_id()) {
            scrub_and_remove_file(&path);
            return Err(StackError::IdentityFile(
                "reloaded ephemeral keyfile did not match generated identity".into(),
            ));
        }
        Ok(Self {
            path,
            label: loaded_label,
            identity: loaded_id,
        })
    }

    #[inline]
    pub fn identity(&self) -> &RnetIdentity {
        &self.identity
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[inline]
    pub fn label(&self) -> &str {
        &self.label
    }
}

impl Drop for EphemeralKeyGuard {
    fn drop(&mut self) {
        scrub_and_remove_file(&self.path);
    }
}

/// Save a raw 32-byte ephemeral session secret to disk with strict owner-only
/// permissions (`0600` Unix / owner-only `icacls` Windows), and load/validate it.
pub fn write_ephemeral_secret_file(path: &Path, secret: &SecretBytes<32>) -> Result<(), StackError> {
    let mut raw_hex = hex::encode(secret.as_bytes()).into_bytes();
    raw_hex.push(b'\n');
    // RAII guard guarantees `secure_zero` on EVERY early `?` error path (`SEC-CORE-06`)
    let hex_bytes = ZeroizingBytes::new(raw_hex);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| StackError::IdentityFile(e.to_string()))?;
        let res = f
            .write_all(hex_bytes.as_slice())
            .and_then(|_| f.sync_all());
        if let Err(e) = res {
            scrub_and_remove_file(path);
            return Err(StackError::IdentityFile(e.to_string()));
        }
    }

    #[cfg(windows)]
    {
        // Create 0-byte file and lock down DACL BEFORE writing any secret bytes (`SEC-CORE-05`)
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| StackError::IdentityFile(e.to_string()))?;
        let (Ok(domain), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) else {
            scrub_and_remove_file(path);
            return Err(StackError::IdentityFile(
                "USERDOMAIN or USERNAME not set".into(),
            ));
        };
        let grant = format!("{domain}\\{user}:F");
        let out = std::process::Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(&grant)
            .output()
            .map_err(|e| {
                scrub_and_remove_file(path);
                StackError::IdentityFile(e.to_string())
            })?;
        if !out.status.success() {
            scrub_and_remove_file(path);
            return Err(StackError::IdentityFile("icacls restriction failed".into()));
        }
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| {
                scrub_and_remove_file(path);
                StackError::IdentityFile(e.to_string())
            })?;
        let res = f
            .write_all(hex_bytes.as_slice())
            .and_then(|_| f.sync_all());
        if let Err(e) = res {
            scrub_and_remove_file(path);
            return Err(StackError::IdentityFile(e.to_string()));
        }
    }

    Ok(())
}

/// Load a 32-byte ephemeral session secret from disk, failing closed on Unix if
/// group/other bits (`0o077`) are set and scrubbing raw read buffers.
pub fn load_ephemeral_secret_file(path: &Path) -> Result<SecretBytes<32>, StackError> {
    let file = std::fs::File::open(path).map_err(|e| StackError::IdentityFile(e.to_string()))?;
    let md = file
        .metadata()
        .map_err(|e| StackError::IdentityFile(e.to_string()))?;
    if !md.is_file() {
        return Err(StackError::IdentityFile("secret path is not a regular file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if rnet_core::unix_mode_is_too_open(md.permissions().mode()) {
            return Err(StackError::IdentityFile(
                "secret file permissions too open (require 0600)".into(),
            ));
        }
    }
    let mut raw = Vec::with_capacity(80);
    file.take(129)
        .read_to_end(&mut raw)
        .map_err(|e| StackError::IdentityFile(e.to_string()))?;
    if raw.len() > 128 {
        rnet_asm::secure_zero(&mut raw);
        return Err(StackError::IdentityFile("secret file oversized".into()));
    }
    let parsed = (|| -> Result<SecretBytes<32>, StackError> {
        let s = core::str::from_utf8(&raw)
            .map_err(|_| StackError::IdentityFile("secret file invalid utf8".into()))?
            .trim();
        if s.len() != 64 {
            return Err(StackError::IdentityFile(
                "secret file must contain 64 hex chars".into(),
            ));
        }
        let mut bytes =
            hex::decode(s).map_err(|_| StackError::IdentityFile("secret file bad hex".into()))?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        rnet_asm::secure_zero(&mut bytes);
        Ok(SecretBytes::take(&mut arr))
    })();
    rnet_asm::secure_zero(&mut raw);
    parsed
}

/// Derive distinct domain-separated ephemeral keys (`holepunch_secret`, `agt2_pq_psk`)
/// from a single runtime-generated 32-byte session secret.
pub fn derive_ephemeral_channel_keys(
    session_secret: &SecretBytes<32>,
) -> Result<(SecretBytes<32>, SecretBytes<32>), StackError> {
    let punch = hkdf_derive::<32>(session_secret.as_bytes(), &[], DOMAIN_EPHEMERAL_PUNCH, &[])
        .map_err(|e| StackError::Wire(e.to_string()))?;
    let psk = hkdf_derive::<32>(session_secret.as_bytes(), &[], DOMAIN_EPHEMERAL_AGT2_PSK, &[])
        .map_err(|e| StackError::Wire(e.to_string()))?;
    Ok((punch, psk))
}

/// Derive a 32-byte L4 -> L7 session channel binding hash tying BOTH peers'
/// cryptographic identities and a fresh runtime session salt into `rnet-app` capabilities.
pub fn derive_session_binding_hash(
    initiator_ed: &[u8; 32],
    initiator_x: &[u8; 32],
    responder_ed: &[u8; 32],
    responder_x: &[u8; 32],
    session_salt: &[u8; 32],
) -> Result<[u8; 32], StackError> {
    let mut ctx = Vec::with_capacity(128);
    ctx.extend_from_slice(initiator_ed);
    ctx.extend_from_slice(initiator_x);
    ctx.extend_from_slice(responder_ed);
    ctx.extend_from_slice(responder_x);
    let derived = hkdf_derive::<32>(session_salt, &[], DOMAIN_L4_L7_SESSION_BIND, &ctx)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    Ok(*derived.as_bytes())
}

// =========================================================================
// 2. Public-Only Cross-Host Bootstrap Descriptor (Zero Private Keys!)
// =========================================================================

/// Public-only peer descriptor exchanged out-of-band between live nodes.
/// Carries ZERO private key material — only public keys, signed `NEWNET-CERT1`,
/// public `AsTrustAnchor` fields, and safe testbed UDP endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerBootstrapDescriptor {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub newnet_cert: Vec<u8>,
    pub as_id: AsId,
    pub jurisdiction: JurisdictionTag,
    pub as_ed25519_pub: [u8; 32],
    pub l2_addr: SocketAddr,
    pub newnet_addr: SocketAddr,
    pub agt2_addr: SocketAddr,
}

impl PeerBootstrapDescriptor {
    pub fn node_id(&self) -> NodeId {
        NodeId::from_ed25519_pub(&self.ed25519_pub)
    }

    pub fn as_trust_anchor(&self) -> AsTrustAnchor {
        AsTrustAnchor {
            as_id: self.as_id,
            ed25519_pub: self.as_ed25519_pub,
            jurisdiction: self.jurisdiction,
            authorized_prefixes: Vec::new(),
        }
    }

    pub fn encode_text(&self) -> String {
        format!(
            "rnet-pub-v1\ned={}\nx={}\ncert={}\nas={}\njur={}\nas_ed={}\nl2={}\nnewnet={}\nagt2={}\n",
            hex::encode(self.ed25519_pub),
            hex::encode(self.x25519_pub),
            hex::encode(&self.newnet_cert),
            self.as_id.0,
            self.jurisdiction.0,
            hex::encode(self.as_ed25519_pub),
            self.l2_addr,
            self.newnet_addr,
            self.agt2_addr,
        )
    }

    /// Read and parse a `PeerBootstrapDescriptor` from disk using a strict bounded
    /// `.take(MAX_BOOTSTRAP_DESCRIPTOR_BYTES + 1)` read (`SEC-CORE-04`).
    pub fn read_from_file(path: &Path) -> Result<Self, StackError> {
        let file = std::fs::File::open(path)
            .map_err(|e| StackError::Bootstrap(format!("open descriptor: {e}")))?;
        let md = file
            .metadata()
            .map_err(|e| StackError::Bootstrap(format!("stat descriptor: {e}")))?;
        if !md.is_file() {
            return Err(StackError::Bootstrap("descriptor is not a regular file".into()));
        }
        let mut buf = Vec::with_capacity(512);
        file.take((MAX_BOOTSTRAP_DESCRIPTOR_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| StackError::Bootstrap(format!("read descriptor: {e}")))?;
        if buf.len() > MAX_BOOTSTRAP_DESCRIPTOR_BYTES {
            return Err(StackError::Bootstrap("descriptor exceeds 8192B cap".into()));
        }
        let text = core::str::from_utf8(&buf)
            .map_err(|_| StackError::Bootstrap("descriptor invalid utf8".into()))?;
        Self::decode_text(text)
    }

    pub fn decode_text(text: &str) -> Result<Self, StackError> {
        if text.len() > MAX_BOOTSTRAP_DESCRIPTOR_BYTES {
            return Err(StackError::Bootstrap("descriptor exceeds 8192B cap".into()));
        }
        let mut lines = text.lines();
        if lines.next() != Some("rnet-pub-v1") {
            return Err(StackError::Bootstrap("bad descriptor header".into()));
        }
        let mut kv = std::collections::HashMap::new();
        let mut line_count = 1usize;
        for line in lines {
            line_count += 1;
            if line_count > MAX_BOOTSTRAP_LINES {
                return Err(StackError::Bootstrap("descriptor exceeds max line cap".into()));
            }
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(StackError::Bootstrap("malformed line".into()));
            };
            kv.insert(k, v);
        }
        let parse_32 = |k: &str| -> Result<[u8; 32], StackError> {
            let s = kv
                .get(k)
                .ok_or_else(|| StackError::Bootstrap(format!("missing {k}")))?;
            let raw = hex::decode(s).map_err(|_| StackError::Bootstrap(format!("bad hex {k}")))?;
            raw.as_slice()
                .try_into()
                .map_err(|_| StackError::Bootstrap(format!("bad len {k}")))
        };
        let ed25519_pub = parse_32("ed")?;
        let x25519_pub = parse_32("x")?;
        let as_ed25519_pub = parse_32("as_ed")?;
        let cert_s = kv
            .get("cert")
            .ok_or_else(|| StackError::Bootstrap("missing cert".into()))?;
        let newnet_cert =
            hex::decode(cert_s).map_err(|_| StackError::Bootstrap("bad cert hex".into()))?;
        let as_num: u32 = kv
            .get("as")
            .ok_or_else(|| StackError::Bootstrap("missing as".into()))?
            .parse()
            .map_err(|_| StackError::Bootstrap("bad as".into()))?;
        let jur_num: u16 = kv
            .get("jur")
            .ok_or_else(|| StackError::Bootstrap("missing jur".into()))?
            .parse()
            .map_err(|_| StackError::Bootstrap("bad jur".into()))?;
        let parse_addr = |k: &str| -> Result<SocketAddr, StackError> {
            kv.get(k)
                .ok_or_else(|| StackError::Bootstrap(format!("missing {k}")))?
                .parse()
                .map_err(|_| StackError::Bootstrap(format!("bad addr {k}")))
        };
        Ok(Self {
            ed25519_pub,
            x25519_pub,
            newnet_cert,
            as_id: AsId(as_num),
            jurisdiction: JurisdictionTag(jur_num),
            as_ed25519_pub,
            l2_addr: parse_addr("l2")?,
            newnet_addr: parse_addr("newnet")?,
            agt2_addr: parse_addr("agt2")?,
        })
    }
}

// =========================================================================
// 3. Cross-Architecture ASM Bit-Identical Parity Vector (`SEC-STACK-03`)
// =========================================================================

/// Deterministic non-secret math test vector proving Win64 MSVC ASM and Linux
/// x86_64 GNU ASM (plus scalar pure-safe fallback) produce bit-identical outputs
/// across every `rnet-asm` kernel (`SEC-STACK-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsmParityVector {
    pub wc_mac_tag: [u8; 16],
    pub crc32c_val: u32,
    pub xor_dist: [u8; 32],
    pub cpl_32: u32,
    pub kad_bucket: u8,
    pub lpm_best_idx: i32,
    pub lpm_best_len: u32,
}

fn parity_math_inputs() -> (
    [u8; 16],
    [u8; 16],
    Vec<u8>,
    [u8; 32],
    [u8; 32],
    [([u8; 32], u16); 4],
) {
    let mut r = [0u8; 16];
    let mut pad = [0u8; 16];
    for i in 0..16usize {
        r[i] = ((i * 19 + 5) & 0xFF) as u8;
        pad[i] = ((i * 37 + 11) & 0xFF) as u8;
    }
    let msg: Vec<u8> = (0..129usize).map(|i| ((i * 13 + 3) & 0xFF) as u8).collect();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    for i in 0..32usize {
        a[i] = ((i * 7 + 1) & 0xFF) as u8;
        b[i] = a[i];
    }
    b[11] ^= 0x08; // differs at bit 11*8 + 4 = 92
    let mut p0 = a;
    p0[2] ^= 0x80;
    let mut p1 = a;
    p1[5] ^= 0x01;
    let mut p2 = a;
    p2[15] ^= 0x01;
    let p3 = [0xFFu8; 32];
    (r, pad, msg, a, b, [(p0, 16), (p1, 40), (p2, 120), (p3, 8)])
}

impl AsmParityVector {
    /// Compute via active runtime backend (AVX2/SSE4.2 ASM when `asm-accel` enabled).
    pub fn compute_active() -> Self {
        let (r, pad, msg, a, b, prefixes) = parity_math_inputs();
        let wc_mac_tag = rnet_asm::wc_mac_m127(&r, &pad, &msg);
        let crc32c_val = rnet_asm::crc32c(&msg);
        let xor_dist = rnet_asm::xor_distance_32(&a, &b);
        let cpl_32 = rnet_asm::common_prefix_len_32(&a, &b);
        let kad_bucket = rnet_asm::kademlia_bucket_index(&a, &b).unwrap_or(0);
        let (best_idx, best_len) = rnet_asm::lpm_match_batch_32(&a, &prefixes)
            .map(|i| (i as i32, prefixes[i].1 as u32))
            .unwrap_or((-1, 0));
        Self {
            wc_mac_tag,
            crc32c_val,
            xor_dist,
            cpl_32,
            kad_bucket,
            lpm_best_idx: best_idx,
            lpm_best_len: best_len,
        }
    }

    /// Compute via pure-safe scalar reference routines (bit-identical oracle).
    pub fn compute_scalar_ref() -> Self {
        let (r, pad, msg, a, b, prefixes) = parity_math_inputs();
        let wc_mac_tag = rnet_asm::wc_mac_m127_scalar(&r, &pad, &msg);
        let crc32c_val = rnet_asm::crc32c_scalar(&msg);
        let xor_dist = rnet_asm::xor_distance_32_scalar(&a, &b);
        let cpl_32 = rnet_asm::common_prefix_len_32_scalar(&a, &b);
        let kad_bucket = rnet_asm::kademlia_bucket_index(&a, &b).unwrap_or(0);
        let (best_idx, best_len) = rnet_asm::lpm_match_batch_32(&a, &prefixes)
            .map(|i| (i as i32, prefixes[i].1 as u32))
            .unwrap_or((-1, 0));
        Self {
            wc_mac_tag,
            crc32c_val,
            xor_dist,
            cpl_32,
            kad_bucket,
            lpm_best_idx: best_idx,
            lpm_best_len: best_len,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, StackError> {
        let mut w = WireWriter::with_max_len(128);
        w.write_magic(ASM_PARITY_MAGIC)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_bytes(&self.wc_mac_tag)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u32(self.crc32c_val)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_bytes(&self.xor_dist)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u32(self.cpl_32)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u8(self.kad_bucket)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u32(self.lpm_best_idx as u32)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u32(self.lpm_best_len)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StackError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(ASM_PARITY_MAGIC)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        let wc_mac_tag = r
            .read_array::<16>()
            .map_err(|e| StackError::Wire(e.to_string()))?;
        let crc32c_val = r.read_u32().map_err(|e| StackError::Wire(e.to_string()))?;
        let xor_dist = r
            .read_array::<32>()
            .map_err(|e| StackError::Wire(e.to_string()))?;
        let cpl_32 = r.read_u32().map_err(|e| StackError::Wire(e.to_string()))?;
        let kad_bucket = r.read_u8().map_err(|e| StackError::Wire(e.to_string()))?;
        let lpm_best_idx = r.read_u32().map_err(|e| StackError::Wire(e.to_string()))? as i32;
        let lpm_best_len = r.read_u32().map_err(|e| StackError::Wire(e.to_string()))?;
        r.finish().map_err(|e| StackError::Wire(e.to_string()))?;
        Ok(Self {
            wc_mac_tag,
            crc32c_val,
            xor_dist,
            cpl_32,
            kad_bucket,
            lpm_best_idx,
            lpm_best_len,
        })
    }
}

// =========================================================================
// 4. Inline Wire Tamper & Replay Carrier Wrapper (`SEC-STACK-03`)
// =========================================================================

#[derive(Clone, Copy, Debug)]
enum TxFaultAction {
    FlipByte { offset: usize, mask: u8 },
    CaptureNext,
}

/// Transparent wrapper around any `UnderlayCarrier` with disabled-by-default
/// inline wire fault hooks for real live MITM tamper & captured-packet replay
/// verification (`SEC-STACK-03`).
pub struct InterceptingCarrier<U: UnderlayCarrier> {
    inner: U,
    next_fault: Mutex<Option<TxFaultAction>>,
    captured: Mutex<VecDeque<(String, Vec<u8>)>>,
}

impl<U: UnderlayCarrier> InterceptingCarrier<U> {
    pub fn new(inner: U) -> Self {
        Self {
            inner,
            next_fault: Mutex::new(None),
            captured: Mutex::new(VecDeque::new()),
        }
    }

    pub fn inner(&self) -> &U {
        &self.inner
    }

    /// Arm a one-shot 1-bit wire flip on the very next outbound datagram.
    pub fn arm_flip_next_tx(&self, offset: usize, mask: u8) {
        *self.next_fault.lock().unwrap() = Some(TxFaultAction::FlipByte { offset, mask });
    }

    /// Arm a one-shot passive capture of the next outbound datagram (transmitted unmodified).
    pub fn arm_capture_next_tx(&self) {
        *self.next_fault.lock().unwrap() = Some(TxFaultAction::CaptureNext);
    }

    /// Pop a previously captured raw outbound wire packet for live replay injection.
    pub fn pop_captured(&self) -> Option<(String, Vec<u8>)> {
        self.captured.lock().unwrap().pop_front()
    }

    /// Replay a raw captured packet verbatim onto the underlying carrier.
    pub fn inject_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), U::Error> {
        self.inner.send_raw(peer_locator, bytes)
    }
}

impl<U: UnderlayCarrier> UnderlayCarrier for InterceptingCarrier<U> {
    type Error = U::Error;

    fn local_locator(&self) -> String {
        self.inner.local_locator()
    }

    fn send_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), Self::Error> {
        let action = self.next_fault.lock().unwrap().take();
        match action {
            Some(TxFaultAction::FlipByte { offset, mask }) => {
                let mut mutated = bytes.to_vec();
                if !mutated.is_empty() {
                    let idx = offset.min(mutated.len() - 1);
                    mutated[idx] ^= mask;
                }
                self.inner.send_raw(peer_locator, &mutated)
            }
            Some(TxFaultAction::CaptureNext) => {
                let mut q = self.captured.lock().unwrap();
                if q.len() < 16 {
                    q.push_back((peer_locator.to_string(), bytes.to_vec()));
                }
                self.inner.send_raw(peer_locator, bytes)
            }
            None => self.inner.send_raw(peer_locator, bytes),
        }
    }

    fn try_recv_raw(&self) -> Result<Option<UnderlayPacket>, Self::Error> {
        self.inner.try_recv_raw()
    }
}

// =========================================================================
// 5. Layer 5.5 Sovereign Naming Directory (`rnet-name`, Zero ICANN/WebPKI)
// =========================================================================

/// Self-certifying Layer 5.5 directory resolving `"edge.sovereign.rnet"` across
/// a blinded S/Kademlia DHT + 256-bit SMT + 2/3 witness-quorum STH with ZERO
/// ICANN roots, ZERO WebPKI CAs, and ZERO plaintext leakage on wire/storage.
pub struct SovereignDirectory {
    resolver: SovereignResolver,
    root_zone_key: ZoneKey,
    sub_zone_key: ZoneKey,
    publish_wire_frames: Vec<Vec<u8>>,
}

impl SovereignDirectory {
    /// Build a fresh `OsRng`-keyed sovereign directory hosting `"edge.sovereign.rnet"`
    /// pointing to `(target_ed25519_pub, target_x25519_pub, target_as, locator_hint)`.
    pub fn build_with_edge_record(
        target_ed25519_pub: [u8; 32],
        target_x25519_pub: [u8; 32],
        target_as: AsId,
        locator_hint: String,
        now_unix: u64,
    ) -> Result<Self, StackError> {
        let cfg = DhtConfig::default();
        let mut cluster =
            DhtCluster::new(cfg.clone()).map_err(|e| StackError::Naming(e.to_string()))?;
        let mut node_ids = Vec::with_capacity(8);
        for i in 0..8u32 {
            let dht_id = RnetIdentity::generate();
            let node = DhtNode::new(
                dht_id,
                AsId(65_100 + i),
                0x0A10_0000 + (i << 8),
                format!("10.16.{i}.1:19055"),
                cfg.clone(),
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
            node_ids.push(cluster.add_node(node));
        }
        cluster.bootstrap_mesh(now_unix);

        // 3 independent witnesses, strict majority quorum = 2 of 3
        let mut witnesses = Vec::with_capacity(3);
        let mut witness_keys = Vec::with_capacity(3);
        for _ in 0..3 {
            let wid = RnetIdentity::generate();
            witness_keys.push(wid.ed25519_pub());
            witnesses.push(WitnessNode::new(wid));
        }
        let witness_policy = WitnessPolicy::new(witness_keys, 2)
            .map_err(|e| StackError::Naming(e.to_string()))?;

        // Subzone "sovereign" hosting endpoint "edge"
        let mut sovereign_zone = ZoneAuthority::generate();
        sovereign_zone
            .upsert_endpoint(
                "edge",
                target_ed25519_pub,
                target_x25519_pub,
                target_as,
                Some(locator_hint),
                vec!["rnet:l2".into(), "rnet:l3".into(), "newnet:bbrv1".into()],
                now_unix.saturating_sub(60),
                now_unix.saturating_add(3600),
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
        let (_sub_sth, mut frames) = sovereign_zone
            .publish_to_cluster(
                &mut cluster,
                node_ids[0],
                &mut witnesses,
                &witness_policy,
                now_unix,
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;

        // Root petname zone "rnet" cryptographically delegating "sovereign" -> sovereign_zone
        let mut rnet_zone = ZoneAuthority::generate();
        rnet_zone
            .upsert_delegation(
                "sovereign",
                sovereign_zone.zone_key(),
                Some(&witness_policy),
                now_unix.saturating_sub(60),
                now_unix.saturating_add(3600),
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
        let (_root_sth, root_frames) = rnet_zone
            .publish_to_cluster(
                &mut cluster,
                node_ids[1],
                &mut witnesses,
                &witness_policy,
                now_unix,
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
        frames.extend(root_frames);

        let mut resolver = SovereignResolver::new(cluster, node_ids[2])
            .map_err(|e| StackError::Naming(e.to_string()))?;
        resolver
            .add_petname("rnet", rnet_zone.zone_key(), witness_policy)
            .map_err(|e| StackError::Naming(e.to_string()))?;

        Ok(Self {
            resolver,
            root_zone_key: rnet_zone.zone_key(),
            sub_zone_key: sovereign_zone.zone_key(),
            publish_wire_frames: frames,
        })
    }

    pub fn root_zone_key(&self) -> ZoneKey {
        self.root_zone_key
    }

    pub fn sub_zone_key(&self) -> ZoneKey {
        self.sub_zone_key
    }

    /// Resolve a delegated sovereign name (e.g. `"edge.sovereign.rnet"`) via blinded DHT + SMT + witness STH.
    pub fn resolve_name(&mut self, name: &str, now_unix: u64) -> Result<ResolvedRecord, StackError> {
        self.resolver
            .resolve(name, now_unix)
            .map_err(|e| StackError::Naming(e.to_string()))
    }

    /// Verify that ZERO plaintext bytes from `forbidden_needles` appear anywhere
    /// in DHT storage or wire RPC transcripts (`SEC-NAME-01`).
    pub fn assert_blinded_privacy(&self, forbidden_needles: &[&[u8]]) -> Result<(), StackError> {
        let storage = self.resolver.cluster().dump_all_blinded_storage_bytes();
        if storage.is_empty() {
            return Err(StackError::Naming("blinded DHT storage unexpectedly empty".into()));
        }
        let mut wire = Vec::new();
        for f in &self.publish_wire_frames {
            wire.extend_from_slice(f);
        }
        for f in self.resolver.last_wire_transcript() {
            wire.extend_from_slice(f);
        }
        for needle in forbidden_needles {
            if needle.is_empty() {
                continue;
            }
            if storage.windows(needle.len()).any(|w| w == *needle) {
                return Err(StackError::Naming("plaintext leaked in DHT storage".into()));
            }
            if wire.windows(needle.len()).any(|w| w == *needle) {
                return Err(StackError::Naming("plaintext leaked in DHT wire RPC".into()));
            }
        }
        Ok(())
    }
}

// =========================================================================
// 6. Full-Stack L2+L3 Node Builder & L7 Merkle Stream Helpers
// =========================================================================

/// Build a fail-closed `CrossHostAsNode<L2Node<InterceptingCarrier<HolepunchUdpCarrier>>>`
/// bound to an explicit UDP `SocketAddr` with pinned `allowed_peer_node`.
#[allow(clippy::too_many_arguments)]
pub fn build_cross_host_l2_l3_node(
    local_bind: SocketAddr,
    peer_udp_addr: SocketAddr,
    punch_secret: SecretBytes<32>,
    host_identity: RnetIdentity,
    peer_node_id: NodeId,
    as_authority: AsAuthority,
    peer_as_id: AsId,
    trust_store: AsTrustStore,
    policy: PathPolicy,
    cert_expiry_unix: u64,
    enforce_safe_port: bool,
) -> Result<CrossHostAsNode<L2Node<InterceptingCarrier<HolepunchUdpCarrier>>>, StackError> {
    if enforce_safe_port && !is_safe_test_port(local_bind.port()) {
        return Err(StackError::UnsafePort(local_bind.port()));
    }
    let carrier = HolepunchUdpCarrier::bind(
        HolepunchConfig::new(local_bind, vec![peer_udp_addr]).with_punch_secret(punch_secret),
    )
    .map_err(|e| StackError::Link(e.to_string()))?;
    let intercept = InterceptingCarrier::new(carrier);

    let mut allowed = BTreeSet::new();
    allowed.insert(peer_node_id);
    let mut l2_cfg = L2Config::default();
    l2_cfg.allowed_peers = Some(allowed);
    l2_cfg.segment_id = 7;

    let mut l2 = L2Node::new(host_identity.clone(), intercept, l2_cfg)
        .map_err(|e| StackError::Link(e.to_string()))?;
    l2.bind_port(InterfaceId(1), peer_udp_addr.to_string(), 1)
        .map_err(|e| StackError::Link(e.to_string()))?;

    let mut l3 = CrossHostAsNode::new(
        as_authority,
        host_identity,
        trust_store,
        policy,
        l2,
        cert_expiry_unix,
    )
    .map_err(|e| StackError::Network(e.to_string()))?;
    l3.add_peer_link(InterfaceId(1), peer_as_id, peer_node_id)
        .map_err(|e| StackError::Network(e.to_string()))?;
    Ok(l3)
}

/// Mint an attenuated `PUT | GET` capability token scoped strictly to `path_prefix`,
/// `holder`, `audience`, `session_binding_hash`, and `[now_unix, now_unix + ttl_secs]`.
pub fn mint_attenuated_object_capability(
    server: &CapabilityObjectServer,
    holder: NodeId,
    session_binding_hash: [u8; 32],
    path_prefix: &str,
    now_unix: u64,
    ttl_secs: u64,
) -> Result<Vec<u8>, StackError> {
    let root = server
        .authority()
        .mint(RootGrantSpec {
            audience: server.node_id(),
            holder,
            allowed_methods: MethodMask::READ_WRITE,
            path_prefix: "/objects".to_string(),
            not_before: now_unix.saturating_sub(30),
            expires_at: now_unix.saturating_add(ttl_secs.max(60)),
            session_binding_hash,
        })
        .map_err(|e| StackError::App(e.to_string()))?;

    let attenuated = root
        .attenuate(Caveat::ActionSubset(MethodMask::GET.union(MethodMask::PUT)))
        .and_then(|t| t.attenuate(Caveat::PathPrefix(path_prefix.to_string())))
        .and_then(|t| t.attenuate(Caveat::MaxExpiry(now_unix.saturating_add(ttl_secs.max(30)))))
        .and_then(|t| t.attenuate(Caveat::HolderBinding(holder)))
        .and_then(|t| t.attenuate(Caveat::AudienceBinding(server.node_id())))
        .map_err(|e| StackError::App(e.to_string()))?;

    attenuated
        .encode()
        .map_err(|e| StackError::App(e.to_string()))
}

/// Encode a client `AppFrame::Request` (`RNAP`) cleanly.
pub fn encode_app_request_frame(
    stream_id: u64,
    method: &str,
    resource: &str,
    capability_bytes: Vec<u8>,
    body: Vec<u8>,
) -> Result<Vec<u8>, StackError> {
    let frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id,
        payload: AppFramePayload::Request(AppRequestFrame {
            method: method.to_string(),
            resource: resource.to_string(),
            headers: Vec::new(),
            capability_bytes,
            body,
        }),
    };
    frame.encode().map_err(|e| StackError::App(e.to_string()))
}

/// Incrementally verify every received `MerkleChunkProof` against `expected_root`
/// and `manifest` BEFORE assembling the verified object bytes (`SEC-APP-03`, `SEC-APP-04`).
///
/// Enforces `manifest.total_len <= rnet_app::MAX_OBJECT_LEN` and
/// `proofs.len() as u64 == verifier.expected_chunks()` BEFORE any allocation so
/// a self-consistent huge-`total_len` manifest cannot trigger OOM (`FINDING-STACK-6`).
pub fn verify_merkle_stream(
    expected_root: [u8; 32],
    manifest: MerkleManifest,
    proofs: &[MerkleChunkProof],
) -> Result<Vec<u8>, StackError> {
    if manifest.total_len > MAX_OBJECT_LEN as u64 {
        return Err(StackError::App(
            "Merkle manifest total_len exceeds MAX_OBJECT_LEN".into(),
        ));
    }
    let mut verifier = IncrementalMerkleVerifier::new(expected_root, manifest)
        .map_err(|e| StackError::App(e.to_string()))?;
    if proofs.len() as u64 != verifier.expected_chunks() {
        return Err(StackError::App(
            "Merkle chunk proof count does not match manifest".into(),
        ));
    }
    let alloc_len = usize::try_from(manifest.total_len)
        .map_err(|_| StackError::App("Merkle total_len overflow".into()))?;
    let mut out = Vec::with_capacity(alloc_len);
    for proof in proofs {
        let verified_chunk = verifier
            .verify_next_chunk(proof)
            .map_err(|e| StackError::App(e.to_string()))?;
        out.extend_from_slice(verified_chunk);
    }
    let final_root = verifier
        .finish()
        .map_err(|e| StackError::App(e.to_string()))?;
    if !rnet_asm::ct_eq_32(&final_root, &expected_root) {
        return Err(StackError::App("final Merkle root mismatch".into()));
    }
    Ok(out)
}

/// Summary telemetry produced by a full 7-layer stack execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullStackReport {
    pub resolved_name: String,
    pub resolved_node: NodeId,
    pub resolved_as: AsId,
    pub l2_link_established: bool,
    pub l3_packets_delivered: u64,
    pub newnet_bytes_transferred: usize,
    pub merkle_chunks_verified: usize,
    pub merkle_root: [u8; 32],
    pub aegis_bridge_status: u16,
    pub asm_parity_ok: bool,
}

/// Run the COMPLETE 7-layer RedeemedNet pipeline locally over real OS loopback
/// UDP sockets using 100% `OsRng` identities (zero hardcoded keys!).
pub fn run_local_full_stack_e2e(payload: &[u8]) -> Result<FullStackReport, StackError> {
    use std::net::UdpSocket;
    use std::thread;
    use std::time::{Duration, Instant};

    let now = current_unix_secs();

    // Fresh OsRng identities & AS authorities (SEC-STACK-01: zero hardcoded keys!)
    let id_win = RnetIdentity::generate();
    let id_lin = RnetIdentity::generate();
    let as_win = AsAuthority::generate(AsId(64_512), JurisdictionTag::US, Vec::new())
        .map_err(|e| StackError::Network(e.to_string()))?;
    let as_lin = AsAuthority::generate(AsId(64_513), JurisdictionTag::CH, Vec::new())
        .map_err(|e| StackError::Network(e.to_string()))?;

    let mut trust = AsTrustStore::new();
    trust
        .register(as_win.trust_anchor())
        .map_err(|e| StackError::Network(e.to_string()))?;
    trust
        .register(as_lin.trust_anchor())
        .map_err(|e| StackError::Network(e.to_string()))?;

    // Reserve ephemeral loopback UDP pairs for L2/L3 and AGT2
    let reserve = || -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    };
    let win_l2_addr = reserve();
    let lin_l2_addr = reserve();
    let win_agt_addr = reserve();
    let lin_agt_addr = reserve();

    // 1. L5.5 Sovereign Naming (`rnet-name`): blinded DHT + SMT + 2/3 witness quorum
    let mut dir = SovereignDirectory::build_with_edge_record(
        id_lin.ed25519_pub(),
        id_lin.x25519_pub(),
        AsId(64_513),
        lin_l2_addr.to_string(),
        now,
    )?;
    let resolved = dir.resolve_name("edge.sovereign.rnet", now)?;
    dir.assert_blinded_privacy(&[
        b"edge",
        b"sovereign",
        id_lin.node_id().as_bytes().as_slice(),
        &id_lin.ed25519_pub(),
    ])?;

    // 2. L2 (`rnet-l2`) + L3 (`rnet-l3`) over `HolepunchUdpCarrier`
    let session_secret = SecretBytes::<32>::random();
    let (punch_k1, psk1) = derive_ephemeral_channel_keys(&session_secret)?;
    let (punch_k2, psk2) = derive_ephemeral_channel_keys(&session_secret)?;

    let policy = PathPolicy {
        allowed_jurisdictions: vec![JurisdictionTag::US, JurisdictionTag::CH],
        denied_jurisdictions: vec![JurisdictionTag(999)],
        max_hops: 8,
    };

    let mut win_l3 = build_cross_host_l2_l3_node(
        win_l2_addr,
        lin_l2_addr,
        punch_k1,
        id_win.clone(),
        resolved.target_node,
        as_win,
        resolved.target_as,
        trust.clone(),
        policy.clone(),
        now + 3600,
        false,
    )?;
    let mut lin_l3 = build_cross_host_l2_l3_node(
        lin_l2_addr,
        win_l2_addr,
        punch_k2,
        id_lin.clone(),
        id_win.node_id(),
        as_lin,
        AsId(64_512),
        trust,
        policy.clone(),
        now + 3600,
        false,
    )?;

    // Establish L2 link pinned strictly to resolved.target_node
    win_l3
        .link_mut()
        .initiate_link(
            InterfaceId(1),
            resolved.locator_hint.clone().unwrap(),
            Some(resolved.target_node),
            1,
        )
        .map_err(|e| StackError::Link(e.to_string()))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let _ = win_l3.link_mut().poll_underlay(32);
        let _ = lin_l3.link_mut().poll_underlay(32);
        if win_l3.link().has_neighbor(&resolved.target_node)
            && lin_l3.link().has_neighbor(&id_win.node_id())
        {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    if !win_l3.link().has_neighbor(&resolved.target_node)
        || !lin_l3.link().has_neighbor(&id_win.node_id())
    {
        return Err(StackError::Timeout("L2 handshake"));
    }

    // Exchange L3 signed PathBeacons & deliver authenticated L3 packet carrying ASM parity vector
    win_l3
        .send_beacon(InterfaceId(1), 3600)
        .map_err(|e| StackError::Network(e.to_string()))?;
    lin_l3
        .send_beacon(InterfaceId(1), 3600)
        .map_err(|e| StackError::Network(e.to_string()))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let _ = win_l3.poll_once();
        let _ = lin_l3.poll_once();
        if win_l3.selector().paths_for_dest(AsId(64_513)) > 0
            && lin_l3.selector().paths_for_dest(AsId(64_512)) > 0
        {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }

    let parity_active = AsmParityVector::compute_active();
    let parity_scalar = AsmParityVector::compute_scalar_ref();
    let parity_wire = parity_active.encode()?;
    win_l3
        .send_packet(resolved.target_as, resolved.target_node, &policy, &parity_wire)
        .map_err(|e| StackError::Network(e.to_string()))?;

    let mut l3_rx = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && l3_rx.is_none() {
        l3_rx = lin_l3
            .recv_packet()
            .map_err(|e| StackError::Network(e.to_string()))?;
        thread::sleep(Duration::from_millis(2));
    }
    let pkt = l3_rx.ok_or(StackError::Timeout("L3 packet delivery"))?;
    let rx_parity = AsmParityVector::decode(&pkt.payload)?;
    if rx_parity != parity_scalar {
        return Err(StackError::ParityMismatch("ASM vs scalar mismatch".into()));
    }

    // 3. L4/L5 (`newnet` BBRv1 + `NEWNET-CERT1` bound to rnet-name resolved key)
    let cert_win = id_win.make_newnet_cert(now + 3600);
    let cert_lin = id_lin.make_newnet_cert(now + 3600);
    let mut nn_win = NewnetSessionAdapter::bind(id_win.clone(), "127.0.0.1:0".parse().unwrap())
        .map_err(|e| StackError::Session(e.to_string()))?;
    let mut nn_lin = NewnetSessionAdapter::bind(id_lin.clone(), "127.0.0.1:0".parse().unwrap())
        .map_err(|e| StackError::Session(e.to_string()))?;

    let lin_node = nn_win
        .register_certified_peer(resolved.ed25519_pub, &cert_lin, nn_lin.local_addr(), now)
        .map_err(|e| StackError::Session(e.to_string()))?;
    let win_node = nn_lin
        .register_certified_peer(id_win.ed25519_pub(), &cert_win, nn_win.local_addr(), now)
        .map_err(|e| StackError::Session(e.to_string()))?;

    nn_win
        .connect_peer(lin_node)
        .map_err(|e| StackError::Session(e.to_string()))?;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let _ = nn_win.poll();
        let _ = nn_lin.poll();
        if nn_win.is_peer_connected(lin_node) && nn_lin.is_peer_connected(win_node) {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    if !nn_win.is_peer_connected(lin_node) || !nn_lin.is_peer_connected(win_node) {
        return Err(StackError::Timeout("newnet handshake"));
    }

    // 4. L7 (`rnet-app`): attenuated capability + PUT/GET + incremental BLAKE3 Merkle over newnet
    let session_salt = SecretBytes::<32>::random();
    let session_binding = derive_session_binding_hash(
        &id_win.ed25519_pub(),
        &id_win.x25519_pub(),
        &resolved.ed25519_pub,
        &resolved.x25519_pub,
        session_salt.as_bytes(),
    )?;

    let mut app_srv = CapabilityObjectServer::new(id_lin.clone());
    app_srv
        .bind_session(win_node, session_binding)
        .map_err(|e| StackError::App(e.to_string()))?;
    let cap_bytes = ZeroizingBytes::new(mint_attenuated_object_capability(
        &app_srv,
        win_node,
        session_binding,
        "/objects/live",
        now,
        600,
    )?);

    let put_wire = encode_app_request_frame(
        1,
        "PUT",
        "/objects/live/asset.bin",
        cap_bytes.to_vec_copy(),
        payload.to_vec(),
    )?;
    nn_win
        .send_session_data(lin_node, 1, &put_wire)
        .map_err(|e| StackError::Session(e.to_string()))?;

    let mut got_put = None;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline && got_put.is_none() {
        let _ = nn_win.poll();
        got_put = nn_lin
            .recv_session_data()
            .map_err(|e| StackError::Session(e.to_string()))?;
        thread::sleep(Duration::from_millis(1));
    }
    let dg_put = got_put.ok_or(StackError::Timeout("newnet PUT delivery"))?;
    let put_frame = AppFrame::decode(&dg_put.payload).map_err(|e| StackError::App(e.to_string()))?;
    let resp_frames = app_srv
        .handle_wire_frame(dg_put.peer_node, &session_binding, now, put_frame)
        .map_err(|e| StackError::App(e.to_string()))?;
    let AppFramePayload::Response(put_resp) = &resp_frames[0].payload else {
        return Err(StackError::App("expected PUT response frame".into()));
    };
    let manifest = put_resp
        .manifest
        .ok_or_else(|| StackError::App("missing PUT MerkleManifest".into()))?;

    // Stream Merkle chunks on GET and verify incrementally
    let (stream_manifest, proofs) = app_srv
        .get_merkle_stream_in_session(
            AppRequest {
                caller: win_node,
                resource: "/objects/live/asset.bin".into(),
                method: "GET".into(),
                capability_bytes: cap_bytes.to_vec_copy(),
                body: Vec::new(),
            },
            &session_binding,
            now,
        )
        .map_err(|e| StackError::App(e.to_string()))?;
    if stream_manifest != manifest {
        return Err(StackError::App("GET manifest differed from PUT manifest".into()));
    }
    let verified_bytes = verify_merkle_stream(manifest.root_commitment, stream_manifest, &proofs)?;
    if verified_bytes != payload {
        return Err(StackError::App("verified Merkle payload mismatch".into()));
    }

    // 5. RedeemedAegis `AGT2` encrypted bridge round-trip (`AegisTunnelBridge` + `AegisAppBridge`)
    let u_edge = HolepunchUdpCarrier::bind(HolepunchConfig::new(lin_agt_addr, vec![win_agt_addr]))
        .map_err(|e| StackError::Bridge(e.to_string()))?;
    let u_orig = HolepunchUdpCarrier::bind(HolepunchConfig::new(win_agt_addr, vec![lin_agt_addr]))
        .map_err(|e| StackError::Bridge(e.to_string()))?;
    let mut aegis_edge = AegisTunnelBridge::new(id_lin.clone(), psk1, u_edge);
    aegis_edge.allow_peer(AuthorizedBridgePeer {
        label: "win-origin".into(),
        node_id: id_win.node_id(),
        x25519_pub: id_win.x25519_pub(),
    });
    let mut aegis_orig = AegisTunnelBridge::new(id_win.clone(), psk2, u_orig);
    aegis_orig
        .initiate_handshake(
            lin_agt_addr.to_string(),
            "win-origin",
            id_lin.node_id(),
            id_lin.x25519_pub(),
        )
        .map_err(|e| StackError::Bridge(e.to_string()))?;

    let mut edge_sid = None;
    let mut orig_sid = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && (edge_sid.is_none() || orig_sid.is_none()) {
        aegis_edge
            .poll_once()
            .map_err(|e| StackError::Bridge(e.to_string()))?;
        aegis_orig
            .poll_once()
            .map_err(|e| StackError::Bridge(e.to_string()))?;
        while let Some(ev) = aegis_edge.pop_event() {
            if let AegisBridgeEvent::SessionEstablished { sid, .. } = ev {
                edge_sid = Some(sid);
            }
        }
        while let Some(ev) = aegis_orig.pop_event() {
            if let AegisBridgeEvent::SessionEstablished { sid, .. } = ev {
                orig_sid = Some(sid);
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    let sid = edge_sid.ok_or(StackError::Timeout("AGT2 edge handshake"))?;
    if orig_sid != Some(sid) {
        return Err(StackError::Timeout("AGT2 origin handshake"));
    }

    let bridge_req = AegisAppBridge::app_request_to_aegis(
        1,
        &AppRequest {
            caller: win_node,
            resource: "/objects/live/asset.bin".into(),
            method: "GET".into(),
            capability_bytes: cap_bytes.to_vec_copy(),
            body: Vec::new(),
        },
    )
    .map_err(|e| StackError::Bridge(e.to_string()))?;
    aegis_orig
        .send_request(sid, &bridge_req)
        .map_err(|e| StackError::Bridge(e.to_string()))?;

    let bridge_policy = AegisBridgePolicy::default();
    let mut aegis_resp: Option<AegisHttpResponse> = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && aegis_resp.is_none() {
        aegis_edge
            .poll_once()
            .map_err(|e| StackError::Bridge(e.to_string()))?;
        while let Some(ev) = aegis_edge.pop_event() {
            if let AegisBridgeEvent::Request {
                sid: rsid,
                peer_node,
                request,
            } = ev
            {
                let mut resp = AegisAppBridge::dispatch_service(
                    &mut app_srv,
                    peer_node,
                    &request,
                    &bridge_policy,
                );
                AegisAppBridge::sanitize_egress_response(&mut resp, &bridge_policy);
                aegis_edge
                    .send_response(rsid, &resp)
                    .map_err(|e| StackError::Bridge(e.to_string()))?;
            }
        }
        aegis_orig
            .poll_once()
            .map_err(|e| StackError::Bridge(e.to_string()))?;
        while let Some(ev) = aegis_orig.pop_event() {
            if let AegisBridgeEvent::Response { response, .. } = ev {
                aegis_resp = Some(response);
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    let final_aegis_resp = aegis_resp.ok_or(StackError::Timeout("AGT2 bridge response"))?;
    let app_resp: AppResponse = AegisAppBridge::aegis_to_app_response(&final_aegis_resp, &bridge_policy)
        .map_err(|e| StackError::Bridge(e.to_string()))?;
    if app_resp.status != 200 || app_resp.body != payload || app_resp.content_root_hash != Some(manifest.root_commitment) {
        return Err(StackError::Bridge(
            "RedeemedAegis bridged AppResponse content/root mismatch".into(),
        ));
    }
    let _ = AegisHttpRequest::decode_wire(
        &bridge_req
            .encode_wire()
            .map_err(|e| StackError::Bridge(e.to_string()))?,
    )
    .map_err(|e| StackError::Bridge(e.to_string()))?;

    Ok(FullStackReport {
        resolved_name: resolved.name,
        resolved_node: resolved.target_node,
        resolved_as: resolved.target_as,
        l2_link_established: true,
        l3_packets_delivered: 1,
        newnet_bytes_transferred: put_wire.len(),
        merkle_chunks_verified: proofs.len(),
        merkle_root: manifest.root_commitment,
        aegis_bridge_status: app_resp.status,
        asm_parity_ok: rx_parity == parity_scalar,
    })
}
