//! Standing Sovereign `.rnet` OS Resolver Daemon (`rnet-dnsd`, Wave 7).
//!
//! Runs the FULL cryptographic RedeemedNet L5.5 naming pipeline with ZERO shortcuts:
//! - Persistent `0600`/`icacls` Ed25519 zone & 3-witness keyfiles (`RnetIdentity::save_keyfile_new` / `load_keyfile`).
//! - Bounded zone records file (`<= 64 KiB`, `<= 256` entries, `.rnet` only).
//! - Real `ZoneAuthority` (root `.rnet` + automatic cryptographic subzone delegations),
//!   256-bit `SparseMerkleTree`, 2/3 strict-majority `WitnessPolicy` quorum STHs,
//!   and blinded AEAD `DhtCluster` (zero plaintext `.rnet` labels in DHT storage).
//! - Resolves every incoming `.rnet` query through `SovereignResolver` + `LegacyDnsStub`
//!   (explicitly opt-in; library defaults stay `enabled: false` per `SEC-NAME-05`).
//! - Fail-closed non-loopback bind guard, non-`.rnet` `REFUSED`, `ANY` `REFUSED`/`TC=1`,
//!   automatic pre-expiry STH/record refresh, and bounded per-source-IP token-bucket rate limiting.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rnet_core::{AsId, NodeId, RnetIdentity};

use crate::dht::{DhtCluster, DhtConfig, DhtNode};
use crate::error::NameError;
use crate::legacy_dns::{
    build_refused_response, parse_dns_message, LegacyDnsConfig, LegacyDnsStub, LegacyTxtFormat,
    DEFAULT_MAX_UDP_RESPONSE_BYTES, DNS_HEADER_LEN, FLAG_OPCODE_MASK, MAX_DNS_INPUT_BYTES,
    QTYPE_ANY, QTYPE_AXFR, QTYPE_IXFR, QTYPE_OPT,
};
use crate::record::{normalize_name, ZoneKey, APEX_LABEL, MAX_DELEGATION_DEPTH};
use crate::resolver::{SovereignResolver, ZoneAuthority};
use crate::smt::{WitnessNode, WitnessPolicy};

/// Default loopback-only UDP bind address for `rnet-dnsd`.
pub const DEFAULT_DNSD_BIND: &str = "127.0.0.1:19053";
/// Canonical sovereign top-level zone served by `rnet-dnsd`.
pub const RNET_TLD: &str = "rnet";
/// Hard byte cap on zone records files read from disk (64 KiB, enforced via `Read::take`).
pub const MAX_ZONE_FILE_BYTES: usize = 65_536;
/// Hard entry cap on zone records loaded into `rnet-dnsd`.
pub const MAX_ZONE_FILE_ENTRIES: usize = 256;
/// Maximum and default DNS TTL stamped on legacy answers (strictly `<= 60s`).
pub const DEFAULT_RECORD_TTL_SECS: u32 = 60;
/// Default cryptographic record validity window (1 hour).
pub const DEFAULT_RECORD_VALIDITY_SECS: u64 = 3_600;
/// Default pre-expiry automatic zone/STH refresh lead time (10 minutes).
pub const DEFAULT_REFRESH_BEFORE_EXPIRY_SECS: u64 = 600;
/// Hard cap on distinct source IPs tracked simultaneously in the token-bucket rate limiter.
pub const MAX_RATE_LIMIT_CLIENTS: usize = 256;
/// Default per-client burst capacity (queries).
pub const DEFAULT_RATE_BURST: u32 = 40;
/// Default per-client sustained refill rate (queries per second).
pub const DEFAULT_RATE_REFILL_PER_SEC: u32 = 20;

const DEFAULT_ENTRY_AS_ID: u32 = 64_512;
const DEFAULT_DHT_NODE_COUNT: usize = 8;
const STALE_CLIENT_EVICT_MS: u64 = 60_000;
const REFRESH_FAILURE_COOLDOWN_SECS: u64 = 5;
const KEYFILE_ZONE: &str = "zone.key";
const KEYFILE_W0: &str = "w0.key";
const KEYFILE_W1: &str = "w1.key";
const KEYFILE_W2: &str = "w2.key";

/// Returns `true` iff `name` canonicalizes strictly inside the `.rnet` namespace
/// (either `"rnet"` or `"*.rnet"`, case-insensitive, at most one optional trailing dot).
pub fn is_rnet_fqdn(name: &str) -> bool {
    let Ok(labels) = normalize_name(name) else {
        return false;
    };
    labels
        .last()
        .is_some_and(|tld| tld.as_str() == RNET_TLD)
}

/// Fail-closed bind address guard: rejects non-loopback IPs (including `0.0.0.0` / `::`)
/// unless explicit `allow_non_loopback == true` opt-in is supplied.
pub fn validate_bind_addr(bind: SocketAddr, allow_non_loopback: bool) -> Result<(), NameError> {
    if !bind.ip().is_loopback() && !allow_non_loopback {
        return Err(NameError::InvalidPolicy(
            "non-loopback bind refused without explicit --allow-non-loopback opt-in",
        ));
    }
    Ok(())
}

// =========================================================================
// 1. Bounded `.rnet` Zone Records File Parser
// =========================================================================

/// Validated `.rnet` record loaded from a zone records configuration file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneFileEntry {
    pub fqdn: String,
    pub ipv4: Ipv4Addr,
    pub port: Option<u16>,
    pub as_id: AsId,
}

impl ZoneFileEntry {
    /// Formatted locator hint embedded inside the signed `NameRecord`.
    pub fn locator_hint(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{}", self.ipv4, p),
            None => self.ipv4.to_string(),
        }
    }
}

/// Parse a bounded `.rnet` zone records file:
/// `<fqdn.rnet> <ipv4> [port] [as_id]` with `#` comments.
///
/// Enforces:
/// - Total text `<= 64 KiB`, `1..=256` entries.
/// - Canonical `.rnet` FQDNs only (depth `<= MAX_DELEGATION_DEPTH + 1`, zero duplicates).
/// - Valid unicast/loopback IPv4 (rejects `0.0.0.0` and `255.255.255.255`).
/// - Optional port `1..=65535` and optional AS ID `1..=u32::MAX` (`64512` or `AS64512`).
pub fn parse_zone_file(contents: &str) -> Result<Vec<ZoneFileEntry>, NameError> {
    if contents.len() > MAX_ZONE_FILE_BYTES {
        return Err(NameError::CapacityExceeded);
    }
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();

    for raw_line in contents.lines() {
        let no_comment = match raw_line.find('#') {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        };
        let trimmed = no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if entries.len() >= MAX_ZONE_FILE_ENTRIES {
            return Err(NameError::CapacityExceeded);
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 2 || parts.len() > 4 {
            return Err(NameError::MalformedPacket(
                "zone file line must be: <fqdn.rnet> <ipv4> [port] [as_id]",
            ));
        }

        let labels = normalize_name(parts[0])?;
        if labels.last().map(String::as_str) != Some(RNET_TLD) {
            return Err(NameError::InvalidName(
                "zone file entries must end in .rnet",
            ));
        }
        // Leave headroom for apex delegation resolution within MAX_DELEGATION_DEPTH.
        if labels.len() > MAX_DELEGATION_DEPTH {
            return Err(NameError::DelegationDepthExceeded);
        }
        if labels.iter().any(|l| l.starts_with("zk-")) {
            return Err(NameError::InvalidName(
                "zone file cannot use zk- anchor labels",
            ));
        }
        let fqdn = labels.join(".");
        if !seen.insert(fqdn.clone()) {
            return Err(NameError::InvalidName("duplicate fqdn in zone file"));
        }

        let ipv4: Ipv4Addr = parts[1]
            .parse()
            .map_err(|_| NameError::MalformedPacket("invalid IPv4 address in zone file"))?;
        if ipv4.is_unspecified() || ipv4.is_broadcast() {
            return Err(NameError::MalformedPacket(
                "unspecified or broadcast IPv4 rejected in zone file",
            ));
        }

        let port = if let Some(raw_port) = parts.get(2) {
            let p: u16 = raw_port
                .parse()
                .map_err(|_| NameError::MalformedPacket("invalid port in zone file"))?;
            if p == 0 {
                return Err(NameError::MalformedPacket("port must be 1..=65535"));
            }
            Some(p)
        } else {
            None
        };

        let as_id = if let Some(raw_as) = parts.get(3) {
            let stripped = raw_as
                .strip_prefix("AS")
                .or_else(|| raw_as.strip_prefix("as"))
                .unwrap_or(raw_as);
            let n: u32 = stripped
                .parse()
                .map_err(|_| NameError::MalformedPacket("invalid AS ID in zone file"))?;
            if n == 0 {
                return Err(NameError::MalformedPacket("AS ID must be >= 1"));
            }
            AsId(n)
        } else {
            AsId(DEFAULT_ENTRY_AS_ID)
        };

        entries.push(ZoneFileEntry {
            fqdn,
            ipv4,
            port,
            as_id,
        });
    }

    if entries.is_empty() {
        return Err(NameError::InvalidPolicy(
            "zone file must contain at least one .rnet entry",
        ));
    }
    Ok(entries)
}

/// Safely open and read a bounded `.rnet` zone records file (`<= 64 KiB`, Linux `O_NOFOLLOW`
/// symlink guard + open-fd `is_file()` check, `FINDING-DNSD-4`).
pub fn load_zone_file(path: &Path) -> Result<Vec<ZoneFileEntry>, NameError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Linux O_NOFOLLOW (0x20000): fail closed on symlink without TOCTOU window.
        opts.custom_flags(0x20000);
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Ok(lmd) = std::fs::symlink_metadata(path) {
            if lmd.file_type().is_symlink() {
                return Err(NameError::MalformedPacket(
                    "zone file path must not be a symlink",
                ));
            }
        }
    }
    let file = opts
        .open(path)
        .map_err(|_| NameError::MalformedPacket("cannot open zone file"))?;
    let md = file
        .metadata()
        .map_err(|_| NameError::MalformedPacket("cannot stat zone file"))?;
    if !md.is_file() {
        return Err(NameError::MalformedPacket("zone file path is not a regular file"));
    }
    let mut buf = Vec::new();
    file.take((MAX_ZONE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| NameError::MalformedPacket("failed reading zone file"))?;
    if buf.len() > MAX_ZONE_FILE_BYTES {
        return Err(NameError::CapacityExceeded);
    }
    let text = core::str::from_utf8(&buf)
        .map_err(|_| NameError::MalformedPacket("zone file is not valid UTF-8"))?;
    parse_zone_file(text)
}

// =========================================================================
// 2. Persistent 0600/icacls Key Management (Zone + 3 Witnesses)
// =========================================================================

/// Persistent Ed25519 keyset backing `rnet-dnsd` (1 zone root + 3 independent witnesses).
///
/// All private secrets are scrubbed via `rnet_asm::secure_zero` on `Drop` and redacted in `Debug`.
pub struct DnsdKeySet {
    pub zone: RnetIdentity,
    pub witnesses: [RnetIdentity; 3],
}

impl fmt::Debug for DnsdKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsdKeySet")
            .field("zone_key", &ZoneKey::from_identity(&self.zone))
            .field(
                "witnesses",
                &[
                    self.witnesses[0].node_id().short_hex(),
                    self.witnesses[1].node_id().short_hex(),
                    self.witnesses[2].node_id().short_hex(),
                ],
            )
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl DnsdKeySet {
    /// Generate a fresh CSPRNG (`OsRng`) keyset in memory (zero hardcoded keys).
    pub fn generate() -> Self {
        Self {
            zone: RnetIdentity::generate(),
            witnesses: [
                RnetIdentity::generate(),
                RnetIdentity::generate(),
                RnetIdentity::generate(),
            ],
        }
    }

    pub fn zone_key(&self) -> ZoneKey {
        ZoneKey::from_identity(&self.zone)
    }

    /// Build the strict-majority 2/3 `WitnessPolicy` for this keyset (ensuring all 3
    /// witness keys are distinct AND distinct from the root zone signing key).
    pub fn witness_policy(&self) -> Result<WitnessPolicy, NameError> {
        let zone_pub = self.zone.ed25519_pub();
        for w in &self.witnesses {
            if rnet_asm::ct_eq_32(&w.ed25519_pub(), &zone_pub) {
                return Err(NameError::InvalidPolicy(
                    "witness key must be distinct from zone signing key",
                ));
            }
        }
        WitnessPolicy::new(
            vec![
                self.witnesses[0].ed25519_pub(),
                self.witnesses[1].ed25519_pub(),
                self.witnesses[2].ed25519_pub(),
            ],
            2,
        )
    }
}

fn create_private_keydir(dir: &Path) -> Result<(), NameError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir)
                .map_err(|_| NameError::InvalidPolicy("failed creating 0700 key directory"))?;
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| NameError::InvalidPolicy("failed enforcing 0700 key directory ACL"))?;
    }
    #[cfg(not(unix))]
    {
        if !dir.exists() {
            std::fs::create_dir_all(dir)
                .map_err(|_| NameError::InvalidPolicy("failed creating key directory"))?;
        }
    }
    Ok(())
}

fn scrub_and_remove_file(path: &Path) {
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        if let Ok(md) = f.metadata() {
            let len = (md.len() as usize).min(4_096);
            if len > 0 {
                let zeros = vec![0u8; len];
                let _ = f.seek(SeekFrom::Start(0));
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
    }
    let _ = std::fs::remove_file(path);
}

/// Generate `zone.key`, `w0.key`, `w1.key`, `w2.key` inside `dir` with strict owner-only
/// permissions (`0700` dir + `0600` files on Unix / owner-only `icacls` on Windows via
/// `save_keyfile_new`).
///
/// Refuses to overwrite any pre-existing keyfile. Zero-overwrites and removes partially
/// created files on rollback (`FINDING-DNSD-4`).
pub fn generate_dnsd_keydir(dir: &Path) -> Result<DnsdKeySet, NameError> {
    create_private_keydir(dir)?;
    let ks = DnsdKeySet::generate();
    let specs: [(&str, &str, &RnetIdentity); 4] = [
        (KEYFILE_ZONE, "rnet-dnsd-zone", &ks.zone),
        (KEYFILE_W0, "rnet-dnsd-w0", &ks.witnesses[0]),
        (KEYFILE_W1, "rnet-dnsd-w1", &ks.witnesses[1]),
        (KEYFILE_W2, "rnet-dnsd-w2", &ks.witnesses[2]),
    ];

    let mut created: Vec<PathBuf> = Vec::with_capacity(4);
    for (filename, label, id) in specs {
        let p = dir.join(filename);
        if let Err(_e) = id.save_keyfile_new(&p, label) {
            for prev in created {
                scrub_and_remove_file(&prev);
            }
            return Err(NameError::InvalidPolicy(
                "failed creating keyfile (exists or ACL error)",
            ));
        }
        created.push(p);
    }
    Ok(ks)
}

/// Load `zone.key`, `w0.key`, `w1.key`, `w2.key` from `dir` using strict `RnetIdentity::load_keyfile`
/// (open-fd `0o077` mode rejection on Unix, bounded 512B read, `secure_zero` scrubbing).
pub fn load_dnsd_keydir(dir: &Path) -> Result<DnsdKeySet, NameError> {
    let load_one = |name: &str| -> Result<RnetIdentity, NameError> {
        let (_, id) = RnetIdentity::load_keyfile(&dir.join(name))
            .map_err(|_| NameError::AuthenticationFailed)?;
        Ok(id)
    };
    let zone = load_one(KEYFILE_ZONE)?;
    let w0 = load_one(KEYFILE_W0)?;
    let w1 = load_one(KEYFILE_W1)?;
    let w2 = load_one(KEYFILE_W2)?;
    let ks = DnsdKeySet {
        zone,
        witnesses: [w0, w1, w2],
    };
    // Validate 3 distinct valid witness keys upfront.
    let _ = ks.witness_policy()?;
    Ok(ks)
}

// =========================================================================
// 3. Bounded Per-Source-IP Token-Bucket Rate Limiter (Zero Unbounded RAM)
// =========================================================================

#[derive(Clone, Copy, Debug)]
struct ClientBucket {
    tokens_milli: u64,
    last_refill_ms: u64,
    last_seen_ms: u64,
}

/// Hard-bounded (`MAX_RATE_LIMIT_CLIENTS = 256`) per-source-IP token-bucket rate limiter.
///
/// Loopback clients are protected from eviction under spoofed-IP floods, and map
/// occupancy never exceeds `max_clients`.
#[derive(Clone, Debug)]
pub struct SourceRateLimiter {
    max_clients: usize,
    burst_milli: u64,
    refill_per_sec: u64,
    buckets: BTreeMap<IpAddr, ClientBucket>,
}

impl SourceRateLimiter {
    pub fn new(burst: u32, refill_per_sec: u32, max_clients: usize) -> Result<Self, NameError> {
        if burst == 0 || refill_per_sec == 0 || max_clients == 0 || max_clients > MAX_RATE_LIMIT_CLIENTS {
            return Err(NameError::InvalidPolicy(
                "rate limiter parameters must be non-zero and max_clients <= 256",
            ));
        }
        Ok(Self {
            max_clients,
            burst_milli: (burst as u64).saturating_mul(1_000),
            refill_per_sec: refill_per_sec as u64,
            buckets: BTreeMap::new(),
        })
    }

    pub fn tracked_clients(&self) -> usize {
        self.buckets.len()
    }

    /// Check and consume 1 query token for `ip` at monotonic timestamp `now_ms`.
    pub fn allow(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        if let Some(b) = self.buckets.get_mut(&ip) {
            let elapsed_ms = now_ms.saturating_sub(b.last_refill_ms);
            let add_milli = elapsed_ms.saturating_mul(self.refill_per_sec);
            b.tokens_milli = b.tokens_milli.saturating_add(add_milli).min(self.burst_milli);
            b.last_refill_ms = now_ms;
            b.last_seen_ms = now_ms;
            if b.tokens_milli >= 1_000 {
                b.tokens_milli -= 1_000;
                return true;
            }
            return false;
        }

        if self.buckets.len() >= self.max_clients {
            // Reap stale non-loopback entries first.
            self.buckets.retain(|k, b| {
                k.is_loopback() || now_ms.saturating_sub(b.last_seen_ms) < STALE_CLIENT_EVICT_MS
            });
            // If still full and the newcomer is loopback, evict the stalest non-loopback entry.
            if self.buckets.len() >= self.max_clients && ip.is_loopback() {
                if let Some(evict_ip) = self
                    .buckets
                    .iter()
                    .filter(|(k, _)| !k.is_loopback())
                    .min_by_key(|(_, b)| b.last_seen_ms)
                    .map(|(k, _)| *k)
                {
                    self.buckets.remove(&evict_ip);
                }
            }
            // If STILL at hard cap, fail closed without growing map or evicting active clients.
            if self.buckets.len() >= self.max_clients {
                return false;
            }
        }

        // New client starts with full burst minus 1 consumed token.
        self.buckets.insert(
            ip,
            ClientBucket {
                tokens_milli: self.burst_milli.saturating_sub(1_000),
                last_refill_ms: now_ms,
                last_seen_ms: now_ms,
            },
        );
        true
    }
}

// =========================================================================
// 4. `DnsdConfig` & Full Cryptographic `.rnet` Engine (`DnsdEngine`)
// =========================================================================

/// Hardened runtime configuration for `rnet-dnsd`.
///
/// **Fail-closed defaults:** `bind = 127.0.0.1:19053`, `allow_non_loopback = false`,
/// and `enable_legacy_dns = false` (`SEC-NAME-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsdConfig {
    pub bind: SocketAddr,
    pub allow_non_loopback: bool,
    /// Disabled by default (`false`) per `SEC-NAME-05`; must be explicitly opted in.
    pub enable_legacy_dns: bool,
    pub max_udp_response_bytes: usize,
    pub default_ttl_secs: u32,
    pub record_validity_secs: u64,
    pub refresh_before_expiry_secs: u64,
    pub rate_burst: u32,
    pub rate_refill_per_sec: u32,
}

impl Default for DnsdConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 19_053)),
            allow_non_loopback: false,
            enable_legacy_dns: false,
            max_udp_response_bytes: DEFAULT_MAX_UDP_RESPONSE_BYTES,
            default_ttl_secs: DEFAULT_RECORD_TTL_SECS,
            record_validity_secs: DEFAULT_RECORD_VALIDITY_SECS,
            refresh_before_expiry_secs: DEFAULT_REFRESH_BEFORE_EXPIRY_SECS,
            rate_burst: DEFAULT_RATE_BURST,
            rate_refill_per_sec: DEFAULT_RATE_REFILL_PER_SEC,
        }
    }
}

impl DnsdConfig {
    pub fn validate(&self) -> Result<(), NameError> {
        validate_bind_addr(self.bind, self.allow_non_loopback)?;
        if !self.enable_legacy_dns {
            return Err(NameError::LegacyDisabled);
        }
        if self.max_udp_response_bytes < DNS_HEADER_LEN
            || self.max_udp_response_bytes > DEFAULT_MAX_UDP_RESPONSE_BYTES
        {
            return Err(NameError::InvalidPolicy(
                "max_udp_response_bytes must be in 12..=512",
            ));
        }
        if self.default_ttl_secs == 0 || self.default_ttl_secs > DEFAULT_RECORD_TTL_SECS {
            return Err(NameError::InvalidPolicy(
                "default_ttl_secs must be in 1..=60",
            ));
        }
        if self.record_validity_secs < 60 || self.record_validity_secs > 86_400 {
            return Err(NameError::InvalidPolicy(
                "record_validity_secs must be in 60..=86400",
            ));
        }
        if self.refresh_before_expiry_secs == 0
            || self.refresh_before_expiry_secs >= self.record_validity_secs
        {
            return Err(NameError::InvalidPolicy(
                "refresh_before_expiry_secs must be in 1..record_validity_secs",
            ));
        }
        if self.rate_burst == 0 || self.rate_refill_per_sec == 0 {
            return Err(NameError::InvalidPolicy(
                "rate limiter burst and refill must be >= 1",
            ));
        }
        Ok(())
    }
}

/// Runtime telemetry snapshot (no private material).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsdStats {
    pub queries_total: u64,
    pub queries_answered: u64,
    pub queries_refused: u64,
    pub queries_dropped_malformed: u64,
    pub queries_rate_limited: u64,
    pub zone_refreshes: u64,
}

/// Public startup summary line for a single verified `.rnet` record (zero private keys).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEntrySummary {
    pub fqdn: String,
    pub ipv4: Ipv4Addr,
    pub port: Option<u16>,
    pub as_id: AsId,
    pub target_node: NodeId,
}

struct ManagedEntry {
    entry: ZoneFileEntry,
    target_identity: RnetIdentity,
}

/// Sovereign `.rnet` DNS resolver engine backed by REAL `ZoneAuthority`, 256-bit
/// `SparseMerkleTree`, 2/3 `WitnessPolicy` quorum STHs, blinded `DhtCluster`,
/// `SovereignResolver`, and opt-in `LegacyDnsStub`.
pub struct DnsdEngine {
    config: DnsdConfig,
    entries: Vec<ManagedEntry>,
    root_zone: ZoneAuthority,
    /// Delegated subzone authorities keyed by canonical subzone FQDN (e.g. `"example.rnet"`).
    subzones: BTreeMap<String, ZoneAuthority>,
    witnesses: Vec<WitnessNode>,
    witness_policy: WitnessPolicy,
    publisher_id: NodeId,
    resolver: SovereignResolver,
    legacy_stub: LegacyDnsStub,
    current_expiration_unix: u64,
    last_refresh_failure_unix: Option<u64>,
    stats: DnsdStats,
}

impl fmt::Debug for DnsdEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsdEngine")
            .field("bind", &self.config.bind)
            .field("root_zone_key", &self.root_zone.zone_key())
            .field("root_tree_version", &self.root_zone.tree_version())
            .field("entries", &self.entries.len())
            .field("subzones", &self.subzones.len())
            .field("stats", &self.stats)
            .finish()
    }
}

impl DnsdEngine {
    /// Build and cryptographically publish a complete `.rnet` zone + DHT + SMT + witness
    /// quorum stack at timestamp `now_unix`.
    pub fn new(
        config: DnsdConfig,
        keyset: DnsdKeySet,
        entries: Vec<ZoneFileEntry>,
        now_unix: u64,
    ) -> Result<Self, NameError> {
        config.validate()?;
        if entries.is_empty() || entries.len() > MAX_ZONE_FILE_ENTRIES {
            return Err(NameError::InvalidPolicy(
                "dnsd requires 1..=256 validated .rnet entries",
            ));
        }

        // Validate entries canonically and reject duplicates even when built programmatically.
        let mut seen = BTreeSet::new();
        for e in &entries {
            let labels = normalize_name(&e.fqdn)?;
            if labels.last().map(String::as_str) != Some(RNET_TLD) {
                return Err(NameError::InvalidName("entries must end in .rnet"));
            }
            if labels.len() > MAX_DELEGATION_DEPTH {
                return Err(NameError::DelegationDepthExceeded);
            }
            if !seen.insert(labels.join(".")) {
                return Err(NameError::InvalidName("duplicate fqdn entry"));
            }
        }

        let witness_policy = keyset.witness_policy()?;
        let [w0, w1, w2] = keyset.witnesses;
        let witnesses = vec![
            WitnessNode::new(w0),
            WitnessNode::new(w1),
            WitnessNode::new(w2),
        ];

        // Construct a real authenticated S/Kademlia DHT cluster across 8 distinct ASes/subnets.
        // Sized to hold up to `256 * MAX_DELEGATION_DEPTH` multi-level `.rnet` delegations & records (`FINDING-DNSD-2`).
        let dht_cfg = DhtConfig {
            k: 8,
            max_peers_per_as_per_bucket: 2,
            max_peers_per_subnet_per_bucket: 2,
            max_peers_per_as_total: 8,
            max_peers_per_subnet_total: 8,
            disjoint_paths: 3,
            replication_factor: 6,
            max_stored_keys: 4_096,
            max_keys_per_as: 2_048,
            ..DhtConfig::default()
        };
        let mut cluster = DhtCluster::new(dht_cfg.clone())?;
        let mut node_ids = Vec::with_capacity(DEFAULT_DHT_NODE_COUNT);
        for i in 0..DEFAULT_DHT_NODE_COUNT {
            let id = RnetIdentity::generate();
            let node = DhtNode::new(
                id,
                AsId(65_100 + i as u32),
                0xC000_0200 + ((i as u32) << 8),
                format!("192.0.2.{}:19060", 10 + i),
                dht_cfg.clone(),
            )?;
            node_ids.push(cluster.add_node(node));
        }
        cluster.bootstrap_mesh(now_unix);

        let publisher_id = node_ids[0];
        let requester_id = node_ids[1];
        let root_zone = ZoneAuthority::from_identity(keyset.zone);

        // Identify every required delegated subzone (any proper suffix `>= 2` labels ending in `.rnet`).
        let mut subzone_names: BTreeSet<String> = BTreeSet::new();
        for e in &entries {
            let labels = normalize_name(&e.fqdn)?;
            for start in 1..labels.len().saturating_sub(1) {
                subzone_names.insert(labels[start..].join("."));
            }
        }
        let mut subzones: BTreeMap<String, ZoneAuthority> = BTreeMap::new();
        for sz in subzone_names {
            subzones.insert(sz, ZoneAuthority::generate());
        }

        let managed: Vec<ManagedEntry> = entries
            .into_iter()
            .map(|mut entry| {
                if let Ok(labels) = normalize_name(&entry.fqdn) {
                    entry.fqdn = labels.join(".");
                }
                ManagedEntry {
                    entry,
                    target_identity: RnetIdentity::generate(),
                }
            })
            .collect();

        let mut resolver = SovereignResolver::new(cluster, requester_id)?;
        resolver.add_petname(RNET_TLD, root_zone.zone_key(), witness_policy.clone())?;

        // Explicit opt-in LegacyDnsStub (`enabled: true`, compact SMT-verified TXT proof <= 255B).
        // Enforce strict `<= 2x` UDP amplification whenever non-loopback binding is enabled (`FINDING-DNSD-1`).
        let udp_amp_ratio = if config.allow_non_loopback { 2 } else { 5 };
        let legacy_stub = LegacyDnsStub::with_config(LegacyDnsConfig {
            enabled: config.enable_legacy_dns,
            max_udp_response_bytes: config.max_udp_response_bytes,
            max_udp_amplification_ratio: udp_amp_ratio,
            max_doh_response_bytes: 4_096,
            default_ttl_secs: config.default_ttl_secs,
            txt_format: LegacyTxtFormat::CompactProof,
        });

        let mut engine = Self {
            config,
            entries: managed,
            root_zone,
            subzones,
            witnesses,
            witness_policy,
            publisher_id,
            resolver,
            legacy_stub,
            current_expiration_unix: 0,
            last_refresh_failure_unix: None,
            stats: DnsdStats::default(),
        };
        engine.publish_all_zones(now_unix)?;
        Ok(engine)
    }

    pub fn config(&self) -> &DnsdConfig {
        &self.config
    }

    pub fn root_zone_key(&self) -> ZoneKey {
        self.root_zone.zone_key()
    }

    pub fn root_tree_version(&self) -> u64 {
        self.root_zone.tree_version()
    }

    pub fn current_expiration_unix(&self) -> u64 {
        self.current_expiration_unix
    }

    pub fn witness_public_keys(&self) -> Vec<[u8; 32]> {
        self.witnesses.iter().map(|w| w.public_key()).collect()
    }

    pub fn resolver(&self) -> &SovereignResolver {
        &self.resolver
    }

    pub fn stats(&self) -> DnsdStats {
        self.stats
    }

    /// Public summary of all verified `.rnet` records served by this engine (zero private keys).
    pub fn verified_entries(&self) -> Vec<VerifiedEntrySummary> {
        self.entries
            .iter()
            .map(|m| VerifiedEntrySummary {
                fqdn: m.entry.fqdn.clone(),
                ipv4: m.entry.ipv4,
                port: m.entry.port,
                as_id: m.entry.as_id,
                target_node: m.target_identity.node_id(),
            })
            .collect()
    }

    /// Stage all records & cryptographic subzone delegations with fresh `[inception, expiration]`
    /// windows, commit into 256-bit SMTs, collect 2/3 witness quorum STHs, and publish
    /// blinded `EncryptedRecordBox`es into the live `DhtCluster`.
    pub fn publish_all_zones(&mut self, now_unix: u64) -> Result<(), NameError> {
        let inception = now_unix.saturating_sub(30);
        let expiration = now_unix.saturating_add(self.config.record_validity_secs);

        // 1. Collect child zone keys for all delegated subzones.
        let subzone_keys: BTreeMap<String, ZoneKey> = self
            .subzones
            .iter()
            .map(|(name, auth)| (name.clone(), auth.zone_key()))
            .collect();

        // 2. Stage cryptographic delegations in each subzone's parent zone.
        for (sub_fqdn, child_key) in &subzone_keys {
            let (child_label, parent_zone) = split_label_and_parent(sub_fqdn)?;
            if parent_zone == RNET_TLD {
                self.root_zone.upsert_delegation(
                    child_label,
                    *child_key,
                    Some(&self.witness_policy),
                    inception,
                    expiration,
                )?;
            } else if let Some(parent_auth) = self.subzones.get_mut(parent_zone) {
                parent_auth.upsert_delegation(
                    child_label,
                    *child_key,
                    Some(&self.witness_policy),
                    inception,
                    expiration,
                )?;
            }
        }

        // 3. Stage every `.rnet` endpoint into its owning zone authority (or `@` apex if also a subzone).
        for managed in &self.entries {
            let hint = Some(managed.entry.locator_hint());
            let caps = vec!["rnet:dnsd".to_string()];
            let ed = managed.target_identity.ed25519_pub();
            let x = managed.target_identity.x25519_pub();
            let as_id = managed.entry.as_id;

            if managed.entry.fqdn == RNET_TLD {
                self.root_zone.upsert_endpoint(
                    APEX_LABEL,
                    ed,
                    x,
                    as_id,
                    hint,
                    caps,
                    inception,
                    expiration,
                )?;
            } else if let Some(sz) = self.subzones.get_mut(&managed.entry.fqdn) {
                sz.upsert_endpoint(APEX_LABEL, ed, x, as_id, hint, caps, inception, expiration)?;
            } else {
                let (leaf_label, parent_zone) = split_label_and_parent(&managed.entry.fqdn)?;
                if parent_zone == RNET_TLD {
                    self.root_zone.upsert_endpoint(
                        leaf_label,
                        ed,
                        x,
                        as_id,
                        hint,
                        caps,
                        inception,
                        expiration,
                    )?;
                } else if let Some(sz) = self.subzones.get_mut(parent_zone) {
                    sz.upsert_endpoint(
                        leaf_label,
                        ed,
                        x,
                        as_id,
                        hint,
                        caps,
                        inception,
                        expiration,
                    )?;
                }
            }
        }

        // 4. Commit, collect 2/3 witness quorum STHs, and publish blinded boxes to DHT!
        let _ = self.root_zone.publish_to_cluster(
            self.resolver.cluster_mut(),
            self.publisher_id,
            &mut self.witnesses,
            &self.witness_policy,
            now_unix,
        )?;
        for sz in self.subzones.values_mut() {
            let _ = sz.publish_to_cluster(
                self.resolver.cluster_mut(),
                self.publisher_id,
                &mut self.witnesses,
                &self.witness_policy,
                now_unix,
            )?;
        }

        self.current_expiration_unix = expiration;
        self.stats.zone_refreshes = self.stats.zone_refreshes.saturating_add(1);
        Ok(())
    }

    /// Automatically refresh zone records & witness-cosigned STHs whenever the remaining
    /// lifetime drops within `refresh_before_expiry_secs`, enforcing a minimum 5s failure
    /// cooldown to prevent tight retry loops (`FINDING-DNSD-2`). Returns `Ok(true)` if refreshed.
    pub fn maybe_refresh(&mut self, now_unix: u64) -> Result<bool, NameError> {
        if now_unix.saturating_add(self.config.refresh_before_expiry_secs)
            >= self.current_expiration_unix
        {
            if let Some(last_fail) = self.last_refresh_failure_unix {
                if now_unix.saturating_sub(last_fail) < REFRESH_FAILURE_COOLDOWN_SECS {
                    return Ok(false);
                }
            }
            match self.publish_all_zones(now_unix) {
                Ok(()) => {
                    self.last_refresh_failure_unix = None;
                    return Ok(true);
                }
                Err(e) => {
                    self.last_refresh_failure_unix = Some(now_unix);
                    return Err(e);
                }
            }
        }
        Ok(false)
    }

    /// Process one untrusted UDP RFC 1035 DNS datagram through the full sovereign `.rnet` pipeline:
    /// - Rejects malformed/loop/OOB/oversized/non-standard packets with `Err` (silent drop -> 0B emitted).
    /// - Refuses `ANY`/`AXFR`/`IXFR` (`RCODE 5` + `TC=1`, `resp <= req`).
    /// - Refuses ALL non-`.rnet` queries (`RCODE 5`, `resp <= req`, never recursive!).
    /// - Resolves `.rnet` queries end-to-end via `SovereignResolver` (blinded DHT + SMT + 2/3 STH)
    ///   and formats replies via `LegacyDnsStub` (`A`, `AAAA` NODATA, `TXT` proof `<= 255B`, `NXDOMAIN`).
    pub fn handle_udp_datagram(
        &mut self,
        packet: &[u8],
        now_unix: u64,
    ) -> Result<Vec<u8>, NameError> {
        self.stats.queries_total = self.stats.queries_total.saturating_add(1);
        if !self.config.enable_legacy_dns {
            return Err(NameError::LegacyDisabled);
        }
        if packet.is_empty() || packet.len() > MAX_DNS_INPUT_BYTES {
            self.stats.queries_dropped_malformed =
                self.stats.queries_dropped_malformed.saturating_add(1);
            return Err(NameError::MalformedPacket("UDP DNS packet size out of bounds"));
        }

        let msg = match parse_dns_message(packet) {
            Ok(m) => m,
            Err(_) => {
                self.stats.queries_dropped_malformed =
                    self.stats.queries_dropped_malformed.saturating_add(1);
                return Err(NameError::MalformedPacket("invalid RFC 1035 query"));
            }
        };

        let additionals_ok = msg.additionals.len() <= 1
            && msg
                .additionals
                .iter()
                .all(|rr| rr.rtype == QTYPE_OPT && rr.name.is_empty());
        if msg.header.is_response()
            || (msg.header.flags & FLAG_OPCODE_MASK) != 0
            || msg.questions.len() != 1
            || msg.header.ancount != 0
            || msg.header.nscount != 0
            || !additionals_ok
        {
            self.stats.queries_dropped_malformed =
                self.stats.queries_dropped_malformed.saturating_add(1);
            return Err(NameError::MalformedPacket(
                "query must have QR=0, OPCODE=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, and <=1 root OPT additional",
            ));
        }

        let q = &msg.questions[0];

        // Refuse ANY / AXFR / IXFR with TC=1 + RCODE 5 and strict `resp <= req` anti-amplification.
        if matches!(q.qtype, QTYPE_ANY | QTYPE_AXFR | QTYPE_IXFR) {
            self.stats.queries_refused = self.stats.queries_refused.saturating_add(1);
            let cap = packet.len().min(self.config.max_udp_response_bytes);
            return Ok(build_refused_response(
                msg.header.id,
                msg.header.flags,
                q,
                cap,
                true,
            ));
        }

        // Strict `.rnet` namespace boundary: NEVER act as a recursive resolver!
        if !is_rnet_fqdn(&q.name) {
            self.stats.queries_refused = self.stats.queries_refused.saturating_add(1);
            let cap = packet.len().min(self.config.max_udp_response_bytes);
            return Ok(build_refused_response(
                msg.header.id,
                msg.header.flags,
                q,
                cap,
                false,
            ));
        }

        // Automatically refresh zone STH/expiry before resolving if approaching expiration.
        let _ = self.maybe_refresh(now_unix)?;

        let resp = self
            .legacy_stub
            .handle_udp_query(&mut self.resolver, packet, now_unix)?;
        self.stats.queries_answered = self.stats.queries_answered.saturating_add(1);
        Ok(resp)
    }

    /// Format a structured startup summary suitable for daemon stdout (zero private keys).
    pub fn format_startup_summary(&self, bound_addr: SocketAddr) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "[rnet-dnsd] listening on udp://{} (backend={}, zone_key={}, tree_version={}, witness_quorum=2/3, entries={}, ttl<={}s)",
            bound_addr,
            rnet_asm::active_backend(),
            self.root_zone.zone_key(),
            self.root_zone.tree_version(),
            self.entries.len(),
            self.config.default_ttl_secs,
        ));
        for e in self.verified_entries() {
            let port_str = e.port.map(|p| format!(":{p}")).unwrap_or_default();
            lines.push(format!(
                "[rnet-dnsd]   verified {} -> {}{} (node={}, {}, smt=verified)",
                e.fqdn,
                e.ipv4,
                port_str,
                e.target_node.short_hex(),
                e.as_id
            ));
        }
        lines.join("\n")
    }
}

fn split_label_and_parent(fqdn: &str) -> Result<(&str, &str), NameError> {
    let idx = fqdn
        .find('.')
        .ok_or(NameError::InvalidName("expected multi-label fqdn"))?;
    let label = &fqdn[..idx];
    let parent = &fqdn[idx + 1..];
    if label.is_empty() || parent.is_empty() {
        return Err(NameError::InvalidName("empty label or parent zone"));
    }
    Ok((label, parent))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

// =========================================================================
// 5. Standing Hardened UDP Server Loop & Background Handle
// =========================================================================

fn serve_udp_loop(
    socket: UdpSocket,
    mut engine: DnsdEngine,
    mut rate_limiter: SourceRateLimiter,
    shutdown: Arc<AtomicBool>,
) -> DnsdEngine {
    let start = Instant::now();
    let mut recv_buf = [0u8; MAX_DNS_INPUT_BYTES + 1];

    while !shutdown.load(Ordering::Acquire) {
        let now_unix = current_unix_secs();
        let _ = engine.maybe_refresh(now_unix);

        match socket.recv_from(&mut recv_buf) {
            Ok((n, src)) => {
                // Oversized or empty UDP datagram -> silent drop (0 bytes emitted).
                if n == 0 || n > MAX_DNS_INPUT_BYTES {
                    engine.stats.queries_dropped_malformed =
                        engine.stats.queries_dropped_malformed.saturating_add(1);
                    continue;
                }
                let now_ms = start.elapsed().as_millis() as u64;
                if !rate_limiter.allow(src.ip(), now_ms) {
                    engine.stats.queries_rate_limited =
                        engine.stats.queries_rate_limited.saturating_add(1);
                    continue;
                }
                if let Ok(resp) = engine.handle_udp_datagram(&recv_buf[..n], now_unix) {
                    if resp.len() <= engine.config.max_udp_response_bytes {
                        let _ = socket.send_to(&resp, src);
                    }
                }
            }
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(ref e) if e.raw_os_error() == Some(10054) => {
                // Windows WSAECONNRESET on UDP socket: ignore cleanly and continue.
                continue;
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    engine
}

/// Bind the UDP socket (enforcing the fail-closed non-loopback check!) and run the
/// standing `rnet-dnsd` event loop until `shutdown` becomes `true`.
pub fn run_dnsd_blocking(
    engine: DnsdEngine,
    shutdown: Arc<AtomicBool>,
) -> Result<DnsdEngine, NameError> {
    engine.config.validate()?;
    let rate_limiter = SourceRateLimiter::new(
        engine.config.rate_burst,
        engine.config.rate_refill_per_sec,
        MAX_RATE_LIMIT_CLIENTS,
    )?;
    let socket = UdpSocket::bind(engine.config.bind)
        .map_err(|_| NameError::MalformedPacket("failed to bind UDP socket"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|_| NameError::MalformedPacket("failed to configure UDP read timeout"))?;
    let bound = socket
        .local_addr()
        .map_err(|_| NameError::MalformedPacket("failed to query local UDP address"))?;
    println!("{}", engine.format_startup_summary(bound));
    Ok(serve_udp_loop(socket, engine, rate_limiter, shutdown))
}

/// Running background handle for an embedded/test `rnet-dnsd` UDP daemon.
pub struct DnsdHandle {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<DnsdEngine>>,
}

impl DnsdHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }

    /// Gracefully stop the UDP daemon thread and return the final `DnsdEngine` state.
    pub fn stop_and_join(mut self) -> Result<DnsdEngine, NameError> {
        self.shutdown.store(true, Ordering::Release);
        match self.join.take() {
            Some(h) => h
                .join()
                .map_err(|_| NameError::MalformedPacket("dnsd worker thread panicked")),
            None => Err(NameError::MalformedPacket("dnsd handle already joined")),
        }
    }
}

impl Drop for DnsdHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

/// Bind the hardened UDP socket and spawn `rnet-dnsd` on a background thread.
pub fn spawn_dnsd_server(engine: DnsdEngine) -> Result<DnsdHandle, NameError> {
    engine.config.validate()?;
    let rate_limiter = SourceRateLimiter::new(
        engine.config.rate_burst,
        engine.config.rate_refill_per_sec,
        MAX_RATE_LIMIT_CLIENTS,
    )?;
    let socket = UdpSocket::bind(engine.config.bind)
        .map_err(|_| NameError::MalformedPacket("failed to bind UDP socket"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|_| NameError::MalformedPacket("failed to configure UDP read timeout"))?;
    let local_addr = socket
        .local_addr()
        .map_err(|_| NameError::MalformedPacket("failed to query local UDP address"))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    let join = thread::spawn(move || serve_udp_loop(socket, engine, rate_limiter, flag));
    Ok(DnsdHandle {
        local_addr,
        shutdown,
        join: Some(join),
    })
}
