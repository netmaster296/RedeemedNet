//! Standing 7-layer RedeemedNet static-site origin & gateway runtime:
//! - Layer 5.5 (`rnet-name`): blinded DHT + 256-bit SMT + 2/3 witness-quorum STH
//!   resolution of every configured site domain with zero plaintext leakage.
//! - Layer 2 (`rnet-l2`): mutually authenticated Quad-DH + stateless cookies +
//!   `ForwardSecretRatchet` over allowlisted `HolepunchUdpCarrier`.
//! - Layer 3 (`rnet-l3`): chained Ed25519 `PathBeacon`s + `wc_mac_m127` Hop Fields
//!   + geofenced `PathPolicy` + continuous signed L3 health probes.
//! - Layer 4/5 (`newnet`): Wire v2 BBRv1 + `NEWNET-CERT1` with automatic epoch
//!   rotation and clean restart auto-recovery.
//! - Layer 7 (`rnet-app`): strictly attenuated `MethodMask::READ_ONLY` (`GET | HEAD`)
//!   `CapabilityToken`s bound to `(gateway, origin, session_binding_hash)` +
//!   4 KiB incremental BLAKE3 Merkle chunk verification before a single HTTP byte
//!   is written to any client.
//! - Hardened HTTP/1.1 ingress (`http_ingress`) with bounded concurrency
//!   (`MAX_CONNS = 64`), 5s Slowloris read/write timeouts, strict `Host` allowlist,
//!   and uniform non-oracle errors.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::RngCore;
use rnet_app::{
    validate_method, validate_resource_path, AppFrame, AppFramePayload, AppRequestFrame,
    AppResponseFrame, CapabilityAuthority, CapabilityContext, CapabilityToken, Caveat,
    IncrementalMerkleVerifier, MerkleChunkProof, MerkleManifest, MethodMask, RootGrantSpec,
    FLAG_END_STREAM, FLAG_HAS_MERKLE, MAX_CAPABILITY_LEN, MAX_OBJECT_LEN,
};
use rnet_core::crypto::SecretBytes;
use rnet_core::identity::{verify_newnet_cert, verify_sig, RnetIdentity};
use rnet_core::traits::{
    LinkLayer, NameResolver, PathNetworkLayer, PathPolicy, ResolvedRecord, SessionTransport,
    UnderlayCarrier, UnderlayPacket,
};
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag, NodeId};
use rnet_core::wire::{WireReader, WireWriter};
use rnet_l2::{L2Config, L2Node};
use rnet_l3::{AsAuthority, AsTrustAnchor, AsTrustStore, CrossHostAsNode};
use rnet_name::{
    normalize_name, DhtCluster, DhtConfig, DhtNode, SovereignResolver, WitnessNode, WitnessPolicy,
    ZoneAuthority, APEX_LABEL, MAX_DELEGATION_DEPTH,
};

use crate::holepunch::{is_safe_test_port, HolepunchConfig, HolepunchUdpCarrier};
use crate::http_ingress::{
    error_response, if_none_match_matches, read_http_request, write_http_response,
    HttpIngressConfig, HttpIngressError, HttpMethod, HttpResponse, ParsedHttpRequest,
    MAX_REQ_HEADER_BYTES,
};
use crate::newnet_adapter::NewnetSessionAdapter;
use crate::pipeline::{
    current_unix_secs, derive_ephemeral_channel_keys, derive_session_binding_hash,
    load_ephemeral_secret_file, StackError, ZeroizingBytes,
};
use crate::site_fs::{
    etag_for, SiteCatalogConfig, StaticSiteCatalog, DEFAULT_MAX_FILE_BYTES,
};

/// Maximum permitted concurrent HTTP/1.1 ingress connections on `rnet-site-gateway`.
pub const MAX_GATEWAY_CONNS: usize = 64;
/// Maximum aggregate in-flight verified-asset RAM across all concurrent gateway fetches (32 MiB).
pub const MAX_GATEWAY_INFLIGHT_BYTES: usize = 32 * 1024 * 1024;
/// Default socket read/write timeout on HTTP/1.1 ingress connections (Slowloris defense).
pub const DEFAULT_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum end-to-end wait for an origin asset fetch over the 7-layer tunnel.
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Default CSP emitted on verified static-site responses unless overridden by CLI.
pub const DEFAULT_SITE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
/// Default `Permissions-Policy` emitted on verified static-site responses unless overridden by CLI.
pub const DEFAULT_SITE_PERMISSIONS_POLICY: &str =
    "camera=(), microphone=(), geolocation=(), interest-cohort=()";
/// Default `Referrer-Policy` emitted on verified static-site responses unless overridden by CLI.
pub const DEFAULT_SITE_REFERRER_POLICY: &str = "no-referrer";

const MAGIC_SITE_CTRL: [u8; 4] = *b"RNS1";
const SITE_CTRL_VERSION: u8 = 1;
const CTRL_KIND_ANNOUNCE: u8 = 1;
const CTRL_KIND_CHALLENGE: u8 = 2;
const DOMAIN_SITE_CTRL: &[u8] = b"rnet-v1:site-ctrl-v1";
const DOMAIN_SITE_SALT: &[u8] = b"rnet-v1:site-session-salt";
pub(crate) const MAGIC_CAP_PUSH: [u8; 4] = *b"CAP1";
pub(crate) const MAGIC_L3_PING: &[u8; 12] = b"RNET-L3-PING";
pub(crate) const MAGIC_L3_PONG: &[u8; 12] = b"RNET-L3-PONG";

pub(crate) const STREAM_CAP_CTRL: u64 = 0;
pub(crate) const MAX_SITE_DOMAINS: usize = 16;
pub(crate) const MAX_ORIGIN_OUTBOUND_FRAMES: usize = 4096;
pub(crate) const ORIGIN_OUTBOUND_ERR_HEADROOM: usize = 64;

pub(crate) const CERT_TTL_SECS: u64 = 24 * 3600;
pub(crate) const CERT_ROTATE_INTERVAL_SECS: u64 = 12 * 3600;
pub(crate) const BEACON_TTL_SECS: u64 = 3600;
pub(crate) const BEACON_REFRESH_INTERVAL: Duration = Duration::from_secs(600);
pub(crate) const CAP_TTL_SECS: u64 = 3600;
pub(crate) const CAP_REFRESH_INTERVAL: Duration = Duration::from_secs(1800);
pub(crate) const NAME_TTL_SECS: u64 = 3600;
pub(crate) const NAME_REFRESH_INTERVAL: Duration = Duration::from_secs(1800);
pub(crate) const L3_PROBE_INTERVAL: Duration = Duration::from_secs(5);
pub(crate) const L3_HEALTH_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const HANDSHAKE_ANNOUNCE_INTERVAL: Duration = Duration::from_millis(120);
pub(crate) const CHALLENGE_COOLDOWN: Duration = Duration::from_millis(250);
pub(crate) const CHALLENGE_TTL: Duration = Duration::from_secs(10);
pub(crate) const SESSION_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const MAX_SAME_EPOCH_CTRL_REPLIES: u8 = 12;

const ANNOUNCE_FRESH_PAST_SECS: u64 = 300;
const ANNOUNCE_FRESH_FUTURE_SECS: u64 = 30;
const MAX_CTRL_PACKET_LEN: usize = 1024;
const MAX_CTRL_INBOX: usize = 16;
const MAX_RETIRED_EPOCHS: usize = 64;
const MAX_SITE_PEER_PIN_BYTES: usize = 4096;
const MAX_SITE_PEER_PIN_LINES: usize = 16;

/// Parse a jurisdiction name or numeric ISO-3166 code (e.g. `"US"`, `"CH"`, `"840"`).
pub fn parse_jurisdiction(s: &str) -> Result<JurisdictionTag, StackError> {
    match s.trim().to_ascii_uppercase().as_str() {
        "US" => Ok(JurisdictionTag::US),
        "GB" => Ok(JurisdictionTag::GB),
        "CH" => Ok(JurisdictionTag::CH),
        "DE" => Ok(JurisdictionTag::DE),
        "JP" => Ok(JurisdictionTag::JP),
        "EU" | "EU_BLOC" => Ok(JurisdictionTag::EU_BLOC),
        other => {
            let code: u16 = other
                .parse()
                .map_err(|_| StackError::Bootstrap(format!("invalid jurisdiction: {s}")))?;
            if code == 0 {
                return Err(StackError::Bootstrap(
                    "jurisdiction 0 (UNSPECIFIED) is forbidden".into(),
                ));
            }
            Ok(JurisdictionTag(code))
        }
    }
}

/// Public-only persistent peer identity pin exchanged once between origin and gateway.
/// Contains ZERO private key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SitePeerPin {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub as_id: AsId,
    pub jurisdiction: JurisdictionTag,
}

impl SitePeerPin {
    pub fn from_identity(
        identity: &RnetIdentity,
        as_id: AsId,
        jurisdiction: JurisdictionTag,
    ) -> Self {
        Self {
            ed25519_pub: identity.ed25519_pub(),
            x25519_pub: identity.x25519_pub(),
            as_id,
            jurisdiction,
        }
    }

    #[inline]
    pub fn node_id(&self) -> NodeId {
        NodeId::from_ed25519_pub(&self.ed25519_pub)
    }

    pub fn encode_text(&self) -> String {
        format!(
            "rnet-site-pub-v1\ned={}\nx={}\nas={}\njur={}\n",
            hex::encode(self.ed25519_pub),
            hex::encode(self.x25519_pub),
            self.as_id.0,
            self.jurisdiction.0,
        )
    }

    pub fn write_to_file(&self, path: &Path) -> Result<(), StackError> {
        std::fs::write(path, self.encode_text())
            .map_err(|e| StackError::Bootstrap(format!("write site peer pin: {e}")))
    }

    pub fn read_from_file(path: &Path) -> Result<Self, StackError> {
        let file = std::fs::File::open(path)
            .map_err(|e| StackError::Bootstrap(format!("open site peer pin: {e}")))?;
        let md = file
            .metadata()
            .map_err(|e| StackError::Bootstrap(format!("stat site peer pin: {e}")))?;
        if !md.is_file() {
            return Err(StackError::Bootstrap(
                "site peer pin is not a regular file".into(),
            ));
        }
        let mut buf = Vec::with_capacity(256);
        file.take((MAX_SITE_PEER_PIN_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| StackError::Bootstrap(format!("read site peer pin: {e}")))?;
        if buf.len() > MAX_SITE_PEER_PIN_BYTES {
            return Err(StackError::Bootstrap(
                "site peer pin exceeds 4096B cap".into(),
            ));
        }
        let text = core::str::from_utf8(&buf)
            .map_err(|_| StackError::Bootstrap("site peer pin invalid utf8".into()))?;
        Self::decode_text(text)
    }

    pub fn decode_text(text: &str) -> Result<Self, StackError> {
        if text.len() > MAX_SITE_PEER_PIN_BYTES {
            return Err(StackError::Bootstrap(
                "site peer pin exceeds 4096B cap".into(),
            ));
        }
        let mut lines = text.lines();
        if lines.next() != Some("rnet-site-pub-v1") {
            return Err(StackError::Bootstrap("bad site peer pin header".into()));
        }
        let mut kv = HashMap::new();
        let mut count = 1usize;
        for line in lines {
            count += 1;
            if count > MAX_SITE_PEER_PIN_LINES {
                return Err(StackError::Bootstrap("too many site peer pin lines".into()));
            }
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(StackError::Bootstrap("malformed site peer pin line".into()));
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
        let as_num: u32 = kv
            .get("as")
            .ok_or_else(|| StackError::Bootstrap("missing as".into()))?
            .parse()
            .map_err(|_| StackError::Bootstrap("bad as".into()))?;
        if as_num == 0 {
            return Err(StackError::Bootstrap("AS 0 is reserved".into()));
        }
        let jur_num: u16 = kv
            .get("jur")
            .ok_or_else(|| StackError::Bootstrap("missing jur".into()))?
            .parse()
            .map_err(|_| StackError::Bootstrap("bad jur".into()))?;
        if jur_num == 0 {
            return Err(StackError::Bootstrap("jurisdiction 0 is reserved".into()));
        }
        Ok(Self {
            ed25519_pub,
            x25519_pub,
            as_id: AsId(as_num),
            jurisdiction: JurisdictionTag(jur_num),
        })
    }
}

/// Generate a fresh `OsRng` `RnetIdentity`, save it strictly with `0600` (Unix)
/// or owner-only `icacls` (Windows), and write its public-only `SitePeerPin`.
pub fn generate_site_identity_keypair(
    key_path: &Path,
    pub_path: &Path,
    label: &str,
    as_id: AsId,
    jurisdiction: JurisdictionTag,
) -> Result<SitePeerPin, StackError> {
    if as_id == AsId::UNSPECIFIED {
        return Err(StackError::Bootstrap("AS 0 is reserved".into()));
    }
    if jurisdiction == JurisdictionTag::UNSPECIFIED {
        return Err(StackError::Bootstrap("jurisdiction 0 is reserved".into()));
    }
    let id = RnetIdentity::generate();
    id.save_keyfile_new(key_path, label)
        .map_err(|e| StackError::IdentityFile(e.to_string()))?;
    let pin = SitePeerPin::from_identity(&id, as_id, jurisdiction);
    pin.write_to_file(pub_path)?;
    Ok(pin)
}

// =========================================================================
// 1. Layer 5.5 Sovereign Naming Registry (`rnet-name`) for Arbitrary Site Domains
// =========================================================================

struct DomainZoneEntry {
    canonical_domain: String,
    resolver: SovereignResolver,
    publish_frames: Vec<Vec<u8>>,
    expires_unix: u64,
}

/// Self-certifying Layer 5.5 (`rnet-name`) naming registry publishing and
/// resolving EVERY configured site domain through blinded S/Kademlia DHT +
/// 256-bit SMT + 2/3 witness-quorum STH with zero ICANN/WebPKI dependencies
/// and zero plaintext leakage in DHT storage or wire transcripts.
pub struct SiteSovereignRegistry {
    entries: BTreeMap<String, DomainZoneEntry>,
}

impl SiteSovereignRegistry {
    /// Publish every configured domain in `domains` pointing to the pinned
    /// origin identity `(target_ed25519_pub, target_x25519_pub, target_as, locator_hint)`
    /// and verify blinded storage/wire privacy immediately.
    pub fn build(
        domains: &[String],
        target_ed25519_pub: [u8; 32],
        target_x25519_pub: [u8; 32],
        target_as: AsId,
        locator_hint: &str,
        now_unix: u64,
    ) -> Result<Self, StackError> {
        if domains.is_empty() || domains.len() > MAX_SITE_DOMAINS {
            return Err(StackError::Naming(
                "site_domains must contain 1..=16 entries".into(),
            ));
        }

        let mut entries = BTreeMap::new();
        for raw_domain in domains {
            let labels = normalize_name(raw_domain)
                .map_err(|e| StackError::Naming(format!("invalid site domain '{raw_domain}': {e}")))?;
            if labels.len() > MAX_DELEGATION_DEPTH + 2 {
                return Err(StackError::Naming("site domain exceeds delegation depth".into()));
            }
            let canonical_domain = labels.join(".");
            if entries.contains_key(&canonical_domain) {
                continue;
            }
            let entry = build_single_domain_zone(
                &labels,
                &canonical_domain,
                target_ed25519_pub,
                target_x25519_pub,
                target_as,
                locator_hint,
                now_unix,
            )?;
            entries.insert(canonical_domain, entry);
        }

        let mut reg = Self { entries };
        // Immediately verify every domain resolves & passes blinded privacy check!
        let expected_node = NodeId::from_ed25519_pub(&target_ed25519_pub);
        reg.verify_all_domains(
            expected_node,
            &target_ed25519_pub,
            &target_x25519_pub,
            target_as,
            now_unix,
        )?;
        Ok(reg)
    }

    /// Resolve a specific site domain via blinded DHT + 256-bit SMT + 2/3 witness STH.
    pub fn resolve_domain(
        &mut self,
        domain: &str,
        now_unix: u64,
    ) -> Result<ResolvedRecord, StackError> {
        let key = domain.trim().to_ascii_lowercase();
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or_else(|| StackError::Naming(format!("domain not registered: {key}")))?;
        entry
            .resolver
            .resolve(&entry.canonical_domain, now_unix)
            .map_err(|e| StackError::Naming(e.to_string()))
    }

    /// Resolve and cryptographically verify EVERY registered site domain matches
    /// the pinned origin identity AND leaks zero plaintext in DHT storage or wire frames.
    pub fn verify_all_domains(
        &mut self,
        expected_node: NodeId,
        expected_ed: &[u8; 32],
        expected_x: &[u8; 32],
        expected_as: AsId,
        now_unix: u64,
    ) -> Result<usize, StackError> {
        let mut verified = 0usize;
        for entry in self.entries.values_mut() {
            let rec = entry
                .resolver
                .resolve(&entry.canonical_domain, now_unix)
                .map_err(|e| StackError::Naming(e.to_string()))?;
            if !rec.target_node.ct_eq(&expected_node)
                || !rnet_asm::ct_eq_32(&rec.ed25519_pub, expected_ed)
                || !rnet_asm::ct_eq_32(&rec.x25519_pub, expected_x)
                || rec.target_as != expected_as
            {
                return Err(StackError::Naming(
                    "rnet-name resolved record did not match pinned origin key".into(),
                ));
            }
            // Verify zero plaintext leakage of node_id, ed25519_pub, or endpoint label
            let storage = entry.resolver.cluster().dump_all_blinded_storage_bytes();
            if storage.is_empty() {
                return Err(StackError::Naming("blinded DHT storage empty".into()));
            }
            let mut wire = Vec::new();
            for f in &entry.publish_frames {
                wire.extend_from_slice(f);
            }
            for f in entry.resolver.last_wire_transcript() {
                wire.extend_from_slice(f);
            }
            for needle in [
                expected_node.as_bytes().as_slice(),
                expected_ed.as_slice(),
                expected_x.as_slice(),
            ] {
                if storage.windows(needle.len()).any(|w| w == needle)
                    || wire.windows(needle.len()).any(|w| w == needle)
                {
                    return Err(StackError::Naming(
                        "plaintext key leaked into blinded DHT storage or wire".into(),
                    ));
                }
            }
            verified += 1;
        }
        Ok(verified)
    }

    pub fn needs_refresh(&self, now_unix: u64) -> bool {
        self.entries
            .values()
            .any(|e| now_unix.saturating_add(NAME_REFRESH_INTERVAL.as_secs()) >= e.expires_unix)
    }

    pub fn domain_count(&self) -> usize {
        self.entries.len()
    }
}

fn build_single_domain_zone(
    labels: &[String],
    canonical_domain: &str,
    target_ed25519_pub: [u8; 32],
    target_x25519_pub: [u8; 32],
    target_as: AsId,
    locator_hint: &str,
    now_unix: u64,
) -> Result<DomainZoneEntry, StackError> {
    let cfg = DhtConfig::default();
    let mut cluster =
        DhtCluster::new(cfg.clone()).map_err(|e| StackError::Naming(e.to_string()))?;
    let mut node_ids = Vec::with_capacity(8);
    for i in 0..8u32 {
        let dht_id = RnetIdentity::generate();
        let node = DhtNode::new(
            dht_id,
            AsId(65_200 + i),
            0x0A20_0000 + (i << 8),
            format!("198.51.100.{}:19055", 10 + i),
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
    let witness_policy =
        WitnessPolicy::new(witness_keys, 2).map_err(|e| StackError::Naming(e.to_string()))?;

    let inception = now_unix.saturating_sub(60);
    let expiration = now_unix.saturating_add(NAME_TTL_SECS);
    let mut publish_frames = Vec::new();
    let caps = vec![
        "rnet:l2".into(),
        "rnet:l3".into(),
        "newnet:bbrv1".into(),
        "rnet:site".into(),
    ];

    // Build bottom-up zone chain matching `SovereignResolver::resolve` walk:
    // - 1 label `[a]`: petname `a` -> zone with apex `@` endpoint
    // - 2 labels `[leaf, tld]`: petname `tld` -> zone with endpoint `leaf`
    // - N labels `[leaf, mid..., tld]`: petname `tld` -> delegation `mid` ... -> endpoint `leaf`
    let (anchor_label, root_zone_key) = if labels.len() == 1 {
        let mut root_zone = ZoneAuthority::generate();
        root_zone
            .upsert_endpoint(
                APEX_LABEL,
                target_ed25519_pub,
                target_x25519_pub,
                target_as,
                Some(locator_hint.to_string()),
                caps,
                inception,
                expiration,
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
        let (_, frames) = root_zone
            .publish_to_cluster(
                &mut cluster,
                node_ids[0],
                &mut witnesses,
                &witness_policy,
                now_unix,
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
        publish_frames.extend(frames);
        (labels[0].as_str(), root_zone.zone_key())
    } else {
        // Leaf zone owns labels[0]; each parent zone up to labels[len-1] delegates to child.
        let mut leaf_zone = ZoneAuthority::generate();
        leaf_zone
            .upsert_endpoint(
                &labels[0],
                target_ed25519_pub,
                target_x25519_pub,
                target_as,
                Some(locator_hint.to_string()),
                caps,
                inception,
                expiration,
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
        let (_, frames) = leaf_zone
            .publish_to_cluster(
                &mut cluster,
                node_ids[0],
                &mut witnesses,
                &witness_policy,
                now_unix,
            )
            .map_err(|e| StackError::Naming(e.to_string()))?;
        publish_frames.extend(frames);

        let mut child_zone_key = leaf_zone.zone_key();
        // Intermediate labels labels[1 .. labels.len()-1] each get delegated by their parent
        for (step, del_label) in labels[1..labels.len() - 1].iter().enumerate() {
            let mut parent_zone = ZoneAuthority::generate();
            parent_zone
                .upsert_delegation(
                    del_label,
                    child_zone_key,
                    Some(&witness_policy),
                    inception,
                    expiration,
                )
                .map_err(|e| StackError::Naming(e.to_string()))?;
            let (_, p_frames) = parent_zone
                .publish_to_cluster(
                    &mut cluster,
                    node_ids[(step + 1) % node_ids.len()],
                    &mut witnesses,
                    &witness_policy,
                    now_unix,
                )
                .map_err(|e| StackError::Naming(e.to_string()))?;
            publish_frames.extend(p_frames);
            child_zone_key = parent_zone.zone_key();
        }
        (labels[labels.len() - 1].as_str(), child_zone_key)
    };

    let mut resolver = SovereignResolver::new(cluster, node_ids[2])
        .map_err(|e| StackError::Naming(e.to_string()))?;
    resolver
        .add_petname(anchor_label, root_zone_key, witness_policy)
        .map_err(|e| StackError::Naming(e.to_string()))?;

    Ok(DomainZoneEntry {
        canonical_domain: canonical_domain.to_string(),
        resolver,
        publish_frames,
        expires_unix: expiration,
    })
}

// =========================================================================
// 2. Authenticated `RNS1` Control Protocol & `SiteUnderlayHandle`
// =========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SiteAnnounce {
    pub(crate) boot_epoch: u64,
    pub(crate) ack_peer_epoch: u64,
    pub(crate) confirm_challenge: [u8; 16],
    pub(crate) as_id: AsId,
    pub(crate) jurisdiction: JurisdictionTag,
    pub(crate) as_ed25519_pub: [u8; 32],
    pub(crate) issued_unix: u64,
    pub(crate) expires_unix: u64,
    pub(crate) newnet_cert: Vec<u8>,
    pub(crate) salt_share: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SiteChallenge {
    pub(crate) challenger_epoch: u64,
    pub(crate) target_peer_epoch: u64,
    pub(crate) challenge: [u8; 16],
    pub(crate) issued_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SiteCtrlMsg {
    Announce(SiteAnnounce),
    Challenge(SiteChallenge),
}

pub(crate) fn encode_signed_announce(
    local_id: &RnetIdentity,
    peer_node: NodeId,
    ann: &SiteAnnounce,
) -> Result<Vec<u8>, StackError> {
    let mut w = WireWriter::with_max_len(MAX_CTRL_PACKET_LEN);
    w.write_magic(MAGIC_SITE_CTRL)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u8(SITE_CTRL_VERSION)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u8(CTRL_KIND_ANNOUNCE)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(ann.boot_epoch)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(ann.ack_peer_epoch)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_bytes(&ann.confirm_challenge)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u32(ann.as_id.0)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u16(ann.jurisdiction.0)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_bytes(&ann.as_ed25519_pub)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(ann.issued_unix)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(ann.expires_unix)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_len_prefixed_u16(&ann.newnet_cert)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_bytes(&ann.salt_share)
        .map_err(|e| StackError::Wire(e.to_string()))?;

    let mut signable = w.as_slice().to_vec();
    signable.extend_from_slice(local_id.node_id().as_bytes());
    signable.extend_from_slice(peer_node.as_bytes());
    let sig = local_id
        .sign(DOMAIN_SITE_CTRL, &signable)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_bytes(&sig)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    Ok(w.into_vec())
}

pub(crate) fn encode_signed_challenge(
    local_id: &RnetIdentity,
    peer_node: NodeId,
    ch: &SiteChallenge,
) -> Result<Vec<u8>, StackError> {
    let mut w = WireWriter::with_max_len(256);
    w.write_magic(MAGIC_SITE_CTRL)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u8(SITE_CTRL_VERSION)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u8(CTRL_KIND_CHALLENGE)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(ch.challenger_epoch)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(ch.target_peer_epoch)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_bytes(&ch.challenge)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(ch.issued_unix)
        .map_err(|e| StackError::Wire(e.to_string()))?;

    let mut signable = w.as_slice().to_vec();
    signable.extend_from_slice(local_id.node_id().as_bytes());
    signable.extend_from_slice(peer_node.as_bytes());
    let sig = local_id
        .sign(DOMAIN_SITE_CTRL, &signable)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_bytes(&sig)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    Ok(w.into_vec())
}

fn decode_and_verify_ctrl(
    bytes: &[u8],
    peer_pin: &SitePeerPin,
    local_node: NodeId,
    allowed_jurisdictions: &[JurisdictionTag],
    now_unix: u64,
) -> Option<SiteCtrlMsg> {
    if bytes.len() < 6 + 64 || bytes.len() > MAX_CTRL_PACKET_LEN {
        return None;
    }
    if bytes[0..4] != MAGIC_SITE_CTRL || bytes[4] != SITE_CTRL_VERSION {
        return None;
    }
    let body_len = bytes.len() - 64;
    let body = &bytes[..body_len];
    let sig: [u8; 64] = bytes[body_len..].try_into().ok()?;

    // Directional binding: sender = pinned peer, receiver = local_node
    let mut signable = Vec::with_capacity(body.len() + 64);
    signable.extend_from_slice(body);
    signable.extend_from_slice(peer_pin.node_id().as_bytes());
    signable.extend_from_slice(local_node.as_bytes());
    if !verify_sig(&peer_pin.ed25519_pub, DOMAIN_SITE_CTRL, &signable, &sig) {
        return None;
    }

    let mut r = WireReader::new(body);
    r.expect_magic(MAGIC_SITE_CTRL).ok()?;
    if r.read_u8().ok()? != SITE_CTRL_VERSION {
        return None;
    }
    let kind = r.read_u8().ok()?;
    match kind {
        CTRL_KIND_ANNOUNCE => {
            let boot_epoch = r.read_u64().ok()?;
            let ack_peer_epoch = r.read_u64().ok()?;
            let confirm_challenge = r.read_array::<16>().ok()?;
            let as_id = AsId(r.read_u32().ok()?);
            let jurisdiction = JurisdictionTag(r.read_u16().ok()?);
            let as_ed25519_pub = r.read_array::<32>().ok()?;
            let issued_unix = r.read_u64().ok()?;
            let expires_unix = r.read_u64().ok()?;
            let newnet_cert = r.read_len_prefixed_u16(256).ok()?.to_vec();
            let salt_share = r.read_array::<32>().ok()?;
            r.finish().ok()?;

            if boot_epoch == 0 || as_id != peer_pin.as_id || jurisdiction != peer_pin.jurisdiction {
                return None;
            }
            if !allowed_jurisdictions.is_empty() && !allowed_jurisdictions.contains(&jurisdiction) {
                return None;
            }
            // Freshness bounds (blocks stale replays & far-future timestamps)
            if issued_unix > now_unix.saturating_add(ANNOUNCE_FRESH_FUTURE_SECS)
                || now_unix > issued_unix.saturating_add(ANNOUNCE_FRESH_PAST_SECS)
                || expires_unix <= now_unix.saturating_add(60)
            {
                return None;
            }
            // Cryptographically verify peer's NEWNET-CERT1 against pinned Ed25519 pubkey
            verify_newnet_cert(&peer_pin.ed25519_pub, &newnet_cert, now_unix).ok()?;

            Some(SiteCtrlMsg::Announce(SiteAnnounce {
                boot_epoch,
                ack_peer_epoch,
                confirm_challenge,
                as_id,
                jurisdiction,
                as_ed25519_pub,
                issued_unix,
                expires_unix,
                newnet_cert,
                salt_share,
            }))
        }
        CTRL_KIND_CHALLENGE => {
            let challenger_epoch = r.read_u64().ok()?;
            let target_peer_epoch = r.read_u64().ok()?;
            let challenge = r.read_array::<16>().ok()?;
            let issued_unix = r.read_u64().ok()?;
            r.finish().ok()?;

            if challenger_epoch == 0 || target_peer_epoch == 0 || challenge == [0u8; 16] {
                return None;
            }
            if issued_unix > now_unix.saturating_add(ANNOUNCE_FRESH_FUTURE_SECS)
                || now_unix > issued_unix.saturating_add(ANNOUNCE_FRESH_PAST_SECS)
            {
                return None;
            }
            Some(SiteCtrlMsg::Challenge(SiteChallenge {
                challenger_epoch,
                target_peer_epoch,
                challenge,
                issued_unix,
            }))
        }
        _ => None,
    }
}

struct SiteUnderlayCore {
    carrier: HolepunchUdpCarrier,
    peer_addr: SocketAddr,
    peer_pin: SitePeerPin,
    local_node: NodeId,
    allowed_jurisdictions: Vec<JurisdictionTag>,
    ctrl_inbox: Mutex<VecDeque<SiteCtrlMsg>>,
    dropped_bad_ctrl: AtomicU64,
}

/// Shareable handle around a single bound `HolepunchUdpCarrier` that demuxes
/// Ed25519-authenticated `RNS1` control packets from `rnet-l2` frames cleanly
/// without ever rebinding the L2 UDP socket across session rotations/restarts.
#[derive(Clone)]
pub(crate) struct SiteUnderlayHandle {
    core: Arc<SiteUnderlayCore>,
}

impl SiteUnderlayHandle {
    pub(crate) fn bind(
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        punch_secret: Option<SecretBytes<32>>,
        peer_pin: SitePeerPin,
        local_node: NodeId,
        allowed_jurisdictions: Vec<JurisdictionTag>,
    ) -> Result<Self, StackError> {
        let mut cfg = HolepunchConfig::new(local_addr, vec![peer_addr]);
        if let Some(sec) = punch_secret {
            cfg = cfg.with_punch_secret(sec);
        }
        let carrier =
            HolepunchUdpCarrier::bind(cfg).map_err(|e| StackError::Link(e.to_string()))?;
        Ok(Self {
            core: Arc::new(SiteUnderlayCore {
                carrier,
                peer_addr,
                peer_pin,
                local_node,
                allowed_jurisdictions,
                ctrl_inbox: Mutex::new(VecDeque::new()),
                dropped_bad_ctrl: AtomicU64::new(0),
            }),
        })
    }

    pub(crate) fn hole_punch(&self, timeout: Duration) -> Result<(), StackError> {
        self.core
            .carrier
            .hole_punch_rendezvous(self.core.peer_addr, timeout, Duration::from_millis(20))
            .map(|_| ())
            .map_err(|e| StackError::Link(e.to_string()))
    }

    pub(crate) fn send_ctrl(&self, bytes: &[u8]) -> Result<(), StackError> {
        self.core
            .carrier
            .send_to_addr(self.core.peer_addr, bytes)
            .map_err(|e| StackError::Link(e.to_string()))
    }

    /// Pump UDP socket while no `CrossHostAsNode` is mounted, queuing verified
    /// `RNS1` control messages and dropping any non-ctrl noise silently.
    pub(crate) fn pump_ctrl_only(&self) {
        for _ in 0..32 {
            match self.try_recv_raw() {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    }

    pub(crate) fn pop_ctrl(&self) -> Option<SiteCtrlMsg> {
        self.core
            .ctrl_inbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }
}

impl UnderlayCarrier for SiteUnderlayHandle {
    type Error = crate::holepunch::HolepunchError;

    fn local_locator(&self) -> String {
        self.core.carrier.local_locator()
    }

    fn send_raw(&self, peer_locator: &str, bytes: &[u8]) -> Result<(), Self::Error> {
        self.core.carrier.send_raw(peer_locator, bytes)
    }

    fn try_recv_raw(&self) -> Result<Option<UnderlayPacket>, Self::Error> {
        for _ in 0..32 {
            let Some(pkt) = self.core.carrier.try_recv_raw()? else {
                return Ok(None);
            };
            if pkt.payload.len() >= 4 && pkt.payload[0..4] == MAGIC_SITE_CTRL {
                let now = current_unix_secs();
                if let Some(msg) = decode_and_verify_ctrl(
                    &pkt.payload,
                    &self.core.peer_pin,
                    self.core.local_node,
                    &self.core.allowed_jurisdictions,
                    now,
                ) {
                    let mut q = self
                        .core
                        .ctrl_inbox
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if q.len() >= MAX_CTRL_INBOX {
                        q.pop_front();
                    }
                    q.push_back(msg);
                } else {
                    self.core.dropped_bad_ctrl.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }
            return Ok(Some(pkt));
        }
        Ok(None)
    }
}

pub(crate) fn random_nonzero_u64() -> u64 {
    loop {
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let v = u64::from_be_bytes(b);
        if v != 0 {
            return v;
        }
    }
}

pub(crate) fn random_bytes_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

pub(crate) fn combine_session_salts(
    origin_salt: &[u8; 32],
    gateway_salt: &[u8; 32],
) -> SecretBytes<32> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SITE_SALT);
    hasher.update(origin_salt);
    hasher.update(gateway_salt);
    let mut out = *hasher.finalize().as_bytes();
    SecretBytes::take(&mut out)
}

pub(crate) fn send_beacon_with_skew_margin<L: LinkLayer>(
    node: &mut CrossHostAsNode<L>,
    iface: InterfaceId,
    lifetime_secs: u64,
) -> Result<(), StackError> {
    let skewed = current_unix_secs().saturating_sub(10);
    node.set_clock(Some(skewed));
    let res = node
        .send_beacon(iface, lifetime_secs)
        .map(|_| ())
        .map_err(|e| StackError::Network(e.to_string()));
    node.set_clock(None);
    res
}

pub(crate) fn punch_newnet_pinhole(
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    punch_secret: SecretBytes<32>,
    timeout: Duration,
) -> Result<(), StackError> {
    let carrier = HolepunchUdpCarrier::bind(
        HolepunchConfig::new(local_addr, vec![peer_addr]).with_punch_secret(punch_secret),
    )
    .map_err(|e| StackError::Session(format!("newnet pinhole bind {local_addr}: {e}")))?;
    carrier
        .hole_punch_rendezvous(peer_addr, timeout, Duration::from_millis(20))
        .map_err(|e| StackError::Session(format!("newnet pinhole rendezvous: {e}")))?;
    drop(carrier);
    Ok(())
}

pub(crate) fn bind_newnet_with_retry(
    identity: RnetIdentity,
    bind_addr: SocketAddr,
) -> Result<NewnetSessionAdapter, StackError> {
    let mut last_err = None;
    for attempt in 0..8 {
        match NewnetSessionAdapter::bind(identity.clone(), bind_addr) {
            Ok(nn) => return Ok(nn),
            Err(e) => {
                last_err = Some(e);
                if attempt < 7 {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
    Err(StackError::Session(
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "newnet bind failed".into()),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_site_l3_node(
    underlay: SiteUnderlayHandle,
    peer_l2_addr: SocketAddr,
    host_identity: RnetIdentity,
    peer_node: NodeId,
    as_authority: AsAuthority,
    peer_anchor: AsTrustAnchor,
    policy: PathPolicy,
    cert_expiry_unix: u64,
) -> Result<CrossHostAsNode<L2Node<SiteUnderlayHandle>>, StackError> {
    let mut allowed = BTreeSet::new();
    allowed.insert(peer_node);
    let mut l2_cfg = L2Config::default();
    l2_cfg.allowed_peers = Some(allowed);
    l2_cfg.segment_id = 7;

    let mut l2 =
        L2Node::new(host_identity.clone(), underlay, l2_cfg).map_err(|e| StackError::Link(e.to_string()))?;
    l2.bind_port(InterfaceId(1), peer_l2_addr.to_string(), 1)
        .map_err(|e| StackError::Link(e.to_string()))?;

    let peer_as = peer_anchor.as_id;
    let mut trust = AsTrustStore::new();
    trust
        .register(as_authority.trust_anchor())
        .map_err(|e| StackError::Network(e.to_string()))?;
    trust
        .register(peer_anchor)
        .map_err(|e| StackError::Network(e.to_string()))?;

    let mut l3 = CrossHostAsNode::new(
        as_authority,
        host_identity,
        trust,
        policy,
        l2,
        cert_expiry_unix,
    )
    .map_err(|e| StackError::Network(e.to_string()))?;
    l3.add_peer_link(InterfaceId(1), peer_as, peer_node)
        .map_err(|e| StackError::Network(e.to_string()))?;
    Ok(l3)
}

pub(crate) fn encode_cap_push_payload(
    expires_unix: u64,
    cap_bytes: &[u8],
) -> Result<ZeroizingBytes, StackError> {
    let mut w = WireWriter::with_max_len(4 + 8 + 4 + MAX_CAPABILITY_LEN);
    w.write_magic(MAGIC_CAP_PUSH)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_u64(expires_unix)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    w.write_len_prefixed_u32(cap_bytes)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    Ok(ZeroizingBytes::new(w.into_vec()))
}

pub(crate) fn decode_cap_push_payload(bytes: &[u8]) -> Option<(u64, ZeroizingBytes)> {
    let mut r = WireReader::new(bytes);
    r.expect_magic(MAGIC_CAP_PUSH).ok()?;
    let exp = r.read_u64().ok()?;
    let cap = r.read_len_prefixed_u32(MAX_CAPABILITY_LEN).ok()?.to_vec();
    r.finish().ok()?;
    if cap.is_empty() {
        return None;
    }
    Some((exp, ZeroizingBytes::new(cap)))
}

pub(crate) fn mint_scoped_site_capability(
    authority: &CapabilityAuthority,
    origin_node: NodeId,
    gateway_node: NodeId,
    session_binding_hash: [u8; 32],
    allowed_methods: MethodMask,
    path_prefix: &str,
    now_unix: u64,
    ttl_secs: u64,
) -> Result<(u64, ZeroizingBytes), StackError> {
    let expires_at = now_unix.saturating_add(ttl_secs.max(60));
    let root = authority
        .mint(RootGrantSpec {
            audience: origin_node,
            holder: gateway_node,
            allowed_methods,
            path_prefix: path_prefix.to_string(),
            not_before: now_unix.saturating_sub(30),
            expires_at,
            session_binding_hash,
        })
        .map_err(|e| StackError::App(e.to_string()))?;
    let attenuated = root
        .attenuate(Caveat::ActionSubset(allowed_methods))
        .and_then(|t| t.attenuate(Caveat::PathPrefix(path_prefix.to_string())))
        .and_then(|t| t.attenuate(Caveat::MaxExpiry(expires_at)))
        .and_then(|t| t.attenuate(Caveat::HolderBinding(gateway_node)))
        .and_then(|t| t.attenuate(Caveat::AudienceBinding(origin_node)))
        .map_err(|e| StackError::App(e.to_string()))?;
    let raw = attenuated
        .encode()
        .map_err(|e| StackError::App(e.to_string()))?;
    Ok((expires_at, ZeroizingBytes::new(raw)))
}

fn mint_read_only_site_capability(
    authority: &CapabilityAuthority,
    origin_node: NodeId,
    gateway_node: NodeId,
    session_binding_hash: [u8; 32],
    now_unix: u64,
    ttl_secs: u64,
) -> Result<(u64, ZeroizingBytes), StackError> {
    mint_scoped_site_capability(
        authority,
        origin_node,
        gateway_node,
        session_binding_hash,
        MethodMask::READ_ONLY,
        "/site",
        now_unix,
        ttl_secs,
    )
}

pub(crate) struct RetiredEpochRing {
    ring: VecDeque<u64>,
}

impl RetiredEpochRing {
    pub(crate) fn new() -> Self {
        Self {
            ring: VecDeque::with_capacity(MAX_RETIRED_EPOCHS),
        }
    }

    pub(crate) fn contains(&self, epoch: u64) -> bool {
        self.ring.iter().any(|&e| e == epoch)
    }

    pub(crate) fn insert(&mut self, epoch: u64) {
        if epoch == 0 || self.contains(epoch) {
            return;
        }
        if self.ring.len() >= MAX_RETIRED_EPOCHS {
            self.ring.pop_front();
        }
        self.ring.push_back(epoch);
    }
}

pub(crate) struct LocalEpochState {
    pub(crate) epoch: u64,
    pub(crate) as_id: AsId,
    pub(crate) jurisdiction: JurisdictionTag,
    pub(crate) as_ed25519_pub: [u8; 32],
    pub(crate) as_authority: AsAuthority,
    pub(crate) newnet_cert: Vec<u8>,
    pub(crate) issued_unix: u64,
    pub(crate) expires_unix: u64,
    pub(crate) salt_share: SecretBytes<32>,
    pub(crate) confirm_challenge: [u8; 16],
}

impl LocalEpochState {
    pub(crate) fn generate(
        identity: &RnetIdentity,
        as_id: AsId,
        jurisdiction: JurisdictionTag,
    ) -> Result<Self, StackError> {
        let now = current_unix_secs();
        let expires_unix = now.saturating_add(CERT_TTL_SECS);
        let as_authority = AsAuthority::generate(as_id, jurisdiction, Vec::new())
            .map_err(|e| StackError::Network(e.to_string()))?;
        let as_ed25519_pub = as_authority.identity().ed25519_pub();
        let newnet_cert = identity.make_newnet_cert(expires_unix);
        Ok(Self {
            epoch: random_nonzero_u64(),
            as_id,
            jurisdiction,
            as_ed25519_pub,
            as_authority,
            newnet_cert,
            issued_unix: now,
            expires_unix,
            salt_share: SecretBytes::<32>::random(),
            confirm_challenge: [0u8; 16],
        })
    }

    pub(crate) fn to_announce(&self, ack_peer_epoch: u64) -> SiteAnnounce {
        let now = current_unix_secs();
        SiteAnnounce {
            boot_epoch: self.epoch,
            ack_peer_epoch,
            confirm_challenge: self.confirm_challenge,
            as_id: self.as_id,
            jurisdiction: self.jurisdiction,
            as_ed25519_pub: self.as_ed25519_pub,
            issued_unix: now,
            expires_unix: self.expires_unix,
            newnet_cert: self.newnet_cert.clone(),
            salt_share: *self.salt_share.as_bytes(),
        }
    }
}

// =========================================================================
// 3. Gateway Incremental Merkle Stream Assembler (Fail-Closed Before HTTP TX)
// =========================================================================

/// Pure incremental BLAKE3 Merkle stream verifier used by `SiteGatewayDaemon`
/// to verify EVERY 4 KiB `MerkleChunkProof` BEFORE a single HTTP byte is emitted.
pub struct GatewayMerkleAssembler {
    status: u16,
    content_type: String,
    etag: String,
    expected_root: [u8; 32],
    verifier: IncrementalMerkleVerifier,
    buf: Vec<u8>,
}

impl GatewayMerkleAssembler {
    pub fn begin(
        status: u16,
        content_type: String,
        etag: String,
        manifest: MerkleManifest,
        max_asset_bytes: usize,
    ) -> Result<Self, StackError> {
        let cap = max_asset_bytes.min(MAX_OBJECT_LEN);
        if manifest.total_len > cap as u64 {
            return Err(StackError::App(
                "origin Merkle manifest total_len exceeds max_asset_bytes".into(),
            ));
        }
        let expected_etag = etag_for(&manifest.root_commitment);
        if !rnet_asm::ct_eq_slice(etag.as_bytes(), expected_etag.as_bytes()) {
            return Err(StackError::App(
                "origin ETag does not match Merkle manifest root".into(),
            ));
        }
        let expected_root = manifest.root_commitment;
        let verifier = IncrementalMerkleVerifier::new(expected_root, manifest)
            .map_err(|e| StackError::App(e.to_string()))?;
        let alloc = usize::try_from(manifest.total_len)
            .map_err(|_| StackError::App("manifest total_len overflow".into()))?;
        Ok(Self {
            status,
            content_type,
            etag,
            expected_root,
            verifier,
            buf: Vec::with_capacity(alloc),
        })
    }

    pub fn push_chunk(&mut self, proof: &MerkleChunkProof) -> Result<(), StackError> {
        let chunk = self
            .verifier
            .verify_next_chunk(proof)
            .map_err(|e| StackError::App(e.to_string()))?;
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.verifier.is_complete()
    }

    pub fn finish(self) -> Result<(u16, String, String, Vec<u8>), StackError> {
        let final_root = self
            .verifier
            .finish()
            .map_err(|e| StackError::App(e.to_string()))?;
        if !rnet_asm::ct_eq_32(&final_root, &self.expected_root) {
            return Err(StackError::App(
                "final incremental Merkle root mismatch".into(),
            ));
        }
        Ok((self.status, self.content_type, self.etag, self.buf))
    }
}

// =========================================================================
// 4. `SiteOriginDaemon` (Standing 7-Layer Static-Site Origin)
// =========================================================================

/// Explicit CLI-driven configuration for `rnet-site-origin` (zero hardcoded IPs/keys/paths).
#[derive(Clone, Debug)]
pub struct SiteOriginConfig {
    pub bind_ip: IpAddr,
    pub peer_ip: IpAddr,
    pub l2_port: u16,
    pub peer_l2_port: u16,
    pub newnet_port: u16,
    pub peer_newnet_port: u16,
    pub as_id: AsId,
    pub jurisdiction: JurisdictionTag,
    pub allowed_jurisdictions: Vec<JurisdictionTag>,
    pub site_dir: PathBuf,
    pub site_domains: Vec<String>,
    pub identity_key_path: PathBuf,
    pub peer_pub_path: PathBuf,
    pub secret_file_path: Option<PathBuf>,
    pub holepunch: bool,
    pub enforce_safe_ports: bool,
    pub catalog_config: SiteCatalogConfig,
}

impl SiteOriginConfig {
    pub fn validate(&self) -> Result<(), StackError> {
        if self.l2_port == 0
            || self.peer_l2_port == 0
            || self.newnet_port == 0
            || self.peer_newnet_port == 0
            || self.l2_port == self.newnet_port
            || self.peer_l2_port == self.peer_newnet_port
        {
            return Err(StackError::Bootstrap(
                "l2 and newnet ports must be distinct non-zero ports".into(),
            ));
        }
        if SocketAddr::new(self.bind_ip, self.l2_port)
            == SocketAddr::new(self.peer_ip, self.peer_l2_port)
            || SocketAddr::new(self.bind_ip, self.newnet_port)
                == SocketAddr::new(self.peer_ip, self.peer_newnet_port)
        {
            return Err(StackError::Bootstrap(
                "local bind socket address cannot equal peer socket address".into(),
            ));
        }
        if self.enforce_safe_ports {
            for p in [
                self.l2_port,
                self.peer_l2_port,
                self.newnet_port,
                self.peer_newnet_port,
            ] {
                if !is_safe_test_port(p) {
                    return Err(StackError::UnsafePort(p));
                }
            }
        }
        if self.as_id == AsId::UNSPECIFIED {
            return Err(StackError::Bootstrap("as_id cannot be 0".into()));
        }
        if self.jurisdiction == JurisdictionTag::UNSPECIFIED {
            return Err(StackError::Bootstrap("jurisdiction cannot be 0".into()));
        }
        if self.allowed_jurisdictions.is_empty()
            || !self.allowed_jurisdictions.contains(&self.jurisdiction)
        {
            return Err(StackError::Bootstrap(
                "allowed_jurisdictions must be non-empty and include local jurisdiction".into(),
            ));
        }
        if self.site_domains.is_empty() || self.site_domains.len() > MAX_SITE_DOMAINS {
            return Err(StackError::Bootstrap(
                "site_domains must contain 1..=16 domains".into(),
            ));
        }
        if self.holepunch && self.secret_file_path.is_none() {
            return Err(StackError::Bootstrap(
                "--holepunch requires --secret-file".into(),
            ));
        }
        self.catalog_config
            .validate()
            .map_err(|e| StackError::Bootstrap(e.to_string()))?;
        Ok(())
    }
}

/// Live runtime telemetry snapshot for `SiteOriginDaemon`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OriginTelemetry {
    pub catalog_files: usize,
    pub catalog_bytes: usize,
    pub domains_published: usize,
    pub sessions_established: u64,
    pub l3_pongs_sent: u64,
    pub requests_served: u64,
    pub requests_denied: u64,
    pub merkle_chunks_sent: u64,
    pub is_ready: bool,
}

#[derive(Default)]
struct OriginMetricsAtomic {
    catalog_files: AtomicUsize,
    catalog_bytes: AtomicUsize,
    domains_published: AtomicUsize,
    sessions_established: AtomicU64,
    l3_pongs_sent: AtomicU64,
    requests_served: AtomicU64,
    requests_denied: AtomicU64,
    merkle_chunks_sent: AtomicU64,
    is_ready: AtomicBool,
}

impl OriginMetricsAtomic {
    fn snapshot(&self) -> OriginTelemetry {
        OriginTelemetry {
            catalog_files: self.catalog_files.load(Ordering::Relaxed),
            catalog_bytes: self.catalog_bytes.load(Ordering::Relaxed),
            domains_published: self.domains_published.load(Ordering::Relaxed),
            sessions_established: self.sessions_established.load(Ordering::Relaxed),
            l3_pongs_sent: self.l3_pongs_sent.load(Ordering::Relaxed),
            requests_served: self.requests_served.load(Ordering::Relaxed),
            requests_denied: self.requests_denied.load(Ordering::Relaxed),
            merkle_chunks_sent: self.merkle_chunks_sent.load(Ordering::Relaxed),
            is_ready: self.is_ready.load(Ordering::Relaxed),
        }
    }
}

/// Handle to a running `SiteOriginDaemon` background thread.
pub struct SiteOriginHandle {
    shutdown: Arc<AtomicBool>,
    metrics: Arc<OriginMetricsAtomic>,
    join: Option<JoinHandle<Result<(), StackError>>>,
}

impl SiteOriginHandle {
    pub fn is_ready(&self) -> bool {
        self.metrics.is_ready.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> OriginTelemetry {
        self.metrics.snapshot()
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn stop(mut self) -> Result<(), StackError> {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            j.join()
                .map_err(|_| StackError::Wire("origin thread panicked".into()))?
        } else {
            Ok(())
        }
    }
}

impl Drop for SiteOriginHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct OriginActiveSession {
    peer_announce: SiteAnnounce,
    l3: CrossHostAsNode<L2Node<SiteUnderlayHandle>>,
    newnet: NewnetSessionAdapter,
    session_binding: [u8; 32],
    last_beacon_tx: Option<Instant>,
    last_cap_push: Option<Instant>,
    established_at: Instant,
    ready: bool,
    same_epoch_ctrl_replies: u8,
    last_same_epoch_reply: Option<Instant>,
    pending_challenge: Option<(u64, [u8; 16], Instant, Instant)>,
    outbound_frames: VecDeque<(u64, Vec<u8>)>,
}

impl Drop for OriginActiveSession {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.session_binding);
    }
}

/// Spawn `SiteOriginDaemon` on a dedicated background thread (useful for tests
/// and embedded runners).
pub fn spawn_site_origin(cfg: SiteOriginConfig) -> Result<SiteOriginHandle, StackError> {
    cfg.validate()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(OriginMetricsAtomic::default());

    // Pre-validate identity, peer pin, secret, catalog, and L5.5 registry synchronously
    // so misconfiguration fails immediately!
    let (_label, identity) = RnetIdentity::load_keyfile(&cfg.identity_key_path)
        .map_err(|e| StackError::IdentityFile(e.to_string()))?;
    let peer_pin = SitePeerPin::read_from_file(&cfg.peer_pub_path)?;
    if !cfg.allowed_jurisdictions.contains(&peer_pin.jurisdiction) {
        return Err(StackError::Bootstrap(
            "pinned peer jurisdiction violates allowed_jurisdictions geofence".into(),
        ));
    }
    let session_secret = match &cfg.secret_file_path {
        Some(p) => Some(load_ephemeral_secret_file(p)?),
        None => None,
    };
    let catalog = StaticSiteCatalog::load_with_config(&cfg.site_dir, cfg.catalog_config)
        .map_err(|e| StackError::App(format!("load site catalog: {e}")))?;
    let l2_addr = SocketAddr::new(cfg.bind_ip, cfg.l2_port);
    let peer_l2_addr = SocketAddr::new(cfg.peer_ip, cfg.peer_l2_port);
    let now = current_unix_secs();
    let registry = SiteSovereignRegistry::build(
        &cfg.site_domains,
        identity.ed25519_pub(),
        identity.x25519_pub(),
        cfg.as_id,
        &l2_addr.to_string(),
        now,
    )?;

    let punch_l2 = match &session_secret {
        Some(s) => Some(derive_ephemeral_channel_keys(s)?.0),
        None => None,
    };
    let underlay = SiteUnderlayHandle::bind(
        l2_addr,
        peer_l2_addr,
        punch_l2,
        peer_pin.clone(),
        identity.node_id(),
        cfg.allowed_jurisdictions.clone(),
    )?;

    metrics.catalog_files.store(catalog.len(), Ordering::Relaxed);
    metrics
        .catalog_bytes
        .store(catalog.total_bytes(), Ordering::Relaxed);
    metrics
        .domains_published
        .store(registry.domain_count(), Ordering::Relaxed);

    let shutdown_bg = Arc::clone(&shutdown);
    let metrics_bg = Arc::clone(&metrics);
    let join = thread::Builder::new()
        .name("rnet-site-origin".into())
        .spawn(move || {
            run_origin_loop(
                cfg,
                identity,
                peer_pin,
                session_secret,
                catalog,
                registry,
                underlay,
                shutdown_bg,
                metrics_bg,
            )
        })
        .map_err(|e| StackError::Wire(format!("spawn origin thread: {e}")))?;

    Ok(SiteOriginHandle {
        shutdown,
        metrics,
        join: Some(join),
    })
}

/// Run `SiteOriginDaemon` synchronously until `shutdown` becomes `true`.
pub fn run_site_origin_blocking(
    cfg: SiteOriginConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), StackError> {
    cfg.validate()?;
    let (_label, identity) = RnetIdentity::load_keyfile(&cfg.identity_key_path)
        .map_err(|e| StackError::IdentityFile(e.to_string()))?;
    let peer_pin = SitePeerPin::read_from_file(&cfg.peer_pub_path)?;
    if !cfg.allowed_jurisdictions.contains(&peer_pin.jurisdiction) {
        return Err(StackError::Bootstrap(
            "pinned peer jurisdiction violates allowed_jurisdictions geofence".into(),
        ));
    }
    let session_secret = match &cfg.secret_file_path {
        Some(p) => Some(load_ephemeral_secret_file(p)?),
        None => None,
    };
    let catalog = StaticSiteCatalog::load_with_config(&cfg.site_dir, cfg.catalog_config)
        .map_err(|e| StackError::App(format!("load site catalog: {e}")))?;
    let l2_addr = SocketAddr::new(cfg.bind_ip, cfg.l2_port);
    let peer_l2_addr = SocketAddr::new(cfg.peer_ip, cfg.peer_l2_port);
    let now = current_unix_secs();
    let registry = SiteSovereignRegistry::build(
        &cfg.site_domains,
        identity.ed25519_pub(),
        identity.x25519_pub(),
        cfg.as_id,
        &l2_addr.to_string(),
        now,
    )?;
    let punch_l2 = match &session_secret {
        Some(s) => Some(derive_ephemeral_channel_keys(s)?.0),
        None => None,
    };
    let underlay = SiteUnderlayHandle::bind(
        l2_addr,
        peer_l2_addr,
        punch_l2,
        peer_pin.clone(),
        identity.node_id(),
        cfg.allowed_jurisdictions.clone(),
    )?;
    let metrics = Arc::new(OriginMetricsAtomic::default());
    metrics.catalog_files.store(catalog.len(), Ordering::Relaxed);
    metrics
        .catalog_bytes
        .store(catalog.total_bytes(), Ordering::Relaxed);
    metrics
        .domains_published
        .store(registry.domain_count(), Ordering::Relaxed);

    run_origin_loop(
        cfg,
        identity,
        peer_pin,
        session_secret,
        catalog,
        registry,
        underlay,
        shutdown,
        metrics,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_origin_loop(
    cfg: SiteOriginConfig,
    identity: RnetIdentity,
    peer_pin: SitePeerPin,
    session_secret: Option<SecretBytes<32>>,
    catalog: StaticSiteCatalog,
    mut registry: SiteSovereignRegistry,
    underlay: SiteUnderlayHandle,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<OriginMetricsAtomic>,
) -> Result<(), StackError> {
    let l2_addr = SocketAddr::new(cfg.bind_ip, cfg.l2_port);
    let peer_l2_addr = SocketAddr::new(cfg.peer_ip, cfg.peer_l2_port);
    let newnet_addr = SocketAddr::new(cfg.bind_ip, cfg.newnet_port);
    let peer_newnet_addr = SocketAddr::new(cfg.peer_ip, cfg.peer_newnet_port);
    let gateway_node = peer_pin.node_id();
    let origin_node = identity.node_id();
    let policy = PathPolicy {
        allowed_jurisdictions: cfg.allowed_jurisdictions.clone(),
        denied_jurisdictions: Vec::new(),
        max_hops: 8,
    };
    let mut cap_authority = CapabilityAuthority::new(identity.clone());
    let mut retired_epochs = RetiredEpochRing::new();

    let mut local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
    let mut pending_peer: Option<SiteAnnounce> = None;
    let mut last_announce_tx: Option<Instant> = None;
    let mut active: Option<OriginActiveSession> = None;
    let mut punched_l2 = !cfg.holepunch;

    while !shutdown.load(Ordering::Relaxed) {
        let now = current_unix_secs();

        // Periodically refresh L5.5 sovereign naming records before expiry
        if registry.needs_refresh(now) {
            if let Ok(fresh) = SiteSovereignRegistry::build(
                &cfg.site_domains,
                identity.ed25519_pub(),
                identity.x25519_pub(),
                cfg.as_id,
                &l2_addr.to_string(),
                now,
            ) {
                registry = fresh;
            }
        }

        // If holepunching is enabled and we haven't punched L2 yet, attempt short rendezvous chunks
        if !punched_l2 {
            if underlay.hole_punch(Duration::from_millis(500)).is_ok() {
                punched_l2 = true;
            } else {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
        }

        if let Some(sess) = active.as_mut() {
            // 1. Check if periodic 12h cert rotation or establish timeout triggered
            let cert_needs_rotate =
                now >= local_epoch.issued_unix.saturating_add(CERT_ROTATE_INTERVAL_SECS);
            let establish_timed_out =
                !sess.ready && sess.established_at.elapsed() >= SESSION_ESTABLISH_TIMEOUT;
            if cert_needs_rotate || establish_timed_out {
                retired_epochs.insert(sess.peer_announce.boot_epoch);
                active = None;
                metrics.is_ready.store(false, Ordering::Relaxed);
                local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
                pending_peer = None;
                last_announce_tx = None;
                continue;
            }

            // 2. Drive L2 + L3 and handle signed L3 health probes
            let mut l3_progress = false;
            for _ in 0..16 {
                match sess.l3.recv_packet() {
                    Ok(Some(pkt)) => {
                        l3_progress = true;
                        if pkt.payload.len() == 20 && &pkt.payload[..12] == MAGIC_L3_PING {
                            let mut pong = Vec::with_capacity(20);
                            pong.extend_from_slice(MAGIC_L3_PONG);
                            pong.extend_from_slice(&pkt.payload[12..20]);
                            if sess
                                .l3
                                .send_packet(peer_pin.as_id, gateway_node, &policy, &pong)
                                .is_ok()
                            {
                                metrics.l3_pongs_sent.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }

            // Originate/refresh signed L3 PathBeacon once L2 Quad-DH link is UP
            if sess.l3.link().has_neighbor(&gateway_node) {
                let need_beacon = sess.l3.selector().paths_for_dest(peer_pin.as_id) == 0
                    || sess
                        .last_beacon_tx
                        .map_or(true, |t| t.elapsed() >= BEACON_REFRESH_INTERVAL);
                if need_beacon
                    && sess
                        .last_beacon_tx
                        .map_or(true, |t| t.elapsed() >= Duration::from_millis(350))
                {
                    if send_beacon_with_skew_margin(&mut sess.l3, InterfaceId(1), BEACON_TTL_SECS)
                        .is_ok()
                    {
                        sess.last_beacon_tx = Some(Instant::now());
                    }
                }
            }

            // 3. Inspect RNS1 control inbox (anti-replay challenge-confirm on peer restart!)
            let mut restart_with: Option<SiteAnnounce> = None;
            while let Some(msg) = underlay.pop_ctrl() {
                match msg {
                    SiteCtrlMsg::Announce(ann) => {
                        if ann.boot_epoch == sess.peer_announce.boot_epoch {
                            // Peer still finishing initial ack; rate-limited reply without teardown
                            if ann.ack_peer_epoch != local_epoch.epoch
                                && sess.same_epoch_ctrl_replies < MAX_SAME_EPOCH_CTRL_REPLIES
                                && sess
                                    .last_same_epoch_reply
                                    .map_or(true, |t| t.elapsed() >= HANDSHAKE_ANNOUNCE_INTERVAL)
                            {
                                let reply = local_epoch.to_announce(ann.boot_epoch);
                                if let Ok(wire) =
                                    encode_signed_announce(&identity, gateway_node, &reply)
                                {
                                    let _ = underlay.send_ctrl(&wire);
                                    sess.same_epoch_ctrl_replies += 1;
                                    sess.last_same_epoch_reply = Some(Instant::now());
                                }
                            }
                            continue;
                        }
                        if retired_epochs.contains(ann.boot_epoch) {
                            continue;
                        }
                        // Active session protection: require live Challenge->Confirm proof!
                        let challenge_ok = sess.pending_challenge.as_ref().is_some_and(
                            |(target_ep, nonce, created, _)| {
                                *target_ep == ann.boot_epoch
                                    && created.elapsed() <= CHALLENGE_TTL
                                    && rnet_asm::ct_eq_slice(&ann.confirm_challenge, nonce)
                            },
                        );
                        if challenge_ok {
                            restart_with = Some(ann);
                            break;
                        }
                        // Issue (or re-issue rate-limited) fresh challenge without dropping live session
                        let (nonce, should_send) = match sess.pending_challenge {
                            Some((ep, n, created, last_tx))
                                if ep == ann.boot_epoch && created.elapsed() <= CHALLENGE_TTL =>
                            {
                                (n, last_tx.elapsed() >= CHALLENGE_COOLDOWN)
                            }
                            _ => (random_bytes_16(), true),
                        };
                        if should_send {
                            let ch = SiteChallenge {
                                challenger_epoch: local_epoch.epoch,
                                target_peer_epoch: ann.boot_epoch,
                                challenge: nonce,
                                issued_unix: now,
                            };
                            if let Ok(wire) = encode_signed_challenge(&identity, gateway_node, &ch)
                            {
                                let _ = underlay.send_ctrl(&wire);
                                let created = sess
                                    .pending_challenge
                                    .filter(|(ep, _, c, _)| {
                                        *ep == ann.boot_epoch && c.elapsed() <= CHALLENGE_TTL
                                    })
                                    .map(|(_, _, c, _)| c)
                                    .unwrap_or_else(Instant::now);
                                sess.pending_challenge =
                                    Some((ann.boot_epoch, nonce, created, Instant::now()));
                            }
                        }
                    }
                    SiteCtrlMsg::Challenge(_) => {
                        // Active peer only responds to challenges when in Handshake state
                    }
                }
            }

            if let Some(new_peer_ann) = restart_with {
                retired_epochs.insert(sess.peer_announce.boot_epoch);
                active = None;
                metrics.is_ready.store(false, Ordering::Relaxed);
                local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
                // Send immediate confirmed announce back to restarted gateway and establish!
                let reply = local_epoch.to_announce(new_peer_ann.boot_epoch);
                if let Ok(wire) = encode_signed_announce(&identity, gateway_node, &reply) {
                    let _ = underlay.send_ctrl(&wire);
                }
                match establish_origin_session(
                    &cfg,
                    &identity,
                    &peer_pin,
                    &session_secret,
                    &underlay,
                    &mut local_epoch,
                    new_peer_ann,
                    peer_l2_addr,
                    newnet_addr,
                    peer_newnet_addr,
                    &policy,
                ) {
                    Ok(new_sess) => {
                        active = Some(new_sess);
                        metrics.sessions_established.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        pending_peer = None;
                        last_announce_tx = None;
                    }
                }
                continue;
            }

            // 4. Drive newnet Wire v2 BBRv1 session & push read-only capability token
            let _ = sess.newnet.poll_at(now);
            let nn_open = sess.newnet.is_peer_connected(gateway_node);
            let l3_ready = sess.l3.link().has_neighbor(&gateway_node)
                && sess.l3.selector().paths_for_dest(peer_pin.as_id) > 0;

            if nn_open && l3_ready {
                if !sess.ready {
                    sess.ready = true;
                    metrics.is_ready.store(true, Ordering::Relaxed);
                }
                if sess
                    .last_cap_push
                    .map_or(true, |t| t.elapsed() >= CAP_REFRESH_INTERVAL)
                {
                    if let Ok((exp, cap_bytes)) = mint_read_only_site_capability(
                        &cap_authority,
                        origin_node,
                        gateway_node,
                        sess.session_binding,
                        now,
                        CAP_TTL_SECS,
                    ) {
                        if let Ok(payload) = encode_cap_push_payload(exp, cap_bytes.as_slice()) {
                            if sess
                                .newnet
                                .send_session_data(gateway_node, STREAM_CAP_CTRL, payload.as_slice())
                                .is_ok()
                            {
                                sess.last_cap_push = Some(Instant::now());
                            }
                        }
                    }
                }
            }

            // Flush bounded outbound Merkle response frames while keeping BBRv1 queue bounded
            while let Some(&(sid, _)) = sess.outbound_frames.front() {
                if sess.newnet.pending_tx_bytes() > 512 * 1024 {
                    let _ = sess.newnet.poll_at(now);
                    break;
                }
                if let Some((_, bytes)) = sess.outbound_frames.pop_front() {
                    if sess
                        .newnet
                        .send_session_data(gateway_node, sid, &bytes)
                        .is_err()
                    {
                        sess.outbound_frames.push_front((sid, bytes));
                        break;
                    }
                }
            }

            // 5. Handle incoming Layer 7 `AppFrame` asset requests over newnet
            let mut app_progress = false;
            for _ in 0..32 {
                match sess.newnet.recv_session_data_at(now) {
                    Ok(Some(dg)) => {
                        app_progress = true;
                        if !dg.peer_node.ct_eq(&gateway_node) || dg.stream_id == STREAM_CAP_CTRL {
                            continue;
                        }
                        handle_origin_app_datagram(
                            &dg.payload,
                            dg.peer_node,
                            sess.session_binding,
                            now,
                            &mut cap_authority,
                            &catalog,
                            &mut sess.outbound_frames,
                            &metrics,
                        );
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            let _ = sess.newnet.poll_at(now);

            if !l3_progress && !app_progress && sess.outbound_frames.is_empty() {
                thread::sleep(Duration::from_millis(1));
            }
            continue;
        }

        // === HANDSHAKE STATE (no active session) ===
        underlay.pump_ctrl_only();
        while let Some(msg) = underlay.pop_ctrl() {
            match msg {
                SiteCtrlMsg::Announce(ann) => {
                    if retired_epochs.contains(ann.boot_epoch) {
                        continue;
                    }
                    if ann.ack_peer_epoch == local_epoch.epoch {
                        // Mutual epoch agreement reached! Send one final ack & establish!
                        let reply = local_epoch.to_announce(ann.boot_epoch);
                        if let Ok(wire) = encode_signed_announce(&identity, gateway_node, &reply) {
                            let _ = underlay.send_ctrl(&wire);
                        }
                        match establish_origin_session(
                            &cfg,
                            &identity,
                            &peer_pin,
                            &session_secret,
                            &underlay,
                            &mut local_epoch,
                            ann,
                            peer_l2_addr,
                            newnet_addr,
                            peer_newnet_addr,
                            &policy,
                        ) {
                            Ok(new_sess) => {
                                active = Some(new_sess);
                                pending_peer = None;
                                metrics.sessions_established.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Err(_) => {
                                pending_peer = None;
                                last_announce_tx = None;
                            }
                        }
                    } else {
                        pending_peer = Some(ann);
                        // Immediately reply acknowledging peer's boot_epoch
                        if let Some(ref p) = pending_peer {
                            let reply = local_epoch.to_announce(p.boot_epoch);
                            if let Ok(wire) =
                                encode_signed_announce(&identity, gateway_node, &reply)
                            {
                                let _ = underlay.send_ctrl(&wire);
                                last_announce_tx = Some(Instant::now());
                            }
                        }
                    }
                }
                SiteCtrlMsg::Challenge(ch) => {
                    if ch.target_peer_epoch == local_epoch.epoch {
                        local_epoch.confirm_challenge = ch.challenge;
                        let reply = local_epoch.to_announce(ch.challenger_epoch);
                        if let Ok(wire) = encode_signed_announce(&identity, gateway_node, &reply) {
                            let _ = underlay.send_ctrl(&wire);
                            last_announce_tx = Some(Instant::now());
                        }
                    }
                }
            }
        }

        if active.is_none()
            && last_announce_tx.map_or(true, |t| t.elapsed() >= HANDSHAKE_ANNOUNCE_INTERVAL)
        {
            let ack = pending_peer.as_ref().map_or(0, |p| p.boot_epoch);
            let ann = local_epoch.to_announce(ack);
            if let Ok(wire) = encode_signed_announce(&identity, gateway_node, &ann) {
                let _ = underlay.send_ctrl(&wire);
            }
            last_announce_tx = Some(Instant::now());
        }

        if active.is_none() {
            thread::sleep(Duration::from_millis(5));
        }
    }

    metrics.is_ready.store(false, Ordering::Relaxed);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn establish_origin_session(
    cfg: &SiteOriginConfig,
    identity: &RnetIdentity,
    peer_pin: &SitePeerPin,
    session_secret: &Option<SecretBytes<32>>,
    underlay: &SiteUnderlayHandle,
    local_epoch: &mut LocalEpochState,
    peer_announce: SiteAnnounce,
    peer_l2_addr: SocketAddr,
    newnet_addr: SocketAddr,
    peer_newnet_addr: SocketAddr,
    policy: &PathPolicy,
) -> Result<OriginActiveSession, StackError> {
    let now = current_unix_secs();
    let gateway_node = peer_pin.node_id();
    let peer_anchor = AsTrustAnchor {
        as_id: peer_announce.as_id,
        ed25519_pub: peer_announce.as_ed25519_pub,
        jurisdiction: peer_announce.jurisdiction,
        authorized_prefixes: Vec::new(),
    };
    let dummy_as = AsAuthority::generate(cfg.as_id, cfg.jurisdiction, Vec::new())
        .map_err(|e| StackError::Network(e.to_string()))?;
    let my_as = core::mem::replace(&mut local_epoch.as_authority, dummy_as);
    let l3 = build_site_l3_node(
        underlay.clone(),
        peer_l2_addr,
        identity.clone(),
        gateway_node,
        my_as,
        peer_anchor,
        policy.clone(),
        local_epoch.expires_unix,
    )?;

    if cfg.holepunch {
        if let Some(ref sec) = session_secret {
            let (punch_nn, _) = derive_ephemeral_channel_keys(sec)?;
            punch_newnet_pinhole(
                newnet_addr,
                peer_newnet_addr,
                punch_nn,
                SESSION_ESTABLISH_TIMEOUT,
            )?;
        }
    }
    let mut newnet = bind_newnet_with_retry(identity.clone(), newnet_addr)?;
    let reg_node = newnet
        .register_certified_peer(
            peer_pin.ed25519_pub,
            &peer_announce.newnet_cert,
            peer_newnet_addr,
            now,
        )
        .map_err(|e| StackError::Session(e.to_string()))?;
    if !reg_node.ct_eq(&gateway_node) {
        return Err(StackError::Session("newnet peer node mismatch".into()));
    }

    let combined_salt =
        combine_session_salts(local_epoch.salt_share.as_bytes(), &peer_announce.salt_share);
    let session_binding = derive_session_binding_hash(
        &peer_pin.ed25519_pub,
        &peer_pin.x25519_pub,
        &identity.ed25519_pub(),
        &identity.x25519_pub(),
        combined_salt.as_bytes(),
    )?;

    Ok(OriginActiveSession {
        peer_announce,
        l3,
        newnet,
        session_binding,
        last_beacon_tx: None,
        last_cap_push: None,
        established_at: Instant::now(),
        ready: false,
        same_epoch_ctrl_replies: 0,
        last_same_epoch_reply: None,
        pending_challenge: None,
        outbound_frames: VecDeque::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_origin_app_datagram(
    payload: &[u8],
    caller: NodeId,
    session_binding: [u8; 32],
    now_unix: u64,
    cap_authority: &mut CapabilityAuthority,
    catalog: &StaticSiteCatalog,
    outbound: &mut VecDeque<(u64, Vec<u8>)>,
    metrics: &OriginMetricsAtomic,
) {
    let Ok(frame) = AppFrame::decode(payload) else {
        return;
    };
    let stream_id = frame.stream_id;
    match frame.payload {
        AppFramePayload::Ping(nonce) => {
            let pong = AppFrame {
                flags: FLAG_END_STREAM,
                stream_id,
                payload: AppFramePayload::Pong(nonce),
            };
            if let Ok(wire) = pong.encode() {
                push_bounded_frame(outbound, stream_id, wire);
            }
        }
        AppFramePayload::Request(mut req) => {
            let result = process_origin_site_request(
                stream_id,
                caller,
                session_binding,
                now_unix,
                cap_authority,
                catalog,
                &req,
            );
            req.zeroize_secrets();
            match result {
                Ok((frames, chunks_count)) => {
                    // Atomic all-or-nothing encode & enqueue: NEVER truncate a Merkle stream mid-flight (`FINDING-W4-7`).
                    let mut encoded = Vec::with_capacity(frames.len());
                    let mut encode_ok = true;
                    for f in frames {
                        match f.encode() {
                            Ok(wire) => encoded.push(wire),
                            Err(_) => {
                                encode_ok = false;
                                break;
                            }
                        }
                    }
                    if encode_ok
                        && outbound.len().saturating_add(encoded.len()) <= MAX_ORIGIN_OUTBOUND_FRAMES
                    {
                        metrics.requests_served.fetch_add(1, Ordering::Relaxed);
                        metrics
                            .merkle_chunks_sent
                            .fetch_add(chunks_count as u64, Ordering::Relaxed);
                        for wire in encoded {
                            outbound.push_back((stream_id, wire));
                        }
                    } else {
                        metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                        enqueue_origin_error_frame(outbound, stream_id, 503);
                    }
                }
                Err(status) => {
                    metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                    enqueue_origin_error_frame(outbound, stream_id, status);
                }
            }
        }
        _ => {}
    }
}

fn push_bounded_frame(outbound: &mut VecDeque<(u64, Vec<u8>)>, stream_id: u64, wire: Vec<u8>) {
    if outbound.len() < MAX_ORIGIN_OUTBOUND_FRAMES {
        outbound.push_back((stream_id, wire));
    }
}

fn enqueue_origin_error_frame(
    outbound: &mut VecDeque<(u64, Vec<u8>)>,
    stream_id: u64,
    status: u16,
) {
    if outbound.len() >= MAX_ORIGIN_OUTBOUND_FRAMES + ORIGIN_OUTBOUND_ERR_HEADROOM {
        return;
    }
    let body = match status {
        403 => b"access denied".to_vec(),
        404 => b"not found".to_vec(),
        405 => b"method not allowed".to_vec(),
        503 => b"service unavailable".to_vec(),
        _ => b"bad request".to_vec(),
    };
    let err_frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id,
        payload: AppFramePayload::Response(AppResponseFrame {
            status,
            headers: Vec::new(),
            manifest: None,
            body,
        }),
    };
    if let Ok(wire) = err_frame.encode() {
        outbound.push_back((stream_id, wire));
    }
}

fn process_origin_site_request(
    stream_id: u64,
    caller: NodeId,
    session_binding: [u8; 32],
    now_unix: u64,
    cap_authority: &mut CapabilityAuthority,
    catalog: &StaticSiteCatalog,
    req: &AppRequestFrame,
) -> Result<(Vec<AppFrame>, usize), u16> {
    if !req.body.is_empty() {
        return Err(400);
    }
    if validate_method(&req.method).is_err() || validate_resource_path(&req.resource).is_err() {
        return Err(400);
    }
    let method_mask = match req.method.as_str() {
        "GET" => MethodMask::GET,
        "HEAD" => MethodMask::HEAD,
        _ => return Err(405),
    };
    let token = CapabilityToken::decode(&req.capability_bytes).map_err(|_| 403u16)?;
    let ctx = CapabilityContext {
        holder: caller,
        session_binding_hash: session_binding,
        method: method_mask,
        resource: &req.resource,
        now_unix,
    };
    cap_authority.verify(&token, &ctx).map_err(|_| 403u16)?;

    let Some(site_path) = req.resource.strip_prefix("/site") else {
        return Err(403);
    };
    if !site_path.starts_with('/') {
        return Err(400);
    }

    let (status, asset_opt) = match catalog.lookup(site_path) {
        Ok(Some(asset)) => (200u16, Some(asset)),
        Ok(None) => (404u16, catalog.not_found_asset()),
        Err(_) => return Err(400),
    };

    let Some(asset) = asset_opt else {
        // 404 without custom /404.html -> uniform generic 404
        return Err(404);
    };

    let (manifest, proofs) = asset.build_manifest_and_chunks().map_err(|_| 500u16)?;
    let num_chunks = proofs.len();
    let mut frames = Vec::with_capacity(1 + num_chunks);
    let head_flags = if proofs.is_empty() {
        FLAG_HAS_MERKLE | FLAG_END_STREAM
    } else {
        FLAG_HAS_MERKLE
    };
    frames.push(AppFrame {
        flags: head_flags,
        stream_id,
        payload: AppFramePayload::Response(AppResponseFrame {
            status,
            headers: vec![
                ("content-type".to_string(), asset.content_type().to_string()),
                ("etag".to_string(), asset.etag().to_string()),
            ],
            manifest: Some(manifest),
            body: Vec::new(),
        }),
    });
    for (idx, proof) in proofs.into_iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        frames.push(AppFrame {
            flags: if is_last { FLAG_END_STREAM } else { 0 },
            stream_id,
            payload: AppFramePayload::MerkleChunk(proof),
        });
    }
    Ok((frames, num_chunks))
}

// =========================================================================
// 5. `SiteGatewayDaemon` (Hardened HTTP/1.1 -> 7-Layer RedeemedNet Gateway)
// =========================================================================

/// Explicit CLI-driven configuration for `rnet-site-gateway` (zero hardcoded IPs/keys/paths).
#[derive(Clone, Debug)]
pub struct SiteGatewayConfig {
    pub http_bind: SocketAddr,
    pub bind_ip: IpAddr,
    pub peer_ip: IpAddr,
    pub l2_port: u16,
    pub peer_l2_port: u16,
    pub newnet_port: u16,
    pub peer_newnet_port: u16,
    pub as_id: AsId,
    pub jurisdiction: JurisdictionTag,
    pub allowed_jurisdictions: Vec<JurisdictionTag>,
    pub site_domains: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub identity_key_path: PathBuf,
    pub peer_pub_path: PathBuf,
    pub secret_file_path: Option<PathBuf>,
    pub holepunch: bool,
    pub enforce_safe_ports: bool,
    pub max_conns: usize,
    pub max_asset_bytes: usize,
    pub http_io_timeout: Duration,
    pub fetch_timeout: Duration,
    pub csp: Option<String>,
    pub permissions_policy: Option<String>,
    pub referrer_policy: String,
}

impl SiteGatewayConfig {
    pub fn validate(&self) -> Result<(), StackError> {
        if self.l2_port == 0
            || self.peer_l2_port == 0
            || self.newnet_port == 0
            || self.peer_newnet_port == 0
            || self.l2_port == self.newnet_port
            || self.peer_l2_port == self.peer_newnet_port
        {
            return Err(StackError::Bootstrap(
                "l2 and newnet ports must be distinct non-zero ports".into(),
            ));
        }
        if SocketAddr::new(self.bind_ip, self.l2_port)
            == SocketAddr::new(self.peer_ip, self.peer_l2_port)
            || SocketAddr::new(self.bind_ip, self.newnet_port)
                == SocketAddr::new(self.peer_ip, self.peer_newnet_port)
        {
            return Err(StackError::Bootstrap(
                "local bind socket address cannot equal peer socket address".into(),
            ));
        }
        if self.enforce_safe_ports {
            for p in [
                self.l2_port,
                self.peer_l2_port,
                self.newnet_port,
                self.peer_newnet_port,
                self.http_bind.port(),
            ] {
                if !is_safe_test_port(p) {
                    return Err(StackError::UnsafePort(p));
                }
            }
        }
        if self.as_id == AsId::UNSPECIFIED {
            return Err(StackError::Bootstrap("as_id cannot be 0".into()));
        }
        if self.jurisdiction == JurisdictionTag::UNSPECIFIED {
            return Err(StackError::Bootstrap("jurisdiction cannot be 0".into()));
        }
        if self.allowed_jurisdictions.is_empty()
            || !self.allowed_jurisdictions.contains(&self.jurisdiction)
        {
            return Err(StackError::Bootstrap(
                "allowed_jurisdictions must be non-empty and include local jurisdiction".into(),
            ));
        }
        if self.site_domains.is_empty() || self.site_domains.len() > MAX_SITE_DOMAINS {
            return Err(StackError::Bootstrap(
                "site_domains must contain 1..=16 domains".into(),
            ));
        }
        if self.allowed_hosts.is_empty() {
            return Err(StackError::Bootstrap(
                "allowed_hosts must be non-empty".into(),
            ));
        }
        if self.max_conns == 0 || self.max_conns > MAX_GATEWAY_CONNS {
            return Err(StackError::Bootstrap(
                "max_conns must be within 1..=64".into(),
            ));
        }
        if self.max_asset_bytes == 0 || self.max_asset_bytes > MAX_OBJECT_LEN {
            return Err(StackError::Bootstrap(
                "max_asset_bytes must be within 1..=16MiB".into(),
            ));
        }
        if self.holepunch && self.secret_file_path.is_none() {
            return Err(StackError::Bootstrap(
                "--holepunch requires --secret-file".into(),
            ));
        }
        // Validate ingress allowlist syntax and response header policy fail-closed at startup (`FINDING-W4-9`)
        HttpIngressConfig::new(&self.allowed_hosts)
            .map_err(|e| StackError::Bootstrap(format!("invalid allowed_hosts: {e}")))?;
        let header_policy = GatewayHeaderPolicy {
            csp: self.csp.clone(),
            permissions_policy: self.permissions_policy.clone(),
            referrer_policy: self.referrer_policy.clone(),
        };
        let probe = header_policy.apply(error_response(404, true));
        let mut dry_run = Vec::with_capacity(256);
        write_http_response(&mut dry_run, &probe)
            .map_err(|e| StackError::Bootstrap(format!("invalid response header policy: {e}")))?;
        Ok(())
    }
}

/// Live runtime telemetry snapshot for `SiteGatewayDaemon`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayTelemetry {
    pub http_listen_addr: Option<SocketAddr>,
    pub active_conns: usize,
    pub sessions_established: u64,
    pub l3_pongs_verified: u64,
    pub name_resolutions_verified: u64,
    pub http_requests_ok: u64,
    pub http_requests_rejected: u64,
    pub merkle_failures: u64,
    pub is_ready: bool,
}

struct GatewayMetricsAtomic {
    http_listen_addr: Mutex<Option<SocketAddr>>,
    active_conns: AtomicUsize,
    sessions_established: AtomicU64,
    l3_pongs_verified: AtomicU64,
    name_resolutions_verified: AtomicU64,
    http_requests_ok: AtomicU64,
    http_requests_rejected: AtomicU64,
    merkle_failures: AtomicU64,
    is_ready: AtomicBool,
}

impl Default for GatewayMetricsAtomic {
    fn default() -> Self {
        Self {
            http_listen_addr: Mutex::new(None),
            active_conns: AtomicUsize::new(0),
            sessions_established: AtomicU64::new(0),
            l3_pongs_verified: AtomicU64::new(0),
            name_resolutions_verified: AtomicU64::new(0),
            http_requests_ok: AtomicU64::new(0),
            http_requests_rejected: AtomicU64::new(0),
            merkle_failures: AtomicU64::new(0),
            is_ready: AtomicBool::new(false),
        }
    }
}

impl GatewayMetricsAtomic {
    fn snapshot(&self) -> GatewayTelemetry {
        GatewayTelemetry {
            http_listen_addr: *self
                .http_listen_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            sessions_established: self.sessions_established.load(Ordering::Relaxed),
            l3_pongs_verified: self.l3_pongs_verified.load(Ordering::Relaxed),
            name_resolutions_verified: self.name_resolutions_verified.load(Ordering::Relaxed),
            http_requests_ok: self.http_requests_ok.load(Ordering::Relaxed),
            http_requests_rejected: self.http_requests_rejected.load(Ordering::Relaxed),
            merkle_failures: self.merkle_failures.load(Ordering::Relaxed),
            is_ready: self.is_ready.load(Ordering::Relaxed),
        }
    }
}

/// Handle to a running `SiteGatewayDaemon`.
pub struct SiteGatewayHandle {
    http_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<GatewayMetricsAtomic>,
    transport_join: Option<JoinHandle<Result<(), StackError>>>,
    accept_join: Option<JoinHandle<()>>,
}

impl SiteGatewayHandle {
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn is_ready(&self) -> bool {
        self.metrics.is_ready.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> GatewayTelemetry {
        self.metrics.snapshot()
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn stop(mut self) -> Result<(), StackError> {
        self.shutdown.store(true, Ordering::SeqCst);
        // Nudge listener in case it is idle
        let _ = TcpStream::connect_timeout(&self.http_addr, Duration::from_millis(50));
        if let Some(a) = self.accept_join.take() {
            let _ = a.join();
        }
        if let Some(t) = self.transport_join.take() {
            t.join()
                .map_err(|_| StackError::Wire("gateway transport thread panicked".into()))?
        } else {
            Ok(())
        }
    }
}

impl Drop for SiteGatewayHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.http_addr, Duration::from_millis(50));
        if let Some(a) = self.accept_join.take() {
            let _ = a.join();
        }
        if let Some(t) = self.transport_join.take() {
            let _ = t.join();
        }
    }
}

struct GatewayFetchJob {
    req: ParsedHttpRequest,
    reply_tx: mpsc::SyncSender<HttpResponse>,
}

enum FetchStreamState {
    AwaitingHead,
    ReceivingChunks(GatewayMerkleAssembler),
}

struct PendingFetch {
    is_head: bool,
    if_none_match: Option<String>,
    reply_tx: mpsc::SyncSender<HttpResponse>,
    deadline: Instant,
    reserved_bytes: usize,
    state: FetchStreamState,
}

#[derive(Clone)]
struct GatewayHeaderPolicy {
    csp: Option<String>,
    permissions_policy: Option<String>,
    referrer_policy: String,
}

impl GatewayHeaderPolicy {
    fn apply(&self, mut resp: HttpResponse) -> HttpResponse {
        resp = resp.with_referrer_policy(self.referrer_policy.clone());
        if let Some(ref csp) = self.csp {
            resp = resp.with_header("Content-Security-Policy", csp.clone());
        }
        if let Some(ref pp) = self.permissions_policy {
            resp = resp.with_header("Permissions-Policy", pp.clone());
        }
        resp
    }
}

pub(crate) struct ConnSlotGuard {
    pub(crate) counter: Arc<AtomicUsize>,
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Spawn `SiteGatewayDaemon` (transport core + bounded HTTP/1.1 ingress listener).
pub fn spawn_site_gateway(cfg: SiteGatewayConfig) -> Result<SiteGatewayHandle, StackError> {
    cfg.validate()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(GatewayMetricsAtomic::default());
    let (_label, identity) = RnetIdentity::load_keyfile(&cfg.identity_key_path)
        .map_err(|e| StackError::IdentityFile(e.to_string()))?;
    let peer_pin = SitePeerPin::read_from_file(&cfg.peer_pub_path)?;
    if !cfg.allowed_jurisdictions.contains(&peer_pin.jurisdiction) {
        return Err(StackError::Bootstrap(
            "pinned peer jurisdiction violates allowed_jurisdictions geofence".into(),
        ));
    }
    let session_secret = match &cfg.secret_file_path {
        Some(p) => Some(load_ephemeral_secret_file(p)?),
        None => None,
    };

    let l2_addr = SocketAddr::new(cfg.bind_ip, cfg.l2_port);
    let peer_l2_addr = SocketAddr::new(cfg.peer_ip, cfg.peer_l2_port);
    let now = current_unix_secs();
    let registry = SiteSovereignRegistry::build(
        &cfg.site_domains,
        peer_pin.ed25519_pub,
        peer_pin.x25519_pub,
        peer_pin.as_id,
        &peer_l2_addr.to_string(),
        now,
    )?;
    metrics
        .name_resolutions_verified
        .fetch_add(registry.domain_count() as u64, Ordering::Relaxed);

    let punch_l2 = match &session_secret {
        Some(s) => Some(derive_ephemeral_channel_keys(s)?.0),
        None => None,
    };
    let underlay = SiteUnderlayHandle::bind(
        l2_addr,
        peer_l2_addr,
        punch_l2,
        peer_pin.clone(),
        identity.node_id(),
        cfg.allowed_jurisdictions.clone(),
    )?;

    let listener = TcpListener::bind(cfg.http_bind)
        .map_err(|e| StackError::Wire(format!("bind http {}: {e}", cfg.http_bind)))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| StackError::Wire(format!("http listener nonblocking: {e}")))?;
    let http_addr = listener
        .local_addr()
        .map_err(|e| StackError::Wire(format!("http local_addr: {e}")))?;
    *metrics
        .http_listen_addr
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(http_addr);

    let ingress_cfg = Arc::new(
        HttpIngressConfig::new(&cfg.allowed_hosts)
            .map_err(|e| StackError::Bootstrap(e.to_string()))?,
    );
    let header_policy = GatewayHeaderPolicy {
        csp: cfg.csp.clone(),
        permissions_policy: cfg.permissions_policy.clone(),
        referrer_policy: cfg.referrer_policy.clone(),
    };
    let (job_tx, job_rx) = mpsc::sync_channel::<GatewayFetchJob>(cfg.max_conns);

    let shutdown_t = Arc::clone(&shutdown);
    let metrics_t = Arc::clone(&metrics);
    let cfg_t = cfg.clone();
    let header_policy_t = header_policy.clone();
    let transport_join = thread::Builder::new()
        .name("rnet-site-gw-core".into())
        .spawn(move || {
            run_gateway_transport_loop(
                cfg_t,
                identity,
                peer_pin,
                session_secret,
                registry,
                underlay,
                header_policy_t,
                job_rx,
                shutdown_t,
                metrics_t,
            )
        })
        .map_err(|e| StackError::Wire(format!("spawn gateway core: {e}")))?;

    let shutdown_a = Arc::clone(&shutdown);
    let metrics_a = Arc::clone(&metrics);
    let max_conns = cfg.max_conns;
    let io_timeout = cfg.http_io_timeout;
    let fetch_timeout = cfg.fetch_timeout;
    let accept_join = thread::Builder::new()
        .name("rnet-site-gw-http".into())
        .spawn(move || {
            run_gateway_http_accept_loop(
                listener,
                ingress_cfg,
                header_policy,
                job_tx,
                max_conns,
                io_timeout,
                fetch_timeout,
                shutdown_a,
                metrics_a,
            );
        })
        .map_err(|e| StackError::Wire(format!("spawn gateway http accept: {e}")))?;

    Ok(SiteGatewayHandle {
        http_addr,
        shutdown,
        metrics,
        transport_join: Some(transport_join),
        accept_join: Some(accept_join),
    })
}

/// Run `SiteGatewayDaemon` synchronously until `shutdown` becomes `true`.
pub fn run_site_gateway_blocking(
    cfg: SiteGatewayConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), StackError> {
    let handle = spawn_site_gateway(cfg)?;
    let inner_shutdown = handle.shutdown_flag();
    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
    }
    inner_shutdown.store(true, Ordering::SeqCst);
    handle.stop()
}

/// Wall-clock deadline reader defeating 1-byte-per-interval dribble-Slowloris attacks
/// (`FINDING-W4-6`): tightens `SO_RCVTIMEO` to remaining wall-clock budget on every read
/// and fails closed with `TimedOut` the moment `deadline` expires.
pub(crate) struct DeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl<'a> DeadlineReader<'a> {
    pub(crate) fn new(stream: &'a TcpStream, deadline: Instant) -> Self {
        Self { stream, deadline }
    }
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(remaining) = self.deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "http header wall-clock deadline exceeded",
            ));
        };
        let _ = self
            .stream
            .set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        let mut s = self.stream;
        s.read(buf)
    }
}

pub(crate) fn finish_http_write(stream: &mut TcpStream, resp: &HttpResponse) {
    let _ = write_http_response(stream, resp);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    // Brief non-blocking drain avoids TCP RST wiping out 400/413/405/421 responses
    // when unread client headers/body bytes remain in the kernel receive buffer.
    let _ = stream.set_nonblocking(true);
    let mut drain = [0u8; 512];
    let _ = stream.read(&mut drain);
}

#[allow(clippy::too_many_arguments)]
fn run_gateway_http_accept_loop(
    listener: TcpListener,
    ingress_cfg: Arc<HttpIngressConfig>,
    header_policy: GatewayHeaderPolicy,
    job_tx: mpsc::SyncSender<GatewayFetchJob>,
    max_conns: usize,
    io_timeout: Duration,
    fetch_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<GatewayMetricsAtomic>,
) {
    let active_conns = Arc::new(AtomicUsize::new(0));
    // Pre-serialize uniform non-oracle 503 response with header policy once so the
    // accept loop can emit non-blocking best-effort 503 replies without ever blocking
    // on a TCP zero-window attacker (`FINDING-W4-6`).
    let mut overload_503_wire = Vec::with_capacity(384);
    let _ = write_http_response(
        &mut overload_503_wire,
        &header_policy.apply(error_response(503, false)),
    );

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                // Bounded concurrency gate (prevents thread/FD exhaustion!)
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= max_conns {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.write(&overload_503_wire);
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let mut drain = [0u8; 512];
                    let _ = stream.read(&mut drain);
                    metrics
                        .http_requests_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                metrics.active_conns.store(prev + 1, Ordering::Relaxed);
                let guard = ConnSlotGuard {
                    counter: Arc::clone(&active_conns),
                };
                let ingress = Arc::clone(&ingress_cfg);
                let hp = header_policy.clone();
                let tx = job_tx.clone();
                let m = Arc::clone(&metrics);
                let _ = thread::Builder::new()
                    .name("rnet-gw-conn".into())
                    .spawn(move || {
                        let slot = guard;
                        handle_http_client(stream, &ingress, &hp, &tx, io_timeout, fetch_timeout, &m);
                        let c = Arc::clone(&slot.counter);
                        drop(slot);
                        m.active_conns.store(c.load(Ordering::Relaxed), Ordering::Relaxed);
                    });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                metrics
                    .active_conns
                    .store(active_conns.load(Ordering::Relaxed), Ordering::Relaxed);
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle_http_client(
    mut stream: TcpStream,
    ingress_cfg: &HttpIngressConfig,
    header_policy: &GatewayHeaderPolicy,
    job_tx: &mpsc::SyncSender<GatewayFetchJob>,
    io_timeout: Duration,
    fetch_timeout: Duration,
    metrics: &GatewayMetricsAtomic,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    let header_deadline = Instant::now() + io_timeout;
    let parsed = {
        let dl = DeadlineReader::new(&stream, header_deadline);
        let mut reader = BufReader::with_capacity(MAX_REQ_HEADER_BYTES, dl);
        read_http_request(&mut reader, ingress_cfg)
    };
    let req = match parsed {
        Ok(r) => r,
        Err(HttpIngressError::ConnectionClosed) => return,
        Err(HttpIngressError::IoError(_)) => {
            metrics
                .http_requests_rejected
                .fetch_add(1, Ordering::Relaxed);
            let resp = header_policy.apply(error_response(400, false));
            finish_http_write(&mut stream, &resp);
            return;
        }
        Err(e) => {
            metrics
                .http_requests_rejected
                .fetch_add(1, Ordering::Relaxed);
            let resp = header_policy.apply(e.to_http_response(false));
            finish_http_write(&mut stream, &resp);
            return;
        }
    };

    let is_head = req.method == HttpMethod::Head;
    let (reply_tx, reply_rx) = mpsc::sync_channel::<HttpResponse>(1);
    if job_tx.try_send(GatewayFetchJob { req, reply_tx }).is_err() {
        metrics
            .http_requests_rejected
            .fetch_add(1, Ordering::Relaxed);
        let resp = header_policy.apply(error_response(503, is_head));
        finish_http_write(&mut stream, &resp);
        return;
    }

    match reply_rx.recv_timeout(fetch_timeout) {
        Ok(resp) => {
            if resp.status == 200 || resp.status == 304 || resp.status == 404 {
                metrics.http_requests_ok.fetch_add(1, Ordering::Relaxed);
            } else {
                metrics
                    .http_requests_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
            finish_http_write(&mut stream, &resp);
        }
        Err(_) => {
            metrics
                .http_requests_rejected
                .fetch_add(1, Ordering::Relaxed);
            let resp = header_policy.apply(error_response(503, is_head));
            finish_http_write(&mut stream, &resp);
        }
    }
}

struct GatewayActiveSession {
    peer_announce: SiteAnnounce,
    l3: CrossHostAsNode<L2Node<SiteUnderlayHandle>>,
    newnet: NewnetSessionAdapter,
    session_binding: [u8; 32],
    capability: Option<(u64, ZeroizingBytes)>,
    last_l2_init_tx: Instant,
    last_nn_connect_tx: Instant,
    last_beacon_tx: Option<Instant>,
    last_l3_probe_tx: Option<Instant>,
    pending_l3_probe_nonce: Option<[u8; 8]>,
    last_l3_pong_ok: Option<Instant>,
    established_at: Instant,
    ready: bool,
    next_stream_id: u64,
    in_flight: BTreeMap<u64, PendingFetch>,
    in_flight_bytes: usize,
    same_epoch_ctrl_replies: u8,
    last_same_epoch_reply: Option<Instant>,
    pending_challenge: Option<(u64, [u8; 16], Instant, Instant)>,
}

impl Drop for GatewayActiveSession {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.session_binding);
    }
}

impl GatewayActiveSession {
    fn fail_all_in_flight(&mut self, header_policy: &GatewayHeaderPolicy, status: u16) {
        let keys: Vec<u64> = self.in_flight.keys().copied().collect();
        for k in keys {
            if let Some(p) = self.in_flight.remove(&k) {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(p.reserved_bytes);
                let _ = p
                    .reply_tx
                    .try_send(header_policy.apply(error_response(status, p.is_head)));
            }
        }
        self.in_flight_bytes = 0;
    }
}

#[allow(clippy::too_many_arguments)]
fn run_gateway_transport_loop(
    cfg: SiteGatewayConfig,
    identity: RnetIdentity,
    peer_pin: SitePeerPin,
    session_secret: Option<SecretBytes<32>>,
    mut registry: SiteSovereignRegistry,
    underlay: SiteUnderlayHandle,
    header_policy: GatewayHeaderPolicy,
    job_rx: mpsc::Receiver<GatewayFetchJob>,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<GatewayMetricsAtomic>,
) -> Result<(), StackError> {
    let peer_l2_addr = SocketAddr::new(cfg.peer_ip, cfg.peer_l2_port);
    let newnet_addr = SocketAddr::new(cfg.bind_ip, cfg.newnet_port);
    let peer_newnet_addr = SocketAddr::new(cfg.peer_ip, cfg.peer_newnet_port);
    let origin_node = peer_pin.node_id();
    let policy = PathPolicy {
        allowed_jurisdictions: cfg.allowed_jurisdictions.clone(),
        denied_jurisdictions: Vec::new(),
        max_hops: 8,
    };
    let mut retired_epochs = RetiredEpochRing::new();
    let mut local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
    let mut pending_peer: Option<SiteAnnounce> = None;
    let mut last_announce_tx: Option<Instant> = None;
    let mut active: Option<GatewayActiveSession> = None;
    let mut punched_l2 = !cfg.holepunch;

    while !shutdown.load(Ordering::Relaxed) {
        let now = current_unix_secs();

        // Periodically refresh & re-verify L5.5 sovereign naming registry before expiry
        if registry.needs_refresh(now) {
            if let Ok(fresh) = SiteSovereignRegistry::build(
                &cfg.site_domains,
                peer_pin.ed25519_pub,
                peer_pin.x25519_pub,
                peer_pin.as_id,
                &peer_l2_addr.to_string(),
                now,
            ) {
                metrics
                    .name_resolutions_verified
                    .fetch_add(fresh.domain_count() as u64, Ordering::Relaxed);
                registry = fresh;
            }
        }

        if !punched_l2 {
            // Drain waiting HTTP jobs immediately with 503 while punching pinhole
            drain_jobs_unavailable(&job_rx, &header_policy);
            if underlay.hole_punch(Duration::from_millis(500)).is_ok() {
                punched_l2 = true;
            } else {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
        }

        if let Some(sess) = active.as_mut() {
            // 1. Check health timeouts & periodic 12h cert rotation
            let cert_needs_rotate =
                now >= local_epoch.issued_unix.saturating_add(CERT_ROTATE_INTERVAL_SECS);
            let establish_timed_out =
                !sess.ready && sess.established_at.elapsed() >= SESSION_ESTABLISH_TIMEOUT;
            let l3_stale = sess.ready
                && sess
                    .last_l3_pong_ok
                    .map_or(true, |t| t.elapsed() > L3_HEALTH_TIMEOUT);
            let nn_lost = sess.ready && !sess.newnet.is_peer_connected(origin_node);

            if cert_needs_rotate || establish_timed_out || l3_stale || nn_lost {
                sess.fail_all_in_flight(&header_policy, 503);
                retired_epochs.insert(sess.peer_announce.boot_epoch);
                active = None;
                metrics.is_ready.store(false, Ordering::Relaxed);
                local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
                pending_peer = None;
                last_announce_tx = None;
                continue;
            }

            // 2. Drive L2 + L3 and verify signed L3 PONGs (`wc_mac_m127` Hop Fields + US geofence!)
            let mut l3_progress = false;
            for _ in 0..16 {
                match sess.l3.recv_packet() {
                    Ok(Some(pkt)) => {
                        l3_progress = true;
                        if pkt.payload.len() == 20 && &pkt.payload[..12] == MAGIC_L3_PONG {
                            if let Some(expected_nonce) = sess.pending_l3_probe_nonce {
                                if rnet_asm::ct_eq_slice(&pkt.payload[12..20], &expected_nonce) {
                                    sess.last_l3_pong_ok = Some(Instant::now());
                                    sess.pending_l3_probe_nonce = None;
                                    metrics.l3_pongs_verified.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }

            if !sess.l3.link().has_neighbor(&origin_node) {
                if sess.last_l2_init_tx.elapsed() >= Duration::from_millis(300) {
                    let _ = sess.l3.link_mut().initiate_link(
                        InterfaceId(1),
                        peer_l2_addr.to_string(),
                        Some(origin_node),
                        1,
                    );
                    sess.last_l2_init_tx = Instant::now();
                }
            } else {
                let need_beacon = sess.l3.selector().paths_for_dest(peer_pin.as_id) == 0
                    || sess
                        .last_beacon_tx
                        .map_or(true, |t| t.elapsed() >= BEACON_REFRESH_INTERVAL);
                if need_beacon
                    && sess
                        .last_beacon_tx
                        .map_or(true, |t| t.elapsed() >= Duration::from_millis(350))
                {
                    if send_beacon_with_skew_margin(&mut sess.l3, InterfaceId(1), BEACON_TTL_SECS)
                        .is_ok()
                    {
                        sess.last_beacon_tx = Some(Instant::now());
                    }
                }

                // Send signed L3 health probe whenever path exists and probe due
                if sess.l3.selector().paths_for_dest(peer_pin.as_id) > 0 {
                    let probe_due = sess.last_l3_pong_ok.is_none()
                        && sess
                            .last_l3_probe_tx
                            .map_or(true, |t| t.elapsed() >= Duration::from_millis(250))
                        || sess
                            .last_l3_probe_tx
                            .map_or(true, |t| t.elapsed() >= L3_PROBE_INTERVAL);
                    if probe_due {
                        let mut nonce = [0u8; 8];
                        rand::rngs::OsRng.fill_bytes(&mut nonce);
                        let mut ping = Vec::with_capacity(20);
                        ping.extend_from_slice(MAGIC_L3_PING);
                        ping.extend_from_slice(&nonce);
                        if sess
                            .l3
                            .send_packet(peer_pin.as_id, origin_node, &policy, &ping)
                            .is_ok()
                        {
                            sess.pending_l3_probe_nonce = Some(nonce);
                            sess.last_l3_probe_tx = Some(Instant::now());
                        }
                    }
                }
            }

            // 3. Check RNS1 control inbox (anti-replay challenge-confirm on origin restart!)
            let mut restart_with: Option<SiteAnnounce> = None;
            while let Some(msg) = underlay.pop_ctrl() {
                match msg {
                    SiteCtrlMsg::Announce(ann) => {
                        if ann.boot_epoch == sess.peer_announce.boot_epoch {
                            if ann.ack_peer_epoch != local_epoch.epoch
                                && sess.same_epoch_ctrl_replies < MAX_SAME_EPOCH_CTRL_REPLIES
                                && sess
                                    .last_same_epoch_reply
                                    .map_or(true, |t| t.elapsed() >= HANDSHAKE_ANNOUNCE_INTERVAL)
                            {
                                let reply = local_epoch.to_announce(ann.boot_epoch);
                                if let Ok(wire) =
                                    encode_signed_announce(&identity, origin_node, &reply)
                                {
                                    let _ = underlay.send_ctrl(&wire);
                                    sess.same_epoch_ctrl_replies += 1;
                                    sess.last_same_epoch_reply = Some(Instant::now());
                                }
                            }
                            continue;
                        }
                        if retired_epochs.contains(ann.boot_epoch) {
                            continue;
                        }
                        let challenge_ok = sess.pending_challenge.as_ref().is_some_and(
                            |(target_ep, nonce, created, _)| {
                                *target_ep == ann.boot_epoch
                                    && created.elapsed() <= CHALLENGE_TTL
                                    && rnet_asm::ct_eq_slice(&ann.confirm_challenge, nonce)
                            },
                        );
                        if challenge_ok {
                            restart_with = Some(ann);
                            break;
                        }
                        let (nonce, should_send) = match sess.pending_challenge {
                            Some((ep, n, created, last_tx))
                                if ep == ann.boot_epoch && created.elapsed() <= CHALLENGE_TTL =>
                            {
                                (n, last_tx.elapsed() >= CHALLENGE_COOLDOWN)
                            }
                            _ => (random_bytes_16(), true),
                        };
                        if should_send {
                            let ch = SiteChallenge {
                                challenger_epoch: local_epoch.epoch,
                                target_peer_epoch: ann.boot_epoch,
                                challenge: nonce,
                                issued_unix: now,
                            };
                            if let Ok(wire) = encode_signed_challenge(&identity, origin_node, &ch) {
                                let _ = underlay.send_ctrl(&wire);
                                let created = sess
                                    .pending_challenge
                                    .filter(|(ep, _, c, _)| {
                                        *ep == ann.boot_epoch && c.elapsed() <= CHALLENGE_TTL
                                    })
                                    .map(|(_, _, c, _)| c)
                                    .unwrap_or_else(Instant::now);
                                sess.pending_challenge =
                                    Some((ann.boot_epoch, nonce, created, Instant::now()));
                            }
                        }
                    }
                    SiteCtrlMsg::Challenge(_) => {}
                }
            }

            if let Some(new_peer_ann) = restart_with {
                sess.fail_all_in_flight(&header_policy, 503);
                retired_epochs.insert(sess.peer_announce.boot_epoch);
                active = None;
                metrics.is_ready.store(false, Ordering::Relaxed);
                local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
                let reply = local_epoch.to_announce(new_peer_ann.boot_epoch);
                if let Ok(wire) = encode_signed_announce(&identity, origin_node, &reply) {
                    let _ = underlay.send_ctrl(&wire);
                }
                match establish_gateway_session(
                    &cfg,
                    &identity,
                    &peer_pin,
                    &session_secret,
                    &underlay,
                    &mut local_epoch,
                    new_peer_ann,
                    peer_l2_addr,
                    newnet_addr,
                    peer_newnet_addr,
                    &policy,
                    &mut registry,
                    &metrics,
                ) {
                    Ok(new_sess) => {
                        active = Some(new_sess);
                        metrics.sessions_established.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        pending_peer = None;
                        last_announce_tx = None;
                    }
                }
                continue;
            }

            // 4. Drive newnet Wire v2 BBRv1 & receive capability pushes + asset chunks
            let _ = sess.newnet.poll_at(now);
            if !sess.ready
                && !sess.newnet.is_peer_connected(origin_node)
                && sess.last_nn_connect_tx.elapsed() >= Duration::from_millis(800)
            {
                let _ = sess.newnet.connect_peer_at(origin_node, now);
                sess.last_nn_connect_tx = Instant::now();
            }
            let mut app_progress = false;
            for _ in 0..64 {
                match sess.newnet.recv_session_data_at(now) {
                    Ok(Some(dg)) => {
                        app_progress = true;
                        if !dg.peer_node.ct_eq(&origin_node) {
                            continue;
                        }
                        if dg.stream_id == STREAM_CAP_CTRL {
                            if let Some((exp, cap_bytes)) = decode_cap_push_payload(&dg.payload) {
                                if exp > now {
                                    sess.capability = Some((exp, cap_bytes));
                                }
                            }
                            continue;
                        }
                        handle_gateway_app_datagram(
                            dg.stream_id,
                            &dg.payload,
                            cfg.max_asset_bytes,
                            &header_policy,
                            &mut sess.in_flight,
                            &mut sess.in_flight_bytes,
                            &metrics,
                        );
                    }
                    Ok(None) | Err(_) => break,
                }
            }

            // Check whether ALL 7 layers are live & verified
            let cap_valid = sess
                .capability
                .as_ref()
                .is_some_and(|(exp, _)| now.saturating_add(5) < *exp);
            let l3_healthy = sess
                .last_l3_pong_ok
                .is_some_and(|t| t.elapsed() <= L3_HEALTH_TIMEOUT);
            let nn_open = sess.newnet.is_peer_connected(origin_node);
            let now_ready = cap_valid && l3_healthy && nn_open;
            sess.ready = now_ready;
            metrics.is_ready.store(now_ready, Ordering::Relaxed);

            // 5. Reap timed-out in-flight fetches
            let expired_ids: Vec<u64> = sess
                .in_flight
                .iter()
                .filter(|(_, p)| Instant::now() >= p.deadline)
                .map(|(&id, _)| id)
                .collect();
            for sid in expired_ids {
                if let Some(p) = sess.in_flight.remove(&sid) {
                    sess.in_flight_bytes = sess.in_flight_bytes.saturating_sub(p.reserved_bytes);
                    let _ = p
                        .reply_tx
                        .try_send(header_policy.apply(error_response(502, p.is_head)));
                }
            }

            // 6. Dispatch new HTTP ingress jobs onto the 7-layer tunnel
            for _ in 0..16 {
                let Ok(job) = job_rx.try_recv() else {
                    break;
                };
                app_progress = true;
                let is_head = job.req.method == HttpMethod::Head;
                if !sess.ready || sess.in_flight.len() >= cfg.max_conns {
                    let _ = job
                        .reply_tx
                        .try_send(header_policy.apply(error_response(503, is_head)));
                    continue;
                }
                let Some((_, ref cap_bytes)) = sess.capability else {
                    let _ = job
                        .reply_tx
                        .try_send(header_policy.apply(error_response(503, is_head)));
                    continue;
                };
                let sid = sess.next_stream_id;
                sess.next_stream_id = sess.next_stream_id.wrapping_add(1).max(1);
                let resource = format!("/site{}", job.req.normalized_path);
                let req_frame = AppFrame {
                    flags: FLAG_END_STREAM,
                    stream_id: sid,
                    payload: AppFramePayload::Request(AppRequestFrame {
                        method: job.req.method.as_str().to_string(),
                        resource,
                        headers: Vec::new(),
                        capability_bytes: cap_bytes.to_vec_copy(),
                        body: Vec::new(),
                    }),
                };
                let Ok(raw_wire) = req_frame.encode() else {
                    let _ = job
                        .reply_tx
                        .try_send(header_policy.apply(error_response(400, is_head)));
                    continue;
                };
                // Scrub serialized bearer CapabilityToken wire buffer on drop (`FINDING-W4-8`)
                let wire = ZeroizingBytes::new(raw_wire);
                if sess
                    .newnet
                    .send_session_data(origin_node, sid, wire.as_slice())
                    .is_ok()
                {
                    sess.in_flight.insert(
                        sid,
                        PendingFetch {
                            is_head,
                            if_none_match: job.req.if_none_match,
                            reply_tx: job.reply_tx,
                            deadline: Instant::now() + cfg.fetch_timeout,
                            reserved_bytes: 0,
                            state: FetchStreamState::AwaitingHead,
                        },
                    );
                } else {
                    let _ = job
                        .reply_tx
                        .try_send(header_policy.apply(error_response(503, is_head)));
                }
            }
            let _ = sess.newnet.poll_at(now);

            if !l3_progress && !app_progress {
                thread::sleep(Duration::from_millis(1));
            }
            continue;
        }

        // === HANDSHAKE STATE (no active session) ===
        drain_jobs_unavailable(&job_rx, &header_policy);
        underlay.pump_ctrl_only();
        while let Some(msg) = underlay.pop_ctrl() {
            match msg {
                SiteCtrlMsg::Announce(ann) => {
                    if retired_epochs.contains(ann.boot_epoch) {
                        continue;
                    }
                    if ann.ack_peer_epoch == local_epoch.epoch {
                        let reply = local_epoch.to_announce(ann.boot_epoch);
                        if let Ok(wire) = encode_signed_announce(&identity, origin_node, &reply) {
                            let _ = underlay.send_ctrl(&wire);
                        }
                        match establish_gateway_session(
                            &cfg,
                            &identity,
                            &peer_pin,
                            &session_secret,
                            &underlay,
                            &mut local_epoch,
                            ann,
                            peer_l2_addr,
                            newnet_addr,
                            peer_newnet_addr,
                            &policy,
                            &mut registry,
                            &metrics,
                        ) {
                            Ok(new_sess) => {
                                active = Some(new_sess);
                                pending_peer = None;
                                metrics.sessions_established.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Err(_) => {
                                pending_peer = None;
                                last_announce_tx = None;
                            }
                        }
                    } else {
                        pending_peer = Some(ann);
                        if let Some(ref p) = pending_peer {
                            let reply = local_epoch.to_announce(p.boot_epoch);
                            if let Ok(wire) = encode_signed_announce(&identity, origin_node, &reply)
                            {
                                let _ = underlay.send_ctrl(&wire);
                                last_announce_tx = Some(Instant::now());
                            }
                        }
                    }
                }
                SiteCtrlMsg::Challenge(ch) => {
                    if ch.target_peer_epoch == local_epoch.epoch {
                        local_epoch.confirm_challenge = ch.challenge;
                        let reply = local_epoch.to_announce(ch.challenger_epoch);
                        if let Ok(wire) = encode_signed_announce(&identity, origin_node, &reply) {
                            let _ = underlay.send_ctrl(&wire);
                            last_announce_tx = Some(Instant::now());
                        }
                    }
                }
            }
        }

        if active.is_none()
            && last_announce_tx.map_or(true, |t| t.elapsed() >= HANDSHAKE_ANNOUNCE_INTERVAL)
        {
            let ack = pending_peer.as_ref().map_or(0, |p| p.boot_epoch);
            let ann = local_epoch.to_announce(ack);
            if let Ok(wire) = encode_signed_announce(&identity, origin_node, &ann) {
                let _ = underlay.send_ctrl(&wire);
            }
            last_announce_tx = Some(Instant::now());
        }

        if active.is_none() {
            thread::sleep(Duration::from_millis(5));
        }
    }

    if let Some(mut sess) = active {
        sess.fail_all_in_flight(&header_policy, 503);
    }
    drain_jobs_unavailable(&job_rx, &header_policy);
    metrics.is_ready.store(false, Ordering::Relaxed);
    Ok(())
}

fn drain_jobs_unavailable(
    job_rx: &mpsc::Receiver<GatewayFetchJob>,
    header_policy: &GatewayHeaderPolicy,
) {
    while let Ok(job) = job_rx.try_recv() {
        let is_head = job.req.method == HttpMethod::Head;
        let _ = job
            .reply_tx
            .try_send(header_policy.apply(error_response(503, is_head)));
    }
}

#[allow(clippy::too_many_arguments)]
fn establish_gateway_session(
    cfg: &SiteGatewayConfig,
    identity: &RnetIdentity,
    peer_pin: &SitePeerPin,
    session_secret: &Option<SecretBytes<32>>,
    underlay: &SiteUnderlayHandle,
    local_epoch: &mut LocalEpochState,
    peer_announce: SiteAnnounce,
    peer_l2_addr: SocketAddr,
    newnet_addr: SocketAddr,
    peer_newnet_addr: SocketAddr,
    policy: &PathPolicy,
    registry: &mut SiteSovereignRegistry,
    metrics: &GatewayMetricsAtomic,
) -> Result<GatewayActiveSession, StackError> {
    let now = current_unix_secs();
    let origin_node = peer_pin.node_id();

    // 1. Verify L5.5 (`rnet-name`) resolution of ALL site domains matches pinned Origin!
    let verified_domains = registry.verify_all_domains(
        origin_node,
        &peer_pin.ed25519_pub,
        &peer_pin.x25519_pub,
        peer_pin.as_id,
        now,
    )?;
    metrics
        .name_resolutions_verified
        .fetch_add(verified_domains as u64, Ordering::Relaxed);

    // 2. Build L2 + L3 (`CrossHostAsNode`) using our epoch's `AsAuthority` (replacing it cleanly)
    let peer_anchor = AsTrustAnchor {
        as_id: peer_announce.as_id,
        ed25519_pub: peer_announce.as_ed25519_pub,
        jurisdiction: peer_announce.jurisdiction,
        authorized_prefixes: Vec::new(),
    };
    let dummy_as = AsAuthority::generate(cfg.as_id, cfg.jurisdiction, Vec::new())
        .map_err(|e| StackError::Network(e.to_string()))?;
    let my_as = core::mem::replace(&mut local_epoch.as_authority, dummy_as);
    let mut l3 = build_site_l3_node(
        underlay.clone(),
        peer_l2_addr,
        identity.clone(),
        origin_node,
        my_as,
        peer_anchor,
        policy.clone(),
        local_epoch.expires_unix,
    )?;
    // Gateway initiates L2 Quad-DH link pinned strictly to `origin_node`
    l3.link_mut()
        .initiate_link(InterfaceId(1), peer_l2_addr.to_string(), Some(origin_node), 1)
        .map_err(|e| StackError::Link(e.to_string()))?;

    // 3. Punch newnet UDP pinhole if cross-LAN holepunching is enabled, then bind newnet
    if cfg.holepunch {
        if let Some(ref sec) = session_secret {
            let (punch_nn, _) = derive_ephemeral_channel_keys(sec)?;
            punch_newnet_pinhole(newnet_addr, peer_newnet_addr, punch_nn, SESSION_ESTABLISH_TIMEOUT)?;
        }
    }
    let mut newnet = bind_newnet_with_retry(identity.clone(), newnet_addr)?;
    let reg_node = newnet
        .register_certified_peer(
            peer_pin.ed25519_pub,
            &peer_announce.newnet_cert,
            peer_newnet_addr,
            now,
        )
        .map_err(|e| StackError::Session(e.to_string()))?;
    if !reg_node.ct_eq(&origin_node) {
        return Err(StackError::Session("newnet peer node mismatch".into()));
    }
    newnet
        .connect_peer_at(origin_node, now)
        .map_err(|e| StackError::Session(e.to_string()))?;

    // 4. Derive symmetric L4->L7 channel binding hash matching Origin
    let combined_salt =
        combine_session_salts(&peer_announce.salt_share, local_epoch.salt_share.as_bytes());
    let session_binding = derive_session_binding_hash(
        &identity.ed25519_pub(),
        &identity.x25519_pub(),
        &peer_pin.ed25519_pub,
        &peer_pin.x25519_pub,
        combined_salt.as_bytes(),
    )?;

    Ok(GatewayActiveSession {
        peer_announce,
        l3,
        newnet,
        session_binding,
        capability: None,
        last_l2_init_tx: Instant::now(),
        last_nn_connect_tx: Instant::now(),
        last_beacon_tx: None,
        last_l3_probe_tx: None,
        pending_l3_probe_nonce: None,
        last_l3_pong_ok: None,
        established_at: Instant::now(),
        ready: false,
        next_stream_id: 1,
        in_flight: BTreeMap::new(),
        in_flight_bytes: 0,
        same_epoch_ctrl_replies: 0,
        last_same_epoch_reply: None,
        pending_challenge: None,
    })
}

fn handle_gateway_app_datagram(
    stream_id: u64,
    payload: &[u8],
    max_asset_bytes: usize,
    header_policy: &GatewayHeaderPolicy,
    in_flight: &mut BTreeMap<u64, PendingFetch>,
    in_flight_bytes: &mut usize,
    metrics: &GatewayMetricsAtomic,
) {
    let Ok(frame) = AppFrame::decode(payload) else {
        return;
    };
    if frame.stream_id != stream_id {
        return;
    }
    let Some(mut pending) = in_flight.remove(&stream_id) else {
        return;
    };
    let reserved = pending.reserved_bytes;

    match (pending.state, frame.payload) {
        (FetchStreamState::AwaitingHead, AppFramePayload::Response(resp)) => {
            if resp.status == 404 && resp.manifest.is_none() {
                let _ = pending
                    .reply_tx
                    .try_send(header_policy.apply(error_response(404, pending.is_head)));
                return;
            }
            if resp.status == 503 {
                let _ = pending
                    .reply_tx
                    .try_send(header_policy.apply(error_response(503, pending.is_head)));
                return;
            }
            if resp.status != 200 && resp.status != 404 {
                let _ = pending
                    .reply_tx
                    .try_send(header_policy.apply(error_response(502, pending.is_head)));
                return;
            }
            let Some(manifest) = resp.manifest else {
                metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                let _ = pending
                    .reply_tx
                    .try_send(header_policy.apply(error_response(502, pending.is_head)));
                return;
            };
            // Enforce aggregate gateway in-flight RAM cap BEFORE allocating asset buffer (`FINDING-W4-7`)
            let Ok(needed) = usize::try_from(manifest.total_len) else {
                metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                let _ = pending
                    .reply_tx
                    .try_send(header_policy.apply(error_response(502, pending.is_head)));
                return;
            };
            if in_flight_bytes.saturating_add(needed) > MAX_GATEWAY_INFLIGHT_BYTES {
                let _ = pending
                    .reply_tx
                    .try_send(header_policy.apply(error_response(503, pending.is_head)));
                return;
            }

            let content_type = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let etag = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();

            let assembler = match GatewayMerkleAssembler::begin(
                resp.status,
                content_type,
                etag,
                manifest,
                max_asset_bytes,
            ) {
                Ok(a) => a,
                Err(_) => {
                    metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                    let _ = pending
                        .reply_tx
                        .try_send(header_policy.apply(error_response(502, pending.is_head)));
                    return;
                }
            };

            if (frame.flags & FLAG_END_STREAM) != 0 || assembler.is_complete() {
                finalize_gateway_fetch(
                    assembler,
                    pending.is_head,
                    pending.if_none_match.as_deref(),
                    header_policy,
                    pending.reply_tx,
                    metrics,
                );
            } else {
                *in_flight_bytes = in_flight_bytes.saturating_add(needed);
                pending.reserved_bytes = needed;
                pending.state = FetchStreamState::ReceivingChunks(assembler);
                in_flight.insert(stream_id, pending);
            }
        }
        (FetchStreamState::ReceivingChunks(mut assembler), AppFramePayload::MerkleChunk(proof)) => {
            if assembler.push_chunk(&proof).is_err() {
                *in_flight_bytes = in_flight_bytes.saturating_sub(reserved);
                metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                let _ = pending
                    .reply_tx
                    .try_send(header_policy.apply(error_response(502, pending.is_head)));
                return;
            }
            if (frame.flags & FLAG_END_STREAM) != 0 || assembler.is_complete() {
                *in_flight_bytes = in_flight_bytes.saturating_sub(reserved);
                finalize_gateway_fetch(
                    assembler,
                    pending.is_head,
                    pending.if_none_match.as_deref(),
                    header_policy,
                    pending.reply_tx,
                    metrics,
                );
            } else {
                pending.state = FetchStreamState::ReceivingChunks(assembler);
                in_flight.insert(stream_id, pending);
            }
        }
        _ => {
            *in_flight_bytes = in_flight_bytes.saturating_sub(reserved);
            metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
            let _ = pending
                .reply_tx
                .try_send(header_policy.apply(error_response(502, pending.is_head)));
        }
    }
}

fn finalize_gateway_fetch(
    assembler: GatewayMerkleAssembler,
    is_head: bool,
    if_none_match: Option<&str>,
    header_policy: &GatewayHeaderPolicy,
    reply_tx: mpsc::SyncSender<HttpResponse>,
    metrics: &GatewayMetricsAtomic,
) {
    match assembler.finish() {
        Ok((status, content_type, etag, body)) => {
            let resp = if status == 200
                && if_none_match.is_some_and(|inm| if_none_match_matches(inm, &etag))
            {
                HttpResponse::not_modified(etag)
            } else if status == 200 {
                HttpResponse::verified_asset(&content_type, etag, body, is_head)
            } else {
                HttpResponse::verified_with_status(status, &content_type, etag, body, is_head)
            };
            let _ = reply_tx.try_send(header_policy.apply(resp));
        }
        Err(_) => {
            metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
            let _ = reply_tx.try_send(header_policy.apply(error_response(502, is_head)));
        }
    }
}

/// Default `SiteGatewayConfig` helper for programmatic callers & integration tests.
pub fn default_gateway_max_asset_bytes() -> usize {
    DEFAULT_MAX_FILE_BYTES
}

/// Display helper for `SitePeerPin` summary logs (public keys only, never secrets).
pub fn format_pin_summary(pin: &SitePeerPin) -> String {
    format!(
        "node={} as={} jur={}",
        pin.node_id(),
        pin.as_id.0,
        pin.jurisdiction
    )
}

impl fmt::Display for OriginTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ready={} files={} bytes={} domains={} sessions={} l3_pongs={} served={} denied={} chunks={}",
            self.is_ready,
            self.catalog_files,
            self.catalog_bytes,
            self.domains_published,
            self.sessions_established,
            self.l3_pongs_sent,
            self.requests_served,
            self.requests_denied,
            self.merkle_chunks_sent
        )
    }
}

impl fmt::Display for GatewayTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ready={} active_conns={} sessions={} l3_pongs={} name_ok={} http_ok={} http_rej={} merkle_fail={}",
            self.is_ready,
            self.active_conns,
            self.sessions_established,
            self.l3_pongs_verified,
            self.name_resolutions_verified,
            self.http_requests_ok,
            self.http_requests_rejected,
            self.merkle_failures
        )
    }
}
