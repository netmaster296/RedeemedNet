//! Standing 7-layer RedeemedNet zero-RAM multi-GB BLAKE3 Merkle streaming file
//! origin & gateway runtime (`rnet-stream-origin` <-> `rnet-stream-gateway`):
//! - Layer 5.5 (`rnet-name`): blinded DHT + 256-bit SMT + 2/3 witness-quorum STH.
//! - Layer 2 (`rnet-l2`) + Layer 3 (`rnet-l3`): `SiteUnderlayHandle` (`RNS1`
//!   anti-replay Challenge->Confirm) + Quad-DH + chained `PathBeacon`s +
//!   `wc_mac_m127` Hop Fields + geofence + continuous signed L3 health probes.
//! - Layer 4/5 (`newnet`): Wire v2 BBRv1 + 24h `NEWNET-CERT1` with 12h rotation
//!   (`max_frame_len = 512 KiB` to carry verified 256 KiB `StreamChunkProof`s).
//! - Layer 7 (`rnet-app`): strictly attenuated `MethodMask::READ_ONLY`
//!   `CapabilityToken` (`path_prefix = "/stream"`) verified on EVERY metadata
//!   open AND EVERY individual 256 KiB chunk pull!
//! - Zero-RAM Streaming (`stream_fs`): Origin reads ONE 256 KiB chunk per pull
//!   via `O_NOFOLLOW` + `(dev, ino)` + `(len, mtime)` + leaf hash check; Gateway
//!   verifies the first covering chunk BEFORE writing HTTP `200`/`206` headers
//!   (`502` on first-chunk tamper) and verifies every subsequent chunk BEFORE
//!   streaming its exact byte slice to the HTTP client socket (constant ~256 KiB
//!   RAM even for 1.42 GB+ resumable `Range`/`206` downloads!).

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use newnet::session::TransportProfile;
use rand::RngCore;
use rnet_app::{
    validate_method, validate_resource_path, AppFrame, AppFramePayload, AppRequestFrame,
    CapabilityAuthority, CapabilityContext, CapabilityToken, MethodMask, FLAG_END_STREAM,
};
use rnet_core::crypto::SecretBytes;
use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{PathNetworkLayer, PathPolicy, SessionTransport};
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag, NodeId};
use rnet_core::wire::{WireReader, WireWriter};
use rnet_l2::L2Node;
use rnet_l3::{AsAuthority, AsTrustAnchor, CrossHostAsNode};

use crate::holepunch::is_safe_test_port;
use crate::http_ingress::{
    error_response, if_none_match_matches, write_http_response, HttpResponse,
};
use crate::newnet_adapter::NewnetSessionAdapter;
use crate::pipeline::{
    current_unix_secs, derive_ephemeral_channel_keys, derive_session_binding_hash,
    load_ephemeral_secret_file, StackError, ZeroizingBytes,
};
use crate::proxy_http::{
    read_proxy_http_request_from_tcp, write_proxy_http_response, ProxyHttpError,
    ProxyIngressConfig, ProxyMethod, ProxyResponse,
};
use crate::site_fs::{etag_for, normalize_http_path};
use crate::site_runtime::{
    build_site_l3_node, combine_session_salts, decode_cap_push_payload, encode_cap_push_payload,
    encode_signed_announce, encode_signed_challenge, finish_http_write,
    mint_scoped_site_capability, punch_newnet_pinhole, random_bytes_16,
    send_beacon_with_skew_margin, ConnSlotGuard, LocalEpochState, RetiredEpochRing,
    SiteAnnounce, SiteChallenge, SiteCtrlMsg, SitePeerPin, SiteSovereignRegistry,
    SiteUnderlayHandle, BEACON_REFRESH_INTERVAL, BEACON_TTL_SECS, CAP_REFRESH_INTERVAL,
    CAP_TTL_SECS, CERT_ROTATE_INTERVAL_SECS, CHALLENGE_COOLDOWN, CHALLENGE_TTL,
    HANDSHAKE_ANNOUNCE_INTERVAL, L3_HEALTH_TIMEOUT, L3_PROBE_INTERVAL, MAGIC_L3_PING,
    MAGIC_L3_PONG, MAX_SAME_EPOCH_CTRL_REPLIES, MAX_SITE_DOMAINS, SESSION_ESTABLISH_TIMEOUT,
    STREAM_CAP_CTRL,
};
use crate::stream_fs::{
    content_range_unsatisfiable, parse_byte_range, write_stream_response_head, RangeParseResult,
    StreamCatalogConfig, StreamChunkProof, StreamChunkVerifier, StreamFileCatalog,
    StreamMerkleManifest, StreamResponseHead, MAX_STREAM_CHUNK_SIZE, STREAM_MANIFEST_LEN,
};

/// Maximum concurrent streaming downloads on `rnet-stream-gateway`.
pub const MAX_STREAM_CONNS: usize = 32;
/// `newnet` frame cap for `rnet-stream-*` (512 KiB cleanly carries 256 KiB chunk + Merkle siblings).
const STREAM_NEWNET_MAX_FRAME_LEN: usize = 512 * 1024;
/// Maximum catalog `chunk_size` supported over `rnet-stream-*` transport (256 KiB).
const MAX_TRANSPORT_STREAM_CHUNK_SIZE: u32 = 256 * 1024;
/// Bounds for operator-configured stream timeouts (`FINDING-W5S-3`).
const MIN_STREAM_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_STREAM_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum queued outbound frames on `rnet-stream-origin` (pull-based -> tiny queue!).
const MAX_STREAM_ORIGIN_OUTBOUND: usize = 64;
/// Default wall-clock HTTP request header timeout on `rnet-stream-gateway`.
pub const DEFAULT_STREAM_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-chunk pull timeout over the 7-layer tunnel.
pub const DEFAULT_STREAM_CHUNK_TIMEOUT: Duration = Duration::from_secs(15);
/// Per-chunk HTTP client socket write timeout (30s stall protection for WAN downloads).
pub const DEFAULT_STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

const MAGIC_STREAM_HEAD_RESP: [u8; 4] = *b"RSHD";
const MAGIC_STREAM_CHUNK_RESP: [u8; 4] = *b"RSPC";
const STREAM_WIRE_VERSION: u8 = 1;
const HDR_STREAM_OP: &str = "x-rnet-stream-op";
const HDR_STREAM_CHUNK: &str = "x-rnet-chunk";

// =========================================================================
// 1. Bounded Streaming Control/Chunk Wire Codecs (`RSHD` / `RSPC`)
// =========================================================================

#[derive(Clone, Debug)]
struct StreamHeadReply {
    status: u16,
    manifest: Option<StreamMerkleManifest>,
    content_type: String,
    etag: String,
    content_disposition: Option<String>,
}

impl StreamHeadReply {
    fn encode(&self) -> Result<Vec<u8>, StackError> {
        let mut w = WireWriter::with_max_len(1024);
        w.write_magic(MAGIC_STREAM_HEAD_RESP)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u8(STREAM_WIRE_VERSION)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u16(self.status)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        match &self.manifest {
            Some(m) => {
                w.write_u8(1).map_err(|e| StackError::Wire(e.to_string()))?;
                let mb = m.encode().map_err(|e| StackError::App(e.to_string()))?;
                w.write_bytes(&mb)
                    .map_err(|e| StackError::Wire(e.to_string()))?;
            }
            None => {
                w.write_u8(0).map_err(|e| StackError::Wire(e.to_string()))?;
            }
        }
        w.write_str_u16(&self.content_type)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_str_u16(&self.etag)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        match &self.content_disposition {
            Some(cd) => {
                w.write_u8(1).map_err(|e| StackError::Wire(e.to_string()))?;
                w.write_str_u16(cd)
                    .map_err(|e| StackError::Wire(e.to_string()))?;
            }
            None => {
                w.write_u8(0).map_err(|e| StackError::Wire(e.to_string()))?;
            }
        }
        Ok(w.into_vec())
    }

    fn decode(bytes: &[u8]) -> Result<Self, StackError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_STREAM_HEAD_RESP)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        if r.read_u8().map_err(|e| StackError::Wire(e.to_string()))? != STREAM_WIRE_VERSION {
            return Err(StackError::Wire("bad stream head version".into()));
        }
        let status = r.read_u16().map_err(|e| StackError::Wire(e.to_string()))?;
        let has_manifest = r.read_u8().map_err(|e| StackError::Wire(e.to_string()))?;
        let manifest = match has_manifest {
            0 => None,
            1 => {
                let mb = r
                    .read_bytes(STREAM_MANIFEST_LEN)
                    .map_err(|e| StackError::Wire(e.to_string()))?;
                let m = StreamMerkleManifest::decode(mb)
                    .map_err(|e| StackError::App(e.to_string()))?;
                m.verify(None).map_err(|e| StackError::App(e.to_string()))?;
                Some(m)
            }
            _ => return Err(StackError::Wire("bad manifest flag".into())),
        };
        let content_type = r
            .read_str_u16(128)
            .map_err(|e| StackError::Wire(e.to_string()))?
            .to_string();
        let etag = r
            .read_str_u16(128)
            .map_err(|e| StackError::Wire(e.to_string()))?
            .to_string();
        let has_cd = r.read_u8().map_err(|e| StackError::Wire(e.to_string()))?;
        let content_disposition = match has_cd {
            0 => None,
            1 => Some(
                r.read_str_u16(256)
                    .map_err(|e| StackError::Wire(e.to_string()))?
                    .to_string(),
            ),
            _ => return Err(StackError::Wire("bad disposition flag".into())),
        };
        r.finish().map_err(|e| StackError::Wire(e.to_string()))?;
        Ok(Self {
            status,
            manifest,
            content_type,
            etag,
            content_disposition,
        })
    }
}

#[derive(Clone, Debug)]
struct StreamChunkReply {
    status: u16,
    proof: Option<StreamChunkProof>,
}

impl StreamChunkReply {
    fn encode(&self) -> Result<Vec<u8>, StackError> {
        let proof_bytes = match &self.proof {
            Some(p) => Some(p.encode().map_err(|e| StackError::App(e.to_string()))?),
            None => None,
        };
        let cap = 16 + proof_bytes.as_ref().map_or(0, Vec::len);
        let mut w = WireWriter::with_max_len(cap.min(STREAM_NEWNET_MAX_FRAME_LEN));
        w.write_magic(MAGIC_STREAM_CHUNK_RESP)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u8(STREAM_WIRE_VERSION)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        w.write_u16(self.status)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        match proof_bytes {
            Some(pb) => {
                w.write_u8(1).map_err(|e| StackError::Wire(e.to_string()))?;
                w.write_len_prefixed_u32(&pb)
                    .map_err(|e| StackError::Wire(e.to_string()))?;
            }
            None => {
                w.write_u8(0).map_err(|e| StackError::Wire(e.to_string()))?;
            }
        }
        Ok(w.into_vec())
    }

    fn decode(bytes: &[u8]) -> Result<Self, StackError> {
        let mut r = WireReader::new(bytes);
        r.expect_magic(MAGIC_STREAM_CHUNK_RESP)
            .map_err(|e| StackError::Wire(e.to_string()))?;
        if r.read_u8().map_err(|e| StackError::Wire(e.to_string()))? != STREAM_WIRE_VERSION {
            return Err(StackError::Wire("bad stream chunk version".into()));
        }
        let status = r.read_u16().map_err(|e| StackError::Wire(e.to_string()))?;
        let has_proof = r.read_u8().map_err(|e| StackError::Wire(e.to_string()))?;
        let proof = match has_proof {
            0 => None,
            1 => {
                let pb = r
                    .read_len_prefixed_u32(STREAM_NEWNET_MAX_FRAME_LEN)
                    .map_err(|e| StackError::Wire(e.to_string()))?;
                Some(
                    StreamChunkProof::decode(pb, MAX_STREAM_CHUNK_SIZE)
                        .map_err(|e| StackError::App(e.to_string()))?,
                )
            }
            _ => return Err(StackError::Wire("bad chunk proof flag".into())),
        };
        r.finish().map_err(|e| StackError::Wire(e.to_string()))?;
        Ok(Self { status, proof })
    }
}

fn bind_stream_newnet_with_retry(
    identity: RnetIdentity,
    bind_addr: SocketAddr,
) -> Result<NewnetSessionAdapter, StackError> {
    let mut last_err = None;
    for attempt in 0..8 {
        match NewnetSessionAdapter::bind_with_profile(
            identity.clone(),
            bind_addr,
            TransportProfile::high_speed_a7(),
            64,
            STREAM_NEWNET_MAX_FRAME_LEN,
        ) {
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
            .unwrap_or_else(|| "stream newnet bind failed".into()),
    ))
}

// =========================================================================
// 2. `StreamOriginDaemon` (Zero-RAM 7-Layer Streaming File Origin)
// =========================================================================

/// Explicit CLI-driven configuration for `rnet-stream-origin` (zero hardcoded IPs/keys/paths).
#[derive(Clone, Debug)]
pub struct StreamOriginConfig {
    pub bind_ip: IpAddr,
    pub peer_ip: IpAddr,
    pub l2_port: u16,
    pub peer_l2_port: u16,
    pub newnet_port: u16,
    pub peer_newnet_port: u16,
    pub as_id: AsId,
    pub jurisdiction: JurisdictionTag,
    pub allowed_jurisdictions: Vec<JurisdictionTag>,
    pub stream_dir: PathBuf,
    pub site_domains: Vec<String>,
    pub identity_key_path: PathBuf,
    pub peer_pub_path: PathBuf,
    pub secret_file_path: Option<PathBuf>,
    pub holepunch: bool,
    pub enforce_safe_ports: bool,
    pub catalog_config: StreamCatalogConfig,
}

impl StreamOriginConfig {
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
        if self.catalog_config.chunk_size > MAX_TRANSPORT_STREAM_CHUNK_SIZE {
            return Err(StackError::Bootstrap(
                "catalog_config.chunk_size exceeds 256 KiB stream transport ceiling".into(),
            ));
        }
        Ok(())
    }
}

/// Live telemetry snapshot for `StreamOriginDaemon`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamOriginTelemetry {
    pub indexed_files: usize,
    pub domains_published: usize,
    pub sessions_established: u64,
    pub l3_pongs_sent: u64,
    pub heads_served: u64,
    pub chunks_served: u64,
    pub requests_denied: u64,
    pub is_ready: bool,
}

#[derive(Default)]
struct StreamOriginMetricsAtomic {
    indexed_files: AtomicUsize,
    domains_published: AtomicUsize,
    sessions_established: AtomicU64,
    l3_pongs_sent: AtomicU64,
    heads_served: AtomicU64,
    chunks_served: AtomicU64,
    requests_denied: AtomicU64,
    is_ready: AtomicBool,
}

impl StreamOriginMetricsAtomic {
    fn snapshot(&self) -> StreamOriginTelemetry {
        StreamOriginTelemetry {
            indexed_files: self.indexed_files.load(Ordering::Relaxed),
            domains_published: self.domains_published.load(Ordering::Relaxed),
            sessions_established: self.sessions_established.load(Ordering::Relaxed),
            l3_pongs_sent: self.l3_pongs_sent.load(Ordering::Relaxed),
            heads_served: self.heads_served.load(Ordering::Relaxed),
            chunks_served: self.chunks_served.load(Ordering::Relaxed),
            requests_denied: self.requests_denied.load(Ordering::Relaxed),
            is_ready: self.is_ready.load(Ordering::Relaxed),
        }
    }
}

/// Handle to a running `StreamOriginDaemon` background thread.
pub struct StreamOriginHandle {
    shutdown: Arc<AtomicBool>,
    metrics: Arc<StreamOriginMetricsAtomic>,
    join: Option<JoinHandle<Result<(), StackError>>>,
}

impl StreamOriginHandle {
    pub fn is_ready(&self) -> bool {
        self.metrics.is_ready.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> StreamOriginTelemetry {
        self.metrics.snapshot()
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn stop(mut self) -> Result<(), StackError> {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            j.join()
                .map_err(|_| StackError::Wire("stream origin thread panicked".into()))?
        } else {
            Ok(())
        }
    }
}

impl Drop for StreamOriginHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct StreamOriginActiveSession {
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

impl Drop for StreamOriginActiveSession {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.session_binding);
    }
}

/// Spawn `StreamOriginDaemon` (indexes multi-GB files with zero full-file RAM retention).
pub fn spawn_stream_origin(cfg: StreamOriginConfig) -> Result<StreamOriginHandle, StackError> {
    cfg.validate()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(StreamOriginMetricsAtomic::default());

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
    let catalog = StreamFileCatalog::load_with_config(&cfg.stream_dir, cfg.catalog_config)
        .map_err(|e| StackError::App(format!("index stream catalog: {e}")))?;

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

    metrics
        .indexed_files
        .store(catalog.len(), Ordering::Relaxed);
    metrics
        .domains_published
        .store(registry.domain_count(), Ordering::Relaxed);

    let shutdown_bg = Arc::clone(&shutdown);
    let metrics_bg = Arc::clone(&metrics);
    let join = thread::Builder::new()
        .name("rnet-stream-origin".into())
        .spawn(move || {
            run_stream_origin_loop(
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
        .map_err(|e| StackError::Wire(format!("spawn stream origin: {e}")))?;

    Ok(StreamOriginHandle {
        shutdown,
        metrics,
        join: Some(join),
    })
}

/// Run `StreamOriginDaemon` synchronously until `shutdown` becomes `true`.
pub fn run_stream_origin_blocking(
    cfg: StreamOriginConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), StackError> {
    let handle = spawn_stream_origin(cfg)?;
    let inner = handle.shutdown_flag();
    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
    }
    inner.store(true, Ordering::SeqCst);
    handle.stop()
}

#[allow(clippy::too_many_arguments)]
fn run_stream_origin_loop(
    cfg: StreamOriginConfig,
    identity: RnetIdentity,
    peer_pin: SitePeerPin,
    session_secret: Option<SecretBytes<32>>,
    catalog: StreamFileCatalog,
    mut registry: SiteSovereignRegistry,
    underlay: SiteUnderlayHandle,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<StreamOriginMetricsAtomic>,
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
    let mut active: Option<StreamOriginActiveSession> = None;
    let mut punched_l2 = !cfg.holepunch;

    while !shutdown.load(Ordering::Relaxed) {
        let now = current_unix_secs();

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

        if !punched_l2 {
            if underlay.hole_punch(Duration::from_millis(500)).is_ok() {
                punched_l2 = true;
            } else {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
        }

        if let Some(sess) = active.as_mut() {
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

            // 1. L2 + L3 health probes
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

            // 2. RNS1 anti-replay control plane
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
                    SiteCtrlMsg::Challenge(_) => {}
                }
            }

            if let Some(new_peer_ann) = restart_with {
                retired_epochs.insert(sess.peer_announce.boot_epoch);
                active = None;
                metrics.is_ready.store(false, Ordering::Relaxed);
                local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
                let reply = local_epoch.to_announce(new_peer_ann.boot_epoch);
                if let Ok(wire) = encode_signed_announce(&identity, gateway_node, &reply) {
                    let _ = underlay.send_ctrl(&wire);
                }
                match establish_stream_origin_session(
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

            // 3. Drive newnet & push `/stream` READ_ONLY capability token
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
                    if let Ok((exp, cap_bytes)) = mint_scoped_site_capability(
                        &cap_authority,
                        origin_node,
                        gateway_node,
                        sess.session_binding,
                        MethodMask::READ_ONLY,
                        "/stream",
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

            // Flush bounded outbound chunk replies
            while let Some(&(sid, _)) = sess.outbound_frames.front() {
                if sess.newnet.pending_tx_bytes() > 1024 * 1024 {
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

            // 4. Serve pull-based capability-verified HEAD/CHUNK requests (constant 256 KiB RAM!)
            let mut app_progress = false;
            for _ in 0..16 {
                if sess.outbound_frames.len() >= MAX_STREAM_ORIGIN_OUTBOUND {
                    break;
                }
                match sess.newnet.recv_session_data_at(now) {
                    Ok(Some(mut dg)) => {
                        app_progress = true;
                        if !dg.peer_node.ct_eq(&gateway_node) || dg.stream_id == STREAM_CAP_CTRL {
                            rnet_asm::secure_zero(&mut dg.payload);
                            continue;
                        }
                        handle_stream_origin_datagram(
                            &dg.payload,
                            dg.stream_id,
                            dg.peer_node,
                            sess.session_binding,
                            now,
                            &mut cap_authority,
                            &catalog,
                            &mut sess.outbound_frames,
                            &metrics,
                        );
                        rnet_asm::secure_zero(&mut dg.payload);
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

        // === HANDSHAKE STATE ===
        underlay.pump_ctrl_only();
        while let Some(msg) = underlay.pop_ctrl() {
            match msg {
                SiteCtrlMsg::Announce(ann) => {
                    if retired_epochs.contains(ann.boot_epoch) {
                        continue;
                    }
                    if ann.ack_peer_epoch == local_epoch.epoch {
                        let reply = local_epoch.to_announce(ann.boot_epoch);
                        if let Ok(wire) = encode_signed_announce(&identity, gateway_node, &reply) {
                            let _ = underlay.send_ctrl(&wire);
                        }
                        match establish_stream_origin_session(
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
fn establish_stream_origin_session(
    cfg: &StreamOriginConfig,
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
) -> Result<StreamOriginActiveSession, StackError> {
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
    let mut newnet = bind_stream_newnet_with_retry(identity.clone(), newnet_addr)?;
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

    Ok(StreamOriginActiveSession {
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
fn handle_stream_origin_datagram(
    payload: &[u8],
    stream_id: u64,
    caller: NodeId,
    session_binding: [u8; 32],
    now_unix: u64,
    cap_authority: &mut CapabilityAuthority,
    catalog: &StreamFileCatalog,
    outbound: &mut VecDeque<(u64, Vec<u8>)>,
    metrics: &StreamOriginMetricsAtomic,
) {
    let Ok(frame) = AppFrame::decode(payload) else {
        return;
    };
    if frame.stream_id != stream_id {
        return;
    }
    let AppFramePayload::Request(mut req) = frame.payload else {
        return;
    };

    let mut op_opt: Option<String> = None;
    let mut chunk_opt: Option<String> = None;
    let mut dup_internal_hdr = false;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case(HDR_STREAM_OP) {
            if op_opt.is_some() {
                dup_internal_hdr = true;
                break;
            }
            op_opt = Some(v.clone());
        } else if k.eq_ignore_ascii_case(HDR_STREAM_CHUNK) {
            if chunk_opt.is_some() {
                dup_internal_hdr = true;
                break;
            }
            chunk_opt = Some(v.clone());
        }
    }
    let op = op_opt.unwrap_or_default();

    let parse_canonical_chunk_idx = |raw: &str| -> Option<u64> {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if raw.len() > 1 && raw.starts_with('0') {
            return None;
        }
        raw.parse::<u64>().ok()
    };

    let auth_res = (|| -> Result<(String, Option<u64>), u16> {
        if dup_internal_hdr || !matches!(op.as_str(), "head" | "chunk") {
            return Err(400);
        }
        let parsed_chunk = match op.as_str() {
            "head" => {
                if chunk_opt.is_some() {
                    return Err(400);
                }
                None
            }
            "chunk" => {
                let raw = chunk_opt.as_deref().ok_or(400u16)?;
                Some(parse_canonical_chunk_idx(raw).ok_or(400u16)?)
            }
            _ => return Err(400),
        };
        if !req.body.is_empty()
            || validate_method(&req.method).is_err()
            || validate_resource_path(&req.resource).is_err()
        {
            return Err(400);
        }
        let method_mask = match req.method.as_str() {
            "GET" => MethodMask::GET,
            "HEAD" => {
                if op == "chunk" {
                    return Err(405);
                }
                MethodMask::HEAD
            }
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
        let Some(path) = req.resource.strip_prefix("/stream") else {
            return Err(403);
        };
        if !path.starts_with('/') {
            return Err(400);
        }
        Ok((path.to_string(), parsed_chunk))
    })();
    req.zeroize_secrets();

    let (site_path, chunk_idx_opt) = match auth_res {
        Ok(v) => v,
        Err(status) => {
            metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
            if outbound.len() < MAX_STREAM_ORIGIN_OUTBOUND {
                if op == "chunk" {
                    let rep = StreamChunkReply {
                        status,
                        proof: None,
                    };
                    if let Ok(w) = rep.encode() {
                        outbound.push_back((stream_id, w));
                    }
                } else {
                    let rep = StreamHeadReply {
                        status,
                        manifest: None,
                        content_type: String::new(),
                        etag: String::new(),
                        content_disposition: None,
                    };
                    if let Ok(w) = rep.encode() {
                        outbound.push_back((stream_id, w));
                    }
                }
            }
            return;
        }
    };

    if op == "chunk" {
        let rep = match (catalog.lookup(&site_path), chunk_idx_opt) {
            (Ok(Some(asset)), Some(idx)) => match catalog.read_verified_chunk(asset, idx) {
                Ok(proof) => {
                    metrics.chunks_served.fetch_add(1, Ordering::Relaxed);
                    StreamChunkReply {
                        status: 200,
                        proof: Some(proof),
                    }
                }
                Err(_) => {
                    metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                    StreamChunkReply {
                        status: 502,
                        proof: None,
                    }
                }
            },
            (Ok(None), _) => StreamChunkReply {
                status: 404,
                proof: None,
            },
            _ => StreamChunkReply {
                status: 400,
                proof: None,
            },
        };
        if outbound.len() < MAX_STREAM_ORIGIN_OUTBOUND {
            if let Ok(w) = rep.encode() {
                outbound.push_back((stream_id, w));
            }
        }
    } else {
        let rep = match catalog.lookup(&site_path) {
            Ok(Some(asset)) => {
                metrics.heads_served.fetch_add(1, Ordering::Relaxed);
                StreamHeadReply {
                    status: 200,
                    manifest: Some(asset.manifest()),
                    content_type: asset.content_type().to_string(),
                    etag: asset.etag().to_string(),
                    content_disposition: asset.content_disposition().map(str::to_string),
                }
            }
            Ok(None) => StreamHeadReply {
                status: 404,
                manifest: None,
                content_type: String::new(),
                etag: String::new(),
                content_disposition: None,
            },
            Err(_) => StreamHeadReply {
                status: 400,
                manifest: None,
                content_type: String::new(),
                etag: String::new(),
                content_disposition: None,
            },
        };
        if outbound.len() < MAX_STREAM_ORIGIN_OUTBOUND {
            if let Ok(w) = rep.encode() {
                outbound.push_back((stream_id, w));
            }
        }
    }
}

// =========================================================================
// 3. `StreamGatewayDaemon` (Zero-RAM Streaming HTTP/1.1 -> 7-Layer Tunnel)
// =========================================================================

/// Explicit CLI-driven configuration for `rnet-stream-gateway` (zero hardcoded IPs/keys).
#[derive(Clone, Debug)]
pub struct StreamGatewayConfig {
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
    pub http_io_timeout: Duration,
    pub chunk_timeout: Duration,
    pub write_timeout: Duration,
}

impl StreamGatewayConfig {
    fn build_ingress_config(&self) -> Result<ProxyIngressConfig, StackError> {
        ProxyIngressConfig::new(&self.allowed_hosts)
            .and_then(|c| c.with_allowed_methods([ProxyMethod::Get, ProxyMethod::Head]))
            .and_then(|c| c.with_max_req_body_bytes(0))
            .and_then(|c| c.with_allowed_req_headers(["range", "if-none-match"]))
            .and_then(|c| c.with_io_timeout(self.http_io_timeout))
            .map_err(|e| StackError::Bootstrap(e.to_string()))
    }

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
        if self.max_conns == 0 || self.max_conns > MAX_STREAM_CONNS {
            return Err(StackError::Bootstrap(
                "max_conns must be within 1..=32".into(),
            ));
        }
        if self.holepunch && self.secret_file_path.is_none() {
            return Err(StackError::Bootstrap(
                "--holepunch requires --secret-file".into(),
            ));
        }
        for (label, d) in [
            ("http_io_timeout", self.http_io_timeout),
            ("chunk_timeout", self.chunk_timeout),
            ("write_timeout", self.write_timeout),
        ] {
            if d < MIN_STREAM_TIMEOUT || d > MAX_STREAM_TIMEOUT {
                return Err(StackError::Bootstrap(format!(
                    "{label} must be within 100ms..=120s"
                )));
            }
        }
        let _ = self.build_ingress_config()?;
        Ok(())
    }
}

/// Live telemetry snapshot for `StreamGatewayDaemon`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamGatewayTelemetry {
    pub http_listen_addr: Option<SocketAddr>,
    pub active_conns: usize,
    pub sessions_established: u64,
    pub l3_pongs_verified: u64,
    pub name_resolutions_verified: u64,
    pub streams_completed: u64,
    pub chunks_verified: u64,
    pub merkle_failures: u64,
    pub is_ready: bool,
}

struct StreamGatewayMetricsAtomic {
    http_listen_addr: Mutex<Option<SocketAddr>>,
    active_conns: AtomicUsize,
    sessions_established: AtomicU64,
    l3_pongs_verified: AtomicU64,
    name_resolutions_verified: AtomicU64,
    streams_completed: AtomicU64,
    chunks_verified: AtomicU64,
    merkle_failures: AtomicU64,
    is_ready: AtomicBool,
}

impl Default for StreamGatewayMetricsAtomic {
    fn default() -> Self {
        Self {
            http_listen_addr: Mutex::new(None),
            active_conns: AtomicUsize::new(0),
            sessions_established: AtomicU64::new(0),
            l3_pongs_verified: AtomicU64::new(0),
            name_resolutions_verified: AtomicU64::new(0),
            streams_completed: AtomicU64::new(0),
            chunks_verified: AtomicU64::new(0),
            merkle_failures: AtomicU64::new(0),
            is_ready: AtomicBool::new(false),
        }
    }
}

impl StreamGatewayMetricsAtomic {
    fn snapshot(&self) -> StreamGatewayTelemetry {
        StreamGatewayTelemetry {
            http_listen_addr: *self
                .http_listen_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            sessions_established: self.sessions_established.load(Ordering::Relaxed),
            l3_pongs_verified: self.l3_pongs_verified.load(Ordering::Relaxed),
            name_resolutions_verified: self.name_resolutions_verified.load(Ordering::Relaxed),
            streams_completed: self.streams_completed.load(Ordering::Relaxed),
            chunks_verified: self.chunks_verified.load(Ordering::Relaxed),
            merkle_failures: self.merkle_failures.load(Ordering::Relaxed),
            is_ready: self.is_ready.load(Ordering::Relaxed),
        }
    }
}

/// Handle to a running `StreamGatewayDaemon`.
pub struct StreamGatewayHandle {
    http_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<StreamGatewayMetricsAtomic>,
    transport_join: Option<JoinHandle<Result<(), StackError>>>,
    accept_join: Option<JoinHandle<()>>,
}

impl StreamGatewayHandle {
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn is_ready(&self) -> bool {
        self.metrics.is_ready.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> StreamGatewayTelemetry {
        self.metrics.snapshot()
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn stop(mut self) -> Result<(), StackError> {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.http_addr, Duration::from_millis(50));
        if let Some(a) = self.accept_join.take() {
            let _ = a.join();
        }
        if let Some(t) = self.transport_join.take() {
            t.join()
                .map_err(|_| StackError::Wire("stream gateway core panicked".into()))?
        } else {
            Ok(())
        }
    }
}

impl Drop for StreamGatewayHandle {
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

enum StreamRpcJob {
    Head {
        method: &'static str,
        canonical_path: String,
        reply_tx: mpsc::SyncSender<Result<StreamHeadReply, u16>>,
    },
    Chunk {
        canonical_path: String,
        chunk_index: u64,
        reply_tx: mpsc::SyncSender<Result<StreamChunkReply, u16>>,
    },
}

enum PendingStreamRpc {
    Head {
        reply_tx: mpsc::SyncSender<Result<StreamHeadReply, u16>>,
        deadline: Instant,
    },
    Chunk {
        reply_tx: mpsc::SyncSender<Result<StreamChunkReply, u16>>,
        deadline: Instant,
    },
}

impl PendingStreamRpc {
    fn deadline(&self) -> Instant {
        match self {
            PendingStreamRpc::Head { deadline, .. } | PendingStreamRpc::Chunk { deadline, .. } => {
                *deadline
            }
        }
    }

    fn fail(self, status: u16) {
        match self {
            PendingStreamRpc::Head { reply_tx, .. } => {
                let _ = reply_tx.try_send(Err(status));
            }
            PendingStreamRpc::Chunk { reply_tx, .. } => {
                let _ = reply_tx.try_send(Err(status));
            }
        }
    }
}

struct StreamGatewayActiveSession {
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
    in_flight: BTreeMap<u64, PendingStreamRpc>,
    same_epoch_ctrl_replies: u8,
    last_same_epoch_reply: Option<Instant>,
    pending_challenge: Option<(u64, [u8; 16], Instant, Instant)>,
}

impl Drop for StreamGatewayActiveSession {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.session_binding);
    }
}

impl StreamGatewayActiveSession {
    fn fail_all_in_flight(&mut self, status: u16) {
        let keys: Vec<u64> = self.in_flight.keys().copied().collect();
        for k in keys {
            if let Some(p) = self.in_flight.remove(&k) {
                p.fail(status);
            }
        }
    }
}

/// Spawn `StreamGatewayDaemon` (7-layer transport core + zero-RAM HTTP/1.1 streaming listener).
pub fn spawn_stream_gateway(cfg: StreamGatewayConfig) -> Result<StreamGatewayHandle, StackError> {
    cfg.validate()?;
    let ingress_cfg = Arc::new(cfg.build_ingress_config()?);
    let shutdown = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(StreamGatewayMetricsAtomic::default());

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
        .map_err(|e| StackError::Wire(format!("bind stream http {}: {e}", cfg.http_bind)))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| StackError::Wire(format!("stream listener nonblocking: {e}")))?;
    let http_addr = listener
        .local_addr()
        .map_err(|e| StackError::Wire(format!("stream local_addr: {e}")))?;
    *metrics
        .http_listen_addr
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(http_addr);

    let (rpc_tx, rpc_rx) = mpsc::sync_channel::<StreamRpcJob>(cfg.max_conns * 2);

    let shutdown_t = Arc::clone(&shutdown);
    let metrics_t = Arc::clone(&metrics);
    let cfg_t = cfg.clone();
    let transport_join = thread::Builder::new()
        .name("rnet-stream-gw-core".into())
        .spawn(move || {
            run_stream_gateway_transport_loop(
                cfg_t,
                identity,
                peer_pin,
                session_secret,
                registry,
                underlay,
                rpc_rx,
                shutdown_t,
                metrics_t,
            )
        })
        .map_err(|e| StackError::Wire(format!("spawn stream gw core: {e}")))?;

    let shutdown_a = Arc::clone(&shutdown);
    let metrics_a = Arc::clone(&metrics);
    let max_conns = cfg.max_conns;
    let io_timeout = cfg.http_io_timeout;
    let chunk_timeout = cfg.chunk_timeout;
    let write_timeout = cfg.write_timeout;
    let accept_join = thread::Builder::new()
        .name("rnet-stream-gw-http".into())
        .spawn(move || {
            run_stream_http_accept_loop(
                listener,
                ingress_cfg,
                rpc_tx,
                max_conns,
                io_timeout,
                chunk_timeout,
                write_timeout,
                shutdown_a,
                metrics_a,
            );
        })
        .map_err(|e| StackError::Wire(format!("spawn stream gw http: {e}")))?;

    Ok(StreamGatewayHandle {
        http_addr,
        shutdown,
        metrics,
        transport_join: Some(transport_join),
        accept_join: Some(accept_join),
    })
}

/// Run `StreamGatewayDaemon` synchronously until `shutdown` becomes `true`.
pub fn run_stream_gateway_blocking(
    cfg: StreamGatewayConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), StackError> {
    let handle = spawn_stream_gateway(cfg)?;
    let inner = handle.shutdown_flag();
    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
    }
    inner.store(true, Ordering::SeqCst);
    handle.stop()
}

#[allow(clippy::too_many_arguments)]
fn run_stream_http_accept_loop(
    listener: TcpListener,
    ingress_cfg: Arc<ProxyIngressConfig>,
    rpc_tx: mpsc::SyncSender<StreamRpcJob>,
    max_conns: usize,
    io_timeout: Duration,
    chunk_timeout: Duration,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<StreamGatewayMetricsAtomic>,
) {
    let active_conns = Arc::new(AtomicUsize::new(0));
    let mut overload_503 = Vec::with_capacity(256);
    let _ = write_http_response(
        &mut overload_503,
        &error_response(503, false).with_referrer_policy("no-referrer"),
    );

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= max_conns {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.write(&overload_503);
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let mut drain = [0u8; 512];
                    let _ = stream.read(&mut drain);
                    continue;
                }
                metrics.active_conns.store(prev + 1, Ordering::Relaxed);
                let guard = ConnSlotGuard {
                    counter: Arc::clone(&active_conns),
                };
                let icfg = Arc::clone(&ingress_cfg);
                let tx = rpc_tx.clone();
                let m = Arc::clone(&metrics);
                let _ = thread::Builder::new()
                    .name("rnet-stream-conn".into())
                    .spawn(move || {
                        let slot = guard;
                        handle_stream_http_client(
                            stream,
                            &icfg,
                            &tx,
                            io_timeout,
                            chunk_timeout,
                            write_timeout,
                            &m,
                        );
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

fn stream_err_resp(status: u16, is_head: bool) -> HttpResponse {
    error_response(status, is_head).with_referrer_policy("no-referrer")
}

fn finish_stream_proxy_err(stream: &mut TcpStream, resp: &ProxyResponse) {
    let _ = write_proxy_http_response(stream, resp);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_nonblocking(true);
    let mut drain = [0u8; 512];
    let _ = stream.read(&mut drain);
}

fn finish_stream_head_write(stream: &mut TcpStream, head: &StreamResponseHead) {
    let _ = write_stream_response_head(stream, head);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_nonblocking(true);
    let mut drain = [0u8; 512];
    let _ = stream.read(&mut drain);
}

#[allow(clippy::too_many_arguments)]
fn handle_stream_http_client(
    mut stream: TcpStream,
    ingress_cfg: &ProxyIngressConfig,
    rpc_tx: &mpsc::SyncSender<StreamRpcJob>,
    io_timeout: Duration,
    chunk_timeout: Duration,
    write_timeout: Duration,
    metrics: &StreamGatewayMetricsAtomic,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    let deadline = Instant::now() + io_timeout;
    let parsed = read_proxy_http_request_from_tcp(&stream, ingress_cfg, deadline);
    let req = match parsed {
        Ok(r) => r,
        Err(ProxyHttpError::ConnectionClosed) => return,
        Err(e) => {
            finish_stream_proxy_err(&mut stream, &e.to_http_response(false));
            return;
        }
    };

    let is_head = req.method == ProxyMethod::Head;
    // Reject duplicate Range or If-None-Match headers fail-closed
    let mut range_hdr: Option<String> = None;
    let mut inm_hdr: Option<String> = None;
    for (k, v) in &req.headers {
        if k == "range" {
            if range_hdr.is_some() {
                finish_http_write(&mut stream, &stream_err_resp(400, is_head));
                return;
            }
            range_hdr = Some(v.clone());
        } else if k == "if-none-match" {
            if inm_hdr.is_some() {
                finish_http_write(&mut stream, &stream_err_resp(400, is_head));
                return;
            }
            inm_hdr = Some(v.clone());
        }
    }

    let Ok(canonical_path) = normalize_http_path(&req.path) else {
        finish_http_write(&mut stream, &stream_err_resp(400, is_head));
        return;
    };

    // 1. Fetch authenticated StreamMerkleManifest + file metadata via rnet-app capability
    let (head_tx, head_rx) = mpsc::sync_channel(1);
    if rpc_tx
        .try_send(StreamRpcJob::Head {
            method: if is_head { "HEAD" } else { "GET" },
            canonical_path: canonical_path.clone(),
            reply_tx: head_tx,
        })
        .is_err()
    {
        finish_http_write(&mut stream, &stream_err_resp(503, is_head));
        return;
    }
    let head_reply = match head_rx.recv_timeout(chunk_timeout) {
        Ok(Ok(r)) => r,
        Ok(Err(code)) => {
            finish_http_write(&mut stream, &stream_err_resp(code, is_head));
            return;
        }
        Err(_) => {
            finish_http_write(&mut stream, &stream_err_resp(503, is_head));
            return;
        }
    };
    if head_reply.status != 200 {
        let code = match head_reply.status {
            400 | 404 | 405 | 502 | 503 => head_reply.status,
            _ => 502,
        };
        finish_http_write(&mut stream, &stream_err_resp(code, is_head));
        return;
    }
    let Some(manifest) = head_reply.manifest else {
        metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
        finish_http_write(&mut stream, &stream_err_resp(502, is_head));
        return;
    };
    if manifest.verify(None).is_err()
        || !rnet_asm::ct_eq_slice(
            head_reply.etag.as_bytes(),
            etag_for(&manifest.root_commitment).as_bytes(),
        )
    {
        metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
        finish_http_write(&mut stream, &stream_err_resp(502, is_head));
        return;
    }

    // 2. Evaluate If-None-Match (304 Not Modified)
    if let Some(ref inm) = inm_hdr {
        if if_none_match_matches(inm, &head_reply.etag) {
            let head = StreamResponseHead {
                status: 304,
                content_type: head_reply.content_type,
                content_length: 0,
                content_range: None,
                etag: Some(head_reply.etag),
                content_disposition: None,
                accept_ranges: true,
                verified_merkle: true,
            };
            finish_stream_head_write(&mut stream, &head);
            metrics.streams_completed.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    // 3. Evaluate RFC 9110 single byte Range (206 / 416) or full 200
    let (status, content_len, content_range, mut verifier) = if let Some(ref rh) = range_hdr {
        match parse_byte_range(rh, manifest.total_len) {
            RangeParseResult::Satisfiable(br) => {
                let Ok(v) = StreamChunkVerifier::new_for_range(manifest.root_commitment, manifest, br)
                else {
                    metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                    finish_http_write(&mut stream, &stream_err_resp(502, is_head));
                    return;
                };
                (
                    206u16,
                    br.len(),
                    Some(br.content_range_header(manifest.total_len)),
                    v,
                )
            }
            RangeParseResult::Unsatisfiable => {
                let head = StreamResponseHead {
                    status: 416,
                    content_type: "text/plain; charset=utf-8".to_string(),
                    content_length: 0,
                    content_range: Some(content_range_unsatisfiable(manifest.total_len)),
                    etag: None,
                    content_disposition: None,
                    accept_ranges: true,
                    verified_merkle: false,
                };
                finish_stream_head_write(&mut stream, &head);
                return;
            }
        }
    } else {
        let Ok(v) = StreamChunkVerifier::new(manifest.root_commitment, manifest) else {
            metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
            finish_http_write(&mut stream, &stream_err_resp(502, is_head));
            return;
        };
        (200u16, manifest.total_len, None, v)
    };

    let resp_head = StreamResponseHead {
        status,
        content_type: head_reply.content_type,
        content_length: content_len,
        content_range,
        etag: Some(head_reply.etag),
        content_disposition: head_reply.content_disposition,
        accept_ranges: true,
        verified_merkle: true,
    };

    // HEAD or 0-byte file: emit verified head and close cleanly!
    if is_head || verifier.is_complete() {
        finish_stream_head_write(&mut stream, &resp_head);
        metrics.streams_completed.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // 4. Zero-RAM chunk-by-chunk pull & BLAKE3 Merkle verification!
    //    Verify the FIRST chunk BEFORE emitting HTTP 200/206 headers so any
    //    first-chunk tamper returns a clean 502 with ZERO unverified bytes.
    let _ = stream.set_write_timeout(Some(write_timeout));
    let mut head_sent = false;
    while !verifier.is_complete() {
        let chunk_idx = verifier.next_chunk_index();
        let (ct_tx, ct_rx) = mpsc::sync_channel(1);
        if rpc_tx
            .try_send(StreamRpcJob::Chunk {
                canonical_path: canonical_path.clone(),
                chunk_index: chunk_idx,
                reply_tx: ct_tx,
            })
            .is_err()
        {
            if !head_sent {
                finish_http_write(&mut stream, &stream_err_resp(503, false));
            }
            return;
        }
        let chunk_reply = match ct_rx.recv_timeout(chunk_timeout) {
            Ok(Ok(r)) => r,
            _ => {
                if !head_sent {
                    finish_http_write(&mut stream, &stream_err_resp(502, false));
                }
                return;
            }
        };
        let Some(proof) = chunk_reply.proof.filter(|_| chunk_reply.status == 200) else {
            metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
            if !head_sent {
                finish_http_write(&mut stream, &stream_err_resp(502, false));
            }
            return;
        };
        let Ok(verified_slice) = verifier.verify_next_chunk(&proof) else {
            metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
            if !head_sent {
                finish_http_write(&mut stream, &stream_err_resp(502, false));
            }
            return;
        };
        if !head_sent {
            if write_stream_response_head(&mut stream, &resp_head).is_err() {
                return;
            }
            head_sent = true;
        }
        if stream.write_all(verified_slice).is_err() {
            return;
        }
        metrics.chunks_verified.fetch_add(1, Ordering::Relaxed);
    }

    if verifier.finish().is_ok() {
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        metrics.streams_completed.fetch_add(1, Ordering::Relaxed);
    } else {
        metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_stream_gateway_transport_loop(
    cfg: StreamGatewayConfig,
    identity: RnetIdentity,
    peer_pin: SitePeerPin,
    session_secret: Option<SecretBytes<32>>,
    mut registry: SiteSovereignRegistry,
    underlay: SiteUnderlayHandle,
    rpc_rx: mpsc::Receiver<StreamRpcJob>,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<StreamGatewayMetricsAtomic>,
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
    let mut active: Option<StreamGatewayActiveSession> = None;
    let mut punched_l2 = !cfg.holepunch;

    while !shutdown.load(Ordering::Relaxed) {
        let now = current_unix_secs();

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
            drain_stream_rpcs_unavailable(&rpc_rx);
            if underlay.hole_punch(Duration::from_millis(500)).is_ok() {
                punched_l2 = true;
            } else {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
        }

        if let Some(sess) = active.as_mut() {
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
                sess.fail_all_in_flight(503);
                retired_epochs.insert(sess.peer_announce.boot_epoch);
                active = None;
                metrics.is_ready.store(false, Ordering::Relaxed);
                local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
                pending_peer = None;
                last_announce_tx = None;
                continue;
            }

            // 1. L2 + L3 health probes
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

            // 2. RNS1 anti-replay control plane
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
                sess.fail_all_in_flight(503);
                retired_epochs.insert(sess.peer_announce.boot_epoch);
                active = None;
                metrics.is_ready.store(false, Ordering::Relaxed);
                local_epoch = LocalEpochState::generate(&identity, cfg.as_id, cfg.jurisdiction)?;
                let reply = local_epoch.to_announce(new_peer_ann.boot_epoch);
                if let Ok(wire) = encode_signed_announce(&identity, origin_node, &reply) {
                    let _ = underlay.send_ctrl(&wire);
                }
                match establish_stream_gateway_session(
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

            // 3. Drive newnet & deliver head/chunk replies to waiting HTTP workers
            let _ = sess.newnet.poll_at(now);
            if !sess.ready
                && !sess.newnet.is_peer_connected(origin_node)
                && sess.last_nn_connect_tx.elapsed() >= Duration::from_millis(800)
            {
                let _ = sess.newnet.connect_peer_at(origin_node, now);
                sess.last_nn_connect_tx = Instant::now();
            }

            let mut app_progress = false;
            for _ in 0..32 {
                match sess.newnet.recv_session_data_at(now) {
                    Ok(Some(mut dg)) => {
                        app_progress = true;
                        if !dg.peer_node.ct_eq(&origin_node) {
                            rnet_asm::secure_zero(&mut dg.payload);
                            continue;
                        }
                        if dg.stream_id == STREAM_CAP_CTRL {
                            if let Some((exp, cap_bytes)) = decode_cap_push_payload(&dg.payload) {
                                if exp > now {
                                    sess.capability = Some((exp, cap_bytes));
                                }
                            }
                            rnet_asm::secure_zero(&mut dg.payload);
                            continue;
                        }
                        if let Some(pending) = sess.in_flight.remove(&dg.stream_id) {
                            match pending {
                                PendingStreamRpc::Head { reply_tx, .. } => {
                                    match StreamHeadReply::decode(&dg.payload) {
                                        Ok(rep) => {
                                            let _ = reply_tx.try_send(Ok(rep));
                                        }
                                        Err(_) => {
                                            let _ = reply_tx.try_send(Err(502));
                                        }
                                    }
                                }
                                PendingStreamRpc::Chunk { reply_tx, .. } => {
                                    match StreamChunkReply::decode(&dg.payload) {
                                        Ok(rep) => {
                                            let _ = reply_tx.try_send(Ok(rep));
                                        }
                                        Err(_) => {
                                            let _ = reply_tx.try_send(Err(502));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }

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

            // Reap timed-out RPCs
            let expired_ids: Vec<u64> = sess
                .in_flight
                .iter()
                .filter(|(_, p)| Instant::now() >= p.deadline())
                .map(|(&id, _)| id)
                .collect();
            for sid in expired_ids {
                if let Some(p) = sess.in_flight.remove(&sid) {
                    p.fail(502);
                }
            }

            // 4. Dispatch pull-based Head / Chunk RPCs (carrying scrubbed CapabilityToken!)
            for _ in 0..32 {
                let Ok(job) = rpc_rx.try_recv() else {
                    break;
                };
                app_progress = true;
                if !sess.ready || sess.in_flight.len() >= cfg.max_conns * 2 {
                    fail_stream_rpc(job, 503);
                    continue;
                }
                let Some((_, ref cap_bytes)) = sess.capability else {
                    fail_stream_rpc(job, 503);
                    continue;
                };
                let sid = sess.next_stream_id;
                sess.next_stream_id = sess.next_stream_id.wrapping_add(1).max(1);
                let (method, path, headers, pending) = match job {
                    StreamRpcJob::Head {
                        method,
                        canonical_path,
                        reply_tx,
                    } => (
                        method,
                        canonical_path,
                        vec![(HDR_STREAM_OP.to_string(), "head".to_string())],
                        PendingStreamRpc::Head {
                            reply_tx,
                            deadline: Instant::now() + cfg.chunk_timeout,
                        },
                    ),
                    StreamRpcJob::Chunk {
                        canonical_path,
                        chunk_index,
                        reply_tx,
                    } => (
                        "GET",
                        canonical_path,
                        vec![
                            (HDR_STREAM_OP.to_string(), "chunk".to_string()),
                            (HDR_STREAM_CHUNK.to_string(), chunk_index.to_string()),
                        ],
                        PendingStreamRpc::Chunk {
                            reply_tx,
                            deadline: Instant::now() + cfg.chunk_timeout,
                        },
                    ),
                };
                let mut req_frame = AppFrame {
                    flags: FLAG_END_STREAM,
                    stream_id: sid,
                    payload: AppFramePayload::Request(AppRequestFrame {
                        method: method.to_string(),
                        resource: format!("/stream{path}"),
                        headers,
                        capability_bytes: cap_bytes.to_vec_copy(),
                        body: Vec::new(),
                    }),
                };
                let wire_res = req_frame.encode();
                if let AppFramePayload::Request(ref mut rf) = req_frame.payload {
                    rf.zeroize_secrets();
                }
                let Ok(raw_wire) = wire_res else {
                    pending.fail(400);
                    continue;
                };
                let wire = ZeroizingBytes::new(raw_wire);
                if sess
                    .newnet
                    .send_session_data(origin_node, sid, wire.as_slice())
                    .is_ok()
                {
                    sess.in_flight.insert(sid, pending);
                } else {
                    pending.fail(503);
                }
            }
            let _ = sess.newnet.poll_at(now);

            if !l3_progress && !app_progress {
                thread::sleep(Duration::from_millis(1));
            }
            continue;
        }

        // === HANDSHAKE STATE ===
        drain_stream_rpcs_unavailable(&rpc_rx);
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
                        match establish_stream_gateway_session(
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
        sess.fail_all_in_flight(503);
    }
    drain_stream_rpcs_unavailable(&rpc_rx);
    metrics.is_ready.store(false, Ordering::Relaxed);
    Ok(())
}

fn fail_stream_rpc(job: StreamRpcJob, status: u16) {
    match job {
        StreamRpcJob::Head { reply_tx, .. } => {
            let _ = reply_tx.try_send(Err(status));
        }
        StreamRpcJob::Chunk { reply_tx, .. } => {
            let _ = reply_tx.try_send(Err(status));
        }
    }
}

fn drain_stream_rpcs_unavailable(rpc_rx: &mpsc::Receiver<StreamRpcJob>) {
    while let Ok(job) = rpc_rx.try_recv() {
        fail_stream_rpc(job, 503);
    }
}

#[allow(clippy::too_many_arguments)]
fn establish_stream_gateway_session(
    cfg: &StreamGatewayConfig,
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
    metrics: &StreamGatewayMetricsAtomic,
) -> Result<StreamGatewayActiveSession, StackError> {
    let now = current_unix_secs();
    let origin_node = peer_pin.node_id();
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
    l3.link_mut()
        .initiate_link(InterfaceId(1), peer_l2_addr.to_string(), Some(origin_node), 1)
        .map_err(|e| StackError::Link(e.to_string()))?;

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
    let mut newnet = bind_stream_newnet_with_retry(identity.clone(), newnet_addr)?;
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

    let combined_salt =
        combine_session_salts(&peer_announce.salt_share, local_epoch.salt_share.as_bytes());
    let session_binding = derive_session_binding_hash(
        &identity.ed25519_pub(),
        &identity.x25519_pub(),
        &peer_pin.ed25519_pub,
        &peer_pin.x25519_pub,
        combined_salt.as_bytes(),
    )?;

    Ok(StreamGatewayActiveSession {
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
        same_epoch_ctrl_replies: 0,
        last_same_epoch_reply: None,
        pending_challenge: None,
    })
}

impl fmt::Display for StreamOriginTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ready={} files={} domains={} sessions={} l3_pongs={} heads={} chunks={} denied={}",
            self.is_ready,
            self.indexed_files,
            self.domains_published,
            self.sessions_established,
            self.l3_pongs_sent,
            self.heads_served,
            self.chunks_served,
            self.requests_denied
        )
    }
}

impl fmt::Display for StreamGatewayTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ready={} active_conns={} sessions={} l3_pongs={} name_ok={} streams={} chunks={} merkle_fail={}",
            self.is_ready,
            self.active_conns,
            self.sessions_established,
            self.l3_pongs_verified,
            self.name_resolutions_verified,
            self.streams_completed,
            self.chunks_verified,
            self.merkle_failures
        )
    }
}
