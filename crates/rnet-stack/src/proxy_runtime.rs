//! Standing 7-layer RedeemedNet hardened dynamic HTTP/1.1 reverse-proxy origin
//! & gateway runtime (`rnet-proxy-origin` <-> `rnet-proxy-gateway`):
//! - Layer 5.5 (`rnet-name`): blinded DHT + 256-bit SMT + 2/3 witness-quorum STH.
//! - Layer 2 (`rnet-l2`) + Layer 3 (`rnet-l3`): `SiteUnderlayHandle` (`RNS1`
//!   anti-replay Challenge->Confirm) + Quad-DH + chained `PathBeacon`s +
//!   `wc_mac_m127` Hop Fields + geofence + continuous signed L3 health probes.
//! - Layer 4/5 (`newnet`): Wire v2 BBRv1 + 24h `NEWNET-CERT1` with 12h rotation.
//! - Layer 7 (`rnet-app`): strictly attenuated `CapabilityToken` scoped to
//!   `path_prefix = "/proxy"` and `GET | HEAD | POST | RPC(OPTIONS)`, carrying
//!   64 KiB BLAKE3 Merkle-verified request (`RPRQ`, exact raw POST body preserved
//!   for HMAC verification) and response (`RPRS`) streams.
//! - Hardened HTTP/1.1 ingress (`proxy_http`) with wall-clock `DeadlineReader`
//!   covering BOTH headers and POST bodies, bounded concurrency (`MAX_CONNS=64`),
//!   non-blocking overload `503`, SSRF loopback guard, and `ZeroizingBytes` /
//!   `SecretBytes<32>` secret scrubbing (`SEC-CORE-06`).

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::RngCore;
use rnet_app::{
    validate_method, validate_resource_path, AppFrame, AppFramePayload, AppRequestFrame,
    AppResponseFrame, CapabilityAuthority, CapabilityContext, CapabilityToken,
    IncrementalMerkleVerifier, MerkleManifest, MerkleObject, MethodMask, FLAG_END_STREAM,
    FLAG_HAS_MERKLE, MAX_CHUNK_SIZE, MAX_OBJECT_LEN,
};
use rnet_core::crypto::SecretBytes;
use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{PathNetworkLayer, PathPolicy, SessionTransport};
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag, NodeId};
use rnet_l2::L2Node;
use rnet_l3::{AsAuthority, AsTrustAnchor, CrossHostAsNode};

use crate::holepunch::is_safe_test_port;
use crate::newnet_adapter::NewnetSessionAdapter;
use crate::pipeline::{
    current_unix_secs, derive_ephemeral_channel_keys, derive_session_binding_hash,
    load_ephemeral_secret_file, StackError, ZeroizingBytes,
};
use crate::proxy_http::{
    forward_loopback_http, proxy_error_response, read_proxy_http_request_from_tcp,
    write_proxy_http_response, ProxyHttpError, ProxyIngressConfig, ProxyMethod, ProxyRequest,
    ProxyResponse, TcpDeadlineWriter, DEFAULT_MAX_PROXY_REQ_BODY_BYTES,
    DEFAULT_MAX_PROXY_RESP_BODY_BYTES,
};
use crate::site_runtime::{
    bind_newnet_with_retry, build_site_l3_node, combine_session_salts, decode_cap_push_payload,
    encode_cap_push_payload, encode_signed_announce, encode_signed_challenge,
    mint_scoped_site_capability, punch_newnet_pinhole, random_bytes_16,
    send_beacon_with_skew_margin, ConnSlotGuard, LocalEpochState, RetiredEpochRing,
    SiteAnnounce, SiteChallenge, SiteCtrlMsg, SitePeerPin, SiteSovereignRegistry,
    SiteUnderlayHandle, BEACON_REFRESH_INTERVAL, BEACON_TTL_SECS, CAP_REFRESH_INTERVAL,
    CAP_TTL_SECS, CERT_ROTATE_INTERVAL_SECS, CHALLENGE_COOLDOWN, CHALLENGE_TTL,
    HANDSHAKE_ANNOUNCE_INTERVAL, L3_HEALTH_TIMEOUT, L3_PROBE_INTERVAL, MAGIC_L3_PING,
    MAGIC_L3_PONG, MAX_GATEWAY_CONNS, MAX_GATEWAY_INFLIGHT_BYTES, MAX_ORIGIN_OUTBOUND_FRAMES,
    MAX_SAME_EPOCH_CTRL_REPLIES, MAX_SITE_DOMAINS, ORIGIN_OUTBOUND_ERR_HEADROOM,
    SESSION_ESTABLISH_TIMEOUT, STREAM_CAP_CTRL,
};

/// Default proxy chunk size for BLAKE3 Merkle request/response framing (64 KiB).
const PROXY_MERKLE_CHUNK_SIZE: u32 = MAX_CHUNK_SIZE;
/// Aggregate RAM ceiling for in-flight request reassembly on `rnet-proxy-origin` (16 MiB).
pub const MAX_PROXY_ORIGIN_INFLIGHT_BYTES: usize = 16 * 1024 * 1024;
/// Aggregate RAM ceiling for queued outbound Merkle frames on BOTH origin & gateway (16 MiB).
pub const MAX_PROXY_OUTBOUND_BYTES: usize = 16 * 1024 * 1024;
/// Extra wire envelope overhead allowed above raw request/response body caps (64 KiB).
const PROXY_WIRE_HEADROOM_BYTES: usize = 64 * 1024;
/// Default loopback upstream forward timeout.
pub const DEFAULT_PROXY_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);
/// Default gateway end-to-end fetch timeout for dynamic backends.
pub const DEFAULT_PROXY_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// Default HTTP/1.1 wall-clock ingress deadline (headers + up to 1 MiB POST body).
pub const DEFAULT_PROXY_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_PROXY_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_PROXY_TIMEOUT: Duration = Duration::from_secs(120);

const HDR_REQ_MANIFEST: &str = "x-rnet-req-manifest";

fn method_to_l7(m: ProxyMethod) -> (&'static str, MethodMask) {
    match m {
        ProxyMethod::Get => ("GET", MethodMask::GET),
        ProxyMethod::Head => ("HEAD", MethodMask::HEAD),
        ProxyMethod::Post => ("POST", MethodMask::POST),
        ProxyMethod::Options => ("RPC", MethodMask::RPC),
        ProxyMethod::Put => ("PUT", MethodMask::PUT),
        ProxyMethod::Patch => ("RPC", MethodMask::RPC),
        ProxyMethod::Delete => ("DELETE", MethodMask::DELETE),
    }
}

fn allowed_proxy_method_mask() -> MethodMask {
    MethodMask::GET
        .union(MethodMask::HEAD)
        .union(MethodMask::POST)
        .union(MethodMask::RPC)
}

fn finish_proxy_http_write(stream: &mut TcpStream, resp: &ProxyResponse, io_timeout: Duration) {
    {
        let mut writer = TcpDeadlineWriter::new(stream, Instant::now() + io_timeout);
        let _ = write_proxy_http_response(&mut writer, resp);
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_nonblocking(true);
    let mut drain = [0u8; 512];
    let _ = stream.read(&mut drain);
}

// =========================================================================
// 1. Bounded Incremental Merkle Assembler for `RPRQ` / `RPRS` Wire Blobs
// =========================================================================

struct ProxyMerkleAssembler {
    expected_root: [u8; 32],
    verifier: Option<IncrementalMerkleVerifier>,
    buf: Vec<u8>,
}

impl Drop for ProxyMerkleAssembler {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.buf);
    }
}

impl ProxyMerkleAssembler {
    fn begin(manifest: MerkleManifest, max_wire_bytes: usize) -> Result<Self, StackError> {
        let cap = max_wire_bytes.min(MAX_OBJECT_LEN);
        if manifest.total_len > cap as u64 {
            return Err(StackError::App("proxy merkle wire payload exceeds cap".into()));
        }
        let expected_root = manifest.root_commitment;
        let verifier = IncrementalMerkleVerifier::new(expected_root, manifest)
            .map_err(|e| StackError::App(e.to_string()))?;
        let alloc = usize::try_from(manifest.total_len)
            .map_err(|_| StackError::App("proxy merkle total_len overflow".into()))?;
        Ok(Self {
            expected_root,
            verifier: Some(verifier),
            buf: Vec::with_capacity(alloc),
        })
    }

    fn push_chunk(&mut self, proof: &rnet_app::MerkleChunkProof) -> Result<(), StackError> {
        let verifier = self
            .verifier
            .as_mut()
            .ok_or_else(|| StackError::App("proxy merkle verifier consumed".into()))?;
        let chunk = verifier
            .verify_next_chunk(proof)
            .map_err(|e| StackError::App(e.to_string()))?;
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.verifier
            .as_ref()
            .is_some_and(IncrementalMerkleVerifier::is_complete)
    }

    fn finish(mut self) -> Result<ZeroizingBytes, StackError> {
        let verifier = self
            .verifier
            .take()
            .ok_or_else(|| StackError::App("proxy merkle verifier consumed".into()))?;
        let final_root = verifier
            .finish()
            .map_err(|e| StackError::App(e.to_string()))?;
        if !rnet_asm::ct_eq_32(&final_root, &self.expected_root) {
            return Err(StackError::App("proxy merkle root mismatch".into()));
        }
        let bytes = core::mem::take(&mut self.buf);
        Ok(ZeroizingBytes::new(bytes))
    }
}

fn encode_manifest_hex(manifest: &MerkleManifest) -> Result<String, StackError> {
    let mut w = rnet_core::wire::WireWriter::with_max_len(rnet_app::MERKLE_MANIFEST_LEN);
    manifest
        .write_to(&mut w)
        .map_err(|e| StackError::Wire(e.to_string()))?;
    Ok(hex::encode(w.as_slice()))
}

fn decode_manifest_hex(hex_str: &str) -> Result<MerkleManifest, StackError> {
    if hex_str.len() != rnet_app::MERKLE_MANIFEST_LEN * 2 {
        return Err(StackError::Wire("bad proxy manifest hex length".into()));
    }
    let raw = hex::decode(hex_str).map_err(|_| StackError::Wire("bad proxy manifest hex".into()))?;
    let mut r = rnet_core::wire::WireReader::new(&raw);
    let m = MerkleManifest::read_from(&mut r).map_err(|e| StackError::Wire(e.to_string()))?;
    r.finish().map_err(|e| StackError::Wire(e.to_string()))?;
    m.verify(None)
        .map_err(|e| StackError::App(e.to_string()))?;
    Ok(m)
}

// =========================================================================
// 2. `ProxyOriginDaemon` (7-Layer Dynamic Origin -> Loopback HTTP/1.1 Backend)
// =========================================================================

/// Explicit CLI-driven configuration for `rnet-proxy-origin` (zero hardcoded IPs/keys).
#[derive(Clone, Debug)]
pub struct ProxyOriginConfig {
    pub upstream_addr: SocketAddr,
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
    pub max_req_body_bytes: usize,
    pub max_resp_body_bytes: usize,
    pub upstream_timeout: Duration,
    pub denied_path_prefixes: Vec<String>,
    pub extra_allowed_req_headers: Vec<String>,
}

impl ProxyOriginConfig {
    pub fn build_ingress_config(&self) -> Result<ProxyIngressConfig, StackError> {
        ProxyIngressConfig::new(&self.allowed_hosts)
            .and_then(|c| c.with_max_req_body_bytes(self.max_req_body_bytes))
            .and_then(|c| c.with_max_resp_body_bytes(self.max_resp_body_bytes))
            .and_then(|c| c.with_denied_path_prefixes(&self.denied_path_prefixes))
            .and_then(|c| c.with_extra_allowed_req_headers(&self.extra_allowed_req_headers))
            .and_then(|c| c.with_io_timeout(self.upstream_timeout))
            .map_err(|e| StackError::Bootstrap(e.to_string()))
    }

    pub fn validate(&self) -> Result<(), StackError> {
        // Strict SSRF guard: upstream backend MUST be loopback!
        if !self.upstream_addr.ip().is_loopback() || self.upstream_addr.port() == 0 {
            return Err(StackError::Bootstrap(
                "upstream_addr must be a valid loopback SocketAddr (SSRF guard)".into(),
            ));
        }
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
        if self.max_conns == 0 || self.max_conns > MAX_GATEWAY_CONNS {
            return Err(StackError::Bootstrap(
                "max_conns must be within 1..=64".into(),
            ));
        }
        if self.holepunch && self.secret_file_path.is_none() {
            return Err(StackError::Bootstrap(
                "--holepunch requires --secret-file".into(),
            ));
        }
        if self.upstream_timeout < MIN_PROXY_TIMEOUT || self.upstream_timeout > MAX_PROXY_TIMEOUT {
            return Err(StackError::Bootstrap(
                "upstream_timeout must be within 100ms..=120s".into(),
            ));
        }
        let _ = self.build_ingress_config()?;
        Ok(())
    }
}

/// Live runtime telemetry for `ProxyOriginDaemon`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyOriginTelemetry {
    pub domains_published: usize,
    pub sessions_established: u64,
    pub l3_pongs_sent: u64,
    pub requests_proxied: u64,
    pub requests_denied: u64,
    pub upstream_errors: u64,
    pub is_ready: bool,
}

#[derive(Default)]
struct ProxyOriginMetricsAtomic {
    domains_published: AtomicUsize,
    sessions_established: AtomicU64,
    l3_pongs_sent: AtomicU64,
    requests_proxied: AtomicU64,
    requests_denied: AtomicU64,
    upstream_errors: AtomicU64,
    is_ready: AtomicBool,
}

impl ProxyOriginMetricsAtomic {
    fn snapshot(&self) -> ProxyOriginTelemetry {
        ProxyOriginTelemetry {
            domains_published: self.domains_published.load(Ordering::Relaxed),
            sessions_established: self.sessions_established.load(Ordering::Relaxed),
            l3_pongs_sent: self.l3_pongs_sent.load(Ordering::Relaxed),
            requests_proxied: self.requests_proxied.load(Ordering::Relaxed),
            requests_denied: self.requests_denied.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            is_ready: self.is_ready.load(Ordering::Relaxed),
        }
    }
}

/// Handle to a running `ProxyOriginDaemon` background thread.
pub struct ProxyOriginHandle {
    shutdown: Arc<AtomicBool>,
    metrics: Arc<ProxyOriginMetricsAtomic>,
    join: Option<JoinHandle<Result<(), StackError>>>,
}

impl ProxyOriginHandle {
    pub fn is_ready(&self) -> bool {
        self.metrics.is_ready.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> ProxyOriginTelemetry {
        self.metrics.snapshot()
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn stop(mut self) -> Result<(), StackError> {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            j.join()
                .map_err(|_| StackError::Wire("proxy origin thread panicked".into()))?
        } else {
            Ok(())
        }
    }
}

impl Drop for ProxyOriginHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct PendingOriginReq {
    expected_method: ProxyMethod,
    expected_path: String,
    reserved_bytes: usize,
    deadline: Instant,
    assembler: ProxyMerkleAssembler,
}

struct CompletedUpstreamJob {
    session_epoch: u64,
    stream_id: u64,
    result: Result<ProxyResponse, u16>,
}

struct ProxyOriginActiveSession {
    local_epoch_id: u64,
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
    pending_reqs: BTreeMap<u64, PendingOriginReq>,
    pending_req_bytes: usize,
    outbound_frames: VecDeque<(u64, ZeroizingBytes)>,
    outbound_bytes: usize,
}

impl Drop for ProxyOriginActiveSession {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.session_binding);
    }
}

/// Spawn `ProxyOriginDaemon` on a dedicated background thread.
pub fn spawn_proxy_origin(cfg: ProxyOriginConfig) -> Result<ProxyOriginHandle, StackError> {
    cfg.validate()?;
    let ingress_cfg = Arc::new(cfg.build_ingress_config()?);
    let shutdown = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(ProxyOriginMetricsAtomic::default());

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
        .domains_published
        .store(registry.domain_count(), Ordering::Relaxed);

    let shutdown_bg = Arc::clone(&shutdown);
    let metrics_bg = Arc::clone(&metrics);
    let join = thread::Builder::new()
        .name("rnet-proxy-origin".into())
        .spawn(move || {
            run_proxy_origin_loop(
                cfg,
                ingress_cfg,
                identity,
                peer_pin,
                session_secret,
                registry,
                underlay,
                shutdown_bg,
                metrics_bg,
            )
        })
        .map_err(|e| StackError::Wire(format!("spawn proxy origin: {e}")))?;

    Ok(ProxyOriginHandle {
        shutdown,
        metrics,
        join: Some(join),
    })
}

/// Run `ProxyOriginDaemon` synchronously until `shutdown` becomes `true`.
pub fn run_proxy_origin_blocking(
    cfg: ProxyOriginConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), StackError> {
    let handle = spawn_proxy_origin(cfg)?;
    let inner = handle.shutdown_flag();
    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
    }
    inner.store(true, Ordering::SeqCst);
    handle.stop()
}

#[allow(clippy::too_many_arguments)]
fn run_proxy_origin_loop(
    cfg: ProxyOriginConfig,
    ingress_cfg: Arc<ProxyIngressConfig>,
    identity: RnetIdentity,
    peer_pin: SitePeerPin,
    session_secret: Option<SecretBytes<32>>,
    mut registry: SiteSovereignRegistry,
    underlay: SiteUnderlayHandle,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<ProxyOriginMetricsAtomic>,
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
    let mut active: Option<ProxyOriginActiveSession> = None;
    let mut punched_l2 = !cfg.holepunch;

    let (done_tx, done_rx) = mpsc::sync_channel::<CompletedUpstreamJob>(cfg.max_conns * 2);
    let active_workers = Arc::new(AtomicUsize::new(0));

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

            // 1. L2 + L3 + signed health probes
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
                match establish_proxy_origin_session(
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

            // 3. Drive newnet & push `/proxy` scoped capability token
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
                        allowed_proxy_method_mask(),
                        "/proxy",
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

            // 4. Drain completed async loopback upstream jobs and Merkle-encode responses
            let mut app_progress = false;
            while let Ok(done) = done_rx.try_recv() {
                if done.session_epoch != sess.local_epoch_id {
                    continue;
                }
                app_progress = true;
                match done.result {
                    Ok(resp) => {
                        metrics.requests_proxied.fetch_add(1, Ordering::Relaxed);
                        enqueue_proxy_merkle_response(
                            &mut sess.outbound_frames,
                            &mut sess.outbound_bytes,
                            done.stream_id,
                            &resp,
                            cfg.max_resp_body_bytes,
                        );
                    }
                    Err(status) => {
                        metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                        enqueue_proxy_origin_error(
                            &mut sess.outbound_frames,
                            &mut sess.outbound_bytes,
                            done.stream_id,
                            status,
                        );
                    }
                }
            }

            // Reap stalled partial request streams
            let stale_ids: Vec<u64> = sess
                .pending_reqs
                .iter()
                .filter(|(_, p)| Instant::now() >= p.deadline)
                .map(|(&id, _)| id)
                .collect();
            for sid in stale_ids {
                if let Some(p) = sess.pending_reqs.remove(&sid) {
                    sess.pending_req_bytes =
                        sess.pending_req_bytes.saturating_sub(p.reserved_bytes);
                    enqueue_proxy_origin_error(
                        &mut sess.outbound_frames,
                        &mut sess.outbound_bytes,
                        sid,
                        408,
                    );
                }
            }

            // Flush bounded outbound frames
            while let Some(&(sid, _)) = sess.outbound_frames.front() {
                if sess.newnet.pending_tx_bytes() > 512 * 1024 {
                    let _ = sess.newnet.poll_at(now);
                    break;
                }
                if let Some((_, bytes)) = sess.outbound_frames.pop_front() {
                    let blen = bytes.as_slice().len();
                    if sess
                        .newnet
                        .send_session_data(gateway_node, sid, bytes.as_slice())
                        .is_err()
                    {
                        sess.outbound_frames.push_front((sid, bytes));
                        break;
                    }
                    sess.outbound_bytes = sess.outbound_bytes.saturating_sub(blen);
                }
            }

            // 5. Handle incoming Layer 7 `AppFrame` proxy requests + Merkle chunks
            for _ in 0..64 {
                match sess.newnet.recv_session_data_at(now) {
                    Ok(Some(mut dg)) => {
                        app_progress = true;
                        if !dg.peer_node.ct_eq(&gateway_node) || dg.stream_id == STREAM_CAP_CTRL {
                            rnet_asm::secure_zero(&mut dg.payload);
                            continue;
                        }
                        handle_proxy_origin_datagram(
                            sess,
                            &cfg,
                            &ingress_cfg,
                            dg.stream_id,
                            &dg.payload,
                            dg.peer_node,
                            now,
                            &mut cap_authority,
                            &done_tx,
                            &active_workers,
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
                        match establish_proxy_origin_session(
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
fn establish_proxy_origin_session(
    cfg: &ProxyOriginConfig,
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
) -> Result<ProxyOriginActiveSession, StackError> {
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

    Ok(ProxyOriginActiveSession {
        local_epoch_id: local_epoch.epoch,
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
        pending_reqs: BTreeMap::new(),
        pending_req_bytes: 0,
        outbound_frames: VecDeque::new(),
        outbound_bytes: 0,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_proxy_origin_datagram(
    sess: &mut ProxyOriginActiveSession,
    cfg: &ProxyOriginConfig,
    ingress_cfg: &Arc<ProxyIngressConfig>,
    stream_id: u64,
    payload: &[u8],
    caller: NodeId,
    now_unix: u64,
    cap_authority: &mut CapabilityAuthority,
    done_tx: &mpsc::SyncSender<CompletedUpstreamJob>,
    active_workers: &Arc<AtomicUsize>,
    metrics: &ProxyOriginMetricsAtomic,
) {
    let Ok(frame) = AppFrame::decode(payload) else {
        return;
    };
    if frame.stream_id != stream_id {
        return;
    }

    match frame.payload {
        AppFramePayload::Request(mut req_frame) => {
            let auth_res = (|| -> Result<(ProxyMethod, String, MerkleManifest), u16> {
                if (frame.flags & FLAG_END_STREAM) != 0
                    || !req_frame.body.is_empty()
                    || validate_method(&req_frame.method).is_err()
                    || validate_resource_path(&req_frame.resource).is_err()
                {
                    return Err(400);
                }
                let (method_mask, expected_method) = match req_frame.method.as_str() {
                    "GET" => (MethodMask::GET, ProxyMethod::Get),
                    "HEAD" => (MethodMask::HEAD, ProxyMethod::Head),
                    "POST" => (MethodMask::POST, ProxyMethod::Post),
                    "RPC" => (MethodMask::RPC, ProxyMethod::Options),
                    _ => return Err(405),
                };
                let token =
                    CapabilityToken::decode(&req_frame.capability_bytes).map_err(|_| 403u16)?;
                let ctx = CapabilityContext {
                    holder: caller,
                    session_binding_hash: sess.session_binding,
                    method: method_mask,
                    resource: &req_frame.resource,
                    now_unix,
                };
                cap_authority.verify(&token, &ctx).map_err(|_| 403u16)?;
                let Some(path) = req_frame.resource.strip_prefix("/proxy") else {
                    return Err(403);
                };
                if !path.starts_with('/') {
                    return Err(400);
                }
                if ingress_cfg.is_path_denied(path) {
                    return Err(404);
                }
                let manifest_hex = req_frame
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(HDR_REQ_MANIFEST))
                    .map(|(_, v)| v.as_str())
                    .ok_or(400u16)?;
                let manifest = decode_manifest_hex(manifest_hex).map_err(|_| 400u16)?;
                Ok((expected_method, path.to_string(), manifest))
            })();
            req_frame.zeroize_secrets();
            rnet_asm::secure_zero(&mut req_frame.body);

            let (expected_method, expected_path, manifest) = match auth_res {
                Ok(v) => v,
                Err(status) => {
                    metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                    enqueue_proxy_origin_error(
                        &mut sess.outbound_frames,
                        &mut sess.outbound_bytes,
                        stream_id,
                        status,
                    );
                    return;
                }
            };

            let max_wire = cfg.max_req_body_bytes.saturating_add(PROXY_WIRE_HEADROOM_BYTES);
            let Ok(needed) = usize::try_from(manifest.total_len) else {
                metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                enqueue_proxy_origin_error(
                    &mut sess.outbound_frames,
                    &mut sess.outbound_bytes,
                    stream_id,
                    413,
                );
                return;
            };
            if needed == 0 {
                metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                enqueue_proxy_origin_error(
                    &mut sess.outbound_frames,
                    &mut sess.outbound_bytes,
                    stream_id,
                    400,
                );
                return;
            }
            if needed > max_wire {
                metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                enqueue_proxy_origin_error(
                    &mut sess.outbound_frames,
                    &mut sess.outbound_bytes,
                    stream_id,
                    413,
                );
                return;
            }
            if sess.pending_reqs.len() >= cfg.max_conns
                || sess.pending_req_bytes.saturating_add(needed) > MAX_PROXY_ORIGIN_INFLIGHT_BYTES
                || sess.pending_reqs.contains_key(&stream_id)
            {
                metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                enqueue_proxy_origin_error(
                    &mut sess.outbound_frames,
                    &mut sess.outbound_bytes,
                    stream_id,
                    503,
                );
                return;
            }
            let Ok(assembler) = ProxyMerkleAssembler::begin(manifest, max_wire) else {
                metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                enqueue_proxy_origin_error(
                    &mut sess.outbound_frames,
                    &mut sess.outbound_bytes,
                    stream_id,
                    400,
                );
                return;
            };
            sess.pending_req_bytes = sess.pending_req_bytes.saturating_add(needed);
            sess.pending_reqs.insert(
                stream_id,
                PendingOriginReq {
                    expected_method,
                    expected_path,
                    reserved_bytes: needed,
                    deadline: Instant::now() + cfg.upstream_timeout,
                    assembler,
                },
            );
        }
        AppFramePayload::MerkleChunk(proof) => {
            let Some(mut pending) = sess.pending_reqs.remove(&stream_id) else {
                return;
            };
            if pending.assembler.push_chunk(&proof).is_err() {
                sess.pending_req_bytes =
                    sess.pending_req_bytes.saturating_sub(pending.reserved_bytes);
                metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                enqueue_proxy_origin_error(
                    &mut sess.outbound_frames,
                    &mut sess.outbound_bytes,
                    stream_id,
                    400,
                );
                return;
            }
            if (frame.flags & FLAG_END_STREAM) != 0 || pending.assembler.is_complete() {
                sess.pending_req_bytes =
                    sess.pending_req_bytes.saturating_sub(pending.reserved_bytes);
                let Ok(raw_req_bytes) = pending.assembler.finish() else {
                    metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                    enqueue_proxy_origin_error(
                        &mut sess.outbound_frames,
                        &mut sess.outbound_bytes,
                        stream_id,
                        400,
                    );
                    return;
                };
                let proxy_req = match ProxyRequest::decode_wire(raw_req_bytes.as_slice(), ingress_cfg)
                {
                    Ok(r) => r,
                    Err(e) => {
                        metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                        enqueue_proxy_origin_error(
                            &mut sess.outbound_frames,
                            &mut sess.outbound_bytes,
                            stream_id,
                            e.status_code(),
                        );
                        return;
                    }
                };
                // Enforce capability-bound method & path match decoded RPRQ fail-closed!
                if proxy_req.method != pending.expected_method
                    || proxy_req.path != pending.expected_path
                {
                    metrics.requests_denied.fetch_add(1, Ordering::Relaxed);
                    enqueue_proxy_origin_error(
                        &mut sess.outbound_frames,
                        &mut sess.outbound_bytes,
                        stream_id,
                        403,
                    );
                    return;
                }
                // Spawn bounded worker so slow loopback backend never blocks L2/L3/newnet loop
                let prev = active_workers.fetch_add(1, Ordering::AcqRel);
                if prev >= cfg.max_conns {
                    active_workers.fetch_sub(1, Ordering::AcqRel);
                    enqueue_proxy_origin_error(
                        &mut sess.outbound_frames,
                        &mut sess.outbound_bytes,
                        stream_id,
                        503,
                    );
                    return;
                }
                let guard = ConnSlotGuard {
                    counter: Arc::clone(active_workers),
                };
                let upstream_addr = cfg.upstream_addr;
                let icfg = Arc::clone(ingress_cfg);
                let timeout = cfg.upstream_timeout;
                let tx = done_tx.clone();
                let session_epoch = sess.local_epoch_id;
                let spawn_res = thread::Builder::new()
                    .name("rnet-proxy-up".into())
                    .spawn(move || {
                        let _slot = guard;
                        let result =
                            match forward_loopback_http(upstream_addr, &proxy_req, &icfg, timeout) {
                                Ok(r) => Ok(r),
                                Err(ProxyHttpError::NotFound) => Err(404),
                                Err(ProxyHttpError::GatewayTimeout) => Err(504),
                                Err(_) => Err(502),
                            };
                        let _ = tx.try_send(CompletedUpstreamJob {
                            session_epoch,
                            stream_id,
                            result,
                        });
                    });
                if spawn_res.is_err() {
                    enqueue_proxy_origin_error(
                        &mut sess.outbound_frames,
                        &mut sess.outbound_bytes,
                        stream_id,
                        503,
                    );
                }
            } else {
                sess.pending_reqs.insert(stream_id, pending);
            }
        }
        _ => {}
    }
}

fn enqueue_proxy_merkle_response(
    outbound: &mut VecDeque<(u64, ZeroizingBytes)>,
    outbound_bytes: &mut usize,
    stream_id: u64,
    resp: &ProxyResponse,
    max_resp_body_bytes: usize,
) {
    let Ok(raw_rprs) = resp.encode_wire(max_resp_body_bytes) else {
        enqueue_proxy_origin_error(outbound, outbound_bytes, stream_id, 502);
        return;
    };
    let Ok(merkle) = MerkleObject::from_bytes(raw_rprs, PROXY_MERKLE_CHUNK_SIZE) else {
        enqueue_proxy_origin_error(outbound, outbound_bytes, stream_id, 502);
        return;
    };
    let manifest = merkle.manifest();
    let Ok(proofs) = merkle.all_chunk_proofs() else {
        enqueue_proxy_origin_error(outbound, outbound_bytes, stream_id, 502);
        return;
    };
    let num_chunks = proofs.len();
    let mut encoded = Vec::with_capacity(1 + num_chunks);
    let head = AppFrame {
        flags: if num_chunks == 0 {
            FLAG_HAS_MERKLE | FLAG_END_STREAM
        } else {
            FLAG_HAS_MERKLE
        },
        stream_id,
        payload: AppFramePayload::Response(AppResponseFrame {
            status: resp.status,
            headers: Vec::new(),
            manifest: Some(manifest),
            body: Vec::new(),
        }),
    };
    let Ok(head_wire) = head.encode() else {
        enqueue_proxy_origin_error(outbound, outbound_bytes, stream_id, 502);
        return;
    };
    encoded.push(ZeroizingBytes::new(head_wire));
    for (idx, proof) in proofs.into_iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        let f = AppFrame {
            flags: if is_last { FLAG_END_STREAM } else { 0 },
            stream_id,
            payload: AppFramePayload::MerkleChunk(proof),
        };
        match f.encode() {
            Ok(w) => encoded.push(ZeroizingBytes::new(w)),
            Err(_) => {
                enqueue_proxy_origin_error(outbound, outbound_bytes, stream_id, 502);
                return;
            }
        }
    }
    let total_bytes: usize = encoded.iter().map(|z| z.as_slice().len()).sum();
    // Atomic all-or-nothing enqueue bounded by BOTH frame count AND aggregate bytes (`FINDING-W5P-3`)
    if outbound.len().saturating_add(encoded.len()) <= MAX_ORIGIN_OUTBOUND_FRAMES
        && outbound_bytes.saturating_add(total_bytes) <= MAX_PROXY_OUTBOUND_BYTES
    {
        *outbound_bytes = outbound_bytes.saturating_add(total_bytes);
        for wire in encoded {
            outbound.push_back((stream_id, wire));
        }
    } else {
        enqueue_proxy_origin_error(outbound, outbound_bytes, stream_id, 503);
    }
}

fn enqueue_proxy_origin_error(
    outbound: &mut VecDeque<(u64, ZeroizingBytes)>,
    outbound_bytes: &mut usize,
    stream_id: u64,
    status: u16,
) {
    if outbound.len() >= MAX_ORIGIN_OUTBOUND_FRAMES + ORIGIN_OUTBOUND_ERR_HEADROOM
        || *outbound_bytes >= MAX_PROXY_OUTBOUND_BYTES + PROXY_WIRE_HEADROOM_BYTES
    {
        return;
    }
    let err_frame = AppFrame {
        flags: FLAG_END_STREAM,
        stream_id,
        payload: AppFramePayload::Response(AppResponseFrame {
            status,
            headers: Vec::new(),
            manifest: None,
            body: Vec::new(),
        }),
    };
    if let Ok(wire) = err_frame.encode() {
        *outbound_bytes = outbound_bytes.saturating_add(wire.len());
        outbound.push_back((stream_id, ZeroizingBytes::new(wire)));
    }
}

// =========================================================================
// 3. `ProxyGatewayDaemon` (Hardened Dynamic HTTP/1.1 -> 7-Layer Tunnel)
// =========================================================================

/// Explicit CLI-driven configuration for `rnet-proxy-gateway` (zero hardcoded IPs/keys).
#[derive(Clone, Debug)]
pub struct ProxyGatewayConfig {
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
    pub max_req_body_bytes: usize,
    pub max_resp_body_bytes: usize,
    pub http_io_timeout: Duration,
    pub fetch_timeout: Duration,
    pub denied_path_prefixes: Vec<String>,
    pub extra_allowed_req_headers: Vec<String>,
}

impl ProxyGatewayConfig {
    pub fn build_ingress_config(&self) -> Result<ProxyIngressConfig, StackError> {
        ProxyIngressConfig::new(&self.allowed_hosts)
            .and_then(|c| c.with_max_req_body_bytes(self.max_req_body_bytes))
            .and_then(|c| c.with_max_resp_body_bytes(self.max_resp_body_bytes))
            .and_then(|c| c.with_denied_path_prefixes(&self.denied_path_prefixes))
            .and_then(|c| c.with_extra_allowed_req_headers(&self.extra_allowed_req_headers))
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
        if self.max_conns == 0 || self.max_conns > MAX_GATEWAY_CONNS {
            return Err(StackError::Bootstrap(
                "max_conns must be within 1..=64".into(),
            ));
        }
        if self.holepunch && self.secret_file_path.is_none() {
            return Err(StackError::Bootstrap(
                "--holepunch requires --secret-file".into(),
            ));
        }
        for (label, d) in [
            ("http_io_timeout", self.http_io_timeout),
            ("fetch_timeout", self.fetch_timeout),
        ] {
            if d < MIN_PROXY_TIMEOUT || d > MAX_PROXY_TIMEOUT {
                return Err(StackError::Bootstrap(format!(
                    "{label} must be within 100ms..=120s"
                )));
            }
        }
        let _ = self.build_ingress_config()?;
        Ok(())
    }
}

/// Live runtime telemetry for `ProxyGatewayDaemon`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyGatewayTelemetry {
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

struct ProxyGatewayMetricsAtomic {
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

impl Default for ProxyGatewayMetricsAtomic {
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

impl ProxyGatewayMetricsAtomic {
    fn snapshot(&self) -> ProxyGatewayTelemetry {
        ProxyGatewayTelemetry {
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

/// Handle to a running `ProxyGatewayDaemon`.
pub struct ProxyGatewayHandle {
    http_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<ProxyGatewayMetricsAtomic>,
    transport_join: Option<JoinHandle<Result<(), StackError>>>,
    accept_join: Option<JoinHandle<()>>,
}

impl ProxyGatewayHandle {
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn is_ready(&self) -> bool {
        self.metrics.is_ready.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> ProxyGatewayTelemetry {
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
                .map_err(|_| StackError::Wire("proxy gateway core panicked".into()))?
        } else {
            Ok(())
        }
    }
}

impl Drop for ProxyGatewayHandle {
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

struct ProxyGatewayJob {
    req: ProxyRequest,
    reply_tx: mpsc::SyncSender<ProxyResponse>,
}

enum ProxyRespStreamState {
    AwaitingHead,
    ReceivingChunks(ProxyMerkleAssembler),
}

struct PendingProxyFetch {
    is_head: bool,
    reply_tx: mpsc::SyncSender<ProxyResponse>,
    deadline: Instant,
    reserved_bytes: usize,
    state: ProxyRespStreamState,
}

struct ProxyGatewayActiveSession {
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
    in_flight: BTreeMap<u64, PendingProxyFetch>,
    in_flight_bytes: usize,
    outbound_req_frames: VecDeque<(u64, ZeroizingBytes)>,
    outbound_req_bytes: usize,
    same_epoch_ctrl_replies: u8,
    last_same_epoch_reply: Option<Instant>,
    pending_challenge: Option<(u64, [u8; 16], Instant, Instant)>,
}

impl Drop for ProxyGatewayActiveSession {
    fn drop(&mut self) {
        rnet_asm::secure_zero(&mut self.session_binding);
    }
}

impl ProxyGatewayActiveSession {
    fn fail_all_in_flight(&mut self, status: u16) {
        let keys: Vec<u64> = self.in_flight.keys().copied().collect();
        for k in keys {
            if let Some(p) = self.in_flight.remove(&k) {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(p.reserved_bytes);
                let _ = p
                    .reply_tx
                    .try_send(proxy_error_response(status, None, p.is_head));
            }
        }
        self.in_flight_bytes = 0;
        self.outbound_req_frames.clear();
        self.outbound_req_bytes = 0;
    }
}

/// Spawn `ProxyGatewayDaemon` (7-layer transport core + bounded HTTP/1.1 ingress).
pub fn spawn_proxy_gateway(cfg: ProxyGatewayConfig) -> Result<ProxyGatewayHandle, StackError> {
    cfg.validate()?;
    let ingress_cfg = Arc::new(cfg.build_ingress_config()?);
    let shutdown = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(ProxyGatewayMetricsAtomic::default());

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
        .map_err(|e| StackError::Wire(format!("bind proxy http {}: {e}", cfg.http_bind)))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| StackError::Wire(format!("proxy listener nonblocking: {e}")))?;
    let http_addr = listener
        .local_addr()
        .map_err(|e| StackError::Wire(format!("proxy local_addr: {e}")))?;
    *metrics
        .http_listen_addr
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(http_addr);

    let (job_tx, job_rx) = mpsc::sync_channel::<ProxyGatewayJob>(cfg.max_conns);

    let shutdown_t = Arc::clone(&shutdown);
    let metrics_t = Arc::clone(&metrics);
    let cfg_t = cfg.clone();
    let icfg_t = Arc::clone(&ingress_cfg);
    let transport_join = thread::Builder::new()
        .name("rnet-proxy-gw-core".into())
        .spawn(move || {
            run_proxy_gateway_transport_loop(
                cfg_t,
                icfg_t,
                identity,
                peer_pin,
                session_secret,
                registry,
                underlay,
                job_rx,
                shutdown_t,
                metrics_t,
            )
        })
        .map_err(|e| StackError::Wire(format!("spawn proxy gw core: {e}")))?;

    let shutdown_a = Arc::clone(&shutdown);
    let metrics_a = Arc::clone(&metrics);
    let max_conns = cfg.max_conns;
    let io_timeout = cfg.http_io_timeout;
    let fetch_timeout = cfg.fetch_timeout;
    let accept_join = thread::Builder::new()
        .name("rnet-proxy-gw-http".into())
        .spawn(move || {
            run_proxy_http_accept_loop(
                listener,
                ingress_cfg,
                job_tx,
                max_conns,
                io_timeout,
                fetch_timeout,
                shutdown_a,
                metrics_a,
            );
        })
        .map_err(|e| StackError::Wire(format!("spawn proxy gw http: {e}")))?;

    Ok(ProxyGatewayHandle {
        http_addr,
        shutdown,
        metrics,
        transport_join: Some(transport_join),
        accept_join: Some(accept_join),
    })
}

/// Run `ProxyGatewayDaemon` synchronously until `shutdown` becomes `true`.
pub fn run_proxy_gateway_blocking(
    cfg: ProxyGatewayConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), StackError> {
    let handle = spawn_proxy_gateway(cfg)?;
    let inner = handle.shutdown_flag();
    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
    }
    inner.store(true, Ordering::SeqCst);
    handle.stop()
}

#[allow(clippy::too_many_arguments)]
fn run_proxy_http_accept_loop(
    listener: TcpListener,
    ingress_cfg: Arc<ProxyIngressConfig>,
    job_tx: mpsc::SyncSender<ProxyGatewayJob>,
    max_conns: usize,
    io_timeout: Duration,
    fetch_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<ProxyGatewayMetricsAtomic>,
) {
    let active_conns = Arc::new(AtomicUsize::new(0));
    let mut overload_503 = Vec::with_capacity(256);
    let _ = write_proxy_http_response(&mut overload_503, &proxy_error_response(503, None, false));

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
                    metrics
                        .http_requests_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                metrics.active_conns.store(prev + 1, Ordering::Relaxed);
                let guard = ConnSlotGuard {
                    counter: Arc::clone(&active_conns),
                };
                let icfg = Arc::clone(&ingress_cfg);
                let tx = job_tx.clone();
                let m = Arc::clone(&metrics);
                let _ = thread::Builder::new()
                    .name("rnet-proxy-conn".into())
                    .spawn(move || {
                        let slot = guard;
                        handle_proxy_http_client(stream, &icfg, &tx, io_timeout, fetch_timeout, &m);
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

fn handle_proxy_http_client(
    mut stream: TcpStream,
    ingress_cfg: &ProxyIngressConfig,
    job_tx: &mpsc::SyncSender<ProxyGatewayJob>,
    io_timeout: Duration,
    fetch_timeout: Duration,
    metrics: &ProxyGatewayMetricsAtomic,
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
            metrics
                .http_requests_rejected
                .fetch_add(1, Ordering::Relaxed);
            finish_proxy_http_write(&mut stream, &e.to_http_response(false), io_timeout);
            return;
        }
    };

    let is_head = req.method == ProxyMethod::Head;
    let (reply_tx, reply_rx) = mpsc::sync_channel::<ProxyResponse>(1);
    if job_tx.try_send(ProxyGatewayJob { req, reply_tx }).is_err() {
        metrics
            .http_requests_rejected
            .fetch_add(1, Ordering::Relaxed);
        finish_proxy_http_write(
            &mut stream,
            &proxy_error_response(503, None, is_head),
            io_timeout,
        );
        return;
    }

    match reply_rx.recv_timeout(fetch_timeout) {
        Ok(resp) => {
            if resp.status < 500 {
                metrics.http_requests_ok.fetch_add(1, Ordering::Relaxed);
            } else {
                metrics
                    .http_requests_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
            finish_proxy_http_write(&mut stream, &resp, io_timeout);
        }
        Err(_) => {
            metrics
                .http_requests_rejected
                .fetch_add(1, Ordering::Relaxed);
            finish_proxy_http_write(
                &mut stream,
                &proxy_error_response(504, None, is_head),
                io_timeout,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_proxy_gateway_transport_loop(
    cfg: ProxyGatewayConfig,
    ingress_cfg: Arc<ProxyIngressConfig>,
    identity: RnetIdentity,
    peer_pin: SitePeerPin,
    session_secret: Option<SecretBytes<32>>,
    mut registry: SiteSovereignRegistry,
    underlay: SiteUnderlayHandle,
    job_rx: mpsc::Receiver<ProxyGatewayJob>,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<ProxyGatewayMetricsAtomic>,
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
    let mut active: Option<ProxyGatewayActiveSession> = None;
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
            drain_proxy_jobs_unavailable(&job_rx);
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
                match establish_proxy_gateway_session(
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

            // 3. Drive newnet, flush queued request chunks, and process responses
            let _ = sess.newnet.poll_at(now);
            if !sess.ready
                && !sess.newnet.is_peer_connected(origin_node)
                && sess.last_nn_connect_tx.elapsed() >= Duration::from_millis(800)
            {
                let _ = sess.newnet.connect_peer_at(origin_node, now);
                sess.last_nn_connect_tx = Instant::now();
            }

            while let Some(&(sid, _)) = sess.outbound_req_frames.front() {
                if sess.newnet.pending_tx_bytes() > 512 * 1024 {
                    let _ = sess.newnet.poll_at(now);
                    break;
                }
                if let Some((_, bytes)) = sess.outbound_req_frames.pop_front() {
                    let blen = bytes.as_slice().len();
                    if sess
                        .newnet
                        .send_session_data(origin_node, sid, bytes.as_slice())
                        .is_err()
                    {
                        sess.outbound_req_frames.push_front((sid, bytes));
                        break;
                    }
                    sess.outbound_req_bytes = sess.outbound_req_bytes.saturating_sub(blen);
                }
            }

            let mut app_progress = false;
            for _ in 0..64 {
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
                        handle_proxy_gateway_datagram(
                            dg.stream_id,
                            &dg.payload,
                            &ingress_cfg,
                            &mut sess.in_flight,
                            &mut sess.in_flight_bytes,
                            &metrics,
                        );
                        rnet_asm::secure_zero(&mut dg.payload);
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

            // Reap timed-out fetches AND purge their unsent outbound request frames (`FINDING-W5P-3`)
            let expired_ids: Vec<u64> = sess
                .in_flight
                .iter()
                .filter(|(_, p)| Instant::now() >= p.deadline)
                .map(|(&id, _)| id)
                .collect();
            for sid in expired_ids {
                if let Some(p) = sess.in_flight.remove(&sid) {
                    sess.in_flight_bytes = sess.in_flight_bytes.saturating_sub(p.reserved_bytes);
                    sess.outbound_req_frames.retain(|(f_sid, wire)| {
                        if *f_sid == sid {
                            sess.outbound_req_bytes =
                                sess.outbound_req_bytes.saturating_sub(wire.as_slice().len());
                            false
                        } else {
                            true
                        }
                    });
                    let _ = p
                        .reply_tx
                        .try_send(proxy_error_response(504, None, p.is_head));
                }
            }

            // 4. Dispatch incoming HTTP jobs as capability-authenticated Merkle-chunked RPRQ
            for _ in 0..16 {
                let Ok(job) = job_rx.try_recv() else {
                    break;
                };
                app_progress = true;
                let is_head = job.req.method == ProxyMethod::Head;
                if !sess.ready || sess.in_flight.len() >= cfg.max_conns {
                    let _ = job
                        .reply_tx
                        .try_send(proxy_error_response(503, None, is_head));
                    continue;
                }
                let Some((_, ref cap_bytes)) = sess.capability else {
                    let _ = job
                        .reply_tx
                        .try_send(proxy_error_response(503, None, is_head));
                    continue;
                };
                let Ok(rprq_wire) = job.req.encode_wire(cfg.max_req_body_bytes) else {
                    let _ = job
                        .reply_tx
                        .try_send(proxy_error_response(413, None, is_head));
                    continue;
                };
                let Ok(merkle) = MerkleObject::from_bytes(rprq_wire, PROXY_MERKLE_CHUNK_SIZE) else {
                    let _ = job
                        .reply_tx
                        .try_send(proxy_error_response(400, None, is_head));
                    continue;
                };
                let manifest = merkle.manifest();
                let (Ok(manifest_hex), Ok(proofs)) =
                    (encode_manifest_hex(&manifest), merkle.all_chunk_proofs())
                else {
                    let _ = job
                        .reply_tx
                        .try_send(proxy_error_response(500, None, is_head));
                    continue;
                };
                let sid = sess.next_stream_id;
                sess.next_stream_id = sess.next_stream_id.wrapping_add(1).max(1);
                let (l7_method, _) = method_to_l7(job.req.method);
                let resource = format!("/proxy{}", job.req.path);
                let nchunks = proofs.len();
                let mut head_frame = AppFrame {
                    flags: if nchunks == 0 { FLAG_END_STREAM } else { 0 },
                    stream_id: sid,
                    payload: AppFramePayload::Request(AppRequestFrame {
                        method: l7_method.to_string(),
                        resource,
                        headers: vec![(HDR_REQ_MANIFEST.to_string(), manifest_hex)],
                        capability_bytes: cap_bytes.to_vec_copy(),
                        body: Vec::new(),
                    }),
                };
                let mut encoded = Vec::with_capacity(1 + nchunks);
                let hw_res = head_frame.encode();
                if let AppFramePayload::Request(ref mut rf) = head_frame.payload {
                    rf.zeroize_secrets();
                }
                let Ok(hw) = hw_res else {
                    let _ = job
                        .reply_tx
                        .try_send(proxy_error_response(400, None, is_head));
                    continue;
                };
                encoded.push(ZeroizingBytes::new(hw));
                let mut enc_ok = true;
                for (i, proof) in proofs.into_iter().enumerate() {
                    let f = AppFrame {
                        flags: if i + 1 == nchunks { FLAG_END_STREAM } else { 0 },
                        stream_id: sid,
                        payload: AppFramePayload::MerkleChunk(proof),
                    };
                    match f.encode() {
                        Ok(w) => encoded.push(ZeroizingBytes::new(w)),
                        Err(_) => {
                            enc_ok = false;
                            break;
                        }
                    }
                }
                let total_req_bytes: usize = encoded.iter().map(|z| z.as_slice().len()).sum();
                if !enc_ok
                    || sess.outbound_req_frames.len().saturating_add(encoded.len())
                        > MAX_ORIGIN_OUTBOUND_FRAMES
                    || sess.outbound_req_bytes.saturating_add(total_req_bytes)
                        > MAX_PROXY_OUTBOUND_BYTES
                {
                    let _ = job
                        .reply_tx
                        .try_send(proxy_error_response(503, None, is_head));
                    continue;
                }
                sess.outbound_req_bytes = sess.outbound_req_bytes.saturating_add(total_req_bytes);
                for w in encoded {
                    sess.outbound_req_frames.push_back((sid, w));
                }
                sess.in_flight.insert(
                    sid,
                    PendingProxyFetch {
                        is_head,
                        reply_tx: job.reply_tx,
                        deadline: Instant::now() + cfg.fetch_timeout,
                        reserved_bytes: 0,
                        state: ProxyRespStreamState::AwaitingHead,
                    },
                );
            }
            let _ = sess.newnet.poll_at(now);

            if !l3_progress && !app_progress && sess.outbound_req_frames.is_empty() {
                thread::sleep(Duration::from_millis(1));
            }
            continue;
        }

        // === HANDSHAKE STATE ===
        drain_proxy_jobs_unavailable(&job_rx);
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
                        match establish_proxy_gateway_session(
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
    drain_proxy_jobs_unavailable(&job_rx);
    metrics.is_ready.store(false, Ordering::Relaxed);
    Ok(())
}

fn drain_proxy_jobs_unavailable(job_rx: &mpsc::Receiver<ProxyGatewayJob>) {
    while let Ok(job) = job_rx.try_recv() {
        let is_head = job.req.method == ProxyMethod::Head;
        let _ = job
            .reply_tx
            .try_send(proxy_error_response(503, None, is_head));
    }
}

#[allow(clippy::too_many_arguments)]
fn establish_proxy_gateway_session(
    cfg: &ProxyGatewayConfig,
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
    metrics: &ProxyGatewayMetricsAtomic,
) -> Result<ProxyGatewayActiveSession, StackError> {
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

    let combined_salt =
        combine_session_salts(&peer_announce.salt_share, local_epoch.salt_share.as_bytes());
    let session_binding = derive_session_binding_hash(
        &identity.ed25519_pub(),
        &identity.x25519_pub(),
        &peer_pin.ed25519_pub,
        &peer_pin.x25519_pub,
        combined_salt.as_bytes(),
    )?;

    Ok(ProxyGatewayActiveSession {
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
        outbound_req_frames: VecDeque::new(),
        outbound_req_bytes: 0,
        same_epoch_ctrl_replies: 0,
        last_same_epoch_reply: None,
        pending_challenge: None,
    })
}

fn handle_proxy_gateway_datagram(
    stream_id: u64,
    payload: &[u8],
    ingress_cfg: &ProxyIngressConfig,
    in_flight: &mut BTreeMap<u64, PendingProxyFetch>,
    in_flight_bytes: &mut usize,
    metrics: &ProxyGatewayMetricsAtomic,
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
        (ProxyRespStreamState::AwaitingHead, AppFramePayload::Response(resp)) => {
            let Some(manifest) = resp.manifest else {
                let code = match resp.status {
                    400 | 403 | 404 | 405 | 408 | 413 | 421 | 502 | 503 | 504 => resp.status,
                    _ => 502,
                };
                let allow_str = if code == 405 {
                    Some(ingress_cfg.allow_header_value())
                } else {
                    None
                };
                let _ = pending.reply_tx.try_send(proxy_error_response(
                    code,
                    allow_str.as_deref(),
                    pending.is_head,
                ));
                return;
            };
            let max_wire = ingress_cfg
                .max_resp_body_bytes()
                .saturating_add(PROXY_WIRE_HEADROOM_BYTES);
            let Ok(needed) = usize::try_from(manifest.total_len) else {
                metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                let _ = pending
                    .reply_tx
                    .try_send(proxy_error_response(502, None, pending.is_head));
                return;
            };
            if in_flight_bytes.saturating_add(needed) > MAX_GATEWAY_INFLIGHT_BYTES {
                let _ = pending
                    .reply_tx
                    .try_send(proxy_error_response(503, None, pending.is_head));
                return;
            }
            let Ok(assembler) = ProxyMerkleAssembler::begin(manifest, max_wire) else {
                metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                let _ = pending
                    .reply_tx
                    .try_send(proxy_error_response(502, None, pending.is_head));
                return;
            };
            if (frame.flags & FLAG_END_STREAM) != 0 || assembler.is_complete() {
                finalize_proxy_response(assembler, pending.is_head, ingress_cfg, pending.reply_tx, metrics);
            } else {
                *in_flight_bytes = in_flight_bytes.saturating_add(needed);
                pending.reserved_bytes = needed;
                pending.state = ProxyRespStreamState::ReceivingChunks(assembler);
                in_flight.insert(stream_id, pending);
            }
        }
        (ProxyRespStreamState::ReceivingChunks(mut assembler), AppFramePayload::MerkleChunk(proof)) => {
            if assembler.push_chunk(&proof).is_err() {
                *in_flight_bytes = in_flight_bytes.saturating_sub(reserved);
                metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
                let _ = pending
                    .reply_tx
                    .try_send(proxy_error_response(502, None, pending.is_head));
                return;
            }
            if (frame.flags & FLAG_END_STREAM) != 0 || assembler.is_complete() {
                *in_flight_bytes = in_flight_bytes.saturating_sub(reserved);
                finalize_proxy_response(assembler, pending.is_head, ingress_cfg, pending.reply_tx, metrics);
            } else {
                pending.state = ProxyRespStreamState::ReceivingChunks(assembler);
                in_flight.insert(stream_id, pending);
            }
        }
        _ => {
            *in_flight_bytes = in_flight_bytes.saturating_sub(reserved);
            metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
            let _ = pending
                .reply_tx
                .try_send(proxy_error_response(502, None, pending.is_head));
        }
    }
}

fn finalize_proxy_response(
    assembler: ProxyMerkleAssembler,
    is_head: bool,
    ingress_cfg: &ProxyIngressConfig,
    reply_tx: mpsc::SyncSender<ProxyResponse>,
    metrics: &ProxyGatewayMetricsAtomic,
) {
    let Ok(wire) = assembler.finish() else {
        metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
        let _ = reply_tx.try_send(proxy_error_response(502, None, is_head));
        return;
    };
    match ProxyResponse::decode_wire(wire.as_slice(), ingress_cfg, is_head, true) {
        Ok(resp) => {
            let _ = reply_tx.try_send(resp);
        }
        Err(_) => {
            metrics.merkle_failures.fetch_add(1, Ordering::Relaxed);
            let _ = reply_tx.try_send(proxy_error_response(502, None, is_head));
        }
    }
}

/// Default dynamic proxy body caps (`1 MiB` request, `4 MiB` response).
pub fn default_proxy_body_caps() -> (usize, usize) {
    (
        DEFAULT_MAX_PROXY_REQ_BODY_BYTES,
        DEFAULT_MAX_PROXY_RESP_BODY_BYTES,
    )
}

impl fmt::Display for ProxyOriginTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ready={} domains={} sessions={} l3_pongs={} proxied={} denied={} up_err={}",
            self.is_ready,
            self.domains_published,
            self.sessions_established,
            self.l3_pongs_sent,
            self.requests_proxied,
            self.requests_denied,
            self.upstream_errors
        )
    }
}

impl fmt::Display for ProxyGatewayTelemetry {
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
