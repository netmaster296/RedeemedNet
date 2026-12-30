//! End-to-end security & functional gates for:
//! 1. `rnet-proxy-origin` <-> `rnet-proxy-gateway` (dynamic HTTP/1.1 reverse proxy
//!    carrying exact raw POST webhook payloads & headers over ALL 7 RedeemedNet layers)
//! 2. `rnet-stream-origin` <-> `rnet-stream-gateway` (zero-RAM multi-chunk BLAKE3
//!    Merkle streaming file server with RFC 9110 Range/206/416/304 over ALL 7 layers)
#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rnet_core::types::{AsId, JurisdictionTag};
use rnet_stack::{
    generate_site_identity_keypair, proxy_error_response, scrub_and_remove_file,
    spawn_proxy_gateway, spawn_proxy_origin, spawn_stream_gateway, spawn_stream_origin,
    ProxyGatewayConfig, ProxyOriginConfig, StreamCatalogConfig, StreamChunkVerifier,
    StreamFileCatalog, StreamGatewayConfig, StreamOriginConfig, DEFAULT_PROXY_FETCH_TIMEOUT,
    DEFAULT_PROXY_UPSTREAM_TIMEOUT, DEFAULT_STREAM_CHUNK_TIMEOUT, DEFAULT_STREAM_HTTP_IO_TIMEOUT,
    DEFAULT_STREAM_WRITE_TIMEOUT,
};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(tag: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rnet-w5-gate-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        for name in ["origin.key", "gateway.key", "session.secret"] {
            let p = self.0.join(name);
            if p.exists() {
                scrub_and_remove_file(&p);
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_loopback_udp_ports(n: usize) -> Vec<u16> {
    let mut socks = Vec::with_capacity(n);
    let mut ports = Vec::with_capacity(n);
    for _ in 0..n {
        let s = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
        ports.push(s.local_addr().unwrap().port());
        socks.push(s);
    }
    drop(socks);
    ports
}

fn send_raw_http(addr: SocketAddr, raw_req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(raw_req).expect("write http req");
    stream.flush().unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read http resp");
    let hdr_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response headers");
    let head = String::from_utf8(resp[..hdr_end].to_vec()).expect("utf8 headers");
    let body = resp[hdr_end + 4..].to_vec();
    let status_line = head.lines().next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status, head, body)
}

fn extract_header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

// =========================================================================
// Mock Loopback Dynamic Backend (Exercises Billing/Webhook HTTP Contract)
// =========================================================================

struct MockBackend {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    admin_hits: Arc<AtomicUsize>,
    admin_token_seen: Arc<AtomicUsize>,
    join: Option<JoinHandle<()>>,
}

impl MockBackend {
    fn start(expected_webhook_blake3: [u8; 32], expected_stripe_sig: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock backend");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let admin_hits = Arc::new(AtomicUsize::new(0));
        let admin_hits_bg = Arc::clone(&admin_hits);
        let admin_token_seen = Arc::new(AtomicUsize::new(0));
        let admin_token_seen_bg = Arc::clone(&admin_token_seen);

        let join = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let sig = expected_stripe_sig.clone();
                        let ah = Arc::clone(&admin_hits_bg);
                        let ats = Arc::clone(&admin_token_seen_bg);
                        let _ = thread::spawn(move || {
                            let _ = handle_mock_backend_conn(
                                stream,
                                &expected_webhook_blake3,
                                &sig,
                                &ah,
                                &ats,
                            );
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            admin_hits,
            admin_token_seen,
            join: Some(join),
        }
    }
}

impl Drop for MockBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_mock_backend_conn(
    mut stream: TcpStream,
    expected_webhook_blake3: &[u8; 32],
    expected_stripe_sig: &str,
    admin_hits: &AtomicUsize,
    admin_token_seen: &AtomicUsize,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() != 3 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.push((kl, val));
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let get_hdr = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    if get_hdr("x-admin-token").is_some() {
        admin_token_seen.fetch_add(1, Ordering::Relaxed);
    }
    let path_only = target.split('?').next().unwrap_or(target);
    let path_lower = path_only.to_ascii_lowercase();
    if path_lower == "/admin" || path_lower.starts_with("/admin/") {
        admin_hits.fetch_add(1, Ordering::Relaxed);
    }

    let resp_bytes = match (method, target) {
        ("GET", "/health") => {
            let payload: &[u8] = if get_hdr("x-admin-token").is_some() {
                b"{\"ok\":true,\"mailer\":\"leaked\",\"runtime\":\"admin\"}"
            } else {
                b"{\"ok\":true}"
            };
            format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 Server: leaked-backend-do-not-emit\r\n\
                 X-Powered-By: evil-framework\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                payload.len()
            )
            .into_bytes()
            .into_iter()
            .chain(payload.iter().copied())
            .collect::<Vec<u8>>()
        }
        ("HEAD", "/health") => {
            b"HTTP/1.1 200 OK\r\n\
              Content-Type: application/json\r\n\
              Server: leaked-backend-do-not-emit\r\n\
              Content-Length: 11\r\n\
              Connection: close\r\n\r\n"
                .to_vec()
        }
        ("OPTIONS", "/contact") => {
            b"HTTP/1.1 204 No Content\r\n\
              Access-Control-Allow-Origin: https://example.com\r\n\
              Access-Control-Allow-Methods: POST, OPTIONS\r\n\
              Access-Control-Allow-Headers: Content-Type\r\n\
              Vary: Origin\r\n\
              Connection: close\r\n\r\n"
                .to_vec()
        }
        ("POST", "/webhooks/stripe") => {
            let got_sig = get_hdr("stripe-signature").unwrap_or("");
            let got_hash: [u8; 32] = *blake3::hash(&body).as_bytes();
            if got_sig == expected_stripe_sig && &got_hash == expected_webhook_blake3 {
                let out = format!("{{\"verified\":true,\"bytes\":{}}}", body.len());
                format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    out.len(),
                    out
                )
                .into_bytes()
            } else {
                let out = b"{\"verified\":false}";
                format!(
                    "HTTP/1.1 400 Bad Request\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    out.len()
                )
                .into_bytes()
                .into_iter()
                .chain(out.iter().copied())
                .collect()
            }
        }
        ("POST", "/contact") => {
            let ip_ok = get_hdr("x-aegis-client-ip") == Some("198.51.100.42");
            if ip_ok && body == b"{\"msg\":\"hello\"}" {
                let out = b"{\"sent\":true}";
                format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    out.len()
                )
                .into_bytes()
                .into_iter()
                .chain(out.iter().copied())
                .collect()
            } else {
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"error\":true}"
                    .to_vec()
            }
        }
        ("GET", "/administrator-info") => {
            let out = b"{\"public\":true}";
            format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                out.len()
            )
            .into_bytes()
            .into_iter()
            .chain(out.iter().copied())
            .collect()
        }
        ("POST", "/admin/issue") => {
            let tok_ok = get_hdr("x-admin-token") == Some("test-admin-secret-value");
            let ip_ok = get_hdr("x-aegis-client-ip") == Some("198.51.100.42");
            if tok_ok && ip_ok && body == b"{\"plan\":\"pro\"}" {
                let out = b"{\"issued\":true}";
                format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    out.len()
                )
                .into_bytes()
                .into_iter()
                .chain(out.iter().copied())
                .collect()
            } else {
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"error\":true}"
                    .to_vec()
            }
        }
        ("GET", "/query?k=v&a=1") => {
            let out = b"{\"query\":\"ok\"}";
            format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                out.len()
            )
            .into_bytes()
            .into_iter()
            .chain(out.iter().copied())
            .collect()
        }
        ("GET", "/large-slow-read") => {
            let payload_len = 2 * 1024 * 1024usize;
            let mut out = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                payload_len
            )
            .into_bytes();
            out.resize(out.len() + payload_len, b'Z');
            out
        }
        _ => b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found".to_vec(),
    };
    stream.write_all(&resp_bytes)?;
    stream.flush()?;
    Ok(())
}

// =========================================================================
// Gate 1: Dynamic Reverse Proxy (`rnet-proxy-origin` <-> `rnet-proxy-gateway`)
// =========================================================================

#[test]
fn proxy_e2e_all_7_layers_methods_stripe_hmac_and_adversarial_hardening() {
    let dir = TempDirGuard::create("proxy");
    let origin_key = dir.path().join("origin.key");
    let origin_pub = dir.path().join("origin.pub");
    let gw_key = dir.path().join("gateway.key");
    let gw_pub = dir.path().join("gateway.pub");

    generate_site_identity_keypair(
        &origin_key,
        &origin_pub,
        "proxy-origin",
        AsId(64521),
        JurisdictionTag::US,
    )
    .expect("gen proxy origin keypair");
    generate_site_identity_keypair(
        &gw_key,
        &gw_pub,
        "proxy-gateway",
        AsId(64520),
        JurisdictionTag::US,
    )
    .expect("gen proxy gw keypair");

    // 200 KiB raw webhook body (= 4 Merkle chunks at 64 KiB!) with non-trivial binary/JSON bytes
    let webhook_body: Vec<u8> = (0..204_800usize)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) % 95 + 32) as u8)
        .collect();
    let expected_webhook_hash: [u8; 32] = *blake3::hash(&webhook_body).as_bytes();
    let expected_sig = "t=1700000000,v1=0123456789abcdef0123456789abcdef".to_string();
    let backend = MockBackend::start(expected_webhook_hash, expected_sig.clone());

    let ports = free_loopback_udp_ports(4);
    let (origin_l2, origin_nn, gw_l2, gw_nn) = (ports[0], ports[1], ports[2], ports[3]);
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 0. SSRF guard & safe-port validation unit proofs
    let mut bad_ssrf_cfg = ProxyOriginConfig {
        upstream_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 8080),
        bind_ip: lo,
        peer_ip: lo,
        l2_port: origin_l2,
        peer_l2_port: gw_l2,
        newnet_port: origin_nn,
        peer_newnet_port: gw_nn,
        as_id: AsId(64521),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: vec!["api.example.com".to_string()],
        allowed_hosts: vec!["api.example.com".to_string()],
        identity_key_path: origin_key.clone(),
        peer_pub_path: gw_pub.clone(),
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 16,
        max_req_body_bytes: 256 * 1024,
        max_resp_body_bytes: 1024 * 1024,
        upstream_timeout: DEFAULT_PROXY_UPSTREAM_TIMEOUT,
        denied_path_prefixes: vec!["/admin".to_string()],
        extra_allowed_req_headers: Vec::new(),
    };
    assert!(
        bad_ssrf_cfg.validate().is_err(),
        "SSRF guard must reject non-loopback upstream_addr"
    );
    bad_ssrf_cfg.upstream_addr = backend.addr;
    bad_ssrf_cfg.enforce_safe_ports = true;
    bad_ssrf_cfg.l2_port = 80;
    assert!(
        bad_ssrf_cfg.validate().is_err(),
        "enforce_safe_ports must reject port 80"
    );
    bad_ssrf_cfg.enforce_safe_ports = false;
    bad_ssrf_cfg.l2_port = origin_l2;
    bad_ssrf_cfg.upstream_timeout = Duration::ZERO;
    assert!(
        bad_ssrf_cfg.validate().is_err(),
        "zero upstream_timeout must fail ProxyOriginConfig::validate"
    );
    assert_eq!(proxy_error_response(403, None, false).status, 403);

    {
        let bad_gw_cfg = ProxyGatewayConfig {
            http_bind: SocketAddr::new(lo, 0),
            bind_ip: lo,
            peer_ip: lo,
            l2_port: gw_l2,
            peer_l2_port: origin_l2,
            newnet_port: gw_nn,
            peer_newnet_port: origin_nn,
            as_id: AsId(64520),
            jurisdiction: JurisdictionTag::US,
            allowed_jurisdictions: vec![JurisdictionTag::US],
            site_domains: vec!["api.example.com".to_string()],
            allowed_hosts: vec!["api.example.com".to_string()],
            identity_key_path: gw_key.clone(),
            peer_pub_path: origin_pub.clone(),
            secret_file_path: None,
            holepunch: false,
            enforce_safe_ports: false,
            max_conns: 24,
            max_req_body_bytes: 256 * 1024,
            max_resp_body_bytes: 3 * 1024 * 1024,
            http_io_timeout: Duration::from_secs(2),
            fetch_timeout: Duration::ZERO,
            denied_path_prefixes: vec!["/admin".to_string()],
            extra_allowed_req_headers: Vec::new(),
        };
        assert!(
            bad_gw_cfg.validate().is_err(),
            "zero fetch_timeout must fail ProxyGatewayConfig::validate"
        );
    }

    // 1. Spawn real standing 7-layer ProxyOriginDaemon + ProxyGatewayDaemon
    let origin = spawn_proxy_origin(ProxyOriginConfig {
        upstream_addr: backend.addr,
        bind_ip: lo,
        peer_ip: lo,
        l2_port: origin_l2,
        peer_l2_port: gw_l2,
        newnet_port: origin_nn,
        peer_newnet_port: gw_nn,
        as_id: AsId(64521),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: vec!["api.example.com".to_string()],
        allowed_hosts: vec!["api.example.com".to_string()],
        identity_key_path: origin_key,
        peer_pub_path: gw_pub,
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 24,
        max_req_body_bytes: 256 * 1024,
        max_resp_body_bytes: 3 * 1024 * 1024,
        upstream_timeout: DEFAULT_PROXY_UPSTREAM_TIMEOUT,
        denied_path_prefixes: vec!["/admin".to_string()],
        extra_allowed_req_headers: Vec::new(),
    })
    .expect("spawn proxy origin");

    let gateway = spawn_proxy_gateway(ProxyGatewayConfig {
        http_bind: SocketAddr::new(lo, 0),
        bind_ip: lo,
        peer_ip: lo,
        l2_port: gw_l2,
        peer_l2_port: origin_l2,
        newnet_port: gw_nn,
        peer_newnet_port: origin_nn,
        as_id: AsId(64520),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: vec!["api.example.com".to_string()],
        allowed_hosts: vec!["api.example.com".to_string()],
        identity_key_path: gw_key,
        peer_pub_path: origin_pub,
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 24,
        max_req_body_bytes: 256 * 1024,
        max_resp_body_bytes: 3 * 1024 * 1024,
        http_io_timeout: Duration::from_secs(2),
        fetch_timeout: DEFAULT_PROXY_FETCH_TIMEOUT,
        denied_path_prefixes: vec!["/admin".to_string()],
        extra_allowed_req_headers: Vec::new(),
    })
    .expect("spawn proxy gateway");

    let ready_deadline = Instant::now() + Duration::from_secs(25);
    while !(origin.is_ready() && gateway.is_ready()) {
        assert!(
            Instant::now() < ready_deadline,
            "proxy tunnel did not become ready in time: origin={} gw={}",
            origin.telemetry(),
            gateway.telemetry()
        );
        thread::sleep(Duration::from_millis(50));
    }

    let gw_http = gateway.http_addr();
    let gw_t0 = gateway.telemetry();
    assert!(gw_t0.sessions_established >= 1);
    assert!(gw_t0.l3_pongs_verified >= 1);
    assert!(gw_t0.name_resolutions_verified >= 1);

    // 2. GET /health: verified Merkle header present, backend Server & X-Powered-By stripped!
    let (st, head, body) = send_raw_http(
        gw_http,
        b"GET /health HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"{\"ok\":true}");
    assert_eq!(
        extract_header(&head, "x-redeemednet-verified"),
        Some("blake3-merkle")
    );
    assert!(
        extract_header(&head, "server").is_none(),
        "Server header leaked: {head}"
    );
    assert!(
        extract_header(&head, "x-powered-by").is_none(),
        "X-Powered-By header leaked: {head}"
    );

    // 3. HEAD /health: preserves upstream Content-Length: 11 across RPRS Merkle framing with 0 body
    let (st, head, body) = send_raw_http(
        gw_http,
        b"HEAD /health HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert!(body.is_empty());
    assert_eq!(extract_header(&head, "content-length"), Some("11"));
    assert_eq!(
        extract_header(&head, "x-redeemednet-verified"),
        Some("blake3-merkle")
    );

    // 4. OPTIONS /contact: 204 No Content + CORS headers preserved
    let (st, head, body) = send_raw_http(
        gw_http,
        b"OPTIONS /contact HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://example.com\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 204);
    assert!(body.is_empty());
    assert_eq!(
        extract_header(&head, "access-control-allow-origin"),
        Some("https://example.com")
    );
    assert_eq!(
        extract_header(&head, "access-control-allow-methods"),
        Some("POST, OPTIONS")
    );

    // 5. POST /webhooks/stripe: 200 KiB multi-chunk Merkle POST + exact raw bytes & Stripe-Signature
    let mut webhook_req = format!(
        "POST /webhooks/stripe HTTP/1.1\r\n\
         Host: api.example.com\r\n\
         Content-Type: application/json\r\n\
         Stripe-Signature: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        expected_sig,
        webhook_body.len()
    )
    .into_bytes();
    webhook_req.extend_from_slice(&webhook_body);
    let (st, head, body) = send_raw_http(gw_http, &webhook_req);
    assert_eq!(st, 200, "webhook failed: head={head} body={:?}", String::from_utf8_lossy(&body));
    assert_eq!(body, b"{\"verified\":true,\"bytes\":204800}");
    assert_eq!(
        extract_header(&head, "x-redeemednet-verified"),
        Some("blake3-merkle")
    );

    // 6. F15 Admin Surface Hardening:
    //    (a) Denied prefix `/admin` blocks POST /admin/issue, GET /admin, GET /admin/,
    //        GET /ADMIN/issue with uniform 404 Not Found and ZERO upstream hits!
    let admin_body = b"{\"plan\":\"pro\"}";
    let admin_post_req = format!(
        "POST /admin/issue HTTP/1.1\r\n\
         Host: api.example.com\r\n\
         Content-Type: application/json\r\n\
         X-Admin-Token: test-admin-secret-value\r\n\
         X-Aegis-Client-IP: 198.51.100.42\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        admin_body.len()
    )
    .into_bytes()
    .into_iter()
    .chain(admin_body.iter().copied())
    .collect::<Vec<u8>>();
    let (st, _, _) = send_raw_http(gw_http, &admin_post_req);
    assert_eq!(st, 404, "POST /admin/issue must be denied 404");

    for denied_path in ["/admin", "/admin/", "/ADMIN/issue", "/Admin/Foo?x=1"] {
        let req = format!(
            "GET {denied_path} HTTP/1.1\r\nHost: api.example.com\r\nX-Admin-Token: test-admin-secret-value\r\nConnection: close\r\n\r\n"
        );
        let (st, _, _) = send_raw_http(gw_http, req.as_bytes());
        assert_eq!(st, 404, "denied path {denied_path} must return 404");
    }
    assert_eq!(
        backend.admin_hits.load(Ordering::Relaxed),
        0,
        "denied /admin requests must NEVER reach upstream"
    );

    //    (b) X-Admin-Token stripped by default on GET /health (public health only, 0 upstream sightings!)
    let (st, _, body) = send_raw_http(
        gw_http,
        b"GET /health HTTP/1.1\r\nHost: api.example.com\r\nX-Admin-Token: test-admin-secret-value\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"{\"ok\":true}");
    assert_eq!(
        backend.admin_token_seen.load(Ordering::Relaxed),
        0,
        "X-Admin-Token MUST be stripped by default before reaching upstream"
    );

    //    (c) Segment-boundary check: `/administrator-info` is NOT false-positived as `/admin`
    let (st, _, body) = send_raw_http(
        gw_http,
        b"GET /administrator-info HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"{\"public\":true}");

    //    (d) Non-admin POST /contact STILL preserves X-Aegis-Client-IP
    let contact_body = b"{\"msg\":\"hello\"}";
    let contact_req = format!(
        "POST /contact HTTP/1.1\r\n\
         Host: api.example.com\r\n\
         Content-Type: application/json\r\n\
         X-Aegis-Client-IP: 198.51.100.42\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        contact_body.len()
    )
    .into_bytes()
    .into_iter()
    .chain(contact_body.iter().copied())
    .collect::<Vec<u8>>();
    let (st, _, body) = send_raw_http(gw_http, &contact_req);
    assert_eq!(st, 200);
    assert_eq!(body, b"{\"sent\":true}");

    // 7. Query string preservation
    let (st, _, body) = send_raw_http(
        gw_http,
        b"GET /query?k=v&a=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"{\"query\":\"ok\"}");

    // 8. Oversized POST (> 256 KiB cap) -> 413 Payload Too Large
    let (st, _, _) = send_raw_http(
        gw_http,
        b"POST /webhooks/stripe HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 300000\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 413);

    // 9. Forbidden methods -> 405 + Allow: GET, HEAD, POST, OPTIONS
    for verb in ["PUT", "DELETE", "TRACE"] {
        let req = format!(
            "{verb} /health HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"
        );
        let (st, head, _) = send_raw_http(gw_http, req.as_bytes());
        assert_eq!(st, 405, "{verb} must be 405");
        assert_eq!(
            extract_header(&head, "allow"),
            Some("GET, HEAD, POST, OPTIONS")
        );
    }

    // 10. Wrong Host -> 421 Misdirected Request
    let (st, _, _) = send_raw_http(
        gw_http,
        b"GET /health HTTP/1.1\r\nHost: evil.invalid\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 421);

    // 11. HTTP/1.1 smuggling & traversal payloads -> 400 Bad Request
    let bad_reqs: &[&[u8]] = &[
        b"POST /contact HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"GET /health HTTP/1.1\r\nHost: api.example.com\r\nTE: trailers\r\n\r\n",
        b"POST /contact HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
        b"GET /health HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello",
        b"GET /health HTTP/1.1\nHost: api.example.com\n\n",
        b"GET /health HTTP/1.1\r\nHost: api.example.com\r\n X-Obs-Fold: bad\r\n\r\n",
        b"GET /_headers HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        b"GET /../etc/passwd HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    ];
    for raw in bad_reqs {
        let (st, _, _) = send_raw_http(gw_http, raw);
        assert_eq!(st, 400, "smuggling/bad req should be 400: {:?}", String::from_utf8_lossy(raw));
    }

    // 12. Live dribble-Slowloris POST body attack cut off by wall-clock TcpDeadlineReader (408)
    {
        let t0 = Instant::now();
        let mut s = TcpStream::connect_timeout(&gw_http, Duration::from_secs(2)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(
            b"POST /contact HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 100\r\n\r\n",
        )
        .unwrap();
        let mut resp = Vec::new();
        for _ in 0..16 {
            if s.write_all(b"a").is_err() {
                break;
            }
            let _ = s.flush();
            thread::sleep(Duration::from_millis(220));
            if t0.elapsed() > Duration::from_millis(2500) {
                break;
            }
        }
        let _ = s.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "slowloris took too long: {:?}",
            t0.elapsed()
        );
        assert!(
            text.starts_with("HTTP/1.1 408 ") || resp.is_empty(),
            "expected 408 timeout or closed socket, got: {text:?}"
        );
    }

    // 13. Live slow-reader attack on a 2 MiB response (`FINDING-W5P-1`):
    //     Client connects, requests `/large-slow-read`, refuses to drain TCP RX buffer.
    //     TcpDeadlineWriter MUST cut off the write within wall-clock io_timeout (2s) and
    //     reclaim the worker slot (`active_conns == 0`).
    {
        let mut slow_client =
            TcpStream::connect_timeout(&gw_http, Duration::from_secs(2)).unwrap();
        slow_client
            .write_all(
                b"GET /large-slow-read HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let _ = slow_client.flush();
        // Wait for gateway to finish fetching & enter/exit the deadline-bounded write without
        // ever draining `slow_client`.
        let slot_deadline = Instant::now() + Duration::from_secs(6);
        let mut saw_freed = false;
        // Brief pause to let request reach gateway, then confirm slot returns to 0
        thread::sleep(Duration::from_millis(300));
        while Instant::now() < slot_deadline {
            if gateway.telemetry().active_conns == 0 {
                saw_freed = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            saw_freed,
            "slow-reader worker slot was not reclaimed within wall-clock io_timeout (active_conns={})",
            gateway.telemetry().active_conns
        );
        drop(slow_client);
    }

    // 14. 20-CONCURRENT 200 KiB POST STRESS TEST (`FINDING-W5P-4` + `FINDING-W5S-1`, > NUM_DATA_STREAMS=16!):
    //     Proves concurrent multi-chunk Stripe webhook POSTs NEVER overflow newnet `max_accum` or
    //     tear down the session, preserving exact raw body bytes on all 20 simultaneous requests!
    {
        let req_arc = Arc::new(webhook_req.clone());
        let barrier = Arc::new(Barrier::new(20));
        let mut handles = Vec::with_capacity(20);
        for _ in 0..20 {
            let b = Arc::clone(&barrier);
            let req_bytes = Arc::clone(&req_arc);
            handles.push(thread::spawn(move || {
                b.wait();
                let mut stream = TcpStream::connect_timeout(&gw_http, Duration::from_secs(5))
                    .expect("concurrent post connect");
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                stream.write_all(&req_bytes).expect("concurrent post write");
                let _ = stream.flush();
                let mut resp = Vec::new();
                stream.read_to_end(&mut resp).expect("concurrent post read");
                let hdr_end = resp
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .expect("concurrent post headers");
                let head = String::from_utf8(resp[..hdr_end].to_vec()).unwrap();
                let status: u16 = head
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse()
                    .unwrap();
                assert_eq!(status, 200, "concurrent POST failed: {head}");
                assert_eq!(&resp[hdr_end + 4..], b"{\"verified\":true,\"bytes\":204800}");
            }));
        }
        for h in handles {
            h.join().expect("concurrent POST thread panicked");
        }
        assert_eq!(
            origin.telemetry().sessions_established,
            1,
            "20-concurrent 200 KiB POST stress MUST NOT tear down newnet session (origin)"
        );
        assert_eq!(
            gateway.telemetry().sessions_established,
            1,
            "20-concurrent 200 KiB POST stress MUST NOT tear down newnet session (gateway)"
        );
        assert_eq!(
            gateway.telemetry().merkle_failures,
            0,
            "20-concurrent 200 KiB POST stress must have 0 merkle failures"
        );
    }

    // 15. Forged RNS1 UDP flood against both origin & gateway L2 ports -> zero session disruption
    {
        let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut forged = vec![0u8; 256];
        forged[..4].copy_from_slice(b"RNS1");
        for i in 0u8..64 {
            forged[4] = i;
            let _ = attacker.send_to(&forged, SocketAddr::new(lo, origin_l2));
            let _ = attacker.send_to(&forged, SocketAddr::new(lo, gw_l2));
        }
        thread::sleep(Duration::from_millis(50));
        let (st, _, body) = send_raw_http(
            gw_http,
            b"GET /health HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(st, 200);
        assert_eq!(body, b"{\"ok\":true}");
    }

    assert!(origin.telemetry().requests_proxied >= 26);
    assert_eq!(gateway.telemetry().merkle_failures, 0);

    gateway.stop().expect("stop proxy gateway");
    origin.stop().expect("stop proxy origin");
}

// =========================================================================
// Gate 2: Zero-RAM Streaming File Server (`rnet-stream-origin` <-> `rnet-stream-gateway`)
// =========================================================================

#[test]
fn stream_e2e_all_7_layers_range_206_416_304_merkle_tamper_and_dos() {
    let dir = TempDirGuard::create("stream");
    let stream_root = dir.path().join("downloads");
    let outside_secret = dir.path().join("secret_outside.txt");
    fs::create_dir_all(&stream_root).unwrap();
    fs::write(&outside_secret, b"TOP_SECRET_DO_NOT_SERVE").unwrap();

    // 1.5 MiB installer.exe = exactly 6 full 256 KiB BLAKE3 Merkle chunks!
    let installer_len = 6 * 262_144usize;
    let installer_bytes: Vec<u8> = (0..installer_len)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(i >> 8).wrapping_add(19)) & 0xFF) as u8)
        .collect();
    let latest_json = format!(
        "{{\"version\":\"2.1.0\",\"sha256\":\"{}\",\"pad\":\"{}\"}}",
        hex::encode(blake3::hash(&installer_bytes).as_bytes()),
        "x".repeat(900)
    )
    .into_bytes();

    fs::write(stream_root.join("installer.exe"), &installer_bytes).unwrap();
    fs::write(stream_root.join("midtamper.exe"), &installer_bytes).unwrap();
    fs::write(stream_root.join("latest.json"), &latest_json).unwrap();
    fs::write(stream_root.join("empty.bin"), b"").unwrap();
    // Forbidden hidden/meta files that MUST NEVER be indexed or served
    fs::write(stream_root.join("_headers"), b"/*\n  X-Test: nope\n").unwrap();
    fs::write(stream_root.join(".env"), b"SECRET=1\n").unwrap();
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(&outside_secret, stream_root.join("escape.bin"));
    }

    // 0. Direct StreamChunkVerifier 1-bit tamper rejection proof
    {
        let catalog = StreamFileCatalog::load(&stream_root).expect("load stream catalog");
        let asset = catalog.lookup("/installer.exe").unwrap().unwrap();
        let mut proof0 = catalog.read_verified_chunk(asset, 0).expect("chunk 0");
        proof0.chunk_data[123] ^= 0x01;
        let mut verifier =
            StreamChunkVerifier::new(asset.manifest().root_commitment, asset.manifest()).unwrap();
        assert!(
            verifier.verify_next_chunk(&proof0).is_err(),
            "1-bit mutated StreamChunkProof MUST fail Merkle verification"
        );
    }

    let origin_key = dir.path().join("origin.key");
    let origin_pub = dir.path().join("origin.pub");
    let gw_key = dir.path().join("gateway.key");
    let gw_pub = dir.path().join("gateway.pub");

    generate_site_identity_keypair(
        &origin_key,
        &origin_pub,
        "stream-origin",
        AsId(64523),
        JurisdictionTag::US,
    )
    .expect("gen stream origin keypair");
    generate_site_identity_keypair(
        &gw_key,
        &gw_pub,
        "stream-gateway",
        AsId(64522),
        JurisdictionTag::US,
    )
    .expect("gen stream gw keypair");

    let ports = free_loopback_udp_ports(4);
    let (origin_l2, origin_nn, gw_l2, gw_nn) = (ports[0], ports[1], ports[2], ports[3]);
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 0b. Startup config hardening checks (`FINDING-W5S-3`): chunk_size > 256 KiB & zero timeouts
    {
        let mut oversized_chunk_cfg = StreamOriginConfig {
            bind_ip: lo,
            peer_ip: lo,
            l2_port: origin_l2,
            peer_l2_port: gw_l2,
            newnet_port: origin_nn,
            peer_newnet_port: gw_nn,
            as_id: AsId(64523),
            jurisdiction: JurisdictionTag::US,
            allowed_jurisdictions: vec![JurisdictionTag::US],
            stream_dir: stream_root.clone(),
            site_domains: vec!["downloads.example.com".to_string()],
            identity_key_path: origin_key.clone(),
            peer_pub_path: gw_pub.clone(),
            secret_file_path: None,
            holepunch: false,
            enforce_safe_ports: false,
            catalog_config: StreamCatalogConfig {
                chunk_size: 1024 * 1024,
                ..StreamCatalogConfig::default()
            },
        };
        assert!(
            oversized_chunk_cfg.validate().is_err(),
            "chunk_size > 256 KiB must fail StreamOriginConfig::validate"
        );
        oversized_chunk_cfg.catalog_config.chunk_size = 262_144;
        assert!(oversized_chunk_cfg.validate().is_ok());

        let mut bad_gw_cfg = StreamGatewayConfig {
            http_bind: SocketAddr::new(lo, 0),
            bind_ip: lo,
            peer_ip: lo,
            l2_port: gw_l2,
            peer_l2_port: origin_l2,
            newnet_port: gw_nn,
            peer_newnet_port: origin_nn,
            as_id: AsId(64522),
            jurisdiction: JurisdictionTag::US,
            allowed_jurisdictions: vec![JurisdictionTag::US],
            site_domains: vec!["downloads.example.com".to_string()],
            allowed_hosts: vec!["downloads.example.com".to_string()],
            identity_key_path: gw_key.clone(),
            peer_pub_path: origin_pub.clone(),
            secret_file_path: None,
            holepunch: false,
            enforce_safe_ports: false,
            max_conns: 24,
            http_io_timeout: DEFAULT_STREAM_HTTP_IO_TIMEOUT,
            chunk_timeout: Duration::ZERO,
            write_timeout: DEFAULT_STREAM_WRITE_TIMEOUT,
        };
        assert!(
            bad_gw_cfg.validate().is_err(),
            "zero chunk_timeout must fail StreamGatewayConfig::validate"
        );
        bad_gw_cfg.chunk_timeout = DEFAULT_STREAM_CHUNK_TIMEOUT;
        bad_gw_cfg.write_timeout = Duration::ZERO;
        assert!(
            bad_gw_cfg.validate().is_err(),
            "zero write_timeout must fail StreamGatewayConfig::validate"
        );
    }

    let origin = spawn_stream_origin(StreamOriginConfig {
        bind_ip: lo,
        peer_ip: lo,
        l2_port: origin_l2,
        peer_l2_port: gw_l2,
        newnet_port: origin_nn,
        peer_newnet_port: gw_nn,
        as_id: AsId(64523),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        stream_dir: stream_root.clone(),
        site_domains: vec!["downloads.example.com".to_string()],
        identity_key_path: origin_key,
        peer_pub_path: gw_pub,
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        catalog_config: StreamCatalogConfig::default(),
    })
    .expect("spawn stream origin");

    let gateway = spawn_stream_gateway(StreamGatewayConfig {
        http_bind: SocketAddr::new(lo, 0),
        bind_ip: lo,
        peer_ip: lo,
        l2_port: gw_l2,
        peer_l2_port: origin_l2,
        newnet_port: gw_nn,
        peer_newnet_port: origin_nn,
        as_id: AsId(64522),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: vec!["downloads.example.com".to_string()],
        allowed_hosts: vec!["downloads.example.com".to_string()],
        identity_key_path: gw_key,
        peer_pub_path: origin_pub,
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 24,
        http_io_timeout: DEFAULT_STREAM_HTTP_IO_TIMEOUT,
        chunk_timeout: DEFAULT_STREAM_CHUNK_TIMEOUT,
        write_timeout: DEFAULT_STREAM_WRITE_TIMEOUT,
    })
    .expect("spawn stream gateway");

    let ready_deadline = Instant::now() + Duration::from_secs(25);
    while !(origin.is_ready() && gateway.is_ready()) {
        assert!(
            Instant::now() < ready_deadline,
            "stream tunnel did not become ready in time: origin={} gw={}",
            origin.telemetry(),
            gateway.telemetry()
        );
        thread::sleep(Duration::from_millis(50));
    }

    let gw_http = gateway.http_addr();
    assert_eq!(origin.telemetry().indexed_files, 4);
    assert!(gateway.telemetry().l3_pongs_verified >= 1);
    assert!(gateway.telemetry().name_resolutions_verified >= 1);

    // 1. Full 1.5 MiB GET /installer.exe (6 Merkle-verified 256 KiB chunks!)
    let (st, head, body) = send_raw_http(
        gw_http,
        b"GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body.len(), installer_bytes.len());
    assert_eq!(body, installer_bytes);
    assert_eq!(extract_header(&head, "accept-ranges"), Some("bytes"));
    assert_eq!(
        extract_header(&head, "content-disposition"),
        Some("attachment; filename=\"installer.exe\"")
    );
    assert_eq!(
        extract_header(&head, "x-redeemednet-verified"),
        Some("blake3-merkle")
    );
    assert!(extract_header(&head, "server").is_none());
    let etag = extract_header(&head, "etag")
        .expect("etag header")
        .to_string();

    // 2. GET /latest.json (exact bytes, JSON content-type, no attachment disposition)
    let (st, head, body) = send_raw_http(
        gw_http,
        b"GET /latest.json HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, latest_json);
    assert_eq!(
        extract_header(&head, "content-type"),
        Some("application/json; charset=utf-8")
    );
    assert!(extract_header(&head, "content-disposition").is_none());

    // 3. GET /empty.bin (0-byte file)
    let (st, head, body) = send_raw_http(
        gw_http,
        b"GET /empty.bin HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(extract_header(&head, "content-length"), Some("0"));
    assert!(body.is_empty());

    // 4. HEAD /installer.exe (exact Content-Length, ETag, 0 body bytes)
    let (st, head, body) = send_raw_http(
        gw_http,
        b"HEAD /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert!(body.is_empty());
    assert_eq!(
        extract_header(&head, "content-length"),
        Some(installer_len.to_string().as_str())
    );
    assert_eq!(extract_header(&head, "etag"), Some(etag.as_str()));

    // 5. Range: bytes=0-99 (206 Partial Content)
    let (st, head, body) = send_raw_http(
        gw_http,
        b"GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nRange: bytes=0-99\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 206);
    assert_eq!(
        extract_header(&head, "content-range"),
        Some("bytes 0-99/1572864")
    );
    assert_eq!(extract_header(&head, "content-length"), Some("100"));
    assert_eq!(body, &installer_bytes[0..=99]);

    // 6. Range straddling 3 chunks (0, 1, 2): bytes=262000-524500
    let (st, head, body) = send_raw_http(
        gw_http,
        b"GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nRange: bytes=262000-524500\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 206);
    assert_eq!(
        extract_header(&head, "content-range"),
        Some("bytes 262000-524500/1572864")
    );
    assert_eq!(body.len(), 524500 - 262000 + 1);
    assert_eq!(body, &installer_bytes[262000..=524500]);

    // 7. Suffix range: bytes=-1024 (last 1024 bytes in chunk 5)
    let (st, head, body) = send_raw_http(
        gw_http,
        b"GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nRange: bytes=-1024\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 206);
    assert_eq!(
        extract_header(&head, "content-range"),
        Some("bytes 1571840-1572863/1572864")
    );
    assert_eq!(body, &installer_bytes[installer_len - 1024..]);

    // 8. Unsatisfiable range & multi-range DoS -> 416 Range Not Satisfiable
    for bad_range in ["bytes=99999999-", "bytes=0-1, 2-3, 4-5"] {
        let req = format!(
            "GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nRange: {bad_range}\r\nConnection: close\r\n\r\n"
        );
        let (st, head, body) = send_raw_http(gw_http, req.as_bytes());
        assert_eq!(st, 416, "range {bad_range} must be 416");
        assert_eq!(
            extract_header(&head, "content-range"),
            Some("bytes */1572864")
        );
        assert!(body.is_empty());
    }

    // 9. If-None-Match -> 304 Not Modified
    let inm_req = format!(
        "GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n"
    );
    let (st, _, body) = send_raw_http(gw_http, inm_req.as_bytes());
    assert_eq!(st, 304);
    assert!(body.is_empty());

    // 10. Forbidden methods (POST/PUT) -> 405 + Allow: GET, HEAD; wrong Host -> 421
    for verb in ["POST", "PUT"] {
        let req = format!(
            "{verb} /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n"
        );
        let (st, head, _) = send_raw_http(gw_http, req.as_bytes());
        assert_eq!(st, 405);
        assert_eq!(extract_header(&head, "allow"), Some("GET, HEAD"));
    }
    let (st, _, _) = send_raw_http(
        gw_http,
        b"GET /installer.exe HTTP/1.1\r\nHost: evil.invalid\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 421);

    // 11. Forbidden paths (_headers, .env, traversal, symlink) blocked
    for forbidden in ["/_headers", "/.env", "/../secret_outside.txt", "/escape.bin"] {
        let req = format!(
            "GET {forbidden} HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n"
        );
        let (st, _, body) = send_raw_http(gw_http, req.as_bytes());
        assert!(
            st == 400 || st == 404,
            "forbidden path {forbidden} returned {st}"
        );
        assert!(!String::from_utf8_lossy(&body).contains("SECRET"));
    }

    // 12. Forged RNS1 UDP flood -> zero disruption
    {
        let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut forged = vec![0u8; 256];
        forged[..4].copy_from_slice(b"RNS1");
        for i in 0u8..64 {
            forged[4] = i;
            let _ = attacker.send_to(&forged, SocketAddr::new(lo, origin_l2));
            let _ = attacker.send_to(&forged, SocketAddr::new(lo, gw_l2));
        }
        thread::sleep(Duration::from_millis(50));
        let (st, _, body) = send_raw_http(
            gw_http,
            b"GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nRange: bytes=0-31\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(st, 206);
        assert_eq!(body, &installer_bytes[..32]);
    }

    // 13. 20-CONCURRENT-CLIENT 1.5 MiB STREAMING STRESS TEST (`FINDING-W5S-1`, > NUM_DATA_STREAMS=16!)
    //     Proves coalesced 256 KiB chunk replies NEVER overflow `max_accum` or tear down the `newnet` session!
    {
        let expected_arc = Arc::new(installer_bytes.clone());
        let barrier = Arc::new(Barrier::new(20));
        let mut handles = Vec::with_capacity(20);
        for _ in 0..20 {
            let b = Arc::clone(&barrier);
            let exp = Arc::clone(&expected_arc);
            handles.push(thread::spawn(move || {
                b.wait();
                let mut stream = TcpStream::connect_timeout(&gw_http, Duration::from_secs(5))
                    .expect("concurrent connect");
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                stream
                    .write_all(
                        b"GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n",
                    )
                    .expect("concurrent write");
                let mut resp = Vec::with_capacity(exp.len() + 512);
                stream.read_to_end(&mut resp).expect("concurrent read");
                let hdr_end = resp
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .expect("concurrent headers");
                let head = String::from_utf8(resp[..hdr_end].to_vec()).unwrap();
                let status: u16 = head
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse()
                    .unwrap();
                assert_eq!(status, 200, "concurrent client failed: {head}");
                assert_eq!(&resp[hdr_end + 4..], exp.as_slice());
            }));
        }
        for h in handles {
            h.join().expect("concurrent stream client panicked");
        }
        assert_eq!(
            origin.telemetry().sessions_established,
            1,
            "20-client concurrent stress MUST NOT tear down newnet session (origin)"
        );
        assert_eq!(
            gateway.telemetry().sessions_established,
            1,
            "20-client concurrent stress MUST NOT tear down newnet session (gateway)"
        );
        assert_eq!(
            gateway.telemetry().merkle_failures,
            0,
            "20-client concurrent stress must have 0 merkle failures"
        );
    }

    // 14. LIVE 1-bit on-disk tamper detection (chunk 0 -> fail-closed 502 BEFORE headers, 0 tampered bytes!)
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(stream_root.join("installer.exe"))
            .expect("open installer for tamper test");
        let mut first_byte = [0u8; 1];
        f.read_exact(&mut first_byte).unwrap();
        first_byte[0] ^= 0x01;
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&first_byte).unwrap();
        f.sync_all().unwrap();

        let (st, _, body) = send_raw_http(
            gw_http,
            b"GET /installer.exe HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(
            st, 502,
            "1-bit on-disk tamper MUST fail closed with 502 before headers"
        );
        assert!(
            body.len() < 128 && !body.starts_with(&first_byte),
            "tampered installer bytes must NEVER reach the HTTP client"
        );
    }

    // 15. LIVE mid-stream (chunk 3 of 6) 1-bit tamper test (`FINDING-W5S-4`):
    //     Simulate silent disk bit-rot / mtime-preserving tamper in chunk 3:
    //     Chunks 0..=2 verify & stream cleanly, chunk 3 fails BLAKE3 leaf verification ->
    //     immediate TCP cutoff at exact byte `3 * 262_144` (786,432) with ZERO tampered bytes!
    {
        let fails_before = gateway.telemetry().merkle_failures;
        let mid_path = stream_root.join("midtamper.exe");
        let orig_mtime = fs::metadata(&mid_path)
            .expect("midtamper metadata")
            .modified()
            .expect("midtamper mtime");
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mid_path)
            .expect("open midtamper for chunk-3 tamper");
        let tamper_offset = (3 * 262_144 + 77) as u64;
        f.seek(SeekFrom::Start(tamper_offset)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x80;
        f.seek(SeekFrom::Start(tamper_offset)).unwrap();
        f.write_all(&b).unwrap();
        f.set_modified(orig_mtime).expect("preserve orig mtime");
        f.sync_all().unwrap();
        drop(f);

        let (st, head, body) = send_raw_http(
            gw_http,
            b"GET /midtamper.exe HTTP/1.1\r\nHost: downloads.example.com\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(st, 200);
        assert_eq!(
            extract_header(&head, "content-length"),
            Some(installer_len.to_string().as_str())
        );
        assert_eq!(
            body.len(),
            3 * 262_144,
            "mid-stream chunk-3 tamper MUST abort TCP stream at exact byte 3*262144 (got {})",
            body.len()
        );
        assert_eq!(body, &installer_bytes[..3 * 262_144]);
        assert!(
            gateway.telemetry().merkle_failures > fails_before,
            "mid-stream tamper must increment merkle_failures"
        );
    }

    assert!(origin.telemetry().chunks_served >= 130);
    assert!(gateway.telemetry().chunks_verified >= 130);
    assert!(gateway.telemetry().merkle_failures >= 2);

    gateway.stop().expect("stop stream gateway");
    origin.stop().expect("stop stream origin");
}
