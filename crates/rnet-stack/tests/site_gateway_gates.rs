//! End-to-end security & functional gates for `rnet-site-origin` and
//! `rnet-site-gateway` routing a real static site through ALL 7 layers of
//! RedeemedNet (`rnet-name -> rnet-l2 -> rnet-l3 -> newnet -> rnet-app -> HTTP/1.1`).
#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rnet_app::MerkleObject;
use rnet_core::types::{AsId, JurisdictionTag};
use rnet_stack::{
    etag_for, generate_site_identity_keypair, scrub_and_remove_file, spawn_site_gateway,
    spawn_site_origin, GatewayMerkleAssembler, SiteCatalogConfig, SiteGatewayConfig,
    SiteOriginConfig, StaticSiteCatalog, DEFAULT_FETCH_TIMEOUT, DEFAULT_SITE_CSP,
    DEFAULT_SITE_PERMISSIONS_POLICY, DEFAULT_SITE_REFERRER_POLICY,
};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(tag: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rnet-site-gate-{}-{}-{}",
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

fn free_loopback_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
    s.local_addr().unwrap().port()
}

fn send_raw_http(addr: SocketAddr, raw_req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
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

fn populate_test_site(site_root: &Path, secret_outside: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    fs::create_dir_all(site_root.join("assets")).unwrap();
    fs::create_dir_all(site_root.join(".git")).unwrap();

    let index_html = b"<!doctype html><html><head><style>body{color:#eee}</style></head><body><h1>RedeemedNet Sovereign Site</h1></body></html>".to_vec();
    let not_found_html = b"<!doctype html><html><body><h1>Custom 404 Page</h1></body></html>".to_vec();
    let robots_txt = b"User-agent: *\nAllow: /\n".to_vec();
    // 18 KiB asset = 5 BLAKE3 Merkle chunks at 4 KiB each
    let big_bin: Vec<u8> = (0..18_432usize)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
        .collect();

    fs::write(site_root.join("index.html"), &index_html).unwrap();
    fs::write(site_root.join("404.html"), &not_found_html).unwrap();
    fs::write(site_root.join("robots.txt"), &robots_txt).unwrap();
    fs::write(site_root.join("assets").join("big.bin"), &big_bin).unwrap();

    // Forbidden hidden/meta files that MUST NEVER be exposed publicly
    fs::write(
        site_root.join("_headers"),
        b"/*\n  X-Secret-Config: MUST-NOT-LEAK\n",
    )
    .unwrap();
    fs::write(site_root.join("_redirects"), b"/old /new 301\n").unwrap();
    fs::write(site_root.join(".env"), b"DB_PASS=MUST_NOT_LEAK\n").unwrap();
    fs::write(site_root.join(".git").join("config"), b"[core]\n").unwrap();

    // Outside-root secret + symlink escape probe (on Unix, and Windows if permitted)
    fs::write(secret_outside, b"OUTSIDE-ROOT-SECRET").unwrap();
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(secret_outside, site_root.join("escape.txt"));
    }
    #[cfg(windows)]
    {
        let _ = std::os::windows::fs::symlink_file(secret_outside, site_root.join("escape.txt"));
    }

    (index_html, not_found_html, robots_txt, big_bin)
}

#[test]
fn site_e2e_all_7_layers_and_adversarial_http_and_path_hardening() {
    let tmp = TempDirGuard::create("e2e");
    let site_root = tmp.path().join("site");
    let secret_outside = tmp.path().join("outside_secret.txt");
    let (index_html, not_found_html, robots_txt, big_bin) =
        populate_test_site(&site_root, &secret_outside);

    // Pre-verify StaticSiteCatalog skipped _headers, _redirects, .env, .git, and symlink
    let catalog = StaticSiteCatalog::load(&site_root).expect("load catalog");
    assert_eq!(catalog.len(), 4);
    assert!(catalog.get_exact("/_headers").is_none());
    assert!(catalog.get_exact("/_redirects").is_none());
    assert!(catalog.get_exact("/.env").is_none());
    assert!(catalog.get_exact("/escape.txt").is_none());

    let origin_key = tmp.path().join("origin.key");
    let origin_pub = tmp.path().join("origin.pub");
    let gw_key = tmp.path().join("gateway.key");
    let gw_pub = tmp.path().join("gateway.pub");

    generate_site_identity_keypair(
        &origin_key,
        &origin_pub,
        "test-origin",
        AsId(64_513),
        JurisdictionTag::US,
    )
    .expect("origin keygen");
    generate_site_identity_keypair(
        &gw_key,
        &gw_pub,
        "test-gateway",
        AsId(64_512),
        JurisdictionTag::US,
    )
    .expect("gateway keygen");

    let origin_l2 = free_loopback_udp_port();
    let gw_l2 = free_loopback_udp_port();
    let origin_nn = free_loopback_udp_port();
    let gw_nn = free_loopback_udp_port();

    let domains = vec![
        "example.com".to_string(),
        "www.example.com".to_string(),
        "example.rnet".to_string(),
    ];
    let allowed_hosts = vec![
        "example.com".to_string(),
        "www.example.com".to_string(),
        "example.rnet".to_string(),
        "127.0.0.1".to_string(),
    ];

    let origin = spawn_site_origin(SiteOriginConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        l2_port: origin_l2,
        peer_l2_port: gw_l2,
        newnet_port: origin_nn,
        peer_newnet_port: gw_nn,
        as_id: AsId(64_513),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_dir: site_root.clone(),
        site_domains: domains.clone(),
        identity_key_path: origin_key.clone(),
        peer_pub_path: gw_pub.clone(),
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        catalog_config: SiteCatalogConfig::default(),
    })
    .expect("spawn origin");

    let gateway = spawn_site_gateway(SiteGatewayConfig {
        http_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        l2_port: gw_l2,
        peer_l2_port: origin_l2,
        newnet_port: gw_nn,
        peer_newnet_port: origin_nn,
        as_id: AsId(64_512),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: domains.clone(),
        allowed_hosts,
        identity_key_path: gw_key.clone(),
        peer_pub_path: origin_pub.clone(),
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 16,
        max_asset_bytes: 4 * 1024 * 1024,
        http_io_timeout: Duration::from_secs(2),
        fetch_timeout: DEFAULT_FETCH_TIMEOUT,
        csp: Some(DEFAULT_SITE_CSP.to_string()),
        permissions_policy: Some(DEFAULT_SITE_PERMISSIONS_POLICY.to_string()),
        referrer_policy: DEFAULT_SITE_REFERRER_POLICY.to_string(),
    })
    .expect("spawn gateway");

    // Wait for all 7 layers (rnet-name + L2 + L3 PING/PONG + newnet + L7 read-only capability)
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline && !(origin.is_ready() && gateway.is_ready()) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        origin.is_ready() && gateway.is_ready(),
        "7-layer tunnel did not become ready: origin={} gateway={}",
        origin.telemetry(),
        gateway.telemetry()
    );

    let gw_t = gateway.telemetry();
    assert!(gw_t.name_resolutions_verified >= 3);
    assert!(gw_t.l3_pongs_verified >= 1);

    let http_addr = gateway.http_addr();

    // 1. Valid GET / across all allowed domains (byte-exact + Merkle headers + zero Server:)
    for host in ["example.com", "www.example.com", "example.rnet"] {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let (status, head, body) = send_raw_http(http_addr, req.as_bytes());
        assert_eq!(status, 200, "GET / for {host}");
        assert_eq!(body, index_html);
        assert_eq!(
            extract_header(&head, "X-RedeemedNet-Verified"),
            Some("blake3-merkle")
        );
        assert_eq!(extract_header(&head, "X-Frame-Options"), Some("DENY"));
        assert_eq!(
            extract_header(&head, "X-Content-Type-Options"),
            Some("nosniff")
        );
        assert_eq!(
            extract_header(&head, "Referrer-Policy"),
            Some("no-referrer")
        );
        assert!(extract_header(&head, "Content-Security-Policy").is_some());
        assert!(extract_header(&head, "Permissions-Policy").is_some());
        assert!(
            extract_header(&head, "Server").is_none(),
            "Server header must never be emitted"
        );
    }

    // 2. HEAD / returns exact Content-Length & ETag with ZERO body bytes
    let (head_status, head_hdrs, head_body) =
        send_raw_http(http_addr, b"HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_eq!(head_status, 200);
    assert!(head_body.is_empty());
    assert_eq!(
        extract_header(&head_hdrs, "Content-Length"),
        Some(index_html.len().to_string().as_str())
    );
    let etag = extract_header(&head_hdrs, "ETag")
        .expect("ETag present")
        .to_string();

    // 3. If-None-Match returns 304 Not Modified with empty body
    let inm_req = format!(
        "GET / HTTP/1.1\r\nHost: example.com\r\nIf-None-Match: {etag}\r\n\r\n"
    );
    let (st304, _, body304) = send_raw_http(http_addr, inm_req.as_bytes());
    assert_eq!(st304, 304);
    assert!(body304.is_empty());

    // 4. Multi-chunk 18 KiB asset (5 BLAKE3 Merkle chunks) + robots.txt serve byte-exact
    let (st_rob, _, body_rob) = send_raw_http(
        http_addr,
        b"GET /robots.txt HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert_eq!(st_rob, 200);
    assert_eq!(body_rob, robots_txt);

    let (st_big, head_big, body_big) = send_raw_http(
        http_addr,
        b"GET /assets/big.bin HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert_eq!(st_big, 200);
    assert_eq!(body_big, big_bin);
    assert_eq!(
        extract_header(&head_big, "X-RedeemedNet-Verified"),
        Some("blake3-merkle")
    );

    // 5. Missing page returns Merkle-verified custom /404.html with HTTP 404
    let (st_404, head_404, body_404) = send_raw_http(
        http_addr,
        b"GET /does-not-exist HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert_eq!(st_404, 404);
    assert_eq!(body_404, not_found_html);
    assert_eq!(
        extract_header(&head_404, "X-RedeemedNet-Verified"),
        Some("blake3-merkle")
    );

    // 6. Adversarial path traversal, meta-file, dotfile, and symlink rejection
    for bad_path in [
        "/../outside_secret.txt",
        "/%2e%2e/outside_secret.txt",
        "/_headers",
        "/_HEADERS",
        "/%5fheaders",
        "/_headers.",
        "/_redirects",
        "/.env",
        "/.git/config",
        "/index.html.",
        "/escape.txt",
    ] {
        let req = format!("GET {bad_path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let (st, _, body) = send_raw_http(http_addr, req.as_bytes());
        assert!(
            st == 400 || st == 404,
            "path {bad_path} must be rejected with 400/404, got {st}"
        );
        let body_str = String::from_utf8_lossy(&body);
        assert!(!body_str.contains("MUST-NOT-LEAK"));
        assert!(!body_str.contains("MUST_NOT_LEAK"));
        assert!(!body_str.contains("OUTSIDE-ROOT-SECRET"));
    }

    // 7. Host spoofing -> 421 Misdirected Request (zero oracle)
    let (st_421, _, body_421) = send_raw_http(
        http_addr,
        b"GET / HTTP/1.1\r\nHost: evil.invalid\r\n\r\n",
    );
    assert_eq!(st_421, 421);
    assert_eq!(body_421, b"421 Misdirected Request\n");

    // 8. Method escalation -> 405 Method Not Allowed with Allow: GET, HEAD
    for m in ["POST", "PUT", "DELETE", "PATCH", "TRACE", "OPTIONS"] {
        let req = format!("{m} / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let (st, hdrs, _) = send_raw_http(http_addr, req.as_bytes());
        assert_eq!(st, 405, "method {m} must return 405");
        assert_eq!(extract_header(&hdrs, "Allow"), Some("GET, HEAD"));
    }

    // 9. HTTP/1.1 smuggling probes -> 400 Bad Request
    for smuggle in [
        b"GET / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\nTE: trailers\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
            .as_slice(),
        b"GET / HTTP/1.1\nHost: example.com\n\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\n X-Obs-Fold: 1\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: example.com.\r\n\r\n".as_slice(),
    ] {
        let (st, _, _) = send_raw_http(http_addr, smuggle);
        assert_eq!(st, 400, "smuggling payload must be rejected as 400");
    }

    // 10. Confirm origin telemetry recorded real Merkle chunks served
    let orig_t = origin.telemetry();
    assert!(orig_t.requests_served >= 6);
    assert!(orig_t.merkle_chunks_sent >= 10);

    gateway.stop().expect("stop gateway");
    origin.stop().expect("stop origin");
}

#[test]
fn site_merkle_tamper_rejected_before_bytes_and_origin_restart_auto_recovers() {
    // Part A: GatewayMerkleAssembler rejects 1-bit chunk tamper, truncation & ETag mismatch
    let payload: Vec<u8> = (0..12_288usize).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    let merkle = MerkleObject::from_bytes(payload.clone(), 4096).expect("merkle build");
    let manifest = merkle.manifest();
    let proofs = merkle.all_chunk_proofs().expect("chunk proofs");
    let valid_etag = etag_for(&manifest.root_commitment);

    // Mismatched ETag fails closed immediately
    assert!(GatewayMerkleAssembler::begin(
        200,
        "application/octet-stream".into(),
        "\"0000\"".into(),
        manifest,
        1024 * 1024,
    )
    .is_err());

    // 1-bit flip in chunk 1 rejected before assembly completes
    let mut bad_proofs = proofs.clone();
    bad_proofs[1].chunk_data[17] ^= 0x01;
    let mut asm = GatewayMerkleAssembler::begin(
        200,
        "application/octet-stream".into(),
        valid_etag.clone(),
        manifest,
        1024 * 1024,
    )
    .expect("begin asm");
    assert!(asm.push_chunk(&bad_proofs[0]).is_ok());
    assert!(
        asm.push_chunk(&bad_proofs[1]).is_err(),
        "1-bit Merkle chunk tamper MUST be rejected fail-closed"
    );

    // Truncated stream rejected on finish()
    let mut trunc = GatewayMerkleAssembler::begin(
        200,
        "application/octet-stream".into(),
        valid_etag,
        manifest,
        1024 * 1024,
    )
    .expect("begin trunc");
    assert!(trunc.push_chunk(&proofs[0]).is_ok());
    assert!(trunc.finish().is_err());

    // Part B: Live Origin restart auto-recovery without restarting Gateway!
    let tmp = TempDirGuard::create("restart");
    let site_root = tmp.path().join("site");
    fs::create_dir_all(&site_root).unwrap();
    let page_v1 = b"<html><body>v1</body></html>".to_vec();
    let page_v2 = b"<html><body>v2-restarted</body></html>".to_vec();
    fs::write(site_root.join("index.html"), &page_v1).unwrap();

    let origin_key = tmp.path().join("origin.key");
    let origin_pub = tmp.path().join("origin.pub");
    let gw_key = tmp.path().join("gateway.key");
    let gw_pub = tmp.path().join("gateway.pub");
    generate_site_identity_keypair(
        &origin_key,
        &origin_pub,
        "restart-origin",
        AsId(64_513),
        JurisdictionTag::US,
    )
    .unwrap();
    generate_site_identity_keypair(
        &gw_key,
        &gw_pub,
        "restart-gw",
        AsId(64_512),
        JurisdictionTag::US,
    )
    .unwrap();

    let origin_l2 = free_loopback_udp_port();
    let gw_l2 = free_loopback_udp_port();
    let origin_nn = free_loopback_udp_port();
    let gw_nn = free_loopback_udp_port();

    let make_origin_cfg = || SiteOriginConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        l2_port: origin_l2,
        peer_l2_port: gw_l2,
        newnet_port: origin_nn,
        peer_newnet_port: gw_nn,
        as_id: AsId(64_513),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_dir: site_root.clone(),
        site_domains: vec!["example.rnet".to_string()],
        identity_key_path: origin_key.clone(),
        peer_pub_path: gw_pub.clone(),
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        catalog_config: SiteCatalogConfig::default(),
    };

    let origin1 = spawn_site_origin(make_origin_cfg()).expect("spawn origin1");
    let gateway = spawn_site_gateway(SiteGatewayConfig {
        http_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        l2_port: gw_l2,
        peer_l2_port: origin_l2,
        newnet_port: gw_nn,
        peer_newnet_port: origin_nn,
        as_id: AsId(64_512),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: vec!["example.rnet".to_string()],
        allowed_hosts: vec!["example.rnet".to_string()],
        identity_key_path: gw_key.clone(),
        peer_pub_path: origin_pub.clone(),
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 8,
        max_asset_bytes: 1024 * 1024,
        http_io_timeout: Duration::from_secs(2),
        fetch_timeout: Duration::from_secs(5),
        csp: None,
        permissions_policy: None,
        referrer_policy: DEFAULT_SITE_REFERRER_POLICY.to_string(),
    })
    .expect("spawn gw");

    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline && !(origin1.is_ready() && gateway.is_ready()) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(origin1.is_ready() && gateway.is_ready());

    let (st1, _, b1) = send_raw_http(
        gateway.http_addr(),
        b"GET / HTTP/1.1\r\nHost: example.rnet\r\n\r\n",
    );
    assert_eq!(st1, 200);
    assert_eq!(b1, page_v1);

    // Stop Origin 1, update static content, and start Origin 2 (Gateway keeps running!)
    origin1.stop().expect("stop origin1");
    fs::write(site_root.join("index.html"), &page_v2).unwrap();
    let origin2 = spawn_site_origin(make_origin_cfg()).expect("spawn origin2");

    // Wait for Gateway to detect restart via authenticated Challenge->Confirm and recover!
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if origin2.is_ready() && gateway.is_ready() && gateway.telemetry().sessions_established >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        origin2.is_ready() && gateway.is_ready() && gateway.telemetry().sessions_established >= 2,
        "Gateway failed to auto-recover after Origin restart: origin2={} gw={}",
        origin2.telemetry(),
        gateway.telemetry()
    );

    let (st2, _, b2) = send_raw_http(
        gateway.http_addr(),
        b"GET / HTTP/1.1\r\nHost: example.rnet\r\n\r\n",
    );
    assert_eq!(st2, 200);
    assert_eq!(b2, page_v2);

    // Part C: Geofence enforcement rejects cross-jurisdiction peer pin fail-closed
    let ch_key = tmp.path().join("ch.key");
    let ch_pub = tmp.path().join("ch.pub");
    generate_site_identity_keypair(
        &ch_key,
        &ch_pub,
        "ch-peer",
        AsId(64_514),
        JurisdictionTag::CH,
    )
    .unwrap();
    let mut bad_geofence = make_origin_cfg();
    bad_geofence.peer_pub_path = ch_pub;
    bad_geofence.l2_port = free_loopback_udp_port();
    bad_geofence.newnet_port = free_loopback_udp_port();
    assert!(
        spawn_site_origin(bad_geofence).is_err(),
        "US-only geofence MUST reject CH peer fail-closed"
    );

    gateway.stop().expect("stop gw");
    origin2.stop().expect("stop origin2");
}

#[test]
fn site_slowloris_timeout_bounded_conns_and_ctrl_dos_immunity() {
    let tmp = TempDirGuard::create("dos");
    let site_root = tmp.path().join("site");
    fs::create_dir_all(&site_root).unwrap();
    let page = b"<html><body>alive</body></html>".to_vec();
    fs::write(site_root.join("index.html"), &page).unwrap();

    let origin_key = tmp.path().join("origin.key");
    let origin_pub = tmp.path().join("origin.pub");
    let gw_key = tmp.path().join("gateway.key");
    let gw_pub = tmp.path().join("gateway.pub");
    generate_site_identity_keypair(
        &origin_key,
        &origin_pub,
        "dos-origin",
        AsId(64_513),
        JurisdictionTag::US,
    )
    .unwrap();
    generate_site_identity_keypair(
        &gw_key,
        &gw_pub,
        "dos-gw",
        AsId(64_512),
        JurisdictionTag::US,
    )
    .unwrap();

    let origin_l2 = free_loopback_udp_port();
    let gw_l2 = free_loopback_udp_port();
    let origin_nn = free_loopback_udp_port();
    let gw_nn = free_loopback_udp_port();

    let origin = spawn_site_origin(SiteOriginConfig {
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        l2_port: origin_l2,
        peer_l2_port: gw_l2,
        newnet_port: origin_nn,
        peer_newnet_port: gw_nn,
        as_id: AsId(64_513),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_dir: site_root,
        site_domains: vec!["example.rnet".to_string()],
        identity_key_path: origin_key,
        peer_pub_path: gw_pub,
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        catalog_config: SiteCatalogConfig::default(),
    })
    .expect("spawn origin");

    let gateway = spawn_site_gateway(SiteGatewayConfig {
        http_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        l2_port: gw_l2,
        peer_l2_port: origin_l2,
        newnet_port: gw_nn,
        peer_newnet_port: origin_nn,
        as_id: AsId(64_512),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: vec!["example.rnet".to_string()],
        allowed_hosts: vec!["example.rnet".to_string()],
        identity_key_path: gw_key,
        peer_pub_path: origin_pub,
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 2,
        max_asset_bytes: 1024 * 1024,
        http_io_timeout: Duration::from_secs(1),
        fetch_timeout: Duration::from_secs(4),
        csp: None,
        permissions_policy: None,
        referrer_policy: DEFAULT_SITE_REFERRER_POLICY.to_string(),
    })
    .expect("spawn gw");

    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline && !(origin.is_ready() && gateway.is_ready()) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(origin.is_ready() && gateway.is_ready());

    // 1. Blast forged RNS1 control packets from an unlisted rogue UDP socket -> zero session drop!
    let rogue = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut forged = b"RNS1\x01\x01".to_vec();
    forged.resize(200, 0xAA);
    let gw_l2_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), gw_l2);
    let orig_l2_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), origin_l2);
    for _ in 0..32 {
        let _ = rogue.send_to(&forged, gw_l2_addr);
        let _ = rogue.send_to(&forged, orig_l2_addr);
    }
    thread::sleep(Duration::from_millis(50));
    assert_eq!(gateway.telemetry().sessions_established, 1);

    // 2. Open 2 Slowloris sockets stalling mid-header -> 3rd socket hits bounded MAX_CONNS = 2 -> instant 503!
    let mut slow1 = TcpStream::connect(gateway.http_addr()).unwrap();
    slow1.write_all(b"GET / HTTP/1.1\r\nHost: ex").unwrap();
    let mut slow2 = TcpStream::connect(gateway.http_addr()).unwrap();
    slow2.write_all(b"GET / HTTP/1.1\r\nHost: ex").unwrap();
    thread::sleep(Duration::from_millis(80));

    let (st_cap, _, body_cap) = send_raw_http(
        gateway.http_addr(),
        b"GET / HTTP/1.1\r\nHost: example.rnet\r\n\r\n",
    );
    assert_eq!(st_cap, 503);
    assert_eq!(body_cap, b"503 Service Unavailable\n");

    // 3. Wait slightly past 1s Slowloris read timeout -> slots automatically reap & normal HTTP succeeds!
    thread::sleep(Duration::from_millis(1300));
    drop(slow1);
    drop(slow2);
    let (st_ok, _, body_ok) = send_raw_http(
        gateway.http_addr(),
        b"GET / HTTP/1.1\r\nHost: example.rnet\r\n\r\n",
    );
    assert_eq!(st_ok, 200);
    assert_eq!(body_ok, page);

    // 4. Dribble-Slowloris bypass proof (`FINDING-W4-6`): dripping 1 valid header byte
    //    every 150ms MUST STILL fail closed around the 1s wall-clock deadline!
    let mut dribbler = TcpStream::connect(gateway.http_addr()).unwrap();
    dribbler
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    dribbler.write_all(b"GET / HTTP/1.1\r\nHost: example.rnet\r\nX-Pad: ").unwrap();
    let dribble_start = Instant::now();
    let mut got_cutoff = false;
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(150));
        if dribbler.write_all(b"a").is_err() {
            got_cutoff = true;
            break;
        }
        // Check non-blocking whether gateway already sent 400 + closed write half
        let _ = dribbler.set_nonblocking(true);
        let mut probe = [0u8; 64];
        match dribbler.read(&mut probe) {
            Ok(n) if n > 0 => {
                assert!(
                    probe[..n].starts_with(b"HTTP/1.1 400"),
                    "dribbler expected 400 cutoff"
                );
                got_cutoff = true;
                break;
            }
            Ok(0) => {
                got_cutoff = true;
                break;
            }
            _ => {}
        }
        let _ = dribbler.set_nonblocking(false);
    }
    assert!(
        got_cutoff && dribble_start.elapsed() < Duration::from_secs(3),
        "dribble-Slowloris was NOT cut off at wall-clock deadline ({:?})",
        dribble_start.elapsed()
    );
    drop(dribbler);

    // 5. Startup fail-closed header policy validation proof (`FINDING-W4-9`)
    let bad_hdr_cfg = SiteGatewayConfig {
        http_bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        l2_port: free_loopback_udp_port(),
        peer_l2_port: free_loopback_udp_port(),
        newnet_port: free_loopback_udp_port(),
        peer_newnet_port: free_loopback_udp_port(),
        as_id: AsId(64_512),
        jurisdiction: JurisdictionTag::US,
        allowed_jurisdictions: vec![JurisdictionTag::US],
        site_domains: vec!["example.rnet".to_string()],
        allowed_hosts: vec!["example.rnet".to_string()],
        identity_key_path: tmp.path().join("gateway.key"),
        peer_pub_path: tmp.path().join("origin.pub"),
        secret_file_path: None,
        holepunch: false,
        enforce_safe_ports: false,
        max_conns: 4,
        max_asset_bytes: 1024 * 1024,
        http_io_timeout: Duration::from_secs(2),
        fetch_timeout: Duration::from_secs(4),
        csp: Some("default-src 'none'\r\nX-Injected: evil".to_string()),
        permissions_policy: None,
        referrer_policy: DEFAULT_SITE_REFERRER_POLICY.to_string(),
    };
    assert!(
        bad_hdr_cfg.validate().is_err(),
        "CRLF-injected --csp must fail closed at startup validate()"
    );

    gateway.stop().expect("stop gw");
    origin.stop().expect("stop origin");
}
