//! Automated E2E & Adversarial Security Proof Tests for `rnet-dnsd` (Wave 7).
//!
//! Uses strictly RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`)
//! and generic `example.rnet` test names — zero private LAN IPs or OPSEC leaks.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rnet_core::AsId;
use rnet_name::*;

fn scratch_dir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "rnet_dnsd_test_{}_{}_{}",
        std::process::id(),
        tag,
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn udp_roundtrip(client: &UdpSocket, server: SocketAddr, query: &[u8]) -> Vec<u8> {
    client.send_to(query, server).unwrap();
    let mut buf = [0u8; 1024];
    let (n, from) = client.recv_from(&mut buf).unwrap();
    assert_eq!(from, server);
    buf[..n].to_vec()
}

fn decode_txt_rdata(rdata: &[u8]) -> String {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < rdata.len() {
        let len = rdata[i] as usize;
        i += 1;
        out.extend_from_slice(&rdata[i..i + len]);
        i += len;
    }
    String::from_utf8(out).unwrap()
}

// =========================================================================
// 1. Live Loopback UDP End-to-End Resolution + Blinded DHT Privacy Proof
// =========================================================================

#[test]
fn dnsd_live_udp_loopback_e2e_and_blinded_dht_privacy() {
    let dir = scratch_dir("e2e");
    let key_dir = dir.join("keys");
    let generated = generate_dnsd_keydir(&key_dir).unwrap();
    // Overwrite refusal on existing keyfiles!
    assert!(generate_dnsd_keydir(&key_dir).is_err());

    // Write bounded zone file featuring single-level + multi-level delegated `.rnet` names
    let zone_path = dir.join("zones.rnet");
    let zone_text = "\
# RedeemedNet sovereign .rnet zone file (RFC 5737 doc IPs only)
example.rnet 192.0.2.10 19001 64512
www.example.rnet 198.51.100.20 443 AS64513 # inline comment
api.eu.example.rnet 203.0.113.30 8443 64514
solo.rnet 192.0.2.42
";
    std::fs::write(&zone_path, zone_text).unwrap();

    let entries = load_zone_file(&zone_path).unwrap();
    assert_eq!(entries.len(), 4);
    let loaded_keys = load_dnsd_keydir(&key_dir).unwrap();
    assert_eq!(loaded_keys.zone_key(), generated.zone_key());

    let cfg = DnsdConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)), // OS-assigned ephemeral loopback port
        allow_non_loopback: false,
        enable_legacy_dns: true,
        default_ttl_secs: 60,
        record_validity_secs: 3600,
        refresh_before_expiry_secs: 600,
        ..DnsdConfig::default()
    };

    let now = now_unix();
    let engine = DnsdEngine::new(cfg, loaded_keys, entries, now).unwrap();

    // Startup summary must print verified names & public ZoneKey, NEVER raw secret bytes!
    let summary = engine.format_startup_summary(SocketAddr::from(([127, 0, 0, 1], 19053)));
    assert!(summary.contains("example.rnet"));
    assert!(summary.contains("smt=verified"));
    assert!(summary.contains(&engine.root_zone_key().to_string()));
    assert!(!format!("{engine:?}").contains("ed25519_secret"));

    // PROOF: Blinded DHT storage contains ZERO plaintext `.rnet` labels, FQDNs, or IPv4 strings!
    let dht_dump = engine.resolver().cluster().dump_all_blinded_storage_bytes();
    assert!(!dht_dump.is_empty());
    for secret in [
        b"example".as_slice(),
        b"solo".as_slice(),
        b"rnet".as_slice(),
        b"192.0.2.10".as_slice(),
        b"198.51.100.20".as_slice(),
        b"203.0.113.30".as_slice(),
    ] {
        assert!(
            !contains_subslice(&dht_dump, secret),
            "plaintext `.rnet` label or locator leaked into DHT storage!"
        );
    }

    let handle = spawn_dnsd_server(engine).unwrap();
    let server_addr = handle.local_addr();

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // 1. QTYPE A on apex-of-subzone (`example.rnet`), delegated (`www.example.rnet`, `api.eu.example.rnet`), and direct (`solo.rnet`)
    for (fqdn, expected_ip) in [
        ("example.rnet", [192u8, 0, 2, 10]),
        ("WWW.Example.RNET", [198u8, 51, 100, 20]),
        ("api.eu.example.rnet", [203u8, 0, 113, 30]),
        ("solo.rnet", [192u8, 0, 2, 42]),
    ] {
        let q = build_dns_query(0x1001, fqdn, QTYPE_A).unwrap();
        let raw = udp_roundtrip(&client, server_addr, &q);
        assert!(raw.len() <= 512);
        let resp = parse_dns_message(&raw).unwrap();
        assert!(resp.header.is_response());
        assert!(!resp.header.is_truncated());
        assert_eq!(resp.header.rcode(), RCODE_NOERROR);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].rtype, QTYPE_A);
        assert_eq!(resp.answers[0].rdata, expected_ip);
        assert!(resp.answers[0].ttl <= 60 && resp.answers[0].ttl > 0);
    }

    // 2. QTYPE AAAA on valid IPv4-only `.rnet` name -> clean NOERROR NODATA (0 answers, NOT NXDOMAIN!)
    let q_aaaa = build_dns_query(0x1002, "www.example.rnet", QTYPE_AAAA).unwrap();
    let raw_aaaa = udp_roundtrip(&client, server_addr, &q_aaaa);
    let resp_aaaa = parse_dns_message(&raw_aaaa).unwrap();
    assert_eq!(resp_aaaa.header.rcode(), RCODE_NOERROR);
    assert_eq!(resp_aaaa.answers.len(), 0);
    assert!(!resp_aaaa.header.is_truncated());

    // 3. QTYPE TXT -> compact cryptographic proof string `v=rnet1 node=<hex16> as=AS<id> epoch=<n> smt=verified` (<= 255B TXT, <= 512B UDP)
    let q_txt = build_dns_query(0x1003, "www.example.rnet", QTYPE_TXT).unwrap();
    let raw_txt = udp_roundtrip(&client, server_addr, &q_txt);
    assert!(raw_txt.len() <= 512);
    let resp_txt = parse_dns_message(&raw_txt).unwrap();
    assert_eq!(resp_txt.header.rcode(), RCODE_NOERROR);
    assert!(!resp_txt.header.is_truncated());
    assert_eq!(resp_txt.answers.len(), 1);
    assert!(resp_txt.answers[0].rdata.len() <= 255);
    let txt_str = decode_txt_rdata(&resp_txt.answers[0].rdata);
    assert!(txt_str.starts_with("v=rnet1 node="), "got TXT: {txt_str}");
    assert!(txt_str.contains(" as=AS64513 "), "got TXT: {txt_str}");
    assert!(txt_str.contains(" epoch=1 smt=verified"), "got TXT: {txt_str}");

    // 4. Non-`.rnet` query (`example.com`) -> immediate REFUSED (RCODE 5), 0 answers, resp <= req!
    let q_com = build_dns_query(0x1004, "example.com", QTYPE_A).unwrap();
    let raw_com = udp_roundtrip(&client, server_addr, &q_com);
    assert!(raw_com.len() <= q_com.len());
    let resp_com = parse_dns_message(&raw_com).unwrap();
    assert_eq!(resp_com.header.rcode(), RCODE_REFUSED);
    assert_eq!(resp_com.answers.len(), 0);

    // 5. Unknown `.rnet` query -> non-oracle NXDOMAIN (RCODE 3), 0 answers, resp <= req!
    let q_nx = build_dns_query(0x1005, "does-not-exist.rnet", QTYPE_A).unwrap();
    let raw_nx = udp_roundtrip(&client, server_addr, &q_nx);
    assert!(raw_nx.len() <= q_nx.len());
    let resp_nx = parse_dns_message(&raw_nx).unwrap();
    assert_eq!(resp_nx.header.rcode(), RCODE_NXDOMAIN);
    assert_eq!(resp_nx.answers.len(), 0);

    // 6. QTYPE ANY (255) -> REFUSED (RCODE 5) + TC=1, 0 answers, resp <= req!
    let q_any = build_dns_query(0x1006, "example.rnet", QTYPE_ANY).unwrap();
    let raw_any = udp_roundtrip(&client, server_addr, &q_any);
    assert!(raw_any.len() <= q_any.len());
    let resp_any = parse_dns_message(&raw_any).unwrap();
    assert_eq!(resp_any.header.rcode(), RCODE_REFUSED);
    assert!(resp_any.header.is_truncated());
    assert_eq!(resp_any.answers.len(), 0);

    // 6b. [FINDING-DNSD-3] Real OS EDNS0 query (`ARCOUNT=1` root OPT) SUCCEEDS; stuffed non-OPT `A` additional REJECTED!
    let mut edns0_ok = build_dns_query(0x1008, "solo.rnet", QTYPE_A).unwrap();
    edns0_ok[11] = 1; // ARCOUNT = 1
    edns0_ok.extend_from_slice(&[
        0x00,       // root owner name
        0x00, 0x29, // TYPE OPT (41)
        0x04, 0xD0, // UDP payload size = 1232
        0x00, 0x00, 0x00, 0x00, // flags
        0x00, 0x00, // RDLENGTH = 0
    ]);
    let raw_edns = udp_roundtrip(&client, server_addr, &edns0_ok);
    let resp_edns = parse_dns_message(&raw_edns).unwrap();
    assert_eq!(resp_edns.header.rcode(), RCODE_NOERROR);
    assert_eq!(resp_edns.answers.len(), 1);
    assert_eq!(resp_edns.answers[0].rdata, vec![192, 0, 2, 42]);

    let mut stuffed_non_opt = build_dns_query(0x1009, "solo.rnet", QTYPE_A).unwrap();
    stuffed_non_opt[11] = 1; // ARCOUNT = 1
    stuffed_non_opt.extend_from_slice(&[
        0xC0, 0x0C, // owner name ptr
        0x00, 0x01, // TYPE A (NOT OPT!)
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3C, // TTL
        0x00, 0x04, // RDLENGTH = 4
        192, 0, 2, 99,
    ]);
    let mut stuffed_two_opts = edns0_ok.clone();
    stuffed_two_opts[11] = 2; // ARCOUNT = 2
    stuffed_two_opts.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    let mut stuffed_named_opt = build_dns_query(0x100A, "solo.rnet", QTYPE_A).unwrap();
    stuffed_named_opt[11] = 1;
    stuffed_named_opt.extend_from_slice(&[
        0xC0, 0x0C, // non-root owner name on OPT!
        0x00, 0x29, // TYPE OPT
        0x04, 0xD0, 0, 0, 0, 0, 0, 0,
    ]);

    // 7. Hostile malformed UDP datagrams (compression loop 0xC0 0x0C, OOB 0xC0 0xFF, QDCOUNT=65535,
    //    truncated, stuffed non-OPT additionals) must be SILENTLY DROPPED (0B emitted, 0 panics)!
    let mut self_loop = vec![0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    self_loop.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
    let mut oob_ptr = vec![0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    oob_ptr.extend_from_slice(&[0xC0, 0xFF, 0, 1, 0, 1]);
    let qd_flood = [0xAB, 0xCD, 0x01, 0x00, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0];
    let truncated = [0x01, 0x02, 0x03];

    client
        .set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    for hostile in [
        &self_loop[..],
        &oob_ptr[..],
        &qd_flood[..],
        &truncated[..],
        &stuffed_non_opt[..],
        &stuffed_two_opts[..],
        &stuffed_named_opt[..],
    ] {
        client.send_to(hostile, server_addr).unwrap();
        let mut sink = [0u8; 512];
        assert!(
            client.recv_from(&mut sink).is_err(),
            "malformed/stuffed UDP packet must be silently dropped (0 bytes reflected)"
        );
    }

    // Verify daemon is still healthy and answers honest queries after attack battery!
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let q_after = build_dns_query(0x1007, "solo.rnet", QTYPE_A).unwrap();
    let raw_after = udp_roundtrip(&client, server_addr, &q_after);
    let resp_after = parse_dns_message(&raw_after).unwrap();
    assert_eq!(resp_after.answers[0].rdata, vec![192, 0, 2, 42]);

    let final_engine = handle.stop_and_join().unwrap();
    assert!(final_engine.stats().queries_answered >= 8);
    assert!(final_engine.stats().queries_refused >= 2);
    assert!(final_engine.stats().queries_dropped_malformed >= 7);

    let _ = std::fs::remove_dir_all(&dir);
}

// =========================================================================
// 2. Fail-Closed Bind Guard, Legacy Opt-In, Zone File Caps & Auto-Refresh
// =========================================================================

#[test]
fn dnsd_fail_closed_defaults_non_loopback_guard_zone_caps_and_auto_refresh() {
    // 1. Default DnsdConfig fails closed (`enable_legacy_dns == false`, `allow_non_loopback == false`)
    let def = DnsdConfig::default();
    assert_eq!(def.bind, SocketAddr::from(([127, 0, 0, 1], 19_053)));
    assert!(!def.allow_non_loopback);
    assert!(!def.enable_legacy_dns);
    assert_eq!(def.validate(), Err(NameError::LegacyDisabled));

    // 2. Non-loopback bind addresses (`0.0.0.0`, `::`, `192.0.2.10`) fail closed without opt-in!
    for bad_bind in [
        "0.0.0.0:19053",
        "[::]:19053",
        "192.0.2.10:19053",
        "198.51.100.20:19053",
    ] {
        let sa: SocketAddr = bad_bind.parse().unwrap();
        assert!(
            validate_bind_addr(sa, false).is_err(),
            "non-loopback {sa} must fail closed"
        );
        assert!(validate_bind_addr(sa, true).is_ok());
    }
    assert!(validate_bind_addr("127.0.0.1:19053".parse().unwrap(), false).is_ok());
    assert!(validate_bind_addr("[::1]:19053".parse().unwrap(), false).is_ok());

    // 2b. Witness key colliding with root zone signing key rejected fail-closed!
    let dup_zone = rnet_core::RnetIdentity::generate();
    let bad_ks = DnsdKeySet {
        zone: dup_zone.clone(),
        witnesses: [
            dup_zone,
            rnet_core::RnetIdentity::generate(),
            rnet_core::RnetIdentity::generate(),
        ],
    };
    assert!(bad_ks.witness_policy().is_err());

    // 3. Zone file bounds & strict syntax validation
    // Oversized > 64 KiB rejected
    let huge = "a.rnet 192.0.2.1\n".repeat(5_000);
    assert!(huge.len() > MAX_ZONE_FILE_BYTES);
    assert_eq!(parse_zone_file(&huge), Err(NameError::CapacityExceeded));

    // > 256 entries rejected
    let mut too_many = String::new();
    for i in 0..257 {
        too_many.push_str(&format!("h{i}.rnet 192.0.2.{}\n", (i % 250) + 1));
    }
    assert_eq!(parse_zone_file(&too_many), Err(NameError::CapacityExceeded));

    // Non-`.rnet`, duplicate, unspecified IP, port 0, empty file all rejected
    assert!(parse_zone_file("example.com 192.0.2.10\n").is_err());
    assert!(parse_zone_file("a.rnet 192.0.2.10\na.rnet 192.0.2.11\n").is_err());
    assert!(parse_zone_file("a.rnet 0.0.0.0\n").is_err());
    assert!(parse_zone_file("a.rnet 192.0.2.10 0\n").is_err());
    assert!(parse_zone_file("# only comments\n\n").is_err());

    // 4. Automatic pre-expiry STH & record refresh keeps standing daemon alive past original expiry!
    let t0 = 1_800_000_000u64;
    let cfg = DnsdConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 19_053)),
        allow_non_loopback: false,
        enable_legacy_dns: true,
        default_ttl_secs: 60,
        record_validity_secs: 300,
        refresh_before_expiry_secs: 60,
        ..DnsdConfig::default()
    };
    let entries = vec![ZoneFileEntry {
        fqdn: "refresh.rnet".to_string(),
        ipv4: Ipv4Addr::new(192, 0, 2, 77),
        port: Some(19_001),
        as_id: AsId(64_512),
    }];
    let mut engine = DnsdEngine::new(cfg, DnsdKeySet::generate(), entries, t0).unwrap();
    assert_eq!(engine.root_tree_version(), 1);
    assert_eq!(engine.current_expiration_unix(), t0 + 300);

    // At t0 + 100 (200s left > 60s lead): no refresh yet
    assert!(!engine.maybe_refresh(t0 + 100).unwrap());
    assert_eq!(engine.root_tree_version(), 1);

    // At t0 + 250 (50s left <= 60s lead): automatic cryptographic refresh advances tree_version -> 2!
    let q = build_dns_query(0x2001, "refresh.rnet", QTYPE_A).unwrap();
    let raw = engine.handle_udp_datagram(&q, t0 + 250).unwrap();
    assert_eq!(engine.root_tree_version(), 2);
    assert_eq!(engine.current_expiration_unix(), t0 + 250 + 300);
    let parsed = parse_dns_message(&raw).unwrap();
    assert_eq!(parsed.answers[0].rdata, vec![192, 0, 2, 77]);

    // Well past ORIGINAL expiry (t0 + 400 > t0 + 300): still resolves seamlessly via refreshed STH!
    let raw2 = engine.handle_udp_datagram(&q, t0 + 400).unwrap();
    let parsed2 = parse_dns_message(&raw2).unwrap();
    assert_eq!(parsed2.header.rcode(), RCODE_NOERROR);
    assert_eq!(parsed2.answers[0].rdata, vec![192, 0, 2, 77]);

    // 5. [FINDING-DNSD-1] Non-loopback `rnet-dnsd` strictly caps UDP amplification <= 2x (<= 3x) with TC=1 on short TXT!
    let non_lo_cfg = DnsdConfig {
        bind: "192.0.2.10:19053".parse().unwrap(),
        allow_non_loopback: true,
        enable_legacy_dns: true,
        ..DnsdConfig::default()
    };
    let short_entries = vec![ZoneFileEntry {
        fqdn: "a.rnet".to_string(),
        ipv4: Ipv4Addr::new(192, 0, 2, 10),
        port: Some(443),
        as_id: AsId(64_512),
    }];
    let mut non_lo_engine = DnsdEngine::new(non_lo_cfg, DnsdKeySet::generate(), short_entries, t0).unwrap();
    let short_txt_q = build_dns_query(0x2002, "a.rnet", QTYPE_TXT).unwrap();
    let short_txt_resp = non_lo_engine.handle_udp_datagram(&short_txt_q, t0).unwrap();
    assert!(
        short_txt_resp.len() <= short_txt_q.len() * 3,
        "non-loopback TXT amplification exceeded 3x: {} vs {}",
        short_txt_resp.len(),
        short_txt_q.len()
    );
    let parsed_short_txt = parse_dns_message(&short_txt_resp).unwrap();
    assert!(parsed_short_txt.header.is_truncated());

    // And LegacyDnsStub with Full TXT format strictly preserves its 3x hard clamp!
    let full_stub = LegacyDnsStub::with_config(LegacyDnsConfig {
        enabled: true,
        max_udp_amplification_ratio: 99,
        txt_format: LegacyTxtFormat::Full,
        ..LegacyDnsConfig::default()
    });
    assert_eq!(full_stub.config().max_udp_amplification_ratio, 3);
}

// =========================================================================
// 2b. [FINDING-DNSD-2] 200-Entry 3-Level Delegated Zone Loads & Resolves Cleanly
// =========================================================================

#[test]
fn dnsd_200_entry_multi_level_zone_loads_and_resolves() {
    let t0 = 1_850_000_000u64;
    let mut entries = Vec::with_capacity(200);
    for i in 0..200u32 {
        entries.push(ZoneFileEntry {
            fqdn: format!("a.b.c{i}.rnet"),
            ipv4: Ipv4Addr::new(198, 51, 100, ((i % 250) + 1) as u8),
            port: Some(19_001),
            as_id: AsId(64_512),
        });
    }
    let cfg = DnsdConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 19_053)),
        allow_non_loopback: false,
        enable_legacy_dns: true,
        ..DnsdConfig::default()
    };
    // 200 entries * 3 levels = 600 DHT keys + 401 zones (> old 512 per-AS cap!)
    let mut engine = DnsdEngine::new(cfg, DnsdKeySet::generate(), entries, t0).unwrap();

    for (fqdn, expected_last_octet) in [("a.b.c0.rnet", 1u8), ("a.b.c199.rnet", 200u8)] {
        let q = build_dns_query(0x3001, fqdn, QTYPE_A).unwrap();
        let raw = engine.handle_udp_datagram(&q, t0).unwrap();
        let parsed = parse_dns_message(&raw).unwrap();
        assert_eq!(parsed.header.rcode(), RCODE_NOERROR);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0].rdata, vec![198, 51, 100, expected_last_octet]);
    }
}

// =========================================================================
// 3. Bounded Per-Source-IP Rate Limiter Immunity Against Spoofed-IP Floods
// =========================================================================

#[test]
fn dnsd_rate_limiter_bounded_clients_and_loopback_protection() {
    let mut rl = SourceRateLimiter::new(3, 1, MAX_RATE_LIMIT_CLIENTS).unwrap();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // Burst of 3 allowed at t=0, 4th rejected, refills after 1000ms
    assert!(rl.allow(loopback, 0));
    assert!(rl.allow(loopback, 0));
    assert!(rl.allow(loopback, 0));
    assert!(!rl.allow(loopback, 0));
    assert!(rl.allow(loopback, 1_000));

    // Flood 500 distinct spoofed source IPs at t=1_000 -> map NEVER exceeds 256 & loopback survives!
    for i in 0..500u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(
            198,
            51,
            ((i >> 8) & 0xFF) as u8,
            (i & 0xFF) as u8,
        ));
        let _ = rl.allow(ip, 1_000);
    }
    assert!(rl.tracked_clients() <= MAX_RATE_LIMIT_CLIENTS);
    assert!(
        rl.allow(loopback, 2_000),
        "loopback client must never be evicted by spoofed-IP flood"
    );
}

// =========================================================================
// 4. Compiled `rnet-dnsd` CLI Binary Guardrails (Keygen, Legacy Opt-In, Non-Loopback)
// =========================================================================

#[test]
fn dnsd_cli_binary_keygen_and_fail_closed_flags() {
    let bin = env!("CARGO_BIN_EXE_rnet-dnsd");
    let dir = scratch_dir("cli");
    let key_dir = dir.join("keys");
    let zone_path = dir.join("zones.rnet");
    std::fs::write(&zone_path, "example.rnet 192.0.2.10 19001 64512\n").unwrap();

    // 1. `--keygen-dir` generates 4 owner-only keyfiles and prints public ZoneKey (never private secrets)
    let out_kg = std::process::Command::new(bin)
        .arg("--keygen-dir")
        .arg(&key_dir)
        .output()
        .unwrap();
    assert!(
        out_kg.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out_kg.stderr)
    );
    let stdout = String::from_utf8_lossy(&out_kg.stdout);
    assert!(stdout.contains("zone_key=zk-"));
    for name in ["zone.key", "w0.key", "w1.key", "w2.key"] {
        assert!(key_dir.join(name).is_file(), "missing generated {name}");
    }

    // 2. Omitting `--enable-legacy-dns` fails closed with non-zero exit
    let out_no_optin = std::process::Command::new(bin)
        .arg("--zone-file")
        .arg(&zone_path)
        .arg("--key-dir")
        .arg(&key_dir)
        .output()
        .unwrap();
    assert!(!out_no_optin.status.success());
    assert!(
        String::from_utf8_lossy(&out_no_optin.stderr).contains("--enable-legacy-dns"),
        "expected clear opt-in error"
    );

    // 3. Non-loopback `--bind 192.0.2.10:19053` without `--allow-non-loopback` fails closed!
    let out_non_lo = std::process::Command::new(bin)
        .arg("--zone-file")
        .arg(&zone_path)
        .arg("--key-dir")
        .arg(&key_dir)
        .arg("--enable-legacy-dns")
        .arg("--bind")
        .arg("192.0.2.10:19053")
        .output()
        .unwrap();
    assert!(!out_non_lo.status.success());
    assert!(
        String::from_utf8_lossy(&out_non_lo.stderr).contains("--allow-non-loopback"),
        "expected non-loopback rejection error"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
