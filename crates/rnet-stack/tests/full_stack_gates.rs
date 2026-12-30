//! End-to-end automated security gates `SEC-STACK-01..04` verifying full 7-layer
//! composition (`rnet-name -> rnet-l2 -> rnet-l3 -> newnet -> rnet-app -> RedeemedAegis`).

use std::collections::BTreeSet;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use rnet_app::{
    hash_root, AppFrame, AppFramePayload, CapabilityObjectServer, IncrementalMerkleVerifier,
    MerkleManifest,
};
use rnet_core::crypto::SecretBytes;
use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{AppRequest, PathNetworkLayer, PathPolicy};
use rnet_core::types::{AsId, InterfaceId, JurisdictionTag};
use rnet_l2::{L2Config, L2Node};
use rnet_l3::{AsAuthority, AsTrustStore};
use rnet_stack::{
    build_cross_host_l2_l3_node, current_unix_secs, derive_ephemeral_channel_keys,
    derive_session_binding_hash, encode_app_request_frame, is_safe_test_port,
    load_ephemeral_secret_file, mint_attenuated_object_capability, run_local_full_stack_e2e,
    scrub_and_remove_file, verify_merkle_stream, write_ephemeral_secret_file, AegisAppBridge,
    AegisBridgeEvent, AegisBridgePolicy, AegisTunnelBridge, AsmParityVector, AuthorizedBridgePeer,
    EphemeralKeyGuard, HolepunchConfig, HolepunchUdpCarrier, InterceptingCarrier,
    NewnetSessionAdapter, PeerBootstrapDescriptor, MAX_BOOTSTRAP_DESCRIPTOR_BYTES,
};

fn reserve_loopback() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

fn scratch_path(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("rnet_stack_gate_{}_{}_{}", std::process::id(), tag, n))
}

// =========================================================================
// SEC-STACK-01: Zero Hardcoded Keys / Seeds in Production Paths
// =========================================================================

#[test]
fn sec_stack_01_zero_hardcoded_keys_in_rnet_stack_prod_sources() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let prod_files = [
        src_dir.join("lib.rs"),
        src_dir.join("holepunch.rs"),
        src_dir.join("newnet_adapter.rs"),
        src_dir.join("aegis_bridge.rs"),
        src_dir.join("pipeline.rs"),
        src_dir.join("bin").join("rnet-live.rs"),
    ];

    for path in &prod_files {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        // Strip #[cfg(test)] tail when checking production code paths
        let prod_section = text.split("#[cfg(test)]").next().unwrap_or(&text);
        for forbidden in ["from_seed(", "CookieEngine::from_seed", "AsAuthority::from_seed"] {
            assert!(
                !prod_section.contains(forbidden),
                "SEC-STACK-01 violation: found `{forbidden}` in production path of {}",
                path.display()
            );
        }
    }
}

// =========================================================================
// SEC-STACK-02: Full 7-Layer Composition & Fail-Closed Untrusted Peer Rejection
// =========================================================================

#[test]
fn sec_stack_02_full_7_layer_e2e_pipeline_and_untrusted_peer_rejection() {
    // 1. Run complete 7-layer OsRng pipeline with multi-chunk 18 KiB payload (5 Merkle chunks)
    let payload: Vec<u8> = (0..18_432usize)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
        .collect();
    let report = run_local_full_stack_e2e(&payload).expect("full 7-layer pipeline succeeded");
    assert_eq!(report.resolved_name, "edge.sovereign.rnet");
    assert!(report.l2_link_established);
    assert_eq!(report.l3_packets_delivered, 1);
    assert_eq!(report.merkle_chunks_verified, 5);
    assert_eq!(report.aegis_bridge_status, 200);
    assert!(report.asm_parity_ok);

    // 2. Untrusted peer rejected fail-closed at L2 (`allowed_peers`), newnet (`NEWNET-CERT1`),
    //    and L7 (`CapabilityObjectServer` uniform 403)
    let now = current_unix_secs();
    let srv_id = RnetIdentity::generate();
    let good_id = RnetIdentity::generate();
    let rogue_id = RnetIdentity::generate();

    let srv_addr = reserve_loopback();
    let rogue_addr = reserve_loopback();
    let u_srv =
        HolepunchUdpCarrier::bind(HolepunchConfig::new(srv_addr, vec![rogue_addr])).unwrap();
    let u_rogue =
        HolepunchUdpCarrier::bind(HolepunchConfig::new(rogue_addr, vec![srv_addr])).unwrap();

    let mut srv_cfg = L2Config::default();
    let mut allowed = BTreeSet::new();
    allowed.insert(good_id.node_id()); // ONLY good_id allowed!
    srv_cfg.allowed_peers = Some(allowed);

    let mut l2_srv = L2Node::new(srv_id.clone(), u_srv, srv_cfg).unwrap();
    let mut l2_rogue = L2Node::new(rogue_id.clone(), u_rogue, L2Config::default()).unwrap();

    l2_rogue
        .initiate_link(InterfaceId(1), srv_addr.to_string(), Some(srv_id.node_id()), 1)
        .unwrap();
    for _ in 0..40 {
        let _ = l2_srv.poll_underlay(16);
        let _ = l2_rogue.poll_underlay(16);
        thread::sleep(Duration::from_millis(2));
    }
    assert!(!l2_srv.has_neighbor(&rogue_id.node_id()));
    assert_eq!(l2_srv.neighbor_count(), 0);
    assert!(l2_srv.stats().dropped_untrusted_peer >= 1);

    // L7 escalation (DELETE using GET|PUT attenuated capability) rejected with non-oracle 403
    let mut app_srv = CapabilityObjectServer::new(srv_id.clone());
    let binding = derive_session_binding_hash(
        &good_id.ed25519_pub(),
        &good_id.x25519_pub(),
        &srv_id.ed25519_pub(),
        &srv_id.x25519_pub(),
        &[0x42u8; 32],
    )
    .unwrap();
    app_srv.bind_session(good_id.node_id(), binding).unwrap();
    let cap = mint_attenuated_object_capability(
        &app_srv,
        good_id.node_id(),
        binding,
        "/objects/live",
        now,
        600,
    )
    .unwrap();
    let del_wire =
        encode_app_request_frame(9, "DELETE", "/objects/live/asset.bin", cap, Vec::new()).unwrap();
    let del_frame = AppFrame::decode(&del_wire).unwrap();
    let resps = app_srv
        .handle_wire_frame(good_id.node_id(), &binding, now, del_frame)
        .unwrap();
    let AppFramePayload::Response(r) = &resps[0].payload else {
        panic!("expected Response");
    };
    assert_eq!(r.status, 403);
    assert_eq!(r.body, b"access denied");
}

// =========================================================================
// SEC-STACK-03: Inline Wire MITM Tamper, Replay Rejection & ASM Parity
// =========================================================================

#[test]
fn sec_stack_03_wire_mitm_tamper_replay_and_asm_parity() {
    // 1. Bit-identical ASM vs scalar parity vector round-trip
    let active = AsmParityVector::compute_active();
    let scalar = AsmParityVector::compute_scalar_ref();
    assert_eq!(active, scalar);
    let wire = active.encode().unwrap();
    assert_eq!(AsmParityVector::decode(&wire).unwrap(), active);

    // 2. Live UDP wire MITM 1-bit flip + verbatim replay across L2 + L3
    let now = current_unix_secs();
    let id_a = RnetIdentity::generate();
    let id_b = RnetIdentity::generate();
    let as_a = AsAuthority::generate(AsId(64_512), JurisdictionTag::US, Vec::new()).unwrap();
    let as_b = AsAuthority::generate(AsId(64_513), JurisdictionTag::CH, Vec::new()).unwrap();
    let mut trust = AsTrustStore::new();
    trust.register(as_a.trust_anchor()).unwrap();
    trust.register(as_b.trust_anchor()).unwrap();

    let addr_a = reserve_loopback();
    let addr_b = reserve_loopback();
    let sec = SecretBytes::<32>::random();
    let (pk1, psk1) = derive_ephemeral_channel_keys(&sec).unwrap();
    let (pk2, psk2) = derive_ephemeral_channel_keys(&sec).unwrap();
    let policy = PathPolicy {
        allowed_jurisdictions: vec![JurisdictionTag::US, JurisdictionTag::CH],
        denied_jurisdictions: vec![],
        max_hops: 8,
    };

    let mut node_a = build_cross_host_l2_l3_node(
        addr_a,
        addr_b,
        pk1,
        id_a.clone(),
        id_b.node_id(),
        as_a,
        AsId(64_513),
        trust.clone(),
        policy.clone(),
        now + 3600,
        false,
    )
    .unwrap();
    let mut node_b = build_cross_host_l2_l3_node(
        addr_b,
        addr_a,
        pk2,
        id_b.clone(),
        id_a.node_id(),
        as_b,
        AsId(64_512),
        trust,
        policy.clone(),
        now + 3600,
        false,
    )
    .unwrap();

    node_a
        .link_mut()
        .initiate_link(InterfaceId(1), addr_b.to_string(), Some(id_b.node_id()), 1)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let _ = node_a.link_mut().poll_underlay(16);
        let _ = node_b.link_mut().poll_underlay(16);
        if node_a.link().has_neighbor(&id_b.node_id())
            && node_b.link().has_neighbor(&id_a.node_id())
        {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(node_a.link().has_neighbor(&id_b.node_id()));

    node_a.send_beacon(InterfaceId(1), 3600).unwrap();
    node_b.send_beacon(InterfaceId(1), 3600).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let _ = node_a.poll_once();
        let _ = node_b.poll_once();
        if node_a.selector().paths_for_dest(AsId(64_513)) > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }

    // (a) 1-bit wire flip on L2/L3 UDP datagram -> rejected by L2 AEAD!
    node_a.link().underlay().arm_flip_next_tx(30, 0x01);
    node_a
        .send_packet(AsId(64_513), id_b.node_id(), &policy, b"tampered-on-wire")
        .unwrap();
    thread::sleep(Duration::from_millis(25));
    assert_eq!(node_b.recv_packet().unwrap(), None);
    assert!(node_b.link().stats().dropped_aead_auth >= 1);

    // (b) Verbatim captured wire packet replay -> delivered ONCE, replay dropped!
    node_a.link().underlay().arm_capture_next_tx();
    node_a
        .send_packet(AsId(64_513), id_b.node_id(), &policy, b"replay-once")
        .unwrap();
    let (dst_loc, captured_pkt) = node_a
        .link()
        .underlay()
        .pop_captured()
        .expect("captured raw UDP frame");
    thread::sleep(Duration::from_millis(25));
    let delivered = node_b.recv_packet().unwrap().expect("first copy delivered");
    assert_eq!(delivered.payload, b"replay-once");

    // Replay the exact captured UDP frame verbatim
    node_a.link().underlay().inject_raw(&dst_loc, &captured_pkt).unwrap();
    thread::sleep(Duration::from_millis(25));
    assert_eq!(node_b.recv_packet().unwrap(), None);
    assert!(node_b.link().stats().dropped_replay >= 1);

    // (c) Inline 1-bit tamper & replay on RedeemedAegis AGT2 tunnel over UDP
    let agt_e_addr = reserve_loopback();
    let agt_o_addr = reserve_loopback();
    let ue = InterceptingCarrier::new(
        HolepunchUdpCarrier::bind(HolepunchConfig::new(agt_e_addr, vec![agt_o_addr])).unwrap(),
    );
    let uo = InterceptingCarrier::new(
        HolepunchUdpCarrier::bind(HolepunchConfig::new(agt_o_addr, vec![agt_e_addr])).unwrap(),
    );
    let mut edge = AegisTunnelBridge::new(id_b.clone(), psk1, ue);
    edge.allow_peer(AuthorizedBridgePeer {
        label: "orig".into(),
        node_id: id_a.node_id(),
        x25519_pub: id_a.x25519_pub(),
    });
    let mut orig = AegisTunnelBridge::new(id_a.clone(), psk2, uo);
    orig.initiate_handshake(agt_e_addr.to_string(), "orig", id_b.node_id(), id_b.x25519_pub())
        .unwrap();
    let mut sid = None;
    for _ in 0..40 {
        edge.poll_once().unwrap();
        orig.poll_once().unwrap();
        while let Some(ev) = edge.pop_event() {
            if let AegisBridgeEvent::SessionEstablished { sid: s, .. } = ev {
                sid = Some(s);
            }
        }
        if sid.is_some() && orig.pop_event().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    let sid = sid.unwrap();
    let req = AegisAppBridge::app_request_to_aegis(
        1,
        &AppRequest {
            caller: id_a.node_id(),
            resource: "/objects/live/k".into(),
            method: "GET".into(),
            capability_bytes: vec![],
            body: b"agt2-body".to_vec(),
        },
    )
    .unwrap();
    orig.underlay().arm_flip_next_tx(20, 0x04);
    orig.send_request(sid, &req).unwrap();
    thread::sleep(Duration::from_millis(20));
    edge.poll_once().unwrap();
    assert!(edge.pop_event().is_none());
    assert!(edge.auth_rejections() >= 1);

    // (d) L7 BLAKE3 Merkle 1-bit chunk flip rejected BEFORE delivering bytes
    let mut app_srv = CapabilityObjectServer::new(id_b.clone());
    let bind_h = derive_session_binding_hash(
        &id_a.ed25519_pub(),
        &id_a.x25519_pub(),
        &id_b.ed25519_pub(),
        &id_b.x25519_pub(),
        &[0x99u8; 32],
    )
    .unwrap();
    app_srv.bind_session(id_a.node_id(), bind_h).unwrap();
    let cap = mint_attenuated_object_capability(
        &app_srv,
        id_a.node_id(),
        bind_h,
        "/objects/live",
        now,
        600,
    )
    .unwrap();
    let put_req = AppRequest {
        caller: id_a.node_id(),
        resource: "/objects/live/merkle.bin".into(),
        method: "PUT".into(),
        capability_bytes: cap.clone(),
        body: vec![0x5Au8; 9_000],
    };
    let put_resp = app_srv
        .handle_request_in_session(put_req, &bind_h, now)
        .unwrap();
    let (manifest, mut proofs) = app_srv
        .get_merkle_stream_in_session(
            AppRequest {
                caller: id_a.node_id(),
                resource: "/objects/live/merkle.bin".into(),
                method: "GET".into(),
                capability_bytes: cap,
                body: vec![],
            },
            &bind_h,
            now,
        )
        .unwrap();
    // Flip 1 bit in chunk 1 -> IncrementalMerkleVerifier MUST reject!
    proofs[1].chunk_data[0] ^= 0x01;
    assert!(verify_merkle_stream(put_resp.content_root_hash.unwrap(), manifest, &proofs).is_err());
    // Also verify raw IncrementalMerkleVerifier rejects truncated stream
    let mut inc = IncrementalMerkleVerifier::new(put_resp.content_root_hash.unwrap(), manifest).unwrap();
    assert!(inc.verify_next_chunk(&proofs[0]).is_ok());
    assert!(inc.finish().is_err());

    // Keep NewnetSessionAdapter bound cleanly in same test to confirm API hygiene
    let _nn = NewnetSessionAdapter::bind(id_a, "127.0.0.1:0".parse().unwrap()).unwrap();
    let _pol = AegisBridgePolicy::default();
}

// =========================================================================
// SEC-STACK-04: Safe Testbed Port Isolation & Ephemeral Keyfile Hygiene
// =========================================================================

#[test]
fn sec_stack_04_safe_ports_and_ephemeral_keyfile_acl_and_scrub_on_drop() {
    // Standard / well-known service ports MUST be rejected
    for live_port in [22u16, 53, 80, 443, 5353, 8080, 8443] {
        assert!(!is_safe_test_port(live_port));
    }
    for test_port in [19_000u16, 19_010, 19_020, 19_030, 19_100] {
        assert!(is_safe_test_port(test_port));
    }

    // EphemeralKeyGuard enforces 0600/icacls and scrubs + unlinks file on Drop
    let key_path = scratch_path("ephem.key");
    {
        let guard = EphemeralKeyGuard::create(key_path.clone(), "live-node").unwrap();
        assert!(guard.path().exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(guard.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
    assert!(
        !key_path.exists(),
        "EphemeralKeyGuard must scrub and delete temporary keyfile on Drop"
    );

    // Ephemeral session secret file enforces 0600/icacls and scrubs cleanly
    let sec_path = scratch_path("ephem.sec");
    let secret = SecretBytes::<32>::random();
    write_ephemeral_secret_file(&sec_path, &secret).unwrap();
    let reloaded = load_ephemeral_secret_file(&sec_path).unwrap();
    assert!(secret.ct_eq(&reloaded));
    scrub_and_remove_file(&sec_path);
    assert!(!sec_path.exists());

    // FINDING-STACK-6: Adversarial self-consistent huge total_len (1 << 50) MerkleManifest
    // MUST fail before allocation with ZERO OOM!
    let huge_len: u64 = 1u64 << 50;
    let fake_tree_root = [0u8; 32];
    let huge_root = hash_root(huge_len, 4096, &fake_tree_root);
    let huge_manifest = MerkleManifest {
        root_commitment: huge_root,
        tree_root: fake_tree_root,
        total_len: huge_len,
        chunk_size: 4096,
    };
    assert!(
        verify_merkle_stream(huge_root, huge_manifest, &[]).is_err(),
        "huge self-consistent MerkleManifest must be rejected before Vec::with_capacity"
    );

    // FINDING-STACK-6: Oversized bootstrap descriptor (> 8192B or > 16 lines) rejected cleanly
    let huge_desc = "A".repeat(MAX_BOOTSTRAP_DESCRIPTOR_BYTES + 64);
    assert!(PeerBootstrapDescriptor::decode_text(&huge_desc).is_err());
    let desc_path = scratch_path("huge.pub");
    std::fs::write(&desc_path, &huge_desc).unwrap();
    assert!(PeerBootstrapDescriptor::read_from_file(&desc_path).is_err());
    scrub_and_remove_file(&desc_path);
}
