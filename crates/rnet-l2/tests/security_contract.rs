//! Adversarial Security Contract Exploit Proof Suite for `rnet-l2` (`SEC-L2-01..06`).
//!
//! Every security gate in `SEC-L2-01..06` maps 1:1 to a dedicated exploit test
//! executing the attack and asserting fail-closed rejection, bounded state, and
//! zero disruption to authenticated peers.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rnet_core::cookie::{verify_anti_amplification, CookieToken, MIN_INIT_PROBE_LEN};
use rnet_core::crypto::ForwardSecretRatchet;
use rnet_core::identity::RnetIdentity;
use rnet_core::traits::{LinkLayer, UnderlayCarrier, UnderlayPacket};
use rnet_core::types::{Epoch, InterfaceId, LinkId, NodeId};

use rnet_l2::handshake::{
    build_handshake_init_frame, compute_transcript_1, compute_transcript_2_pre,
    compute_transcript_3, derive_keys_initiator, generate_ephemeral_x25519, random_nonzero_u64,
    L2_DOMAIN_HS_FIN_SIG, L2_DOMAIN_HS_INIT_SIG, L2_DOMAIN_LSA_SIG,
};
use rnet_l2::wire::{
    HandshakeFinishPayload, HandshakeInitPayload, HandshakeRespPayload, InitProbePayload,
    HANDSHAKE_FINISH_PAYLOAD_LEN, HANDSHAKE_INIT_PAYLOAD_LEN, MIN_PROBE_PAYLOAD_LEN,
};
use rnet_l2::{
    DataPlaintext, DropReason, FrameType, InMemoryBus, InMemoryUnderlay, L2Config, L2Error,
    L2Header, L2Node, LsaNeighbor, PacketOutcome, SignedLsa, SwitchFabric, UdpUnderlay,
    COOKIE_REPLY_WIRE_LEN, FLAG_NONE, FLAG_SWITCHED, L2_HEADER_LEN, MAGIC_L2, MAX_L2_HOPS,
};

/// Helper: establish a mutually authenticated link between two `InMemoryUnderlay` nodes.
fn establish_pair(
    alice: &mut L2Node<InMemoryUnderlay>,
    bob: &mut L2Node<InMemoryUnderlay>,
) {
    let bob_loc = bob.local_locator();
    let bob_id = bob.local_node_id();
    let alice_id = alice.local_node_id();
    alice
        .initiate_link(InterfaceId::LOCAL, bob_loc, Some(bob_id), 1)
        .expect("initiate_link failed");
    for _ in 0..8 {
        let _ = bob.poll_underlay(16).unwrap();
        let _ = alice.poll_underlay(16).unwrap();
        if alice.has_neighbor(&bob_id) && bob.has_neighbor(&alice_id) {
            return;
        }
    }
    panic!("handshake did not converge between alice and bob");
}

/// Helper: perform a manual 5-flight handshake as a raw client against `responder`,
/// returning `(link_id, initiator_ratchet)` so adversarial tests can craft validly
/// authenticated frames with arbitrary inner fields (e.g., `hop_limit = 0`, broadcast dst, etc.).
fn manual_client_handshake(
    client_id: &RnetIdentity,
    client_loc: &str,
    responder: &mut L2Node<InMemoryUnderlay>,
    bus: &InMemoryBus,
    ratchet_interval: u64,
) -> (LinkId, ForwardSecretRatchet) {
    let _client_port = bus.register(client_loc);
    let resp_loc = responder.local_locator();
    let client_nonce = random_nonzero_u64();
    let client_challenge = [0x5Au8; 32];
    let (ephem_sec, ephem_pub) = generate_ephemeral_x25519();

    // 1. Send InitProbe (148B)
    let probe_pl = InitProbePayload {
        client_challenge,
        segment_id: responder.config().segment_id,
    }
    .encode_padded(MIN_PROBE_PAYLOAD_LEN)
    .unwrap();
    let probe = L2Header {
        ftype: FrameType::InitProbe,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id: LinkId(client_nonce),
        seq: 0,
        payload_len: probe_pl.len() as u16,
    }
    .encode_frame(&probe_pl)
    .unwrap();
    bus.inject_raw(client_loc, &resp_loc, probe);
    assert_eq!(responder.poll_underlay(4).unwrap(), 1);

    // 2. Receive CookieReply
    let cookie_pkt = _client_port.try_recv_raw().unwrap().expect("CookieReply missing");
    let (chdr, _, cpl) = L2Header::decode_frame(&cookie_pkt.payload).unwrap();
    assert_eq!(chdr.ftype, FrameType::CookieReply);
    let cookie = CookieToken {
        epoch: Epoch(chdr.seq),
        tag: cpl.try_into().unwrap(),
    };

    // 3. Send HandshakeInit
    let (init_frame, t1) = build_handshake_init_frame(
        client_id,
        client_nonce,
        client_challenge,
        cookie,
        responder.config().segment_id,
        ephem_pub,
        responder.local_node_id(),
    )
    .unwrap();
    bus.inject_raw(client_loc, &resp_loc, init_frame);
    assert_eq!(responder.poll_underlay(4).unwrap(), 1);

    // 4. Receive HandshakeResp & derive keys
    let resp_pkt = _client_port.try_recv_raw().unwrap().expect("HandshakeResp missing");
    let (rhdr, rhdr_bytes, rpl_bytes) = L2Header::decode_frame(&resp_pkt.payload).unwrap();
    assert_eq!(rhdr.ftype, FrameType::HandshakeResp);
    let rpl = HandshakeRespPayload::decode(rpl_bytes).unwrap();
    let t2_pre = compute_transcript_2_pre(
        &t1,
        &rhdr_bytes,
        &rpl.resp_node_id,
        &rpl.resp_ed25519_pub,
        &rpl.resp_x25519_pub,
        &rpl.resp_ephemeral_pub,
    );
    let derived = derive_keys_initiator(
        client_id,
        &ephem_sec,
        &rpl.resp_x25519_pub,
        &rpl.resp_ephemeral_pub,
        &t2_pre,
        rhdr.link_id,
    )
    .unwrap();

    // 5. Send HandshakeFinish
    let fin_hdr = L2Header {
        ftype: FrameType::HandshakeFinish,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id: rhdr.link_id,
        seq: 0,
        payload_len: HANDSHAKE_FINISH_PAYLOAD_LEN as u16,
    };
    let fin_hdr_bytes = fin_hdr.to_bytes().unwrap();
    let t3 = compute_transcript_3(
        &derived.transcript_2_full,
        &fin_hdr_bytes,
        derived.init_confirm_mac.as_bytes(),
    );
    let fin_sig = client_id.sign(L2_DOMAIN_HS_FIN_SIG, &t3).unwrap();
    let fin_pl = HandshakeFinishPayload {
        init_confirm_mac: *derived.init_confirm_mac.as_bytes(),
        fin_sig,
    }
    .encode()
    .unwrap();
    let fin_frame = fin_hdr.encode_frame(&fin_pl).unwrap();
    bus.inject_raw(client_loc, &resp_loc, fin_frame);
    assert_eq!(responder.poll_underlay(4).unwrap(), 1);
    assert!(responder.has_neighbor(&client_id.node_id()));

    let ratchet = ForwardSecretRatchet::new(
        derived.session_master.as_bytes(),
        &derived.transcript_2_full,
        true,
        ratchet_interval,
    )
    .unwrap();
    (rhdr.link_id, ratchet)
}

/// Helper: request a fresh stateless cookie from `responder` for `attacker_loc`.
fn obtain_cookie(
    attacker_port: &InMemoryUnderlay,
    responder: &mut L2Node<InMemoryUnderlay>,
    client_nonce: u64,
    client_challenge: [u8; 32],
) -> CookieToken {
    let probe_pl = InitProbePayload {
        client_challenge,
        segment_id: responder.config().segment_id,
    }
    .encode_padded(MIN_PROBE_PAYLOAD_LEN)
    .unwrap();
    let probe = L2Header {
        ftype: FrameType::InitProbe,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id: LinkId(client_nonce),
        seq: 0,
        payload_len: probe_pl.len() as u16,
    }
    .encode_frame(&probe_pl)
    .unwrap();
    attacker_port
        .send_raw(&responder.local_locator(), &probe)
        .unwrap();
    let _ = responder.poll_underlay(4).unwrap();
    let reply = attacker_port
        .try_recv_raw()
        .unwrap()
        .expect("expected CookieReply");
    let (hdr, _, pl) = L2Header::decode_frame(&reply.payload).unwrap();
    assert_eq!(hdr.ftype, FrameType::CookieReply);
    CookieToken {
        epoch: Epoch(hdr.seq),
        tag: pl.try_into().unwrap(),
    }
}

/// Helper: seal a custom raw L2 frame using a `ForwardSecretRatchet`.
fn seal_custom_frame(
    ratchet: &mut ForwardSecretRatchet,
    link_id: LinkId,
    ftype: FrameType,
    flags: u8,
    hop_limit: u8,
    plaintext: &[u8],
) -> Vec<u8> {
    let ct_len = (plaintext.len() + 16) as u16;
    let mut hdr_bytes = [0u8; L2_HEADER_LEN];
    let (_seq, ct) = ratchet
        .seal_with_header(plaintext, |seq| {
            let b = L2Header {
                ftype,
                flags,
                hop_limit,
                link_id,
                seq,
                payload_len: ct_len,
            }
            .to_bytes()
            .unwrap();
            hdr_bytes = b;
            b.to_vec()
        })
        .unwrap();
    let mut frame = Vec::with_capacity(L2_HEADER_LEN + ct.len());
    frame.extend_from_slice(&hdr_bytes);
    frame.extend_from_slice(&ct);
    frame
}

// =========================================================================
// SEC-L2-01: Identity / ARP Spoofing Immunity
// =========================================================================

#[test]
fn sec_l2_01_identity_and_arp_spoofing_immunity() {
    let bus = InMemoryBus::new();
    let alice_id = RnetIdentity::from_seed(101);
    let bob_id = RnetIdentity::from_seed(102);
    let mallory_id = RnetIdentity::from_seed(666);

    let mut alice = L2Node::new(alice_id.clone(), bus.register("mem://alice"), L2Config::default()).unwrap();
    let mut bob = L2Node::new(bob_id.clone(), bus.register("mem://bob"), L2Config::default()).unwrap();
    establish_pair(&mut alice, &mut bob);

    let (orig_link_id, orig_iface, orig_loc) = {
        let info = bob.neighbor_info(&alice.local_node_id()).unwrap();
        (info.0, info.1, info.2.to_string())
    };

    // Attack 1a: Mallory gets a valid cookie, claims Alice's NodeId using Mallory's Ed25519 key.
    let mallory_port = bus.register("mem://mallory");
    let nonce1 = random_nonzero_u64();
    let chal1 = [0xAAu8; 32];
    let cookie1 = obtain_cookie(&mallory_port, &mut bob, nonce1, chal1);
    let (_, mal_ephem) = generate_ephemeral_x25519();

    let hdr1 = L2Header {
        ftype: FrameType::HandshakeInit,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id: LinkId(nonce1),
        seq: cookie1.epoch.0,
        payload_len: HANDSHAKE_INIT_PAYLOAD_LEN as u16,
    };
    let mut spoof_pl_a = HandshakeInitPayload {
        cookie_tag: cookie1.tag,
        client_challenge: chal1,
        segment_id: 0,
        init_node_id: alice.local_node_id(), // SPOOFED victim NodeId!
        init_ed25519_pub: mallory_id.ed25519_pub(),
        init_x25519_pub: mallory_id.x25519_pub(),
        init_ephemeral_pub: mal_ephem,
        expected_resp_node_id: bob.local_node_id(),
        init_sig: [0u8; 64],
    };
    let t1_a = compute_transcript_1(&hdr1.to_bytes().unwrap(), &spoof_pl_a).unwrap();
    spoof_pl_a.init_sig = mallory_id.sign(L2_DOMAIN_HS_INIT_SIG, &t1_a).unwrap();
    let spoof_frame_a = hdr1.encode_frame(&spoof_pl_a.encode().unwrap()).unwrap();

    let res_a = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: "mem://mallory".to_string(),
        payload: spoof_frame_a,
    });
    assert_eq!(res_a, PacketOutcome::Dropped(DropReason::IdentitySpoof));

    // Attack 1b: Mallory supplies Alice's real Ed25519 pubkey + NodeId, signed by Mallory.
    let nonce2 = random_nonzero_u64();
    let chal2 = [0xBBu8; 32];
    let cookie2 = obtain_cookie(&mallory_port, &mut bob, nonce2, chal2);
    let hdr2 = L2Header {
        ftype: FrameType::HandshakeInit,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id: LinkId(nonce2),
        seq: cookie2.epoch.0,
        payload_len: HANDSHAKE_INIT_PAYLOAD_LEN as u16,
    };
    let mut spoof_pl_b = HandshakeInitPayload {
        cookie_tag: cookie2.tag,
        client_challenge: chal2,
        segment_id: 0,
        init_node_id: alice.local_node_id(),
        init_ed25519_pub: alice_id.ed25519_pub(),
        init_x25519_pub: mallory_id.x25519_pub(),
        init_ephemeral_pub: mal_ephem,
        expected_resp_node_id: bob.local_node_id(),
        init_sig: [0u8; 64],
    };
    let t1_b = compute_transcript_1(&hdr2.to_bytes().unwrap(), &spoof_pl_b).unwrap();
    spoof_pl_b.init_sig = mallory_id.sign(L2_DOMAIN_HS_INIT_SIG, &t1_b).unwrap();
    let spoof_frame_b = hdr2.encode_frame(&spoof_pl_b.encode().unwrap()).unwrap();

    let res_b = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: "mem://mallory".to_string(),
        payload: spoof_frame_b,
    });
    assert_eq!(res_b, PacketOutcome::Dropped(DropReason::IdentitySpoof));

    // Attack 1c & 1d: Mallory establishes her OWN authentic link to Bob, then tries to:
    //   (1c) inject a forged LSA claiming origin = Alice, and
    //   (1d) inject a direct Data frame claiming src_node = Alice.
    let (mal_link, mut mal_ratchet) =
        manual_client_handshake(&mallory_id, "mem://mallory-auth", &mut bob, &bus, 1000);

    // 1c: Forged LSA claiming Alice's NodeId
    let mut forged_lsa = SignedLsa {
        origin: alice.local_node_id(),
        origin_ed25519_pub: alice_id.ed25519_pub(),
        segment_id: 0,
        lsa_seq: 999,
        neighbors: vec![LsaNeighbor {
            node_id: mallory_id.node_id(),
            metric: 1,
        }],
        signature: [0u8; 64],
    };
    let lsa_body = forged_lsa.encode_unsigned_body().unwrap();
    forged_lsa.signature = mallory_id.sign(L2_DOMAIN_LSA_SIG, &lsa_body).unwrap();
    let lsa_wire = seal_custom_frame(
        &mut mal_ratchet,
        mal_link,
        FrameType::LinkState,
        FLAG_NONE,
        4,
        &forged_lsa.encode().unwrap(),
    );
    let res_c = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: "mem://mallory-auth".to_string(),
        payload: lsa_wire,
    });
    assert_eq!(res_c, PacketOutcome::Dropped(DropReason::IdentitySpoof));

    // 1d: Direct Data frame (FLAG_NONE) spoofing Alice as src_node
    let spoof_data = DataPlaintext {
        src_node: alice.local_node_id(),
        dst_node: bob.local_node_id(),
        body: b"spoofed arp payload".to_vec(),
    }
    .encode()
    .unwrap();
    let data_wire = seal_custom_frame(
        &mut mal_ratchet,
        mal_link,
        FrameType::Data,
        FLAG_NONE,
        1,
        &spoof_data,
    );
    let res_d = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: "mem://mallory-auth".to_string(),
        payload: data_wire,
    });
    assert_eq!(res_d, PacketOutcome::Dropped(DropReason::IdentitySpoof));

    // 1e: FINDING-L2-1 — FLAG_SWITCHED source spoofing bypass MUST fail strict uRPF!
    // First propagate Alice's genuine signed LSA into Bob's LSDB so Alice is present in Bob's LSDB.
    alice.broadcast_local_lsa().unwrap();
    let _ = bob.poll_underlay(8).unwrap();
    assert!(bob.lsdb_contains(&alice.local_node_id()));

    // Now Mallory sends a FLAG_SWITCHED frame over Mallory's link claiming src_node = Alice.
    // Because Mallory is NOT on a shortest path from Bob back to Alice, strict uRPF MUST reject!
    let spoof_switched_wire = seal_custom_frame(
        &mut mal_ratchet,
        mal_link,
        FrameType::Data,
        FLAG_SWITCHED,
        4,
        &spoof_data,
    );
    let res_e = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: "mem://mallory-auth".to_string(),
        payload: spoof_switched_wire,
    });
    assert_eq!(res_e, PacketOutcome::Dropped(DropReason::IdentitySpoof));

    // 1f: FINDING-L2-2 — lsa_seq == 0 rejected AND allowlist blocks untrusted offline-signed LSAs!
    let mut seq0_lsa = SignedLsa {
        origin: mallory_id.node_id(),
        origin_ed25519_pub: mallory_id.ed25519_pub(),
        segment_id: 0,
        lsa_seq: 0,
        neighbors: vec![],
        signature: [0u8; 64],
    };
    let seq0_body = seq0_lsa.encode_unsigned_body().unwrap();
    seq0_lsa.signature = mallory_id.sign(L2_DOMAIN_LSA_SIG, &seq0_body).unwrap();
    let seq0_wire = seal_custom_frame(
        &mut mal_ratchet,
        mal_link,
        FrameType::LinkState,
        FLAG_NONE,
        4,
        &seq0_lsa.encode().unwrap(),
    );
    assert_eq!(
        bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://mallory-auth".to_string(),
            payload: seq0_wire,
        }),
        PacketOutcome::Dropped(DropReason::InvalidLsa)
    );

    // Allowlisted node rejects offline-signed LSA from untrusted origin (FINDING-L2-2)
    // AND rejects concurrent explicit iface collisions in initiate_link (FINDING-L2-3).
    {
        let mut allowed = std::collections::BTreeSet::new();
        allowed.insert(mallory_id.node_id());
        let strict_cfg = L2Config {
            allowed_peers: Some(allowed),
            ..L2Config::default()
        };
        let mut strict_bob = L2Node::new(
            RnetIdentity::from_seed(109),
            bus.register("mem://strict-bob"),
            strict_cfg,
        )
        .unwrap();
        let (s_link, mut s_ratchet) =
            manual_client_handshake(&mallory_id, "mem://mal-strict", &mut strict_bob, &bus, 1000);
        let untrusted_id = RnetIdentity::from_seed(777);
        let mut untrusted_lsa = SignedLsa {
            origin: untrusted_id.node_id(),
            origin_ed25519_pub: untrusted_id.ed25519_pub(),
            segment_id: 0,
            lsa_seq: 1,
            neighbors: vec![],
            signature: [0u8; 64],
        };
        let u_body = untrusted_lsa.encode_unsigned_body().unwrap();
        untrusted_lsa.signature = untrusted_id.sign(L2_DOMAIN_LSA_SIG, &u_body).unwrap();
        let u_wire = seal_custom_frame(
            &mut s_ratchet,
            s_link,
            FrameType::LinkState,
            FLAG_NONE,
            4,
            &untrusted_lsa.encode().unwrap(),
        );
        let lsdb_before = strict_bob.lsdb_len();
        assert_eq!(
            strict_bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: "mem://mal-strict".to_string(),
                payload: u_wire,
            }),
            PacketOutcome::Dropped(DropReason::UntrustedPeer)
        );
        assert_eq!(strict_bob.lsdb_len(), lsdb_before);

        // Concurrent explicit iface collision check (FINDING-L2-3)
        strict_bob
            .initiate_link(InterfaceId(5), "mem://peer-x", Some(alice.local_node_id()), 1)
            .unwrap();
        assert_eq!(
            strict_bob.initiate_link(InterfaceId(5), "mem://peer-y", Some(untrusted_id.node_id()), 1),
            Err(L2Error::InvalidInterface)
        );
    }

    // Victim's neighbor binding at Bob is 100% intact and communication continues!
    let (after_link_id, after_iface, after_loc) = bob.neighbor_info(&alice.local_node_id()).unwrap();
    assert_eq!(after_link_id, orig_link_id);
    assert_eq!(after_iface, orig_iface);
    assert_eq!(after_loc, orig_loc);

    alice
        .send_frame(InterfaceId::LOCAL, bob.local_node_id(), b"authentic-alice")
        .unwrap();
    let delivered = bob.recv_frame().unwrap().expect("Alice frame missing");
    assert_eq!(delivered.src_node, alice.local_node_id());
    assert_eq!(delivered.payload, b"authentic-alice");
}

// =========================================================================
// SEC-L2-02: Neighbor / MAC Table Exhaustion Immunity
// =========================================================================

#[test]
fn sec_l2_02_neighbor_and_pending_table_exhaustion_immunity() {
    let bus = InMemoryBus::new();
    let alice_id = RnetIdentity::from_seed(201);
    let bob_id = RnetIdentity::from_seed(202);

    let bob_cfg = L2Config {
        max_neighbors: 4,
        max_pending: 4,
        max_cookie_replies_per_epoch: 1000,
        ..L2Config::default()
    };
    let mut alice = L2Node::new(alice_id, bus.register("mem://alice"), L2Config::default()).unwrap();
    let mut bob = L2Node::new(bob_id, bus.register("mem://bob"), bob_cfg).unwrap();
    establish_pair(&mut alice, &mut bob);
    let alice_node = alice.local_node_id();
    assert_eq!(bob.neighbor_count(), 1);

    // Phase A: 10x capacity (40) unauthenticated HandshakeInit packets with forged cookies
    // -> ZERO pending or neighbor allocations!
    for i in 0..40u64 {
        let fake_id = RnetIdentity::from_seed(10_000 + i);
        let (_, ephem) = generate_ephemeral_x25519();
        let fake_cookie = CookieToken {
            epoch: Epoch(1),
            tag: [0xEEu8; 16],
        };
        let (frame, _) = build_handshake_init_frame(
            &fake_id,
            50_000 + i,
            [i as u8; 32],
            fake_cookie,
            0,
            ephem,
            bob.local_node_id(),
        )
        .unwrap();
        let out = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: format!("mem://spoof-unauth-{i}"),
            payload: frame,
        });
        assert_eq!(out, PacketOutcome::Dropped(DropReason::BadCookie));
    }
    assert_eq!(bob.pending_responder_count(), 0);
    assert_eq!(bob.neighbor_count(), 1);
    assert!(bob.has_neighbor(&alice_node));

    // Phase B: 10x capacity (40) half-open valid-cookie + signed HandshakeInit flood
    // -> pending_resp capped at <= 4, neighbors untouched, Alice intact!
    let mut replay_sample: Option<(String, Vec<u8>)> = None;
    for i in 0..40u64 {
        let att_id = RnetIdentity::from_seed(20_000 + i);
        let loc = format!("mem://flood-half-{i}");
        let port = bus.register(&loc);
        let nonce = 60_000 + i;
        let chal = [i as u8; 32];
        let cookie = obtain_cookie(&port, &mut bob, nonce, chal);
        let (_, ephem) = generate_ephemeral_x25519();
        let (frame, _) = build_handshake_init_frame(
            &att_id,
            nonce,
            chal,
            cookie,
            0,
            ephem,
            bob.local_node_id(),
        )
        .unwrap();
        if i == 0 {
            replay_sample = Some((loc.clone(), frame.clone()));
        }
        let _ = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: loc,
            payload: frame,
        });
        assert!(bob.pending_responder_count() <= 4);
        assert_eq!(bob.neighbor_count(), 1);
    }
    assert!(bob.stats().dropped_pending_full > 0);

    // Phase B2: Replaying an already-accepted HandshakeInit is rejected as replay
    // BOTH while pending AND after pending entries expire!
    let (rep_loc, rep_frame) = replay_sample.unwrap();
    let rep_out = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: rep_loc.clone(),
        payload: rep_frame.clone(),
    });
    assert_eq!(rep_out, PacketOutcome::Dropped(DropReason::ReplayRejected));

    // Expire stale incomplete pending entries via tick() (never touches authenticated Alice!)
    for _ in 0..100 {
        bob.tick();
    }
    assert_eq!(bob.pending_responder_count(), 0);
    assert!(bob.has_neighbor(&alice_node));

    // Replaying the same HandshakeInit EVEN AFTER pending expiry still rejected with 0 allocation!
    let rep_after_expire = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: rep_loc,
        payload: rep_frame,
    });
    assert_eq!(
        rep_after_expire,
        PacketOutcome::Dropped(DropReason::ReplayRejected)
    );
    assert_eq!(bob.pending_responder_count(), 0);

    // Phase C: 10x capacity (40) FULL handshake attempts from distinct identities
    // -> neighbors strictly capped at <= max_neighbors (4), Alice NEVER evicted!
    for i in 0..40u64 {
        let att_id = RnetIdentity::from_seed(30_000 + i);
        let loc = format!("mem://flood-full-{i}");
        let mut att = L2Node::new(att_id, bus.register(&loc), L2Config::default()).unwrap();
        att.initiate_link(InterfaceId::LOCAL, bob.local_locator(), Some(bob.local_node_id()), 1)
            .unwrap();
        for _ in 0..6 {
            let _ = bob.poll_underlay(16).unwrap();
            let _ = att.poll_underlay(16).unwrap();
        }
        assert!(
            bob.neighbor_count() <= 4,
            "neighbor table exceeded max_neighbors=4"
        );
        assert!(
            bob.has_neighbor(&alice_node),
            "legitimate peer Alice was evicted during flood!"
        );
    }
    assert!(bob.stats().dropped_table_full > 0);

    // Legitimate Alice <-> Bob communication still succeeds bidirectionally!
    alice
        .send_frame(InterfaceId::LOCAL, bob.local_node_id(), b"still-alive-a2b")
        .unwrap();
    let rx_b = bob.recv_frame().unwrap().expect("Bob missed Alice frame");
    assert_eq!(rx_b.payload, b"still-alive-a2b");

    bob.send_frame(InterfaceId::LOCAL, alice_node, b"still-alive-b2a")
        .unwrap();
    let rx_a = alice.recv_frame().unwrap().expect("Alice missed Bob frame");
    assert_eq!(rx_a.payload, b"still-alive-b2a");
}

// =========================================================================
// SEC-L2-03: Broadcast & Reflection Amplification Immunity
// =========================================================================

#[test]
fn sec_l2_03_broadcast_and_reflection_amplification_immunity() {
    let bus = InMemoryBus::new();
    let bob_cfg = L2Config {
        max_cookie_replies_per_epoch: 16,
        ..L2Config::default()
    };
    let mut bob = L2Node::new(RnetIdentity::from_seed(301), bus.register("mem://bob"), bob_cfg).unwrap();
    let _attacker = bus.register("mem://attacker");

    bus.set_capture(true);

    // 3a: Short probes (< MIN_INIT_PROBE_LEN = 148) -> 0 bytes emitted, 0 state!
    for len in [0usize, 1, 5, 6, 25, 26, 40, 64, 147] {
        let mut short_probe = vec![0u8; len];
        if len >= 6 {
            short_probe[0..4].copy_from_slice(&MAGIC_L2);
            short_probe[4] = 1;
            short_probe[5] = FrameType::InitProbe as u8;
        }
        if len >= L2_HEADER_LEN {
            let plen = (len - L2_HEADER_LEN) as u16;
            short_probe[7] = 1; // hop_limit
            short_probe[8..16].copy_from_slice(&1u64.to_be_bytes());
            short_probe[24..26].copy_from_slice(&plen.to_be_bytes());
        }
        let out = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://attacker".to_string(),
            payload: short_probe,
        });
        assert!(matches!(out, PacketOutcome::Dropped(_)));
    }
    assert!(
        bus.take_captured().is_empty(),
        "short probes must emit ZERO bytes!"
    );
    assert_eq!(bob.pending_responder_count(), 0);
    assert_eq!(bob.neighbor_count(), 0);

    // 3b: Valid 148B probe -> 42B CookieReply (< probe, <= 0.33x), 0 state allocated!
    let probe_pl = InitProbePayload {
        client_challenge: [0x11u8; 32],
        segment_id: 0,
    }
    .encode_padded(MIN_PROBE_PAYLOAD_LEN)
    .unwrap();
    let valid_probe = L2Header {
        ftype: FrameType::InitProbe,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id: LinkId(42),
        seq: 0,
        payload_len: probe_pl.len() as u16,
    }
    .encode_frame(&probe_pl)
    .unwrap();
    assert_eq!(valid_probe.len(), MIN_INIT_PROBE_LEN);

    let out = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: "mem://attacker".to_string(),
        payload: valid_probe.clone(),
    });
    assert_eq!(out, PacketOutcome::CookieReplySent);
    let replies = bus.take_captured();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].payload.len(), COOKIE_REPLY_WIRE_LEN);
    assert!(replies[0].payload.len() < valid_probe.len());
    assert!(verify_anti_amplification(
        valid_probe.len(),
        replies[0].payload.len()
    ));
    assert_eq!(bob.pending_responder_count(), 0);
    assert_eq!(bob.neighbor_count(), 0);

    // 3c: Unauthenticated broadcast/garbage storm (200 frames) -> 0 bytes emitted!
    for i in 0..200u64 {
        let garbage = L2Header {
            ftype: FrameType::Data,
            flags: FLAG_NONE,
            hop_limit: 1,
            link_id: LinkId(i + 1),
            seq: i,
            payload_len: 32,
        }
        .encode_frame(&[0xFFu8; 32])
        .unwrap();
        let out = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://attacker".to_string(),
            payload: garbage,
        });
        assert_eq!(out, PacketOutcome::Dropped(DropReason::UnknownLink));
    }
    assert!(
        bus.take_captured().is_empty(),
        "unauthenticated data/broadcast flood must emit ZERO bytes!"
    );

    // 3d: Valid probe flood (200 probes) strictly rate-capped at max_cookie_replies_per_epoch (16)!
    let mut total_in_bytes = 0usize;
    for i in 0..200u64 {
        let p = L2Header {
            ftype: FrameType::InitProbe,
            flags: FLAG_NONE,
            hop_limit: 1,
            link_id: LinkId(1000 + i),
            seq: 0,
            payload_len: probe_pl.len() as u16,
        }
        .encode_frame(&probe_pl)
        .unwrap();
        total_in_bytes += p.len();
        let _ = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://attacker".to_string(),
            payload: p,
        });
    }
    let flood_replies = bus.take_captured();
    // 1 reply was sent in 3b, so at most 15 more allowed in this epoch (total 16).
    assert_eq!(flood_replies.len(), 15);
    assert_eq!(bob.stats().dropped_rate_limited, 185);
    let total_out_bytes: usize = flood_replies.iter().map(|e| e.payload.len()).sum();
    assert!(total_out_bytes * 3 < total_in_bytes);

    // 3e: Authenticated peer cannot send or deliver broadcast (NodeId::ZERO)!
    bob.rotate_cookie_epoch();
    let alice_id = RnetIdentity::from_seed(302);
    let (link_id, mut client_ratchet) =
        manual_client_handshake(&alice_id, "mem://alice-bc", &mut bob, &bus, 1000);
    let bcast_pt = DataPlaintext {
        src_node: alice_id.node_id(),
        dst_node: NodeId::ZERO, // FORBIDDEN broadcast!
        body: b"broadcast-storm".to_vec(),
    }
    .encode()
    .unwrap();
    let bcast_wire = seal_custom_frame(
        &mut client_ratchet,
        link_id,
        FrameType::Data,
        FLAG_NONE,
        1,
        &bcast_pt,
    );
    let res = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: "mem://alice-bc".to_string(),
        payload: bcast_wire,
    });
    assert_eq!(res, PacketOutcome::Dropped(DropReason::BroadcastForbidden));

    // Also local LinkLayer::send_frame forbids NodeId::ZERO!
    assert_eq!(
        bob.send_frame(InterfaceId::LOCAL, NodeId::ZERO, b"no-broadcast"),
        Err(L2Error::InvalidDestination)
    );
}

// =========================================================================
// SEC-L2-04: Frame Replay, Self-Reflection, Reordering & Forward-Secret Ratchet
// =========================================================================

#[test]
fn sec_l2_04_replay_reflection_reordering_forged_high_seq_and_ratchet() {
    let bus = InMemoryBus::new();
    let cfg = L2Config {
        ratchet_interval: 10, // fast epoch cadence to verify forward-secret key erasure
        ..L2Config::default()
    };
    let mut alice = L2Node::new(RnetIdentity::from_seed(401), bus.register("mem://alice"), cfg.clone()).unwrap();
    let mut bob = L2Node::new(RnetIdentity::from_seed(402), bus.register("mem://bob"), cfg).unwrap();
    establish_pair(&mut alice, &mut bob);
    let alice_id = alice.local_node_id();
    let bob_id = bob.local_node_id();

    // Hold mode lets us capture, replay, reflect, reorder, and forge exact wire bytes.
    bus.set_hold_mode(true);

    // 4a: Verbatim replay & self-reflection
    alice.send_frame(InterfaceId::LOCAL, bob_id, b"pkt-0").unwrap();
    let ev0 = bus.pop_in_flight().expect("pkt-0 wire missing");

    // Self-reflection back into Alice MUST fail AEAD (directional keys tx != rx)!
    let refl = alice.handle_underlay_packet(&UnderlayPacket {
        peer_locator: bob.local_locator(),
        payload: ev0.payload.clone(),
    });
    assert_eq!(refl, PacketOutcome::Dropped(DropReason::AeadAuthFailed));

    // First delivery to Bob succeeds
    let ok0 = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: alice.local_locator(),
        payload: ev0.payload.clone(),
    });
    assert_eq!(ok0, PacketOutcome::DataDeliveredLocal);
    assert_eq!(bob.recv_frame().unwrap().unwrap().payload, b"pkt-0");

    // Exact verbatim replay rejected!
    let rep0 = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: alice.local_locator(),
        payload: ev0.payload.clone(),
    });
    assert_eq!(rep0, PacketOutcome::Dropped(DropReason::ReplayRejected));

    // 4b: In-window reordering (seq 1, 2, 3, 4 delivered as 4, 2, 1, 3)
    let mut held = Vec::new();
    for i in 1..=4u8 {
        alice
            .send_frame(InterfaceId::LOCAL, bob_id, &[b'A' + i])
            .unwrap();
        held.push(bus.pop_in_flight().unwrap());
    }
    for &idx in &[3usize, 1, 0, 2] {
        let out = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: alice.local_locator(),
            payload: held[idx].payload.clone(),
        });
        assert_eq!(out, PacketOutcome::DataDeliveredLocal);
    }
    for &idx in &[3usize, 1, 0, 2] {
        let f = bob.recv_frame().unwrap().unwrap();
        assert_eq!(f.payload, &[b'A' + (idx as u8) + 1]);
    }
    // Replaying any of 1..=4 is rejected!
    for ev in &held {
        let out = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: alice.local_locator(),
            payload: ev.payload.clone(),
        });
        assert_eq!(out, PacketOutcome::Dropped(DropReason::ReplayRejected));
    }

    // 4c: Forged high-seq packet must NOT advance Bob's replay window or RX epoch!
    for forged_seq in [50u64, 500, 999_999] {
        let mut forged = held[3].payload.clone();
        forged[16..24].copy_from_slice(&forged_seq.to_be_bytes());
        let out = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: alice.local_locator(),
            payload: forged,
        });
        assert!(matches!(
            out,
            PacketOutcome::Dropped(DropReason::AeadAuthFailed | DropReason::EpochOutOfRange)
        ));
    }
    assert_eq!(bob.neighbor_rx_epoch(&alice_id), Some(0));

    // Authentic seq=5 STILL accepted after forged high-seq probes!
    alice.send_frame(InterfaceId::LOCAL, bob_id, b"pkt-5").unwrap();
    let ev5 = bus.pop_in_flight().unwrap();
    assert_eq!(
        bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: alice.local_locator(),
            payload: ev5.payload,
        }),
        PacketOutcome::DataDeliveredLocal
    );
    assert_eq!(bob.recv_frame().unwrap().unwrap().payload, b"pkt-5");

    // 4d: Forward-secret epoch erasure INSIDE the 256-pkt replay window!
    // Hold seq=6 (epoch 0), advance through seq=7..=25 (epoch 2; grace key is epoch 1; epoch 0 scrubbed!).
    alice.send_frame(InterfaceId::LOCAL, bob_id, b"held-ep0").unwrap();
    let ev_ep0 = bus.pop_in_flight().unwrap();
    for i in 7..=25u32 {
        alice
            .send_frame(InterfaceId::LOCAL, bob_id, &i.to_be_bytes())
            .unwrap();
        let ev = bus.pop_in_flight().unwrap();
        assert_eq!(
            bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: alice.local_locator(),
                payload: ev.payload,
            }),
            PacketOutcome::DataDeliveredLocal
        );
        let _ = bob.recv_frame().unwrap();
    }
    assert_eq!(bob.neighbor_rx_epoch(&alice_id), Some(2));
    // Even though 25 - 6 = 19 < 256, epoch 0's key was scrubbed -> permanently undecryptable!
    let ep0_res = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: alice.local_locator(),
        payload: ev_ep0.payload,
    });
    assert_eq!(ep0_res, PacketOutcome::Dropped(DropReason::EpochOutOfRange));

    // 4e: Stale frame > 256 packets behind window rejected!
    alice.send_frame(InterfaceId::LOCAL, bob_id, b"stale-26").unwrap();
    let ev_stale = bus.pop_in_flight().unwrap();
    for i in 27..=290u32 {
        alice
            .send_frame(InterfaceId::LOCAL, bob_id, &i.to_be_bytes())
            .unwrap();
        let ev = bus.pop_in_flight().unwrap();
        assert_eq!(
            bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: alice.local_locator(),
                payload: ev.payload,
            }),
            PacketOutcome::DataDeliveredLocal
        );
        let _ = bob.recv_frame().unwrap();
    }
    let stale_res = bob.handle_underlay_packet(&UnderlayPacket {
        peer_locator: alice.local_locator(),
        payload: ev_stale.payload,
    });
    assert_eq!(stale_res, PacketOutcome::Dropped(DropReason::ReplayRejected));
}

// =========================================================================
// SEC-L2-05: Forwarding Loop Immunity (Cyclic Mesh + Byzantine Re-injection)
// =========================================================================

#[test]
fn sec_l2_05_forwarding_loop_immunity_and_cyclic_topology() {
    // Part A: 4-switch cyclic full mesh (6 links, many cycles) -> zero loops, all links active!
    let mut fabric = SwitchFabric::new();
    let s0 = fabric
        .add_switch("mem://s0", RnetIdentity::from_seed(500), L2Config::default())
        .unwrap();
    let s1 = fabric
        .add_switch("mem://s1", RnetIdentity::from_seed(501), L2Config::default())
        .unwrap();
    let s2 = fabric
        .add_switch("mem://s2", RnetIdentity::from_seed(502), L2Config::default())
        .unwrap();
    let s3 = fabric
        .add_switch("mem://s3", RnetIdentity::from_seed(503), L2Config::default())
        .unwrap();

    // Cyclic ring + diagonals (would cause instant broadcast storms without STP in legacy Ethernet!)
    fabric.connect_switches(s0, s1, 1).unwrap();
    fabric.connect_switches(s1, s2, 1).unwrap();
    fabric.connect_switches(s2, s3, 1).unwrap();
    fabric.connect_switches(s3, s0, 1).unwrap();
    fabric.connect_switches(s0, s2, 2).unwrap();
    fabric.connect_switches(s1, s3, 2).unwrap();

    let rounds = fabric.converge_topology(32).unwrap();
    assert!(rounds < 16, "LSA convergence looped unexpectedly: {rounds} rounds");

    // Send frames across cyclic graph; verify fast termination and zero hop-limit drops.
    fabric
        .switch_mut(&s0)
        .unwrap()
        .send_frame(InterfaceId::LOCAL, s2, b"cyclic-ring-ok")
        .unwrap();
    let data_rounds = fabric.drain_until_idle(16).unwrap();
    assert!(data_rounds <= 4);
    let rx = fabric
        .switch_mut(&s2)
        .unwrap()
        .recv_frame()
        .unwrap()
        .expect("s2 did not receive frame across cyclic topology");
    assert_eq!(rx.src_node, s0);
    assert_eq!(rx.payload, b"cyclic-ring-ok");
    for id in [s0, s1, s2, s3] {
        assert_eq!(fabric.switch(&id).unwrap().stats().dropped_hop_limit, 0);
    }

    // Part B: Adversarial / Byzantine switch cyclic re-injection terminates within MAX_L2_HOPS!
    // Build cycle R0 -- R1 -- R2 -- R0 plus leaf Origin attached to R0 and Target attached to R2.
    // Link metrics: R0-R1=1, R1-R2=1, R2-Target=1, R0-R2=10 so R0->Target routes via R0->R1->R2.
    let mut ring = SwitchFabric::new();
    let origin = ring
        .add_switch("mem://origin", RnetIdentity::from_seed(509), L2Config::default())
        .unwrap();
    let r0 = ring
        .add_switch("mem://r0", RnetIdentity::from_seed(510), L2Config::default())
        .unwrap();
    let r1 = ring
        .add_switch("mem://r1", RnetIdentity::from_seed(511), L2Config::default())
        .unwrap();
    let r2 = ring
        .add_switch("mem://r2", RnetIdentity::from_seed(512), L2Config::default())
        .unwrap();
    let target = ring
        .add_switch("mem://target", RnetIdentity::from_seed(513), L2Config::default())
        .unwrap();

    ring.connect_switches(origin, r0, 1).unwrap();
    ring.connect_switches(r0, r1, 1).unwrap();
    ring.connect_switches(r1, r2, 1).unwrap();
    ring.connect_switches(r2, r0, 10).unwrap();
    ring.connect_switches(r2, target, 1).unwrap();
    ring.converge_topology(32).unwrap();

    // Confirm R0 -> Target goes via R1, and R1 -> Target goes via R2.
    assert_eq!(ring.switch(&r0).unwrap().ecmp_next_hops(&target), vec![r1]);
    assert_eq!(ring.switch(&r1).unwrap().ecmp_next_hops(&target), vec![r2]);

    // Sub-test B1: Frame with hop_limit = 2 traverses R0->R1 (hop=2->1) -> R2 (hop=1->0 -> HARD DROP!).
    ring.switch_mut(&r0)
        .unwrap()
        .send_frame_with_options(InterfaceId::LOCAL, target, 0, 2, b"short-hop-drop")
        .unwrap();
    ring.drain_until_idle(16).unwrap();
    assert!(ring.switch_mut(&target).unwrap().recv_frame().unwrap().is_none());
    assert_eq!(ring.switch(&r2).unwrap().stats().dropped_hop_limit, 1);

    // Sub-test B2: Byzantine switch re-injects a topology-valid transit frame (src=rogue_id,
    // dst=target) around the cycle R0 -> R1 -> R2 -> R0 until hop_limit==0!
    // Establish `rogue` as an authenticated neighbor of R0 and propagate its signed LSA so
    // strict uRPF accepts `src_node = rogue_id` legitimately along R0 -> R1 -> R2.
    let rogue_id = RnetIdentity::from_seed(514);
    let bus_ref = ring.bus().clone();
    let (rogue_link_r0, mut rogue_ratchet_r0) = {
        let sw_r0 = ring.switch_mut(&r0).unwrap();
        manual_client_handshake(&rogue_id, "mem://rogue-r2", sw_r0, &bus_ref, 1000)
    };
    let mut rogue_lsa = SignedLsa {
        origin: rogue_id.node_id(),
        origin_ed25519_pub: rogue_id.ed25519_pub(),
        segment_id: 0,
        lsa_seq: 1,
        neighbors: vec![LsaNeighbor {
            node_id: r0,
            metric: 1,
        }],
        signature: [0u8; 64],
    };
    let r_lsa_body = rogue_lsa.encode_unsigned_body().unwrap();
    rogue_lsa.signature = rogue_id.sign(L2_DOMAIN_LSA_SIG, &r_lsa_body).unwrap();
    let r_lsa_wire = seal_custom_frame(
        &mut rogue_ratchet_r0,
        rogue_link_r0,
        FrameType::LinkState,
        FLAG_NONE,
        8,
        &rogue_lsa.encode().unwrap(),
    );
    ring.bus().inject_raw("mem://rogue-r2", "mem://r0", r_lsa_wire);
    ring.converge_topology(32).unwrap();

    // Cut R2--Target physically so frames reaching R2 cannot escape to Target.
    ring.bus().set_link_down("mem://r2", "mem://target");

    let loop_pt = DataPlaintext {
        src_node: rogue_id.node_id(),
        dst_node: target,
        body: b"cyclic-byzantine-loop".to_vec(),
    }
    .encode()
    .unwrap();

    let mut hop_budget: u8 = MAX_L2_HOPS;
    let mut total_hops = 0usize;
    let mut laps = 0usize;
    // Inject initial frame at R0 with hop_limit = MAX_L2_HOPS; every time it completes a lap
    // (R0 -> R1 -> R2, consuming 3 hops), Byzantine R2 re-injects back into R0 with remaining hop_limit.
    loop {
        let wire = seal_custom_frame(
            &mut rogue_ratchet_r0,
            rogue_link_r0,
            FrameType::Data,
            FLAG_SWITCHED,
            hop_budget,
            &loop_pt,
        );
        ring.bus().inject_raw("mem://rogue-r2", "mem://r0", wire);
        let p0 = ring.switch_mut(&r0).unwrap().poll_underlay(16).unwrap();
        let p1 = ring.switch_mut(&r1).unwrap().poll_underlay(16).unwrap();
        let before_r2_fwd = ring.switch(&r2).unwrap().stats().frames_forwarded;
        let p2 = ring.switch_mut(&r2).unwrap().poll_underlay(16).unwrap();
        total_hops += p0 + p1 + p2;
        laps += 1;

        // When R0/R1/R2 hits hop_limit == 0 and hard-drops, R2 does not forward -> loop terminated!
        if ring.switch(&r2).unwrap().stats().frames_forwarded == before_r2_fwd {
            break;
        }
        hop_budget = hop_budget.saturating_sub(3);
        if hop_budget == 0 || laps > MAX_L2_HOPS as usize {
            break;
        }
    }
    assert!(
        total_hops <= MAX_L2_HOPS as usize,
        "cyclic re-injection exceeded MAX_L2_HOPS: {total_hops}"
    );
    assert_eq!(
        ring.switch(&r0).unwrap().stats().dropped_hop_limit,
        1,
        "expected R0 to hard-drop at hop_limit == 0 on final lap (16 -> 13 -> 10 -> 7 -> 4 -> 1 -> 0)"
    );

    // Part C: Explicit hop_limit == 0 and hop_limit == MAX_L2_HOPS + 1 on authenticated link dropped!
    let bus = InMemoryBus::new();
    let mut bob = L2Node::new(RnetIdentity::from_seed(520), bus.register("mem://bob"), L2Config::default()).unwrap();
    let mallory_id = RnetIdentity::from_seed(521);
    let (link_id, mut mal_ratchet) =
        manual_client_handshake(&mallory_id, "mem://mal", &mut bob, &bus, 1000);
    let pt = DataPlaintext {
        src_node: mallory_id.node_id(),
        dst_node: bob.local_node_id(),
        body: b"bad-hop-limit".to_vec(),
    }
    .encode()
    .unwrap();
    for bad_hop in [0u8, MAX_L2_HOPS + 1, 255] {
        let wire = seal_custom_frame(&mut mal_ratchet, link_id, FrameType::Data, FLAG_NONE, bad_hop, &pt);
        let out = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://mal".to_string(),
            payload: wire,
        });
        assert_eq!(out, PacketOutcome::Dropped(DropReason::HopLimitExceeded));
    }
}

// =========================================================================
// SEC-L2-06: Link MITM Key-Swap, 1-Bit Flip & Plaintext Injection Immunity
// =========================================================================

#[test]
fn sec_l2_06_link_mitm_key_swap_tamper_and_plaintext_injection() {
    // Part A: Active MITM key swap on HandshakeInit and HandshakeResp + MITM proxy rejection
    {
        let bus = InMemoryBus::new();
        let mut alice = L2Node::new(RnetIdentity::from_seed(601), bus.register("mem://alice"), L2Config::default()).unwrap();
        let mut bob = L2Node::new(RnetIdentity::from_seed(602), bus.register("mem://bob"), L2Config::default()).unwrap();
        let mallory_id = RnetIdentity::from_seed(603);
        bus.set_hold_mode(true);

        alice
            .initiate_link(InterfaceId::LOCAL, bob.local_locator(), Some(bob.local_node_id()), 1)
            .unwrap();
        // Flight 1: InitProbe -> Bob
        let probe = bus.pop_in_flight().unwrap();
        assert_eq!(
            bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: probe.src_locator,
                payload: probe.payload,
            }),
            PacketOutcome::CookieReplySent
        );
        // Flight 2: CookieReply -> Alice
        let cookie_ev = bus.pop_in_flight().unwrap();
        assert_eq!(
            alice.handle_underlay_packet(&UnderlayPacket {
                peer_locator: cookie_ev.src_locator,
                payload: cookie_ev.payload,
            }),
            PacketOutcome::HandshakeInitSent
        );
        // Flight 3: Intercept HandshakeInit -> MITM swaps init_ephemeral_pub & init_x25519_pub!
        let init_ev = bus.pop_in_flight().unwrap();
        let (ihdr, _, ipl_bytes) = L2Header::decode_frame(&init_ev.payload).unwrap();
        let mut swapped_ephem = HandshakeInitPayload::decode(ipl_bytes).unwrap();
        swapped_ephem.init_ephemeral_pub = mallory_id.x25519_pub();
        let swapped_wire_1 = ihdr.encode_frame(&swapped_ephem.encode().unwrap()).unwrap();
        assert_eq!(
            bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: init_ev.src_locator.clone(),
                payload: swapped_wire_1,
            }),
            PacketOutcome::Dropped(DropReason::IdentitySpoof)
        );

        let mut swapped_x = HandshakeInitPayload::decode(ipl_bytes).unwrap();
        swapped_x.init_x25519_pub = mallory_id.x25519_pub();
        let swapped_wire_2 = ihdr.encode_frame(&swapped_x.encode().unwrap()).unwrap();
        assert_eq!(
            bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: init_ev.src_locator.clone(),
                payload: swapped_wire_2,
            }),
            PacketOutcome::Dropped(DropReason::IdentitySpoof)
        );

        // Now pass genuine HandshakeInit to Bob so Bob produces HandshakeResp
        assert_eq!(
            bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: init_ev.src_locator,
                payload: init_ev.payload,
            }),
            PacketOutcome::HandshakeRespSent
        );
        // Flight 4: Intercept HandshakeResp -> MITM swaps resp_ephemeral_pub / resp_x25519_pub / flips MAC!
        let resp_ev = bus.pop_in_flight().unwrap();
        let (rhdr, _, rpl_bytes) = L2Header::decode_frame(&resp_ev.payload).unwrap();
        let orig_rpl = HandshakeRespPayload::decode(rpl_bytes).unwrap();

        let mut bad_r1 = orig_rpl;
        bad_r1.resp_ephemeral_pub[0] ^= 0x01;
        assert_eq!(
            alice.handle_underlay_packet(&UnderlayPacket {
                peer_locator: resp_ev.src_locator.clone(),
                payload: rhdr.encode_frame(&bad_r1.encode().unwrap()).unwrap(),
            }),
            PacketOutcome::Dropped(DropReason::IdentitySpoof)
        );

        let mut bad_r2 = orig_rpl;
        bad_r2.resp_x25519_pub[5] ^= 0x80;
        assert_eq!(
            alice.handle_underlay_packet(&UnderlayPacket {
                peer_locator: resp_ev.src_locator.clone(),
                payload: rhdr.encode_frame(&bad_r2.encode().unwrap()).unwrap(),
            }),
            PacketOutcome::Dropped(DropReason::IdentitySpoof)
        );

        let mut bad_r3 = orig_rpl;
        bad_r3.resp_confirm_mac[31] ^= 0x01;
        assert_eq!(
            alice.handle_underlay_packet(&UnderlayPacket {
                peer_locator: resp_ev.src_locator.clone(),
                payload: rhdr.encode_frame(&bad_r3.encode().unwrap()).unwrap(),
            }),
            PacketOutcome::Dropped(DropReason::IdentitySpoof)
        );

        // Full MITM impersonation: Mallory responds cleanly with Mallory's own keys while Alice pinned Bob!
        let mut mallory_node =
            L2Node::new(mallory_id, bus.register("mem://mallory-mitm"), L2Config::default()).unwrap();
        let mut alice2 = L2Node::new(RnetIdentity::from_seed(604), bus.register("mem://alice2"), L2Config::default()).unwrap();
        bus.set_hold_mode(false);
        alice2
            .initiate_link(
                InterfaceId::LOCAL,
                mallory_node.local_locator(),
                Some(bob.local_node_id()), // Alice expects Bob, NOT Mallory!
                1,
            )
            .unwrap();
        for _ in 0..8 {
            let _ = mallory_node.poll_underlay(16).unwrap();
            let _ = alice2.poll_underlay(16).unwrap();
        }
        assert!(!alice2.has_neighbor(&mallory_node.local_node_id()));
        assert!(!alice2.has_neighbor(&bob.local_node_id()));
        assert!(
            alice2.stats().dropped_untrusted_peer > 0 || mallory_node.stats().dropped_identity_spoof > 0,
            "MITM impersonation must be rejected fail-closed"
        );
    }

    // Part B: 1-bit flip at EVERY SINGLE BYTE offset (header AAD + ciphertext + tag) fails closed
    // with ZERO state mutation, and Part C: plaintext downgrade / injection fails closed!
    {
        let bus = InMemoryBus::new();
        let mut alice = L2Node::new(RnetIdentity::from_seed(611), bus.register("mem://alice"), L2Config::default()).unwrap();
        let mut bob = L2Node::new(RnetIdentity::from_seed(612), bus.register("mem://bob"), L2Config::default()).unwrap();
        establish_pair(&mut alice, &mut bob);
        let (link_id, _, _) = bob.neighbor_info(&alice.local_node_id()).unwrap();

        bus.set_hold_mode(true);
        alice
            .send_frame(InterfaceId::LOCAL, bob.local_node_id(), b"secret-l2-frame-payload")
            .unwrap();
        let wire_ev = bus.pop_in_flight().unwrap();
        let frame = wire_ev.payload;

        // Flip 1 bit at EVERY SINGLE BYTE offset from 0..frame.len()!
        for i in 0..frame.len() {
            let mut tampered = frame.clone();
            tampered[i] ^= 0x01;
            let out = bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: alice.local_locator(),
                payload: tampered,
            });
            assert!(
                matches!(out, PacketOutcome::Dropped(_)),
                "1-bit flip at byte {i} unexpectedly passed: {out:?}"
            );
        }

        // Plaintext injection: raw DataPlaintext framed with valid link_id and next seq (no valid AEAD)
        let raw_pt = DataPlaintext {
            src_node: alice.local_node_id(),
            dst_node: bob.local_node_id(),
            body: b"injected-plaintext".to_vec(),
        }
        .encode()
        .unwrap();
        let mut fake_pt_with_zero_tag = raw_pt.clone();
        fake_pt_with_zero_tag.extend_from_slice(&[0u8; 16]);
        for candidate_payload in [raw_pt, fake_pt_with_zero_tag] {
            let inj = L2Header {
                ftype: FrameType::Data,
                flags: FLAG_NONE,
                hop_limit: 1,
                link_id,
                seq: 0,
                payload_len: candidate_payload.len() as u16,
            }
            .encode_frame(&candidate_payload)
            .unwrap();
            let out = bob.handle_underlay_packet(&UnderlayPacket {
                peer_locator: alice.local_locator(),
                payload: inj,
            });
            assert_eq!(out, PacketOutcome::Dropped(DropReason::AeadAuthFailed));
        }

        // Verify ZERO state mutation after all tamper + plaintext injection attempts:
        // original untampered frame STILL decrypts cleanly!
        let ok = bob.handle_underlay_packet(&UnderlayPacket {
            peer_locator: alice.local_locator(),
            payload: frame,
        });
        assert_eq!(ok, PacketOutcome::DataDeliveredLocal);
        assert_eq!(
            bob.recv_frame().unwrap().unwrap().payload,
            b"secret-l2-frame-payload"
        );
    }
}

// =========================================================================
// Multipath ECMP Load Balancing & Automatic Link Failover (Replaces STP)
// =========================================================================

#[test]
fn ecmp_multipath_and_automatic_link_failover() {
    // Diamond + diagonal cycle: A -- S1 -- B, A -- S2 -- B, S1 -- S2 (all metric 1)
    let mut fabric = SwitchFabric::new();
    let a = fabric
        .add_switch("mem://a", RnetIdentity::from_seed(701), L2Config::default())
        .unwrap();
    let s1 = fabric
        .add_switch("mem://s1", RnetIdentity::from_seed(702), L2Config::default())
        .unwrap();
    let s2 = fabric
        .add_switch("mem://s2", RnetIdentity::from_seed(703), L2Config::default())
        .unwrap();
    let b = fabric
        .add_switch("mem://b", RnetIdentity::from_seed(704), L2Config::default())
        .unwrap();

    fabric.connect_switches(a, s1, 1).unwrap();
    fabric.connect_switches(a, s2, 1).unwrap();
    fabric.connect_switches(s1, b, 1).unwrap();
    fabric.connect_switches(s2, b, 1).unwrap();
    fabric.connect_switches(s1, s2, 1).unwrap(); // creates 2 cycles!
    fabric.converge_topology(32).unwrap();

    // BOTH equal-cost paths MUST be active simultaneously (zero STP blocked ports!)
    let mut next_hops = fabric.switch(&a).unwrap().ecmp_next_hops(&b);
    next_hops.sort();
    let mut expected = vec![s1, s2];
    expected.sort();
    assert_eq!(next_hops, expected);
    assert_eq!(fabric.switch(&a).unwrap().route_cost(&b), Some(2));

    // Send 32 distinct flows from A -> B and verify BOTH S1 and S2 actively forward frames!
    for flow in 0..32u64 {
        let msg = format!("ecmp-flow-{flow}");
        fabric
            .switch_mut(&a)
            .unwrap()
            .send_frame_with_options(InterfaceId::LOCAL, b, flow, 8, msg.as_bytes())
            .unwrap();
    }
    fabric.drain_until_idle(32).unwrap();

    let mut received = Vec::new();
    while let Some(f) = fabric.switch_mut(&b).unwrap().recv_frame().unwrap() {
        assert_eq!(f.src_node, a);
        received.push(f.payload);
    }
    assert_eq!(received.len(), 32);
    assert!(
        fabric.switch(&s1).unwrap().stats().frames_forwarded > 0,
        "S1 carried zero ECMP flows"
    );
    assert!(
        fabric.switch(&s2).unwrap().stats().frames_forwarded > 0,
        "S2 carried zero ECMP flows"
    );

    // Cut physical link A -- S1 -> automatic reconvergence & failover onto S2!
    fabric.fail_link(a, s1).unwrap();
    assert_eq!(fabric.switch(&a).unwrap().ecmp_next_hops(&b), vec![s2]);

    let s2_before = fabric.switch(&s2).unwrap().stats().frames_forwarded;
    for flow in 100..116u64 {
        let msg = format!("failover-flow-{flow}");
        fabric
            .switch_mut(&a)
            .unwrap()
            .send_frame_with_options(InterfaceId::LOCAL, b, flow, 8, msg.as_bytes())
            .unwrap();
    }
    fabric.drain_until_idle(32).unwrap();

    let mut failover_rx = 0usize;
    while let Some(f) = fabric.switch_mut(&b).unwrap().recv_frame().unwrap() {
        assert_eq!(f.src_node, a);
        failover_rx += 1;
    }
    assert_eq!(failover_rx, 16);
    assert_eq!(
        fabric.switch(&s2).unwrap().stats().frames_forwarded - s2_before,
        16
    );
}

// =========================================================================
// Cryptographic Segment Isolation (Replaces 802.1Q VLAN Tags)
// =========================================================================

#[test]
fn segment_isolation_replaces_802_1q() {
    let bus = InMemoryBus::new();
    let cfg_10 = L2Config {
        segment_id: 10,
        ..L2Config::default()
    };
    let cfg_20 = L2Config {
        segment_id: 20,
        ..L2Config::default()
    };
    let mut a = L2Node::new(RnetIdentity::from_seed(801), bus.register("mem://seg10"), cfg_10).unwrap();
    let mut b = L2Node::new(RnetIdentity::from_seed(802), bus.register("mem://seg20"), cfg_20).unwrap();

    a.initiate_link(InterfaceId::LOCAL, b.local_locator(), Some(b.local_node_id()), 1)
        .unwrap();
    for _ in 0..6 {
        let _ = b.poll_underlay(16).unwrap();
        let _ = a.poll_underlay(16).unwrap();
    }
    assert!(!a.has_neighbor(&b.local_node_id()));
    assert!(!b.has_neighbor(&a.local_node_id()));
    assert_eq!(b.stats().dropped_segment_mismatch, 1);
}

// =========================================================================
// Real OS Non-Blocking UdpUnderlay End-to-End Link & Wire Tamper Test
// =========================================================================

#[test]
fn live_udp_underlay_bidirectional_link_and_tamper_rejection() {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let u_a = UdpUnderlay::bind(addr).expect("bind UDP A");
    let u_b = UdpUnderlay::bind(addr).expect("bind UDP B");
    let b_addr = u_b.local_addr();

    let mut alice = L2Node::new(RnetIdentity::from_seed(901), u_a, L2Config::default()).unwrap();
    let mut bob = L2Node::new(RnetIdentity::from_seed(902), u_b, L2Config::default()).unwrap();
    let alice_id = alice.local_node_id();
    let bob_id = bob.local_node_id();

    alice
        .initiate_link(InterfaceId::LOCAL, b_addr.to_string(), Some(bob_id), 1)
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let _ = bob.poll_underlay(16).unwrap();
        let _ = alice.poll_underlay(16).unwrap();
        if alice.has_neighbor(&bob_id) && bob.has_neighbor(&alice_id) {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(alice.has_neighbor(&bob_id), "UDP handshake failed at Alice");
    assert!(bob.has_neighbor(&alice_id), "UDP handshake failed at Bob");

    // Inject raw forged UDP packet from a third socket -> silently dropped BEFORE AEAD (off-path rejection)!
    let rogue = UdpSocket::bind(addr).unwrap();
    let (link_id, _, _) = bob.neighbor_info(&alice_id).unwrap();
    let forged = L2Header {
        ftype: FrameType::Data,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id,
        seq: 0,
        payload_len: 24,
    }
    .encode_frame(&[0x42u8; 24])
    .unwrap();
    rogue.send_to(&forged, b_addr).unwrap();
    std::thread::sleep(Duration::from_millis(10));
    let _ = bob.poll_underlay(16).unwrap();
    assert_eq!(bob.stats().dropped_unknown_link, 1);

    // Also inject a forged packet directly from Alice's real UDP socket locator -> fails AEAD!
    alice.underlay().send_raw(&b_addr.to_string(), &forged).unwrap();
    std::thread::sleep(Duration::from_millis(10));
    let _ = bob.poll_underlay(16).unwrap();
    assert_eq!(bob.stats().dropped_aead_auth, 1);

    // Legitimate bidirectional encrypted exchange over real OS UDP sockets!
    alice
        .send_frame(InterfaceId::LOCAL, bob_id, b"hello-over-real-udp")
        .unwrap();
    let mut rx_b = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(f) = bob.recv_frame().unwrap() {
            rx_b = Some(f);
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let rx_b = rx_b.expect("Bob did not receive UDP frame");
    assert_eq!(rx_b.src_node, alice_id);
    assert_eq!(rx_b.payload, b"hello-over-real-udp");

    bob.send_frame(InterfaceId::LOCAL, alice_id, b"pong-over-real-udp")
        .unwrap();
    let mut rx_a = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(f) = alice.recv_frame().unwrap() {
            rx_a = Some(f);
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let rx_a = rx_a.expect("Alice did not receive UDP frame");
    assert_eq!(rx_a.src_node, bob_id);
    assert_eq!(rx_a.payload, b"pong-over-real-udp");
}

// =========================================================================
// Zero-Panic Malformed Wire Fuzz Corpus (SEC-CORE-04)
// =========================================================================

#[test]
fn zero_panic_malformed_wire_corpus() {
    let bus = InMemoryBus::new();
    let mut node = L2Node::new(RnetIdentity::from_seed(999), bus.register("mem://fuzz"), L2Config::default()).unwrap();

    // 1. Empty & all truncated lengths 0..=30
    for len in 0..=30usize {
        let mut buf = vec![0u8; len];
        if len >= 4 {
            buf[0..4].copy_from_slice(&MAGIC_L2);
        }
        let _ = L2Header::decode_frame(&buf);
        let _ = DataPlaintext::decode(&buf);
        let _ = SignedLsa::decode(&buf);
        let out = node.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://fuzz-src".to_string(),
            payload: buf,
        });
        assert!(matches!(out, PacketOutcome::Dropped(_)));
    }

    // 2. Hostile u16::MAX payload_len & trailing byte smuggling
    let mut huge_len = vec![0u8; 32];
    huge_len[0..4].copy_from_slice(&MAGIC_L2);
    huge_len[4] = 1;
    huge_len[5] = FrameType::Data as u8;
    huge_len[7] = 1;
    huge_len[24..26].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(L2Header::decode_frame(&huge_len).is_err());

    let mut trailing = L2Header {
        ftype: FrameType::CookieReply,
        flags: FLAG_NONE,
        hop_limit: 1,
        link_id: LinkId(1),
        seq: 1,
        payload_len: 16,
    }
    .encode_frame(&[0u8; 16])
    .unwrap();
    trailing.push(0x99); // trailing smuggled byte
    assert!(L2Header::decode_frame(&trailing).is_err());

    // 3. All 256 frame type bytes and unknown flags
    for ft in 0..=255u8 {
        let mut frame = vec![0u8; 42];
        frame[0..4].copy_from_slice(&MAGIC_L2);
        frame[4] = 1;
        frame[5] = ft;
        frame[6] = 0xFE; // invalid flags
        frame[7] = 1;
        frame[24..26].copy_from_slice(&16u16.to_be_bytes());
        assert!(L2Header::decode_frame(&frame).is_err());
        let out = node.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://fuzz-src".to_string(),
            payload: frame,
        });
        assert!(matches!(out, PacketOutcome::Dropped(_)));
    }

    // 4. Deterministic 1,000-case pseudo-random fuzz corpus -> 0 panics, 0 allocations blowup!
    let mut state: u64 = 0xDEAD_BEEF_CAFE_BABE;
    for case in 0..1000usize {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let len = (state as usize) % 300;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (state >> 56) as u8;
        }
        // Prefix half of them with valid MAGIC_L2 + version 1 to penetrate deeper parser paths.
        if case % 2 == 0 && buf.len() >= 5 {
            buf[0..4].copy_from_slice(&MAGIC_L2);
            buf[4] = 1;
        }
        let _ = L2Header::decode_frame(&buf);
        let _ = DataPlaintext::decode(&buf);
        let _ = SignedLsa::decode(&buf);
        let _ = node.handle_underlay_packet(&UnderlayPacket {
            peer_locator: "mem://fuzz-src".to_string(),
            payload: buf,
        });
    }
    assert_eq!(node.neighbor_count(), 0);
    assert_eq!(node.pending_responder_count(), 0);
    assert_eq!(node.pending_initiator_count(), 0);
}
